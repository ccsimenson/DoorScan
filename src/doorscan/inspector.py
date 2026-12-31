"""Unified read-only archive inspector for .deb, .tar.gz, .tar.xz, and .tar.zst."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tarfile
import zipfile

from doorscan.asar import MAX_NATIVE_SCAN_BYTES, parse_asar_stream
from doorscan.binary import (
    HIGH_ENTROPY_MIN_SIZE,
    HIGH_ENTROPY_SAMPLE_BYTES,
    detect_benign_magic,
    extract_suspicious_native_symbols,
    is_elf_bytes,
    is_media_font_archive,
    is_native_module_path,
    is_opaque_blob_path,
    shannon_entropy,
)
from doorscan.diff import diff_reports
from doorscan.inventory import (
    detect_persistence_tags,
    find_undeclared_resource_files,
    inspect_tar_inventory,
    is_in_asar_unpacked,
    is_in_resources_dir,
    normalize_archive_path,
)
from doorscan.models import AsarManifest, AuditReport, FileEntry, PackageMetadata, ScriptInfo
from doorscan.provenance import AptPolicyInfo, AptSourceEntry, resolve_provenance
from doorscan.risk import evaluate_risk
from doorscan.scripts import MAINTAINER_SCRIPT_NAMES, analyze_script

SUPPORTED_ARCHIVE_SUFFIXES: tuple[str, ...] = (
    ".deb",
    ".appimage",
    ".zip",
    ".sh",
    ".run",
    ".tar.gz",
    ".tgz",
    ".tar.xz",
    ".txz",
    ".tar.zst",
    ".tzst",
    ".tar.bz2",
    ".tbz2",
    ".tar",
)


def detect_archive_format(path: Path | str) -> str:
    lower = Path(path).name.lower()
    if lower.endswith(".deb"):
        return "deb"
    if lower.endswith(".appimage"):
        return "appimage"
    if lower.endswith(".zip"):
        return "zip"
    if lower.endswith(".sh"):
        return "sh"
    if lower.endswith(".run"):
        return "run"
    if lower.endswith((".tar.gz", ".tgz")):
        return "tar.gz"
    if lower.endswith((".tar.xz", ".txz")):
        return "tar.xz"
    if lower.endswith((".tar.zst", ".tzst")):
        return "tar.zst"
    if lower.endswith((".tar.bz2", ".tbz2")):
        return "tar.bz2"
    if lower.endswith(".tar"):
        return "tar"
    raise ValueError(f"Unsupported archive format: {path.name}")


def is_supported_archive(path: Path | str) -> bool:
    name = str(path).lower()
    return any(name.endswith(sfx) for sfx in SUPPORTED_ARCHIVE_SUFFIXES)


def compute_sha256(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def infer_tarball_name_version(filename: str) -> tuple[str, str]:
    """Best-effort extraction of (package_name, version) from a tarball filename."""
    stem = filename
    for sfx in SUPPORTED_ARCHIVE_SUFFIXES:
        if stem.lower().endswith(sfx):
            stem = stem[: -len(sfx)]
            break
    # Strip trailing platform/arch suffixes (e.g. -linux-x64, -linux-amd64)
    stem_clean = re.sub(
        r"(?:[-_](?:linux|x86_64|amd64|x64|arm64|aarch64|i386|universal|glibc|musl))+$",
        "",
        stem,
        flags=re.IGNORECASE,
    )
    m = re.match(r"^([A-Za-z0-9.+_-]+?)[-_]v?(\d+(?:\.\d+)*(?:[-+~][A-Za-z0-9.]+)?)$", stem_clean)
    if m:
        return m.group(1), m.group(2)
    return stem_clean or filename, "unknown"


def _parse_deb_control_fields(raw_text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    current: str | None = None
    for line in raw_text.splitlines():
        if line.startswith((" ", "\t")) and current is not None:
            fields[current] = fields[current] + "\n" + line.strip()
        elif ":" in line:
            key, val = line.split(":", 1)
            current = key.strip().lower()
            fields[current] = val.strip()
    return fields


def _inspect_deb(path: Path) -> tuple[dict[str, str], dict[str, ScriptInfo], list, list, list]:
    """Read-only inspection of a .deb package via dpkg-deb streams (zero extraction to disk)."""
    # 1. Control metadata
    field_proc = subprocess.run(
        ["dpkg-deb", "--field", str(path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if field_proc.returncode != 0:
        raise RuntimeError(f"dpkg-deb --field failed for {path}: {field_proc.stderr.strip()}")
    fields = _parse_deb_control_fields(field_proc.stdout)

    # 2. Maintainer scripts from control tar stream
    scripts: dict[str, ScriptInfo] = {}
    with subprocess.Popen(
        ["dpkg-deb", "--ctrl-tarfile", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as ctrl_proc:
        assert ctrl_proc.stdout is not None
        with tarfile.open(fileobj=ctrl_proc.stdout, mode="r|*") as ctrl_tar:
            for member in ctrl_tar:
                if not member.isfile():
                    continue
                base = os.path.basename(member.name.lstrip("./"))
                if base in MAINTAINER_SCRIPT_NAMES:
                    fh = ctrl_tar.extractfile(member)
                    if fh is not None:
                        text = fh.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
                        scripts[base] = analyze_script(base, text)
        ctrl_proc.stdout.close()
        stderr_ctrl = ctrl_proc.stderr.read().decode("utf-8", errors="replace") if ctrl_proc.stderr else ""
        if ctrl_proc.stderr:
            ctrl_proc.stderr.close()
        ctrl_rc = ctrl_proc.wait(timeout=30)
        if ctrl_rc != 0:
            raise RuntimeError(f"dpkg-deb --ctrl-tarfile failed: {stderr_ctrl.strip()}")

    # 3. Filesystem inventory + embedded .asar inspection from fsys tar stream
    with subprocess.Popen(
        ["dpkg-deb", "--fsys-tarfile", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as fsys_proc:
        assert fsys_proc.stdout is not None
        with tarfile.open(fileobj=fsys_proc.stdout, mode="r|*") as fsys_tar:
            files, asar_manifests, undeclared = inspect_tar_inventory(fsys_tar)
        fsys_proc.stdout.close()
        stderr_fsys = fsys_proc.stderr.read().decode("utf-8", errors="replace") if fsys_proc.stderr else ""
        if fsys_proc.stderr:
            fsys_proc.stderr.close()
        fsys_rc = fsys_proc.wait(timeout=60)
        if fsys_rc != 0:
            raise RuntimeError(f"dpkg-deb --fsys-tarfile failed: {stderr_fsys.strip()}")

    return fields, scripts, files, asar_manifests, undeclared


def _inspect_tar_zst(path: Path) -> tuple[list, list, list]:
    """Stream-inspect a .tar.zst using zstandard if installed, else `zstd -dc`."""
    try:
        import zstandard  # type: ignore[import-not-found]

        with path.open("rb") as raw_fh:
            dctx = zstandard.ZstdDecompressor()
            with dctx.stream_reader(raw_fh) as reader:
                with tarfile.open(fileobj=reader, mode="r|") as tar:
                    return inspect_tar_inventory(tar)
    except ImportError:
        with subprocess.Popen(
            ["zstd", "-dc", str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            assert proc.stdout is not None
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
                res = inspect_tar_inventory(tar)
            proc.stdout.close()
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            if proc.stderr:
                proc.stderr.close()
            rc = proc.wait(timeout=60)
            if rc != 0:
                raise RuntimeError(f"zstd -dc failed for {path}: {stderr.strip()}")
            return res


def _inspect_tarball(path: Path, fmt: str) -> tuple[list, list, list]:
    if fmt == "tar.zst":
        return _inspect_tar_zst(path)
    with tarfile.open(path, mode="r|*") as tar:
        return inspect_tar_inventory(tar)


def _parse_ls_mode(perm_str: str) -> int:
    """Convert an `ls -l` / `unsquashfs -lls` permission string like `-rwsr-xr-x` to octal mode."""
    if len(perm_str) < 10:
        return 0
    mode = 0
    bits = [
        (1, "r", 0o400),
        (2, "w", 0o200),
        (3, "x", 0o100),
        (4, "r", 0o040),
        (5, "w", 0o020),
        (6, "x", 0o010),
        (7, "r", 0o004),
        (8, "w", 0o002),
        (9, "x", 0o001),
    ]
    for idx, ch, val in bits:
        if perm_str[idx] == ch:
            mode |= val
    if perm_str[3] in ("s", "S"):
        mode |= 0o4000
        if perm_str[3] == "s":
            mode |= 0o100
    if perm_str[6] in ("s", "S"):
        mode |= 0o2000
        if perm_str[6] == "s":
            mode |= 0o010
    if perm_str[9] in ("t", "T"):
        mode |= 0o1000
        if perm_str[9] == "t":
            mode |= 0o001
    return mode


def _inspect_zip(
    path: Path,
) -> tuple[dict[str, ScriptInfo], list[FileEntry], list[AsarManifest], list[str]]:
    """Read-only inspection of a .zip archive via stdlib zipfile (zero extraction to disk)."""
    scripts: dict[str, ScriptInfo] = {}
    files: list[FileEntry] = []
    asar_manifests: list[AsarManifest] = []

    try:
        zf_ctx = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile as exc:
        raise RuntimeError(f"Invalid or corrupted ZIP archive {path.name}: {exc}") from exc

    with zf_ctx as zf:
        for info in zf.infolist():
            norm_path, unsafe = normalize_archive_path(info.filename)
            unix_mode = (info.external_attr >> 16) & 0o177777
            if info.is_dir():
                entry_type = "dir"
            elif stat.S_ISLNK(unix_mode):
                entry_type = "symlink"
            else:
                entry_type = "file"

            perm_bits = unix_mode & 0o7777
            if perm_bits == 0 and entry_type == "file":
                perm_bits = 0o644
            is_suid = bool(perm_bits & 0o4000)
            is_sgid = bool(perm_bits & 0o2000)
            is_exec = bool(perm_bits & 0o111) and entry_type == "file"
            persistence_tags = detect_persistence_tags(norm_path)
            in_unpacked = is_in_asar_unpacked(norm_path)
            in_resources = is_in_resources_dir(norm_path)

            is_elf = False
            is_native = is_native_module_path(norm_path) or norm_path.lower().endswith(".bin")
            entropy: float | None = None
            has_benign_magic = False
            magic_label = ""
            suspicious_symbols: list[str] = []
            link_target = ""

            if entry_type in ("file", "symlink") and info.file_size > 0:
                try:
                    with zf.open(info, "r") as fh:
                        if entry_type == "symlink":
                            link_target = fh.read(4096).decode("utf-8", errors="replace").strip()
                        elif norm_path.lower().endswith(".asar"):
                            manifest = parse_asar_stream(fh, norm_path, total_size=info.file_size)
                            asar_manifests.append(manifest)
                            has_benign_magic = True
                            magic_label = "ASAR"
                        else:
                            need_native = is_native_module_path(norm_path)
                            need_entropy = (
                                info.file_size >= HIGH_ENTROPY_MIN_SIZE
                                and not is_media_font_archive(norm_path)
                                and is_opaque_blob_path(norm_path)
                            )
                            is_shell = norm_path.lower().endswith((".sh", ".run")) and info.file_size <= 1024 * 1024
                            if need_native:
                                sample_len = min(info.file_size, MAX_NATIVE_SCAN_BYTES)
                            elif is_shell:
                                sample_len = min(info.file_size, 1024 * 1024)
                            elif need_entropy:
                                sample_len = min(info.file_size, HIGH_ENTROPY_SAMPLE_BYTES)
                            else:
                                sample_len = min(info.file_size, 64)

                            sample = fh.read(sample_len)
                            is_elf = is_elf_bytes(sample)
                            if is_elf:
                                is_native = True
                            has_benign_magic, magic_label = detect_benign_magic(sample[:16])

                            if is_native_module_path(norm_path) or (is_elf and (in_unpacked or in_resources)):
                                suspicious_symbols = extract_suspicious_native_symbols(sample)
                            if need_entropy and not has_benign_magic:
                                entropy = shannon_entropy(sample)
                            if is_shell and not is_elf and b"\x00" not in sample[:512]:
                                text = sample.decode("utf-8", errors="replace")
                                scripts[norm_path.lstrip("/")] = analyze_script(norm_path.lstrip("/"), text)
                except (RuntimeError, zipfile.BadZipFile, OSError):
                    # Encrypted entry or corrupt member; still record inventory metadata
                    pass

            files.append(
                FileEntry(
                    path=norm_path,
                    entry_type=entry_type,
                    mode=perm_bits,
                    size=int(info.file_size),
                    link_target=link_target,
                    is_elf=is_elf,
                    is_native_binary=is_native,
                    is_executable=is_exec,
                    is_suid=is_suid,
                    is_sgid=is_sgid,
                    persistence_tags=persistence_tags,
                    is_unsafe_path=unsafe,
                    entropy=entropy,
                    has_benign_magic=has_benign_magic,
                    magic_label=magic_label,
                    suspicious_symbols=suspicious_symbols,
                    in_asar_unpacked=in_unpacked,
                    in_resources=in_resources,
                )
            )

    undeclared = find_undeclared_resource_files(files, asar_manifests)
    return scripts, files, asar_manifests, undeclared


def find_appimage_squashfs_offset(path: Path) -> int | None:
    """Locate the embedded SquashFS v4 (`hsqs`) offset inside a Type 2 AppImage strictly read-only."""
    file_size = path.stat().st_size
    with path.open("rb") as fh:
        head = fh.read(64)
        if len(head) >= 64 and head.startswith(b"\x7fELF"):
            ei_class = head[4]
            endian = "<" if head[5] == 1 else ">"
            elf_end = 0
            if ei_class == 2:
                e_shoff = struct.unpack_from(f"{endian}Q", head, 40)[0]
                e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", head, 58)
                elf_end = e_shoff + e_shentsize * e_shnum
            elif ei_class == 1:
                e_shoff = struct.unpack_from(f"{endian}I", head, 32)[0]
                e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", head, 46)
                elf_end = e_shoff + e_shentsize * e_shnum

            if 64 <= elf_end < file_size:
                fh.seek(elf_end)
                sb = fh.read(32)
                if len(sb) >= 32 and sb[:4] == b"hsqs":
                    s_major, s_minor = struct.unpack_from("<HH", sb, 28)
                    if s_major == 4 and s_minor == 0:
                        return elf_end

        # Fallback scan over first 4 MB for a valid SquashFS v4.0 superblock
        fh.seek(0)
        scan_buf = fh.read(min(file_size, 4 * 1024 * 1024))
        pos = 0
        while True:
            idx = scan_buf.find(b"hsqs", pos)
            if idx == -1 or idx + 32 > len(scan_buf):
                break
            s_major, s_minor = struct.unpack_from("<HH", scan_buf, idx + 28)
            if s_major == 4 and s_minor == 0:
                return idx
            pos = idx + 4
    return None


_UNSQUASHFS_LINE_RE = re.compile(
    r"^([dlcbps-][rwxstST-]{9})\s+\S+\s+(\d+)\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+(.+)$"
)


def _unsquashfs_cat_bytes(path: Path, offset: int, rel_path: str, max_bytes: int) -> bytes:
    """Read up to max_bytes of a single file inside a SquashFS image via `unsquashfs -cat`."""
    with subprocess.Popen(
        ["unsquashfs", "-q", "-n", "-o", str(offset), "-cat", str(path), rel_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        assert proc.stdout is not None
        data = proc.stdout.read(max_bytes)
        proc.stdout.close()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        return data


def _inspect_appimage(
    path: Path,
) -> tuple[dict[str, str], dict[str, ScriptInfo], list[FileEntry], list[AsarManifest], list[str]]:
    """Inspect a Type 2 AppImage strictly read-only via SquashFS offset + unsquashfs (NEVER executes it)."""
    fields: dict[str, str] = {}
    scripts: dict[str, ScriptInfo] = {}
    files: list[FileEntry] = []
    asar_manifests: list[AsarManifest] = []

    sq_offset = find_appimage_squashfs_offset(path)
    if sq_offset is None or shutil.which("unsquashfs") is None:
        # Fallback: inspect outer ELF wrapper read-only without executing
        with path.open("rb") as fh:
            head = fh.read(4096)
        files.append(
            FileEntry(
                path="/" + path.name,
                entry_type="file",
                mode=0o755,
                size=path.stat().st_size,
                is_elf=is_elf_bytes(head),
                is_native_binary=True,
                is_executable=True,
            )
        )
        return fields, scripts, files, asar_manifests, []

    ls_proc = subprocess.run(
        ["unsquashfs", "-q", "-n", "-o", str(sq_offset), "-lls", str(path)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if ls_proc.returncode != 0:
        raise RuntimeError(f"unsquashfs -lls failed for {path.name}: {ls_proc.stderr.strip()}")

    for raw_line in ls_proc.stdout.splitlines():
        m = _UNSQUASHFS_LINE_RE.match(raw_line.strip())
        if not m:
            continue
        perm_str, size_str, raw_name = m.group(1), m.group(2), m.group(3)
        # Strip leading `squashfs-root` prefix emitted by unsquashfs -lls
        if raw_name == "squashfs-root":
            continue
        rel_in_sq = raw_name[len("squashfs-root/") :] if raw_name.startswith("squashfs-root/") else raw_name

        link_target = ""
        if perm_str.startswith("l") and " -> " in rel_in_sq:
            rel_in_sq, link_target = rel_in_sq.split(" -> ", 1)

        norm_path, unsafe = normalize_archive_path(rel_in_sq)
        if perm_str.startswith("d"):
            entry_type = "dir"
        elif perm_str.startswith("l"):
            entry_type = "symlink"
        elif perm_str.startswith("-"):
            entry_type = "file"
        else:
            entry_type = "other"

        size = int(size_str)
        mode = _parse_ls_mode(perm_str)
        is_suid = bool(mode & 0o4000)
        is_sgid = bool(mode & 0o2000)
        is_exec = bool(mode & 0o111) and entry_type == "file"
        persistence_tags = detect_persistence_tags(norm_path)
        in_unpacked = is_in_asar_unpacked(norm_path)
        in_resources = is_in_resources_dir(norm_path)

        is_elf = False
        is_native = is_native_module_path(norm_path) or norm_path.lower().endswith(".bin")
        entropy: float | None = None
        has_benign_magic = False
        magic_label = ""
        suspicious_symbols: list[str] = []

        if entry_type == "file" and size > 0:
            lower_rel = rel_in_sq.lower()
            if lower_rel.endswith(".asar"):
                with subprocess.Popen(
                    ["unsquashfs", "-q", "-n", "-o", str(sq_offset), "-cat", str(path), rel_in_sq],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                ) as cat_proc:
                    assert cat_proc.stdout is not None
                    manifest = parse_asar_stream(cat_proc.stdout, norm_path, total_size=size)
                    cat_proc.stdout.close()
                    try:
                        cat_proc.wait(timeout=60)
                    except subprocess.TimeoutExpired:
                        cat_proc.kill()
                        cat_proc.wait(timeout=5)
                asar_manifests.append(manifest)
                has_benign_magic = True
                magic_label = "ASAR"
            elif rel_in_sq == "AppRun" or lower_rel.endswith((".sh", ".desktop")):
                sample = _unsquashfs_cat_bytes(path, sq_offset, rel_in_sq, min(size, 512 * 1024))
                is_elf = is_elf_bytes(sample)
                if is_elf:
                    is_native = True
                elif b"\x00" not in sample[:256]:
                    text = sample.decode("utf-8", errors="replace")
                    if lower_rel.endswith(".desktop") and "/" not in rel_in_sq:
                        for dline in text.splitlines():
                            if dline.startswith("Name=") and "name" not in fields:
                                fields["name"] = dline.split("=", 1)[1].strip()
                            elif dline.startswith("X-AppImage-Version=") and "version" not in fields:
                                fields["version"] = dline.split("=", 1)[1].strip()
                    elif rel_in_sq == "AppRun" or lower_rel.endswith(".sh"):
                        scripts[rel_in_sq] = analyze_script(rel_in_sq, text)
            elif is_native_module_path(norm_path):
                sample = _unsquashfs_cat_bytes(path, sq_offset, rel_in_sq, min(size, MAX_NATIVE_SCAN_BYTES))
                is_elf = is_elf_bytes(sample)
                has_benign_magic, magic_label = detect_benign_magic(sample[:16])
                suspicious_symbols = extract_suspicious_native_symbols(sample)
            elif (
                size >= HIGH_ENTROPY_MIN_SIZE
                and not is_media_font_archive(norm_path)
                and is_opaque_blob_path(norm_path)
            ):
                sample = _unsquashfs_cat_bytes(path, sq_offset, rel_in_sq, min(size, HIGH_ENTROPY_SAMPLE_BYTES))
                is_elf = is_elf_bytes(sample)
                if is_elf:
                    is_native = True
                has_benign_magic, magic_label = detect_benign_magic(sample[:16])
                if not has_benign_magic:
                    entropy = shannon_entropy(sample)

        files.append(
            FileEntry(
                path=norm_path,
                entry_type=entry_type,
                mode=mode,
                size=size,
                link_target=link_target,
                is_elf=is_elf,
                is_native_binary=is_native,
                is_executable=is_exec,
                is_suid=is_suid,
                is_sgid=is_sgid,
                persistence_tags=persistence_tags,
                is_unsafe_path=unsafe,
                entropy=entropy,
                has_benign_magic=has_benign_magic,
                magic_label=magic_label,
                suspicious_symbols=suspicious_symbols,
                in_asar_unpacked=in_unpacked,
                in_resources=in_resources,
            )
        )

    undeclared = find_undeclared_resource_files(files, asar_manifests)
    return fields, scripts, files, asar_manifests, undeclared


_RUN_PAYLOAD_MARKERS: tuple[bytes, ...] = (
    b"\x1f\x8b\x08",      # gzip
    b"\xfd7zXZ\x00",      # xz
    b"\x28\xb5\x2f\xfd",  # zstd
    b"BZh",               # bzip2
)


def _inspect_script_installer(
    path: Path,
    fmt: str,
) -> tuple[dict[str, ScriptInfo], list[FileEntry], list[AsarManifest], list[str]]:
    """Inspect .sh or .run installers read-only (handles plain shell, ELF .run, and Makeself hybrids)."""
    scripts: dict[str, ScriptInfo] = {}
    files: list[FileEntry] = []
    asar_manifests: list[AsarManifest] = []
    undeclared: list[str] = []

    file_size = path.stat().st_size
    with path.open("rb") as fh:
        head = fh.read(min(file_size, 2 * 1024 * 1024))

    # Standalone ELF binary .run installer
    if is_elf_bytes(head):
        syms = extract_suspicious_native_symbols(head)
        files.append(
            FileEntry(
                path="/" + path.name,
                entry_type="file",
                mode=0o755,
                size=file_size,
                is_elf=True,
                is_native_binary=True,
                is_executable=True,
                has_benign_magic=True,
                magic_label="ELF",
                suspicious_symbols=syms,
            )
        )
        return scripts, files, asar_manifests, undeclared

    # Split shell header from any trailing binary payload (Makeself / NVIDIA / __ARCHIVE_BELOW__)
    payload_offset: int | None = None
    for marker in (b"__ARCHIVE_BELOW__\n", b"__ARCHIVE_BELOW__\r\n", b"END_OF_STUB\n"):
        idx = head.find(marker)
        if idx != -1:
            payload_offset = idx + len(marker)
            break

    if payload_offset is None:
        nul_idx = head.find(b"\x00")
        if nul_idx != -1:
            payload_offset = nul_idx
        else:
            for magic in _RUN_PAYLOAD_MARKERS:
                m_idx = head.find(magic, 16)
                if m_idx != -1 and (payload_offset is None or m_idx < payload_offset):
                    payload_offset = m_idx

    stub_bytes = head[:payload_offset] if payload_offset is not None else head
    stub_text = stub_bytes.decode("utf-8", errors="replace")
    scripts[path.name] = analyze_script(path.name, stub_text)

    files.append(
        FileEntry(
            path="/" + path.name,
            entry_type="file",
            mode=0o755 if fmt == "run" else 0o644,
            size=file_size,
            is_executable=(fmt == "run"),
        )
    )

    # If a .run/.sh contains an embedded archive payload, inspect it read-only
    if payload_offset is not None and payload_offset < file_size:
        payload_size = file_size - payload_offset
        with path.open("rb") as fh:
            fh.seek(payload_offset)
            payload_sample = fh.read(min(payload_size, HIGH_ENTROPY_SAMPLE_BYTES))
            benign_magic, magic_label = detect_benign_magic(payload_sample[:16])

            # Try streaming embedded gzip/xz/bzip2 tarball cleanly
            if magic_label in ("GZIP", "XZ", "BZIP2"):
                fh.seek(payload_offset)
                try:
                    with tarfile.open(fileobj=fh, mode="r|*") as embedded_tar:
                        sub_files, sub_asars, sub_undec = inspect_tar_inventory(embedded_tar)
                    files.extend(sub_files)
                    asar_manifests.extend(sub_asars)
                    undeclared.extend(sub_undec)
                except (tarfile.TarError, OSError, EOFError):
                    pass
            elif payload_size >= HIGH_ENTROPY_MIN_SIZE and not benign_magic:
                ent = shannon_entropy(payload_sample)
                files.append(
                    FileEntry(
                        path=f"/{path.name}.payload.bin",
                        entry_type="file",
                        mode=0o644,
                        size=payload_size,
                        entropy=ent,
                        has_benign_magic=False,
                    )
                )

    return scripts, files, asar_manifests, undeclared


def inspect_archive(
    archive_path: str | Path,
    *,
    previous_report: AuditReport | None = None,
    query_apt: bool = True,
    apt_policy: AptPolicyInfo | None = None,
    apt_sources: list[AptSourceEntry] | None = None,
) -> AuditReport:
    """Inspect a .deb, .AppImage, .tar.*, .zip, .sh, or .run archive strictly read-only."""
    path = Path(archive_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Archive not found: {path}")

    fmt = detect_archive_format(path)
    sha256, archive_size = compute_sha256(path)

    scripts: dict[str, ScriptInfo] = {}
    arch = ""
    maintainer = ""
    homepage = ""
    section = ""
    description = ""

    if fmt == "deb":
        fields, scripts, files, asar_manifests, undeclared = _inspect_deb(path)
        name = fields.get("package", path.stem)
        version = fields.get("version", "unknown")
        arch = fields.get("architecture", "")
        maintainer = fields.get("maintainer", "")
        homepage = fields.get("homepage", "")
        section = fields.get("section", "")
        description = fields.get("description", "").splitlines()[0] if fields.get("description") else ""
    elif fmt == "appimage":
        ai_fields, scripts, files, asar_manifests, undeclared = _inspect_appimage(path)
        inferred_name, inferred_ver = infer_tarball_name_version(path.name)
        name = ai_fields.get("name") or inferred_name
        version = ai_fields.get("version") or inferred_ver
    elif fmt == "zip":
        scripts, files, asar_manifests, undeclared = _inspect_zip(path)
        name, version = infer_tarball_name_version(path.name)
    elif fmt in ("sh", "run"):
        scripts, files, asar_manifests, undeclared = _inspect_script_installer(path, fmt)
        name, version = infer_tarball_name_version(path.name)
    else:
        files, asar_manifests, undeclared = _inspect_tarball(path, fmt)
        name, version = infer_tarball_name_version(path.name)

    unpacked_size = sum(f.size for f in files if f.entry_type == "file")
    metadata = PackageMetadata(
        name=name,
        version=version,
        archive_format=fmt,
        archive_path=str(path),
        sha256=sha256,
        archive_size=archive_size,
        unpacked_size=unpacked_size,
        architecture=arch,
        maintainer=maintainer,
        homepage=homepage,
        section=section,
        description=description,
    )

    provenance = resolve_provenance(
        package_name=name,
        archive_format=fmt,
        policy=apt_policy,
        sources=apt_sources,
        query_system=query_apt,
    )

    report = AuditReport(
        inspected_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        metadata=metadata,
        provenance=provenance,
        files=files,
        scripts=scripts,
        asar_manifests=asar_manifests,
        undeclared_resource_files=undeclared,
    )

    if previous_report is not None:
        report.diff = diff_reports(previous_report, report)

    return evaluate_risk(report)
