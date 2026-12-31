"""Archive file inventory, persistence/privilege flagging, and read-only stream inspection."""

from __future__ import annotations

import os
import posixpath
import re
import tarfile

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
from doorscan.models import AsarManifest, FileEntry

PERSISTENCE_PATH_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("systemd", re.compile(r"^/(?:etc|lib|usr/lib)/systemd/")),
    ("autostart", re.compile(r"^/etc/xdg/autostart/")),
    ("cron", re.compile(r"^/(?:etc/cron(?:\.d|\.daily|\.hourly|\.weekly|\.monthly|tab)|var/spool/cron/)")),
    ("dbus", re.compile(r"^/(?:etc|usr/share)/dbus-1/")),
    ("polkit", re.compile(r"^/(?:etc|usr/share)/polkit-1/")),
    ("udev", re.compile(r"^/(?:etc|lib|usr/lib)/udev/")),
    ("sudoers", re.compile(r"^/etc/sudoers(?:\.d/|$)")),
    ("pam", re.compile(r"^/etc/pam\.d/")),
    ("ld_preload", re.compile(r"^/etc/ld\.so\.(?:preload|conf)")),
    ("profile", re.compile(r"^/etc/profile\.d/")),
)

BENIGN_RESOURCE_EXTS: frozenset[str] = frozenset(
    {
        ".png",
        ".ico",
        ".icns",
        ".svg",
        ".jpg",
        ".jpeg",
        ".webp",
        ".gif",
        ".pak",
        ".lproj",
        ".mo",
        ".po",
        ".qm",
        ".asar",
        ".yml",
        ".yaml",
    }
)


def normalize_archive_path(raw: str) -> tuple[str, bool]:
    """Normalize tar member path to leading-slash POSIX path and flag traversal hazards."""
    cleaned = raw.replace("\\", "/")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    unsafe = ".." in parts
    if unsafe:
        return "/" + "/".join(parts), True
    norm = posixpath.normpath("/" + "/".join(parts))
    return norm, False


def detect_persistence_tags(norm_path: str) -> list[str]:
    tags: list[str] = []
    for tag, pattern in PERSISTENCE_PATH_RULES:
        if pattern.search(norm_path):
            tags.append(tag)
    return tags


def is_in_asar_unpacked(norm_path: str) -> bool:
    return ".asar.unpacked/" in norm_path


def is_in_resources_dir(norm_path: str) -> bool:
    return "/resources/" in norm_path


def is_benign_resource_file(norm_path: str) -> bool:
    """True for standard Electron locale packs, icons, or the .asar container itself."""
    lower = norm_path.lower()
    if "/locales/" in lower or "/locale/" in lower or ".lproj/" in lower:
        return True
    if "/icons/" in lower or "/icon/" in lower:
        return True
    base = posixpath.basename(lower)
    if base in ("app-update.yml", "package-type", "elevate.exe"):
        return True
    if base.startswith(("license", "licence", "thirdpartynotices", "notices", "readme")):
        return True
    _, ext = os.path.splitext(base)
    return ext in BENIGN_RESOURCE_EXTS


def inspect_tar_inventory(
    tar: tarfile.TarFile,
) -> tuple[list[FileEntry], list[AsarManifest], list[str]]:
    """Stream-inspect a TarFile without extracting anything to disk.

    Returns (files, asar_manifests, undeclared_resource_files).
    """
    files: list[FileEntry] = []
    asar_manifests: list[AsarManifest] = []

    for member in tar:
        norm_path, unsafe = normalize_archive_path(member.name)
        if member.isdir():
            entry_type = "dir"
        elif member.issym() or member.islnk():
            entry_type = "symlink"
        elif member.isfile():
            entry_type = "file"
        else:
            entry_type = "other"

        mode = int(member.mode)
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

        if entry_type == "file" and member.size > 0:
            extracted = tar.extractfile(member)
            if extracted is not None:
                if norm_path.lower().endswith(".asar"):
                    manifest = parse_asar_stream(extracted, norm_path, total_size=member.size)
                    asar_manifests.append(manifest)
                    has_benign_magic = True
                    magic_label = "ASAR"
                else:
                    need_native_scan = is_native_module_path(norm_path)
                    need_entropy = (
                        member.size >= HIGH_ENTROPY_MIN_SIZE
                        and not is_media_font_archive(norm_path)
                        and (is_opaque_blob_path(norm_path) or in_resources or in_unpacked)
                    )
                    if need_native_scan:
                        sample_len = min(member.size, MAX_NATIVE_SCAN_BYTES)
                    elif need_entropy:
                        sample_len = min(member.size, HIGH_ENTROPY_SAMPLE_BYTES)
                    else:
                        sample_len = min(member.size, 64)

                    sample = extracted.read(sample_len)
                    is_elf = is_elf_bytes(sample)
                    if is_elf:
                        is_native = True
                    has_benign_magic, magic_label = detect_benign_magic(sample[:16])

                    if is_native_module_path(norm_path) or (is_elf and (in_unpacked or in_resources)):
                        suspicious_symbols = extract_suspicious_native_symbols(sample)

                    if need_entropy and not has_benign_magic:
                        entropy = shannon_entropy(sample)

        files.append(
            FileEntry(
                path=norm_path,
                entry_type=entry_type,
                mode=mode,
                size=int(member.size),
                link_target=member.linkname if entry_type == "symlink" else "",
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
    return files, asar_manifests, undeclared


def find_undeclared_resource_files(
    files: list[FileEntry],
    asar_manifests: list[AsarManifest],
) -> list[str]:
    """Identify non-benign files in resources/ or *.asar.unpacked/ not declared in an ASAR header."""
    if not asar_manifests:
        return []

    declared_unpacked_full: set[str] = set()
    resource_roots: set[str] = set()
    for manifest in asar_manifests:
        asar_dir = posixpath.dirname(manifest.archive_path)
        resource_roots.add(asar_dir)
        unpacked_root = f"{manifest.archive_path}.unpacked"
        for rel in manifest.unpacked_paths:
            declared_unpacked_full.add(posixpath.normpath(f"{unpacked_root}/{rel.lstrip('/')}"))

    undeclared: list[str] = []
    for entry in files:
        if entry.entry_type != "file":
            continue
        if is_benign_resource_file(entry.path):
            continue
        if entry.in_asar_unpacked:
            if entry.path not in declared_unpacked_full:
                undeclared.append(entry.path)
        elif entry.in_resources:
            # Check if file sits directly inside one of the app's resources directories
            if any(entry.path.startswith(root + "/") for root in resource_roots):
                undeclared.append(entry.path)

    return sorted(set(undeclared))
