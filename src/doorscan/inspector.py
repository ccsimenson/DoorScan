"""Unified read-only archive inspector for .deb, .tar.gz, .tar.xz, and .tar.zst."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tarfile

from doorscan.diff import diff_reports
from doorscan.inventory import inspect_tar_inventory
from doorscan.models import AuditReport, PackageMetadata, ScriptInfo
from doorscan.provenance import AptPolicyInfo, AptSourceEntry, resolve_provenance
from doorscan.risk import evaluate_risk
from doorscan.scripts import MAINTAINER_SCRIPT_NAMES, analyze_script

SUPPORTED_ARCHIVE_SUFFIXES: tuple[str, ...] = (
    ".deb",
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


def detect_archive_format(path: Path) -> str:
    lower = path.name.lower()
    if lower.endswith(".deb"):
        return "deb"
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


def inspect_archive(
    archive_path: str | Path,
    *,
    previous_report: AuditReport | None = None,
    query_apt: bool = True,
    apt_policy: AptPolicyInfo | None = None,
    apt_sources: list[AptSourceEntry] | None = None,
) -> AuditReport:
    """Inspect a .deb or .tar.{gz,xz,zst,bz2} archive strictly read-only."""
    path = Path(archive_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Archive not found: {path}")

    fmt = detect_archive_format(path)
    sha256, archive_size = compute_sha256(path)

    scripts: dict[str, ScriptInfo] = {}
    if fmt == "deb":
        fields, scripts, files, asar_manifests, undeclared = _inspect_deb(path)
        name = fields.get("package", path.stem)
        version = fields.get("version", "unknown")
        arch = fields.get("architecture", "")
        maintainer = fields.get("maintainer", "")
        homepage = fields.get("homepage", "")
        section = fields.get("section", "")
        description = fields.get("description", "").splitlines()[0] if fields.get("description") else ""
    else:
        files, asar_manifests, undeclared = _inspect_tarball(path, fmt)
        name, version = infer_tarball_name_version(path.name)
        arch = ""
        maintainer = ""
        homepage = ""
        section = ""
        description = ""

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
