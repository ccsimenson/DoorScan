"""Staged APT update inspection (apt-get -d / download & /var/cache/apt/archives)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

from doorscan.inspector import inspect_archive
from doorscan.models import AuditReport, Provenance
from doorscan.provenance import load_apt_sources, resolve_provenance
from doorscan.report import build_compact_report_dict
from doorscan.store import HistoryStore

# Matches `apt list --upgradable` lines such as:
#   curl/noble-updates 8.5.0-2ubuntu10.4 amd64 [upgradable from: 8.5.0-2ubuntu10.3]
_APT_UPGRADABLE_RE = re.compile(
    r"^([^\s/]+)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from:\s*([^\]]+)\]"
)


@dataclass
class UpgradablePackage:
    name: str
    suite: str
    candidate_version: str
    architecture: str
    current_version: str
    provenance: Provenance
    cached_deb_path: str | None = None
    audit_report: AuditReport | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "suite": self.suite,
            "candidate_version": self.candidate_version,
            "architecture": self.architecture,
            "current_version": self.current_version,
            "provenance": self.provenance.to_dict(),
            "cached_deb_path": self.cached_deb_path,
            "audit_report": build_compact_report_dict(self.audit_report) if self.audit_report else None,
        }


def parse_apt_upgradable_output(output: str) -> list[dict[str, str]]:
    """Parse `apt list --upgradable` output into structured dicts."""
    items: list[dict[str, str]] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.startswith("Listing"):
            continue
        m = _APT_UPGRADABLE_RE.match(line)
        if m:
            items.append(
                {
                    "name": m.group(1),
                    "suite": m.group(2),
                    "candidate_version": m.group(3),
                    "architecture": m.group(4),
                    "current_version": m.group(5).strip(),
                }
            )
    return items


def list_upgradable_packages(query_provenance: bool = True) -> list[UpgradablePackage]:
    """Query `apt list --upgradable` and classify Official vs. Third-Party provenance."""
    try:
        proc = subprocess.run(
            ["apt", "list", "--upgradable"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return []

    parsed = parse_apt_upgradable_output(proc.stdout)
    sources = load_apt_sources() if query_provenance else []
    results: list[UpgradablePackage] = []
    for item in parsed:
        prov = (
            resolve_provenance(item["name"], archive_format="deb", sources=sources, query_system=True)
            if query_provenance
            else Provenance()
        )
        results.append(
            UpgradablePackage(
                name=item["name"],
                suite=item["suite"],
                candidate_version=item["candidate_version"],
                architecture=item["architecture"],
                current_version=item["current_version"],
                provenance=prov,
            )
        )
    return results


def _deb_filename_matches_pkg(deb_name: str, pkg_name: str) -> bool:
    # Debian cache filenames are `<pkg>_<version>_<arch>.deb` (with `:` encoded as `%3a`)
    return deb_name.startswith(f"{pkg_name}_") and deb_name.endswith(".deb")


def find_cached_debs(cache_dir: Path = Path("/var/cache/apt/archives")) -> dict[str, Path]:
    """Index available .deb files in an APT archive cache directory by package name."""
    found: dict[str, Path] = {}
    if not cache_dir.is_dir():
        return found
    for child in sorted(cache_dir.glob("*.deb"), key=lambda p: p.stat().st_mtime, reverse=True):
        pkg = child.name.split("_", 1)[0]
        found.setdefault(pkg, child)
    return found


def download_package_debs(package_names: list[str], dest_dir: Path) -> dict[str, Path]:
    """Stage .deb archives into dest_dir using unprivileged `apt-get download`."""
    if not package_names:
        return {}
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            ["apt-get", "download", *package_names],
            cwd=str(dest_dir),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    return find_cached_debs(dest_dir)


def check_staged_apt_updates(
    *,
    store: HistoryStore | None = None,
    download: bool = False,
    cache_dir: Path | None = None,
    save: bool = True,
) -> list[UpgradablePackage]:
    """List pending apt upgrades, optionally stage .debs, and audit staged packages."""
    upgradable = list_upgradable_packages(query_provenance=True)
    sources = load_apt_sources()

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        if download and upgradable:
            if cache_dir is None:
                temp_ctx = tempfile.TemporaryDirectory(prefix="doorscan-apt-")
                stage_dir = Path(temp_ctx.name)
            else:
                stage_dir = cache_dir
            cached_map = download_package_debs([u.name for u in upgradable], stage_dir)
        else:
            cached_map = find_cached_debs(cache_dir or Path("/var/cache/apt/archives"))

        for pkg in upgradable:
            deb_path = cached_map.get(pkg.name)
            if deb_path is None:
                continue
            pkg.cached_deb_path = str(deb_path)
            prev = (
                store.get_latest_previous(pkg.name, archive_format="deb")
                if store is not None
                else None
            )
            report = inspect_archive(
                deb_path,
                previous_report=prev,
                query_apt=True,
                apt_sources=sources,
            )
            pkg.audit_report = report
            if store is not None and save:
                store.save_report(report)
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()

    return upgradable
