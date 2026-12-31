"""Read-only scanner for downloaded software archives in ~/Downloads, deb_files, and gz_files."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any

from doorscan.inspector import compute_sha256, detect_archive_format, infer_tarball_name_version
from doorscan.provenance import (
    classify_install_relation,
    format_install_status,
    query_installed_deb_versions,
)
from doorscan.store import HistoryStore
from doorscan.watcher import default_watch_dirs, should_audit_path

_ARCH_SUFFIX_RE = re.compile(
    r"(?:[-_]?)(?:x86_64|amd64|arm64|aarch64|x64|i386|all|linux)$",
    re.IGNORECASE,
)
_DEB_UNDERSCORE_VER_RE = re.compile(
    r"^([A-Za-z0-9.+_-]+?)_v?(\d+(?:\.\d+)+(?:[-+~][A-Za-z0-9.+~]+)?)$"
)
_DEB_HYPHEN_VER_RE = re.compile(
    r"^([A-Za-z0-9.+_-]+?)-v?(\d+(?:\.\d+)+(?:[-+~][A-Za-z0-9.+~]+)?)$"
)


@dataclass
class DownloadItem:
    path: str
    filename: str
    directory: str
    archive_format: str
    file_size: int
    modified_at: str
    sha256: str
    status: str  # "audited" or "new"
    history_id: int | None = None
    package_name: str = ""
    version: str = ""
    risk_level: str = ""
    score: int | None = None
    has_previous_version: bool = False
    previous_version: str = ""
    installed_version: str = ""
    install_status: str = "not_installed"  # not_installed, installed_same, upgrade, older, installed
    install_label: str = "Not installed"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def guess_name_version_from_filename(path: Path, fmt: str) -> tuple[str, str]:
    """Best-effort extraction of (package_name, version) for unaudited archives.

    Handles standard Debian (`cursor_3.0.16_amd64.deb`, `code_1.143.1-1792691907_amd64.deb`),
    hyphenated vendor names (`LM-Studio-0.4.26-4-x64.deb`, `discord-1.0.141.deb`), and
    attached arch suffixes (`epson-pc-fax2-1.0.1x86_64.deb`), falling back to `'unknown'`.
    """
    if fmt == "deb":
        stem = path.stem
        cleaned = stem
        while True:
            nxt = _ARCH_SUFFIX_RE.sub("", cleaned)
            if nxt == cleaned or not nxt:
                break
            cleaned = nxt

        m_under = _DEB_UNDERSCORE_VER_RE.match(cleaned)
        if m_under:
            return m_under.group(1), m_under.group(2)

        m_hyph = _DEB_HYPHEN_VER_RE.match(cleaned)
        if m_hyph:
            return m_hyph.group(1), m_hyph.group(2)

        return cleaned or stem, "unknown"

    name, ver = infer_tarball_name_version(path.name)
    return name, ver or "unknown"


def format_non_deb_install_label(fmt: str) -> str:
    """Return a clean human-readable Installed column label for non-.deb archives."""
    labels = {
        "appimage": "N/A (AppImage)",
        "zip": "N/A (zip)",
        "sh": "N/A (script)",
        "run": "N/A (installer)",
    }
    return labels.get(fmt, "N/A (tarball)")


def scan_download_directories(
    directories: list[Path] | None = None,
    *,
    store: HistoryStore | None = None,
    installed_map: dict[str, str] | None = None,
    query_installed: bool = True,
) -> list[DownloadItem]:
    """Scan watch directories for completed .deb/.tar.* archives and cross-check HistoryStore + dpkg."""
    watch_dirs = directories if directories is not None else default_watch_dirs()
    history_rows = store.list_history(limit=2000) if store is not None else []
    by_sha: dict[str, dict[str, Any]] = {str(r["sha256"]): r for r in history_rows}
    by_pkg: dict[str, list[dict[str, Any]]] = {}
    for r in history_rows:
        by_pkg.setdefault(str(r["package_name"]), []).append(r)

    if installed_map is None:
        installed_map = query_installed_deb_versions() if query_installed else {}
    installed_lower = {k.lower(): v for k, v in installed_map.items()}

    def _lookup_installed(pkg: str, ver: str, fmt: str) -> tuple[str, str, str]:
        if fmt != "deb":
            return "", "not_installed", format_non_deb_install_label(fmt)
        if not pkg:
            return "", "not_installed", "Not installed"
        inst_ver = installed_map.get(pkg) or installed_lower.get(pkg.lower()) or ""
        rel = classify_install_relation(ver, inst_ver)
        return inst_ver, rel, format_install_status(rel, inst_ver)

    items: list[DownloadItem] = []
    seen_paths: set[Path] = set()

    for raw_dir in watch_dirs:
        d = Path(raw_dir).expanduser()
        if not d.is_dir():
            continue
        try:
            children = list(d.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_file() or not should_audit_path(child):
                continue
            resolved = child.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)

            try:
                st = resolved.stat()
                fmt = detect_archive_format(resolved)
                sha256, size = compute_sha256(resolved)
            except (OSError, ValueError):
                continue

            mtime_iso = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(timespec="seconds")
            matched = by_sha.get(sha256)

            if matched is not None:
                pkg_name = str(matched["package_name"])
                ver = str(matched["version"])
                earlier = [
                    r for r in by_pkg.get(pkg_name, [])
                    if int(r["id"]) < int(matched["id"]) and str(r.get("archive_format", "")) == fmt
                ]
                prev_ver = str(earlier[0]["version"]) if earlier else ""
                inst_ver, inst_rel, inst_lbl = _lookup_installed(pkg_name, ver, fmt)
                items.append(
                    DownloadItem(
                        path=str(resolved),
                        filename=resolved.name,
                        directory=str(resolved.parent),
                        archive_format=fmt,
                        file_size=size,
                        modified_at=mtime_iso,
                        sha256=sha256,
                        status="audited",
                        history_id=int(matched["id"]),
                        package_name=pkg_name,
                        version=ver,
                        risk_level=str(matched["risk_level"]),
                        score=int(matched["score"]),
                        has_previous_version=bool(earlier),
                        previous_version=prev_ver,
                        installed_version=inst_ver,
                        install_status=inst_rel,
                        install_label=inst_lbl,
                    )
                )
            else:
                guess_name, guess_ver = guess_name_version_from_filename(resolved, fmt)
                prior_rows = [
                    r for r in by_pkg.get(guess_name, [])
                    if str(r.get("archive_format", "")) == fmt
                ]
                prev_ver = str(prior_rows[0]["version"]) if prior_rows else ""
                inst_ver, inst_rel, inst_lbl = _lookup_installed(guess_name, guess_ver, fmt)
                items.append(
                    DownloadItem(
                        path=str(resolved),
                        filename=resolved.name,
                        directory=str(resolved.parent),
                        archive_format=fmt,
                        file_size=size,
                        modified_at=mtime_iso,
                        sha256=sha256,
                        status="new",
                        package_name=guess_name,
                        version=guess_ver,
                        has_previous_version=bool(prior_rows),
                        previous_version=prev_ver,
                        installed_version=inst_ver,
                        install_status=inst_rel,
                        install_label=inst_lbl,
                    )
                )

    items.sort(key=lambda it: it.modified_at, reverse=True)
    return items
