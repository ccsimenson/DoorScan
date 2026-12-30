"""Read-only scanner for downloaded software archives in ~/Downloads and ~/Downloads/deb_files."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from doorscan.inspector import compute_sha256, detect_archive_format, infer_tarball_name_version
from doorscan.store import HistoryStore
from doorscan.watcher import default_watch_dirs, should_audit_path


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

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _guess_name_from_filename(path: Path, fmt: str) -> tuple[str, str]:
    if fmt == "deb":
        stem = path.stem
        parts = stem.split("_")
        if len(parts) >= 2:
            return parts[0], parts[1]
        return stem, ""
    name, ver = infer_tarball_name_version(path.name)
    return name, "" if ver == "unknown" else ver


def scan_download_directories(
    directories: list[Path] | None = None,
    *,
    store: HistoryStore | None = None,
) -> list[DownloadItem]:
    """Scan watch directories for completed .deb/.tar.* archives and cross-check HistoryStore."""
    watch_dirs = directories if directories is not None else default_watch_dirs()
    history_rows = store.list_history(limit=2000) if store is not None else []
    by_sha: dict[str, dict[str, Any]] = {str(r["sha256"]): r for r in history_rows}
    by_pkg: dict[str, list[dict[str, Any]]] = {}
    for r in history_rows:
        by_pkg.setdefault(str(r["package_name"]), []).append(r)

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
                    if int(r["id"]) < int(matched["id"])
                ]
                prev_ver = str(earlier[0]["version"]) if earlier else ""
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
                    )
                )
            else:
                guess_name, guess_ver = _guess_name_from_filename(resolved, fmt)
                prior_rows = by_pkg.get(guess_name, [])
                prev_ver = str(prior_rows[0]["version"]) if prior_rows else ""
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
                    )
                )

    items.sort(key=lambda it: it.modified_at, reverse=True)
    return items
