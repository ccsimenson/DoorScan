"""Pure-Python Linux inotify directory watcher + desktop notification dispatcher."""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
from typing import Callable

from doorscan.inspector import inspect_archive, is_supported_archive
from doorscan.models import AuditReport
from doorscan.report import format_notification_summary
from doorscan.store import HistoryStore

# Linux inotify constants
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_TO = 0x00000080
IN_NONBLOCK = 0x00000800
IN_CLOEXEC = 0x00080000

_EVENT_HEADER_FMT = "<iIII"
_EVENT_HEADER_SIZE = struct.calcsize(_EVENT_HEADER_FMT)

TEMP_DOWNLOAD_SUFFIXES: tuple[str, ...] = (
    ".part",
    ".crdownload",
    ".tmp",
    ".temp",
    ".download",
    ".partial",
    ".aria2",
    "~",
)


def default_watch_dirs() -> list[Path]:
    home = Path.home()
    return [
        home / "Downloads",
        home / "Downloads" / "deb_files",
        home / "Downloads" / "gz_files",
    ]


def should_audit_path(path: Path | str) -> bool:
    """Return True if path is a completed supported archive (ignoring browser temp files)."""
    p = Path(path)
    name = p.name
    if not name or name.startswith("."):
        return False
    lower = name.lower()
    if any(lower.endswith(sfx) for sfx in TEMP_DOWNLOAD_SUFFIXES):
        return False
    return is_supported_archive(name)


def send_desktop_notification(report: AuditReport) -> bool:
    """Dispatch a desktop notification via `notify-send`. Returns True on success."""
    urgency, title, body = format_notification_summary(report)
    try:
        proc = subprocess.run(
            ["notify-send", "-u", urgency, "-a", "DoorScan", title, body],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def audit_incoming_file(
    path: Path,
    store: HistoryStore,
    *,
    notify: bool = True,
    query_apt: bool = True,
) -> AuditReport | None:
    """Audit a newly arrived archive, auto-diff against history, persist, and optionally notify."""
    if not should_audit_path(path) or not path.is_file():
        return None
    # Quick first inspection without diff to discover package name & sha256, or look up after inspect
    report = inspect_archive(path, query_apt=query_apt)
    prev = store.get_latest_previous(
        report.metadata.name,
        exclude_sha256=report.metadata.sha256,
        archive_format=report.metadata.archive_format,
    )
    if prev is not None:
        report = inspect_archive(path, previous_report=prev, query_apt=query_apt)
    store.save_report(report)
    if notify:
        send_desktop_notification(report)
    return report


def parse_inotify_buffer(buf: bytes) -> list[tuple[int, int, str]]:
    """Decode raw bytes read from an inotify fd into [(wd, mask, filename), ...]."""
    events: list[tuple[int, int, str]] = []
    offset = 0
    total = len(buf)
    while offset + _EVENT_HEADER_SIZE <= total:
        wd, mask, _cookie, name_len = struct.unpack_from(_EVENT_HEADER_FMT, buf, offset)
        offset += _EVENT_HEADER_SIZE
        raw_name = buf[offset : offset + name_len]
        offset += name_len
        name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        if name:
            events.append((wd, mask, name))
    return events


class LinuxInotifyWatcher:
    """Zero-dependency Linux inotify watcher using libc via ctypes."""

    def __init__(self, directories: list[Path]) -> None:
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        self._libc = ctypes.CDLL(libc_name, use_errno=True)
        self._libc.inotify_init1.argtypes = [ctypes.c_int]
        self._libc.inotify_init1.restype = ctypes.c_int
        self._libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._libc.inotify_add_watch.restype = ctypes.c_int

        self.fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if self.fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))

        self.wd_to_dir: dict[int, Path] = {}
        mask = IN_CLOSE_WRITE | IN_MOVED_TO
        for d in directories:
            resolved = d.expanduser().resolve()
            if not resolved.is_dir():
                continue
            wd = self._libc.inotify_add_watch(self.fd, os.fsencode(resolved), mask)
            if wd < 0:
                err = ctypes.get_errno()
                raise OSError(err, f"inotify_add_watch({resolved}): {os.strerror(err)}")
            self.wd_to_dir[wd] = resolved

    def poll_events(self, timeout: float = 1.0) -> list[Path]:
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return []
        try:
            buf = os.read(self.fd, 65536)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                return []
            raise
        paths: list[Path] = []
        for wd, _mask, name in parse_inotify_buffer(buf):
            base = self.wd_to_dir.get(wd)
            if base is not None:
                paths.append(base / name)
        return paths

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def __enter__(self) -> "LinuxInotifyWatcher":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


def watch_directories(
    directories: list[Path],
    store: HistoryStore,
    *,
    notify: bool = True,
    query_apt: bool = True,
    on_report: Callable[[AuditReport], None] | None = None,
    on_error: Callable[[Path, Exception], None] | None = None,
    stop_check: Callable[[], bool] | None = None,
) -> None:
    """Continuously watch directories for completed archives and audit them resiliently."""
    existing = [d.expanduser() for d in directories if d.expanduser().is_dir()]
    if not existing:
        raise FileNotFoundError(f"None of the watch directories exist: {[str(d) for d in directories]}")

    seen_fingerprints: dict[Path, tuple[int, int]] = {}

    with LinuxInotifyWatcher(existing) as watcher:
        while True:
            if stop_check is not None and stop_check():
                break
            for candidate in watcher.poll_events(timeout=0.5):
                if not should_audit_path(candidate):
                    continue
                try:
                    resolved = candidate.resolve()
                    st = resolved.stat()
                except OSError:
                    continue
                fingerprint = (st.st_mtime_ns, st.st_size)
                if seen_fingerprints.get(resolved) == fingerprint:
                    continue
                if len(seen_fingerprints) >= 512:
                    seen_fingerprints.pop(next(iter(seen_fingerprints)))
                seen_fingerprints[resolved] = fingerprint
                try:
                    report = audit_incoming_file(resolved, store, notify=notify, query_apt=query_apt)
                except Exception as exc:
                    if on_error is not None:
                        on_error(resolved, exc)
                    else:
                        print(f"[DoorScan] Failed to audit {resolved.name}: {exc}", file=sys.stderr, flush=True)
                    continue
                if report is not None and on_report is not None:
                    on_report(report)
