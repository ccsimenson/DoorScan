"""Background Qt workers so archive inspection, diffing, and apt checks never block the UI."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from PyQt6.QtCore import QObject, QRunnable, pyqtSignal

from doorscan.actions import run_streaming_command
from doorscan.apt import check_staged_apt_updates
from doorscan.diff import diff_reports
from doorscan.downloads import scan_download_directories
from doorscan.flatpak import check_flatpak_updates
from doorscan.inbox import build_inbox_snapshot
from doorscan.inspector import inspect_archive
from doorscan.models import AuditReport
from doorscan.risk import evaluate_risk
from doorscan.store import HistoryStore


class WorkerSignals(QObject):
    """Standard signals emitted by DoorScan background runnables."""

    finished = pyqtSignal(object)
    error = pyqtSignal(str)
    progress = pyqtSignal(str)
    output_line = pyqtSignal(str)


class InspectWorker(QRunnable):
    """Inspect an archive read-only in a worker thread, auto-diffing against HistoryStore."""

    def __init__(
        self,
        path: str | Path,
        *,
        query_apt: bool = True,
        save_history: bool = True,
        db_path: str | Path | None = None,
    ) -> None:
        super().__init__()
        self.path = Path(path)
        self.query_apt = query_apt
        self.save_history = save_history
        self.db_path = db_path
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            self.signals.progress.emit(f"Inspecting {self.path.name} (read-only)…")
            store = HistoryStore(self.db_path)
            initial = inspect_archive(self.path, query_apt=self.query_apt)
            prev = store.get_latest_previous(
                initial.metadata.name,
                exclude_sha256=initial.metadata.sha256,
                archive_format=initial.metadata.archive_format,
            )
            if prev is not None:
                self.signals.progress.emit(
                    f"Diffing {initial.metadata.name} {initial.metadata.version} vs {prev.metadata.version}…"
                )
                report = inspect_archive(
                    self.path,
                    previous_report=prev,
                    query_apt=self.query_apt,
                )
            else:
                report = initial

            if self.save_history:
                store.save_report(report)
            self.signals.finished.emit(report)
        except Exception as exc:  # pragma: no cover - surfaced to UI error handler
            self.signals.error.emit(str(exc))


class DiffWorker(QRunnable):
    """Diff two archive files on disk OR two AuditReports loaded from history.db."""

    def __init__(
        self,
        old_path: str | Path | None = None,
        new_path: str | Path | None = None,
        *,
        old_report: AuditReport | None = None,
        new_report: AuditReport | None = None,
        query_apt: bool = True,
    ) -> None:
        super().__init__()
        self.old_path = Path(old_path) if old_path is not None else None
        self.new_path = Path(new_path) if new_path is not None else None
        self.old_report = old_report
        self.new_report = new_report
        self.query_apt = query_apt
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            if self.old_report is not None and self.new_report is not None:
                self.signals.progress.emit(
                    f"Comparing {self.old_report.metadata.version} → {self.new_report.metadata.version}…"
                )
                old_r = copy.deepcopy(self.old_report)
                new_r = copy.deepcopy(self.new_report)
                new_r.diff = diff_reports(old_r, new_r)
                evaluate_risk(new_r)
                self.signals.finished.emit((old_r, new_r))
                return

            if self.old_path is None or self.new_path is None:
                raise ValueError("Provide either (old_path, new_path) or (old_report, new_report).")

            self.signals.progress.emit(f"Inspecting baseline {self.old_path.name}…")
            old_r = inspect_archive(self.old_path, query_apt=self.query_apt)
            self.signals.progress.emit(f"Inspecting target {self.new_path.name} & diffing…")
            new_r = inspect_archive(
                self.new_path,
                previous_report=old_r,
                query_apt=self.query_apt,
            )
            self.signals.finished.emit((old_r, new_r))
        except Exception as exc:  # pragma: no cover - surfaced to UI error handler
            self.signals.error.emit(str(exc))


class AptCheckWorker(QRunnable):
    """Run staged APT update check off the UI thread."""

    def __init__(
        self,
        *,
        download: bool = False,
        db_path: str | Path | None = None,
        save_history: bool = True,
    ) -> None:
        super().__init__()
        self.download = download
        self.db_path = db_path
        self.save_history = save_history
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            mode = "Downloading & auditing upgradable .debs…" if self.download else "Checking upgradable APT packages…"
            self.signals.progress.emit(mode)
            store = HistoryStore(self.db_path)
            result: Any = check_staged_apt_updates(
                store=store,
                download=self.download,
                save=self.save_history,
            )
            self.signals.finished.emit(result)
        except Exception as exc:  # pragma: no cover - surfaced to UI error handler
            self.signals.error.emit(str(exc))


class DownloadsScanWorker(QRunnable):
    """Scan download directories for .deb/.tar.* files and match against HistoryStore."""

    def __init__(
        self,
        *,
        directories: list[Path] | None = None,
        db_path: str | Path | None = None,
    ) -> None:
        super().__init__()
        self.directories = directories
        self.db_path = db_path
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            self.signals.progress.emit("Scanning Downloads folders for software archives…")
            store = HistoryStore(self.db_path)
            items = scan_download_directories(self.directories, store=store)
            self.signals.finished.emit(items)
        except Exception as exc:  # pragma: no cover - surfaced to UI error handler
            self.signals.error.emit(str(exc))


class FlatpakCheckWorker(QRunnable):
    """Check pending Flatpak updates and sandbox permission diffs off the UI thread."""

    def __init__(self, *, include_installed: bool = False) -> None:
        super().__init__()
        self.include_installed = include_installed
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            msg = (
                "Auditing Flatpak updates and installed permissions…"
                if self.include_installed
                else "Checking pending Flatpak updates & permission diffs…"
            )
            self.signals.progress.emit(msg)
            items = check_flatpak_updates(include_installed=self.include_installed)
            self.signals.finished.emit(items)
        except Exception as exc:  # pragma: no cover - surfaced to UI error handler
            self.signals.error.emit(str(exc))


class CommandRunnerWorker(QRunnable):
    """Run an explicit user-approved pkexec / flatpak command with live line streaming."""

    def __init__(self, action: str, command: list[str]) -> None:
        super().__init__()
        self.action = action
        self.command = list(command)
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            self.signals.progress.emit(f"Running {self.action}…")
            result = run_streaming_command(
                self.action,
                self.command,
                on_line=self.signals.output_line.emit,
            )
            self.signals.finished.emit(result)
        except Exception as exc:  # pragma: no cover - surfaced to UI error handler
            self.signals.error.emit(str(exc))


class InboxRefreshWorker(QRunnable):
    """Build the Inbox / Triage Dashboard snapshot off the UI thread (strictly read-only)."""

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        download_dirs: list[Path] | None = None,
        query_apt: bool = True,
        query_watcher: bool = True,
    ) -> None:
        super().__init__()
        self.db_path = db_path
        self.download_dirs = download_dirs
        self.query_apt = query_apt
        self.query_watcher = query_watcher
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            self.signals.progress.emit("Refreshing Inbox triage queue…")
            store = HistoryStore(self.db_path)
            snapshot = build_inbox_snapshot(
                store,
                download_dirs=self.download_dirs,
                query_apt=self.query_apt,
                query_watcher=self.query_watcher,
            )
            self.signals.finished.emit(snapshot)
        except Exception as exc:  # pragma: no cover - surfaced to UI error handler
            self.signals.error.emit(str(exc))
