"""Main PyQt6 application window for DoorScan (org.doorscan.DoorScan)."""

from __future__ import annotations

import copy
from pathlib import Path
import subprocess
from typing import Any

from PyQt6.QtCore import QPoint, Qt, QThreadPool, QTimer
from PyQt6.QtGui import QCloseEvent, QColor, QIcon
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from doorscan import APP_ID, APP_NAME, __version__
from doorscan.actions import (
    ActionResult,
    build_apt_update_command,
    build_flatpak_update_command,
    build_hold_command,
    build_install_deb_command,
    build_upgrade_apt_command,
    list_held_apt_packages,
    quarantine_archive,
    quarantine_dir,
)
from doorscan.apt import UpgradablePackage
from doorscan.binary import HIGH_ENTROPY_MIN_SIZE, HIGH_ENTROPY_THRESHOLD
from doorscan.diff import diff_reports
from doorscan.downloads import DownloadItem, format_non_deb_install_label
from doorscan.flatpak import FlatpakAppAudit, is_flatpak_available
from doorscan.inbox import (
    InboxFlaggedItem,
    InboxQueueItem,
    InboxRecentItem,
    InboxSnapshot,
)
from doorscan.models import AuditReport, Finding, RepoClass, Severity
from doorscan.provenance import (
    classify_install_relation,
    format_install_status,
    query_installed_deb_versions,
)
from doorscan.report import format_bytes, format_report_json
from doorscan.risk import evaluate_risk
from doorscan.store import HistoryStore
from doorscan.ui.theme import apply_theme, decision_colors, monospace_font, severity_colors
from doorscan.ui.widgets import (
    ActionLogDialog,
    DecisionBadge,
    DiffTextView,
    DropZone,
    FindingsTable,
    ProvenanceBadge,
    SeverityBadge,
)
from doorscan.ui.workers import (
    AptCheckWorker,
    CommandRunnerWorker,
    DiffWorker,
    DownloadsScanWorker,
    FlatpakCheckWorker,
    InboxRefreshWorker,
    InspectWorker,
)
from doorscan.watcher import default_watch_dirs

ARCHIVE_FILE_FILTER = (
    "Supported Packages (*.deb *.AppImage *.appimage *.tar.gz *.tgz *.tar.xz *.txz *.tar.zst *.tzst *.tar.bz2 *.tar *.zip *.sh *.run);;"
    "Debian Packages (*.deb);;"
    "AppImages (*.AppImage *.appimage);;"
    "Tarballs & Zip (*.tar.gz *.tgz *.tar.xz *.txz *.tar.zst *.tzst *.tar.bz2 *.tar *.zip);;"
    "Shell & Installer Scripts (*.sh *.run);;"
    "All Files (*)"
)


def _high_entropy_blobs_in_report(report: AuditReport) -> dict[str, tuple[float, int]]:
    """Return {display_path: (entropy, size)} for all high-entropy opaque blobs inside ASARs."""
    blobs: dict[str, tuple[float, int]] = {}
    for am in report.asar_manifests:
        for rel, entry in am.entries.items():
            if (
                entry.category == "opaque_blob"
                and entry.size >= HIGH_ENTROPY_MIN_SIZE
                and not entry.has_benign_magic
                and entry.entropy is not None
                and entry.entropy >= HIGH_ENTROPY_THRESHOLD
            ):
                blobs[f"{am.archive_path}:{rel}"] = (entry.entropy, entry.size)
    return blobs


class MainWindow(QMainWindow):
    """Primary DoorScan desktop window with 6 read-only audit & inspection views."""

    PAGE_OVERVIEW = 0
    PAGE_DOWNLOADS = 1
    PAGE_UPDATES = 2
    PAGE_APT = 2  # Alias kept for backwards compatibility
    PAGE_DIFF = 3
    PAGE_HISTORY = 4
    PAGE_WATCHER = 5

    def __init__(
        self,
        db_path: str | Path | None = None,
        download_dirs: list[Path] | None = None,
        auto_refresh_inbox: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName(APP_ID)
        # KWin automatically appends "— DoorScan" from ApplicationDisplayName
        self.setWindowTitle(f"Software Auditor (v{__version__})")
        icon = QIcon.fromTheme("security-high")
        if not icon.isNull():
            self.setWindowIcon(icon)
        self.resize(1240, 800)
        apply_theme(self)

        self.db_path = Path(db_path) if db_path is not None else None
        self.download_dirs = download_dirs
        self.store = HistoryStore(self.db_path)
        self.thread_pool = QThreadPool.globalInstance()
        self._active_workers: set[Any] = set()
        self._is_closing = False

        self.current_report: AuditReport | None = None
        self.current_diff_pair: tuple[AuditReport, AuditReport] | None = None
        self.current_inbox: InboxSnapshot | None = None
        self._history_rows: list[dict[str, Any]] = []
        self._download_items: list[DownloadItem] = []
        self._apt_packages: list[UpgradablePackage] = []
        self._held_apt_packages: set[str] = set()
        self._flatpak_items: list[FlatpakAppAudit] = []
        self._active_log_dialogs: list[ActionLogDialog] = []

        self._build_shell()
        self.refresh_history()
        self.refresh_watcher_status()
        if auto_refresh_inbox:
            QTimer.singleShot(0, self.refresh_inbox)

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        self._is_closing = True
        super().closeEvent(event)

    # ------------------------------------------------------------------
    # Shell Layout
    # ------------------------------------------------------------------
    def _build_shell(self) -> None:
        root = QWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Left sidebar
        self.sidebar = QListWidget()
        self.sidebar.setObjectName("DoorScanSidebar")
        self.sidebar.setFixedWidth(215)
        self.sidebar.addItems(
            [
                "Inbox / Triage",
                "Downloads",
                "Pending Updates",
                "Compare / Diff",
                "History",
                "Watcher Status",
            ]
        )
        self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)
        self.sidebar.currentRowChanged.connect(self._on_nav_changed)
        self.sidebar.itemClicked.connect(self._on_sidebar_clicked)
        root_layout.addWidget(self.sidebar)

        # Stacked content area
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_overview_page())
        self.stack.addWidget(self._build_downloads_page())
        self.stack.addWidget(self._build_updates_page())
        self.stack.addWidget(self._build_diff_page())
        self.stack.addWidget(self._build_history_page())
        self.stack.addWidget(self._build_watcher_page())
        root_layout.addWidget(self.stack, 1)

        self.setCentralWidget(root)

        # Status bar with non-blocking worker progress bar
        self.status_label = QLabel("Ready (read-only mode)")
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setMaximumWidth(160)
        self.progress_bar.setVisible(False)
        sb = self.statusBar()
        assert sb is not None
        sb.addWidget(self.status_label, 1)
        sb.addPermanentWidget(self.progress_bar)

    def _on_sidebar_clicked(self, _item: Any) -> None:
        # Clicking "Inbox / Triage" while viewing an audit report returns to the Inbox dashboard.
        if self.sidebar.currentRow() == self.PAGE_OVERVIEW:
            self.show_inbox_dashboard()

    def _on_nav_changed(self, idx: int) -> None:
        if 0 <= idx < self.stack.count():
            self.stack.setCurrentIndex(idx)
            if idx == self.PAGE_DOWNLOADS:
                self.refresh_downloads()
            elif idx == self.PAGE_HISTORY:
                self.refresh_history()
            elif idx == self.PAGE_DIFF:
                self._refresh_diff_history_selectors()
            elif idx == self.PAGE_WATCHER:
                self.refresh_watcher_status()

    def _set_busy(self, busy: bool, message: str = "") -> None:
        if self._is_closing:
            return
        self.progress_bar.setVisible(busy)
        if message:
            self.status_label.setText(message)
        elif not busy:
            self.status_label.setText("Ready (read-only mode)")

    def _start_worker(self, worker: Any, on_finished: Any, on_error: Any | None = None) -> None:
        self._active_workers.add(worker)

        def _cleanup_finished(result: Any) -> None:
            self._active_workers.discard(worker)
            if self._is_closing:
                return
            self._set_busy(bool(self._active_workers))
            on_finished(result)

        def _cleanup_error(err: str) -> None:
            self._active_workers.discard(worker)
            if self._is_closing:
                return
            self._set_busy(bool(self._active_workers), f"Error: {err}")
            if on_error is not None:
                on_error(err)
            else:
                QMessageBox.critical(self, f"{APP_NAME} Error", err)

        worker.signals.progress.connect(lambda msg: self._set_busy(True, msg))
        worker.signals.finished.connect(_cleanup_finished)
        worker.signals.error.connect(_cleanup_error)
        self._set_busy(True, "Running read-only audit…")
        assert self.thread_pool is not None
        self.thread_pool.start(worker)

    # ------------------------------------------------------------------
    # Page 0: Inbox / Triage Dashboard + Package Audit Report Drill-Down
    # ------------------------------------------------------------------
    def _build_overview_page(self) -> QWidget:
        wrapper = QWidget()
        w_layout = QVBoxLayout(wrapper)
        w_layout.setContentsMargins(0, 0, 0, 0)
        w_layout.setSpacing(0)

        self.overview_stack = QStackedWidget()
        self.overview_stack.addWidget(self._build_inbox_dashboard())
        self.overview_stack.addWidget(self._build_report_inspector_view())
        self.overview_stack.setCurrentIndex(0)
        w_layout.addWidget(self.overview_stack, 1)
        return wrapper

    def _build_inbox_dashboard(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        # 1. Top status strip
        strip = QFrame()
        strip.setObjectName("StatusStrip")
        s_layout = QHBoxLayout(strip)
        s_layout.setContentsMargins(12, 8, 12, 8)
        s_layout.setSpacing(10)

        self.inbox_watcher_badge = SeverityBadge("INFO", None)
        self.inbox_watcher_badge.setText("WATCHER: CHECKING…")
        s_layout.addWidget(self.inbox_watcher_badge)

        self.inbox_updates_pill = QPushButton("0 pending updates")
        self.inbox_updates_pill.setObjectName("StatusPill")
        self.inbox_updates_pill.clicked.connect(lambda: self.sidebar.setCurrentRow(self.PAGE_UPDATES))
        s_layout.addWidget(self.inbox_updates_pill)

        self.inbox_unscanned_pill = QPushButton("0 unscanned in Downloads")
        self.inbox_unscanned_pill.setObjectName("StatusPill")
        self.inbox_unscanned_pill.clicked.connect(lambda: self.sidebar.setCurrentRow(self.PAGE_DOWNLOADS))
        s_layout.addWidget(self.inbox_unscanned_pill)

        self.inbox_flagged_pill = SeverityBadge("LOW", None)
        self.inbox_flagged_pill.setText("0 flagged")
        s_layout.addWidget(self.inbox_flagged_pill)

        s_layout.addStretch(1)
        self.inbox_refresh_btn = QPushButton("Refresh Inbox")
        self.inbox_refresh_btn.clicked.connect(self.refresh_inbox)
        s_layout.addWidget(self.inbox_refresh_btn)
        layout.addWidget(strip)

        # 2. Compact horizontal manual scan bar
        self.drop_zone = DropZone()
        self.drop_zone.file_dropped.connect(self.inspect_file)
        self.drop_zone.open_requested.connect(self._pick_file_to_inspect)
        layout.addWidget(self.drop_zone)

        # 3. Flagged items pinned first (HIGH / CRITICAL)
        self.inbox_flagged_card = QFrame()
        self.inbox_flagged_card.setObjectName("FlaggedCard")
        self.inbox_flagged_card.setProperty("allClear", True)
        fl_layout = QVBoxLayout(self.inbox_flagged_card)
        fl_layout.setContentsMargins(12, 10, 12, 10)
        fl_layout.setSpacing(6)

        fl_hdr_row = QHBoxLayout()
        self.inbox_flagged_header = QLabel("All clear — no unreviewed HIGH / CRITICAL items")
        self.inbox_flagged_header.setStyleSheet("font-weight: 700; font-size: 13px; color: #135e36;")
        fl_hdr_row.addWidget(self.inbox_flagged_header)
        fl_hdr_row.addStretch(1)
        self.inbox_mark_all_reviewed_btn = QPushButton("Mark All Reviewed")
        self.inbox_mark_all_reviewed_btn.setToolTip(
            "Acknowledge all currently listed baselines so they stop showing as red alerts "
            "(future versions with a new SHA-256 will still alert)."
        )
        self.inbox_mark_all_reviewed_btn.setVisible(False)
        self.inbox_mark_all_reviewed_btn.clicked.connect(self._mark_all_flagged_reviewed)
        fl_hdr_row.addWidget(self.inbox_mark_all_reviewed_btn)
        self.inbox_flagged_clear_label = QLabel("You're caught up.")
        self.inbox_flagged_clear_label.setObjectName("MutedLabel")
        fl_hdr_row.addWidget(self.inbox_flagged_clear_label)
        fl_layout.addLayout(fl_hdr_row)

        self.inbox_flagged_table = QTableWidget(0, 5)
        self.inbox_flagged_table.setHorizontalHeaderLabels(
            ["Risk", "Package", "Source", "Why It's Flagged", "Actions"]
        )
        self.inbox_flagged_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.inbox_flagged_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.inbox_flagged_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.inbox_flagged_table.setAlternatingRowColors(True)
        self.inbox_flagged_table.verticalHeader().setVisible(False)
        self.inbox_flagged_table.setMaximumHeight(165)
        self.inbox_flagged_table.cellDoubleClicked.connect(self._open_flagged_row)
        ffh = self.inbox_flagged_table.horizontalHeader()
        for col in (0, 2, 4):
            ffh.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        ffh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        ffh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.inbox_flagged_table.setVisible(False)
        fl_layout.addWidget(self.inbox_flagged_table)
        layout.addWidget(self.inbox_flagged_card)

        # 4 & 5. Waiting Queue + Recent Activity splitter
        splitter = QSplitter(Qt.Orientation.Vertical)

        # 4. Waiting queue (Pending APT upgrades + Downloads)
        queue_card = QFrame()
        queue_card.setObjectName("SectionCard")
        q_layout = QVBoxLayout(queue_card)
        q_layout.setContentsMargins(12, 10, 12, 10)
        q_layout.setSpacing(6)

        q_hdr = QHBoxLayout()
        q_title = QLabel("Waiting Queue — Pending APT Upgrades & Downloads")
        q_title.setStyleSheet("font-weight: 700; font-size: 13px;")
        q_hdr.addWidget(q_title)
        q_hdr.addStretch(1)
        self.inbox_queue_count_label = QLabel("0 waiting")
        self.inbox_queue_count_label.setObjectName("MutedLabel")
        q_hdr.addWidget(self.inbox_queue_count_label)
        q_layout.addLayout(q_hdr)

        self.inbox_queue_table = QTableWidget(0, 7)
        self.inbox_queue_table.setHorizontalHeaderLabels(
            ["Source", "Package / File", "Version", "Installed", "Status", "Summary", "Actions"]
        )
        self.inbox_queue_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.inbox_queue_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.inbox_queue_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.inbox_queue_table.setAlternatingRowColors(True)
        self.inbox_queue_table.verticalHeader().setVisible(False)
        self.inbox_queue_table.cellDoubleClicked.connect(self._inspect_queue_row)
        qh = self.inbox_queue_table.horizontalHeader()
        for col in (0, 3, 4, 6):
            qh.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        for col in (1, 2, 5):
            qh.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
        q_layout.addWidget(self.inbox_queue_table, 1)
        splitter.addWidget(queue_card)

        # 5. Recent Activity
        recent_card = QFrame()
        recent_card.setObjectName("SectionCard")
        r_layout = QVBoxLayout(recent_card)
        r_layout.setContentsMargins(12, 10, 12, 10)
        r_layout.setSpacing(6)

        r_hdr = QHBoxLayout()
        r_title = QLabel("Recent Audits (history.db)")
        r_title.setStyleSheet("font-weight: 700; font-size: 13px;")
        r_hdr.addWidget(r_title)
        r_hdr.addStretch(1)
        view_all_btn = QPushButton("View All History →")
        view_all_btn.clicked.connect(lambda: self.sidebar.setCurrentRow(self.PAGE_HISTORY))
        r_hdr.addWidget(view_all_btn)
        r_layout.addLayout(r_hdr)

        self.inbox_recent_table = QTableWidget(0, 6)
        self.inbox_recent_table.setHorizontalHeaderLabels(
            ["Risk", "Score", "Package", "Version", "Summary", "Inspected At"]
        )
        self.inbox_recent_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.inbox_recent_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.inbox_recent_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.inbox_recent_table.setAlternatingRowColors(True)
        self.inbox_recent_table.verticalHeader().setVisible(False)
        self.inbox_recent_table.cellDoubleClicked.connect(self._open_recent_row)
        rh = self.inbox_recent_table.horizontalHeader()
        for col in (0, 1):
            rh.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        for col in (2, 3, 4, 5):
            rh.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
        r_layout.addWidget(self.inbox_recent_table, 1)
        splitter.addWidget(recent_card)

        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        layout.addWidget(splitter, 1)
        return page

    def _build_report_inspector_view(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        nav_row = QHBoxLayout()
        self.back_to_inbox_btn = QPushButton("← Back to Inbox")
        self.back_to_inbox_btn.clicked.connect(self.show_inbox_dashboard)
        nav_row.addWidget(self.back_to_inbox_btn)
        nav_lbl = QLabel("Package Audit Report (Read-Only Inspection)")
        nav_lbl.setObjectName("MutedLabel")
        nav_row.addWidget(nav_lbl)
        nav_row.addStretch(1)
        self.rescan_report_btn = QPushButton("Re-scan")
        self.rescan_report_btn.setEnabled(False)
        self.rescan_report_btn.clicked.connect(self._rescan_current_report)
        nav_row.addWidget(self.rescan_report_btn)
        open_other_btn = QPushButton("Open Another Package…")
        open_other_btn.clicked.connect(self._pick_file_to_inspect)
        nav_row.addWidget(open_other_btn)
        layout.addLayout(nav_row)

        # Metadata header card
        self.meta_card = QFrame()
        self.meta_card.setObjectName("MetadataCard")
        meta_outer = QVBoxLayout(self.meta_card)
        meta_outer.setContentsMargins(14, 12, 14, 12)
        meta_outer.setSpacing(8)

        top_row = QHBoxLayout()
        self.pkg_title_label = QLabel("No package loaded")
        self.pkg_title_label.setStyleSheet("font-size: 16px; font-weight: 700;")
        top_row.addWidget(self.pkg_title_label)
        top_row.addSpacing(8)

        self.risk_badge = SeverityBadge("LOW", None)
        self.risk_badge.setVisible(False)
        top_row.addWidget(self.risk_badge)

        self.prov_badge = ProvenanceBadge("local")
        self.prov_badge.setVisible(False)
        top_row.addWidget(self.prov_badge)

        self.decision_badge = DecisionBadge("")
        top_row.addWidget(self.decision_badge)
        top_row.addStretch(1)

        self.approve_install_btn = QPushButton("Approve && Install…")
        self.approve_install_btn.setObjectName("PrimaryButton")
        self.approve_install_btn.setEnabled(False)
        self.approve_install_btn.clicked.connect(self._approve_install_current_report)
        top_row.addWidget(self.approve_install_btn)

        self.mark_reviewed_btn = QPushButton("Mark Reviewed")
        self.mark_reviewed_btn.setToolTip("Acknowledge this exact version so it no longer flags as red in your Inbox")
        self.mark_reviewed_btn.setEnabled(False)
        self.mark_reviewed_btn.clicked.connect(self._mark_current_report_reviewed)
        top_row.addWidget(self.mark_reviewed_btn)

        self.reject_btn = QPushButton("Reject / Quarantine…")
        self.reject_btn.setObjectName("DangerButton")
        self.reject_btn.setEnabled(False)
        self.reject_btn.clicked.connect(self._reject_current_report)
        top_row.addWidget(self.reject_btn)

        self.export_json_btn = QPushButton("Export JSON Report…")
        self.export_json_btn.setEnabled(False)
        self.export_json_btn.clicked.connect(self._export_current_json)
        top_row.addWidget(self.export_json_btn)
        meta_outer.addLayout(top_row)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(4)
        self.meta_sha = QLabel("—")
        self.meta_sha.setFont(monospace_font(9))
        self.meta_sha.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.meta_size = QLabel("—")
        self.meta_maintainer = QLabel("—")
        self.meta_provenance_detail = QLabel("—")
        self.meta_provenance_detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.meta_installed = QLabel("—")

        for row_idx, (lbl, val_w) in enumerate(
            [
                ("SHA-256:", self.meta_sha),
                ("Size:", self.meta_size),
                ("Maintainer:", self.meta_maintainer),
                ("Provenance:", self.meta_provenance_detail),
                ("Installed:", self.meta_installed),
            ]
        ):
            k = QLabel(lbl)
            k.setObjectName("MutedLabel")
            grid.addWidget(k, row_idx, 0)
            grid.addWidget(val_w, row_idx, 1)
        grid.setColumnStretch(1, 1)
        meta_outer.addLayout(grid)
        layout.addWidget(self.meta_card)

        # Electron .asar summary strip (hidden if no .asar archives)
        self.asar_card = QFrame()
        self.asar_card.setObjectName("AsarCard")
        self.asar_card.setVisible(False)
        asar_layout = QVBoxLayout(self.asar_card)
        asar_layout.setContentsMargins(14, 10, 14, 10)
        asar_layout.setSpacing(4)
        asar_hdr = QLabel("Electron .asar Archives")
        asar_hdr.setStyleSheet("font-weight: 700; font-size: 13px;")
        asar_layout.addWidget(asar_hdr)
        self.asar_summary_label = QLabel("")
        self.asar_summary_label.setFont(monospace_font(9))
        self.asar_summary_label.setWordWrap(True)
        self.asar_summary_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        asar_layout.addWidget(self.asar_summary_label)
        layout.addWidget(self.asar_card)

        # Filterable FindingsTable
        self.findings_table = FindingsTable()
        layout.addWidget(self.findings_table, 1)

        return page

    def _pick_file_to_inspect(self) -> None:
        start_dir = str(Path.home() / "Downloads") if (Path.home() / "Downloads").is_dir() else str(Path.home())
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Package Archive to Inspect (Read-Only)",
            start_dir,
            ARCHIVE_FILE_FILTER,
        )
        if file_path:
            self.inspect_file(file_path)

    def inspect_file(self, path: str, *, query_apt: bool = True, save_history: bool = True) -> None:
        """Kick off a background InspectWorker for a local archive path."""
        self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)
        worker = InspectWorker(
            path,
            query_apt=query_apt,
            save_history=save_history,
            db_path=self.db_path,
        )
        self._start_worker(worker, self._on_inspect_finished)

    def show_inbox_dashboard(self) -> None:
        """Return Page 0 to the Inbox / Triage Dashboard."""
        self.overview_stack.setCurrentIndex(0)

    def refresh_inbox(self, *, query_apt: bool = True, query_watcher: bool = True) -> None:
        """Refresh the Inbox / Triage Dashboard asynchronously off the UI thread."""
        worker = InboxRefreshWorker(
            db_path=self.db_path,
            download_dirs=self.download_dirs,
            query_apt=query_apt,
            query_watcher=query_watcher,
        )
        self._start_worker(worker, self.display_inbox_snapshot)

    def _make_row_actions_widget(
        self,
        *,
        on_inspect: Any,
        on_diff: Any | None = None,
        diff_enabled: bool = False,
        on_dismiss: Any | None = None,
        inspect_label: str = "Inspect",
    ) -> QWidget:
        box = QWidget()
        lay = QHBoxLayout(box)
        lay.setContentsMargins(4, 2, 4, 2)
        lay.setSpacing(6)
        ins_btn = QPushButton(inspect_label)
        ins_btn.setObjectName("PrimaryButton")
        ins_btn.setStyleSheet("padding: 2px 10px; font-size: 11px;")
        ins_btn.clicked.connect(on_inspect)
        lay.addWidget(ins_btn)

        if on_diff is not None:
            diff_btn = QPushButton("Diff")
            diff_btn.setEnabled(diff_enabled)
            diff_btn.setStyleSheet("padding: 2px 8px; font-size: 11px;")
            diff_btn.clicked.connect(on_diff)
            lay.addWidget(diff_btn)

        if on_dismiss is not None:
            dis_btn = QPushButton("Mark Reviewed")
            dis_btn.setStyleSheet("padding: 2px 8px; font-size: 11px;")
            dis_btn.setToolTip("Acknowledge this exact version so it leaves the red Flagged box")
            dis_btn.clicked.connect(on_dismiss)
            lay.addWidget(dis_btn)
        return box

    @staticmethod
    def _style_install_item(item: QTableWidgetItem, status: str) -> None:
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        if status in ("installed_same", "installed"):
            bg, fg, _ = severity_colors("LOW")
            item.setBackground(QColor(bg))
            item.setForeground(QColor(fg))
        elif status == "upgrade":
            bg, fg, _ = severity_colors("INFO")
            item.setBackground(QColor(bg))
            item.setForeground(QColor(fg))
        elif status == "older":
            bg, fg, _ = severity_colors("MEDIUM")
            item.setBackground(QColor(bg))
            item.setForeground(QColor(fg))

    def display_inbox_snapshot(self, snapshot: InboxSnapshot) -> None:
        """Populate all sections of the Inbox / Triage Dashboard (UI-thread safe)."""
        self.current_inbox = snapshot

        # 1. Top status strip
        st = snapshot.watcher_state.lower()
        if st == "active":
            self.inbox_watcher_badge.set_risk("LOW", None)
            self.inbox_watcher_badge.setText("WATCHER: ACTIVE")
        elif st in ("inactive", "dead"):
            self.inbox_watcher_badge.set_risk("MEDIUM", None)
            self.inbox_watcher_badge.setText("WATCHER: INACTIVE")
        else:
            self.inbox_watcher_badge.set_risk("INFO", None)
            self.inbox_watcher_badge.setText(f"WATCHER: {st.upper()}")

        u_cnt = snapshot.pending_apt_count
        self.inbox_updates_pill.setText(
            f"{u_cnt} pending APT update{'s' if u_cnt != 1 else ''}"
        )
        d_cnt = snapshot.unscanned_downloads_count
        self.inbox_unscanned_pill.setText(
            f"{d_cnt} unscanned in Downloads"
        )

        f_cnt = len(snapshot.flagged_items)
        if f_cnt > 0:
            top_sev = snapshot.flagged_items[0].risk_level
            self.inbox_flagged_pill.set_risk(top_sev, None)
            self.inbox_flagged_pill.setText(f"{f_cnt} FLAGGED")
        else:
            self.inbox_flagged_pill.set_risk("LOW", None)
            self.inbox_flagged_pill.setText("0 FLAGGED")

        # 2. Flagged items pinned first (auto-fit height to exact row count, capped at 5 rows)
        self.inbox_flagged_table.setRowCount(f_cnt)
        self.inbox_flagged_table.setVisible(f_cnt > 0)
        self.inbox_flagged_clear_label.setVisible(f_cnt == 0)
        self.inbox_mark_all_reviewed_btn.setVisible(f_cnt > 0)
        self.inbox_flagged_card.setProperty("allClear", f_cnt == 0)
        self.inbox_flagged_card.style().unpolish(self.inbox_flagged_card)
        self.inbox_flagged_card.style().polish(self.inbox_flagged_card)
        if f_cnt > 0:
            self.inbox_flagged_header.setText(f"Flagged — Requires Attention ({f_cnt} unreviewed)")
            self.inbox_flagged_header.setStyleSheet("font-weight: 700; font-size: 13px; color: #981b2d;")
            visible_rows = min(f_cnt, 5)
            hdr_h = max(self.inbox_flagged_table.horizontalHeader().height(), 28)
            fit_h = hdr_h + visible_rows * 32 + 4
            self.inbox_flagged_table.setMinimumHeight(fit_h)
            self.inbox_flagged_table.setMaximumHeight(fit_h)
        else:
            self.inbox_flagged_header.setText("All clear — 0 unreviewed HIGH / CRITICAL items")
            self.inbox_flagged_header.setStyleSheet("font-weight: 700; font-size: 13px; color: #135e36;")
            self.inbox_flagged_table.setMinimumHeight(0)
            self.inbox_flagged_table.setMaximumHeight(0)

        for idx, fl in enumerate(snapshot.flagged_items):
            risk_item = QTableWidgetItem(f"{fl.risk_level} · {fl.score}")
            risk_item.setData(Qt.ItemDataRole.UserRole, fl)
            risk_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            bg, fg, _ = severity_colors(fl.risk_level)
            risk_item.setBackground(QColor(bg))
            risk_item.setForeground(QColor(fg))

            pkg_item = QTableWidgetItem(f"{fl.package_name} {fl.version}".strip())
            src_item = QTableWidgetItem(fl.source)
            reason_item = QTableWidgetItem(fl.reason)
            reason_item.setToolTip(fl.reason)

            self.inbox_flagged_table.setItem(idx, 0, risk_item)
            self.inbox_flagged_table.setItem(idx, 1, pkg_item)
            self.inbox_flagged_table.setItem(idx, 2, src_item)
            self.inbox_flagged_table.setItem(idx, 3, reason_item)
            self.inbox_flagged_table.setCellWidget(
                idx,
                4,
                self._make_row_actions_widget(
                    on_inspect=lambda _chk=False, item=fl: self._inspect_flagged_item(item),
                    on_diff=lambda _chk=False, item=fl: self._diff_flagged_item(item),
                    diff_enabled=fl.has_previous_version and fl.history_id is not None,
                    on_dismiss=lambda _chk=False, item=fl: self.mark_sha_reviewed(item.sha256, item.package_name),
                ),
            )
            self.inbox_flagged_table.setRowHeight(idx, 32)

        # 3. Unified waiting queue (actionable items only; full archive list lives in Downloads tab)
        q_cnt = len(snapshot.queue_items)
        if q_cnt == 0:
            self.inbox_queue_count_label.setText("0 waiting — all caught up (see Downloads tab for archived files)")
        else:
            self.inbox_queue_count_label.setText(f"{q_cnt} actionable item{'s' if q_cnt != 1 else ''} waiting")
        self.inbox_queue_table.setRowCount(q_cnt)
        for idx, qi in enumerate(snapshot.queue_items):
            src_item = QTableWidgetItem(qi.source_label)
            src_item.setData(Qt.ItemDataRole.UserRole, qi)
            name_item = QTableWidgetItem(qi.name)
            name_item.setToolTip(qi.archive_path or qi.name)
            ver_item = QTableWidgetItem(qi.version_label)

            inst_item = QTableWidgetItem(qi.install_label or "—")
            self._style_install_item(inst_item, qi.install_status)

            if qi.status == "audited" and qi.risk_level:
                st_text = f"Audited · {qi.risk_level} ({qi.score})"
                bg, fg, _ = severity_colors(qi.risk_level)
            else:
                st_text = "New / Unscanned"
                bg, fg, _ = severity_colors("INFO")
            st_item = QTableWidgetItem(st_text)
            st_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            st_item.setBackground(QColor(bg))
            st_item.setForeground(QColor(fg))

            sum_item = QTableWidgetItem(qi.summary)
            sum_item.setToolTip(qi.summary)

            self.inbox_queue_table.setItem(idx, 0, src_item)
            self.inbox_queue_table.setItem(idx, 1, name_item)
            self.inbox_queue_table.setItem(idx, 2, ver_item)
            self.inbox_queue_table.setItem(idx, 3, inst_item)
            self.inbox_queue_table.setItem(idx, 4, st_item)
            self.inbox_queue_table.setItem(idx, 5, sum_item)
            can_diff = qi.has_previous_version and (qi.history_id is not None or bool(qi.archive_path))
            self.inbox_queue_table.setCellWidget(
                idx,
                6,
                self._make_row_actions_widget(
                    on_inspect=lambda _chk=False, item=qi: self._inspect_queue_item(item),
                    on_diff=lambda _chk=False, item=qi: self._diff_queue_item(item),
                    diff_enabled=can_diff,
                    inspect_label="Inspect" if qi.status == "audited" else "Scan",
                ),
            )
            self.inbox_queue_table.setRowHeight(idx, 32)

        # 4. Recent activity
        self.inbox_recent_table.setRowCount(len(snapshot.recent_items))
        for idx, rec in enumerate(snapshot.recent_items):
            risk_item = QTableWidgetItem(rec.risk_level)
            risk_item.setData(Qt.ItemDataRole.UserRole, rec)
            risk_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            bg, fg, _ = severity_colors(rec.risk_level)
            risk_item.setBackground(QColor(bg))
            risk_item.setForeground(QColor(fg))

            score_item = QTableWidgetItem(str(rec.score))
            score_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            pkg_item = QTableWidgetItem(rec.package_name)
            ver_item = QTableWidgetItem(rec.version)
            reason_item = QTableWidgetItem(rec.reason)
            reason_item.setToolTip(rec.reason)
            time_item = QTableWidgetItem(rec.inspected_at)

            self.inbox_recent_table.setItem(idx, 0, risk_item)
            self.inbox_recent_table.setItem(idx, 1, score_item)
            self.inbox_recent_table.setItem(idx, 2, pkg_item)
            self.inbox_recent_table.setItem(idx, 3, ver_item)
            self.inbox_recent_table.setItem(idx, 4, reason_item)
            self.inbox_recent_table.setItem(idx, 5, time_item)

    def _open_flagged_row(self, row: int, _col: int = 0) -> None:
        item = self.inbox_flagged_table.item(row, 0)
        fl = item.data(Qt.ItemDataRole.UserRole) if item else None
        if isinstance(fl, InboxFlaggedItem):
            self._inspect_flagged_item(fl)

    def _inspect_flagged_item(self, fl: InboxFlaggedItem) -> None:
        if fl.history_id is not None:
            rep = self.store.get_by_id(fl.history_id)
            if rep is not None:
                self.display_report(rep)
                self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)
                return
        if fl.archive_path and Path(fl.archive_path).is_file():
            self.inspect_file(fl.archive_path)

    def _diff_flagged_item(self, fl: InboxFlaggedItem) -> None:
        if fl.history_id is not None:
            self.compare_history_entry_with_previous(fl.history_id, fl.package_name)

    def mark_sha_reviewed(self, sha256: str, label: str = "") -> None:
        """Mark an exact SHA-256 baseline as 'reviewed' so it clears from the red Flagged box."""
        if not sha256:
            return
        self.store.set_decision(sha256, "reviewed")
        if self.current_report and self.current_report.metadata.sha256 == sha256:
            self.decision_badge.set_decision("reviewed")
        self.refresh_history()
        self.refresh_inbox()
        if label:
            self.status_label.setText(f"Marked '{label}' as reviewed (cleared from Flagged inbox).")

    def _mark_current_report_reviewed(self) -> None:
        if self.current_report is None:
            return
        m = self.current_report.metadata
        self.mark_sha_reviewed(m.sha256, f"{m.name} {m.version}")

    def _mark_all_flagged_reviewed(self) -> None:
        if self.current_inbox is None or not self.current_inbox.flagged_items:
            return
        count = 0
        for fl in self.current_inbox.flagged_items:
            if fl.sha256:
                self.store.set_decision(fl.sha256, "reviewed")
                count += 1
        self.refresh_history()
        self.refresh_inbox()
        self.status_label.setText(
            f"Marked {count} flagged baseline{'s' if count != 1 else ''} as reviewed — Inbox is clear."
        )

    def _inspect_queue_row(self, row: int, _col: int = 0) -> None:
        item = self.inbox_queue_table.item(row, 0)
        qi = item.data(Qt.ItemDataRole.UserRole) if item else None
        if isinstance(qi, InboxQueueItem):
            self._inspect_queue_item(qi)

    def _inspect_queue_item(self, qi: InboxQueueItem) -> None:
        if qi.status == "audited" and qi.history_id is not None:
            rep = self.store.get_by_id(qi.history_id)
            if rep is not None:
                self.display_report(rep)
                self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)
                return
        if qi.archive_path and Path(qi.archive_path).is_file():
            self.inspect_file(qi.archive_path)
            return
        if qi.kind == "apt":
            self.sidebar.setCurrentRow(self.PAGE_UPDATES)
            self.updates_tabs.setCurrentIndex(0)
            self.status_label.setText(
                f"'{qi.name}' is not in /var/cache/apt/archives yet — click 'Download & Audit Cached' to inspect."
            )

    def _diff_queue_item(self, qi: InboxQueueItem) -> None:
        if qi.history_id is not None and qi.package_name:
            self.compare_history_entry_with_previous(qi.history_id, qi.package_name)
        elif qi.archive_path and Path(qi.archive_path).is_file():
            self.inspect_file(qi.archive_path)

    def _open_recent_row(self, row: int, _col: int = 0) -> None:
        item = self.inbox_recent_table.item(row, 0)
        rec = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(rec, InboxRecentItem):
            return
        rep = self.store.get_by_id(rec.history_id)
        if rep is not None:
            self.display_report(rep)
            self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)

    def _rescan_current_report(self) -> None:
        if self.current_report is None:
            return
        archive_path = self.current_report.metadata.archive_path
        if not archive_path or not Path(archive_path).is_file():
            QMessageBox.information(
                self,
                "Re-scan Unavailable",
                "The original archive file is no longer present at its recorded path on disk.",
            )
            return
        self.inspect_file(archive_path, query_apt=True, save_history=True)

    def _on_inspect_finished(self, report: AuditReport) -> None:
        self.display_report(report)
        self.refresh_history()
        self.refresh_inbox()
        self.status_label.setText(
            f"Audited {report.metadata.name} {report.metadata.version} — {report.risk_level} (score {report.score})"
        )

    def display_report(self, report: AuditReport) -> None:
        """Populate the Package Audit Report view and switch Page 0 to it (UI-thread safe)."""
        self.current_report = report
        self.overview_stack.setCurrentIndex(1)
        m = report.metadata
        p = report.provenance

        self.pkg_title_label.setText(f"{m.name}  {m.version}  ({m.archive_format})")
        self.risk_badge.set_risk(report.risk_level, report.score)
        self.risk_badge.setVisible(True)
        self.prov_badge.set_provenance(p.classification, p.origin)
        self.prov_badge.setVisible(True)
        self.decision_badge.set_decision(self.store.get_decision(m.sha256) if m.sha256 else "")
        file_on_disk = bool(m.archive_path) and Path(m.archive_path).is_file()
        self.rescan_report_btn.setEnabled(file_on_disk)
        self.approve_install_btn.setEnabled(m.archive_format == "deb" and file_on_disk)
        self.mark_reviewed_btn.setEnabled(bool(m.sha256))
        self.reject_btn.setEnabled(True)
        self.export_json_btn.setEnabled(True)

        self.meta_sha.setText(m.sha256 or "—")
        size_txt = f"{format_bytes(m.archive_size)} archive / {format_bytes(m.unpacked_size)} unpacked"
        if report.diff is not None:
            sign = "+" if report.diff.unpacked_size_delta >= 0 else ""
            size_txt += (
                f"   (vs {report.diff.previous_version}: "
                f"{sign}{format_bytes(report.diff.unpacked_size_delta)} / {report.diff.unpacked_size_pct:+.1f}%)"
            )
        self.meta_size.setText(size_txt)
        self.meta_maintainer.setText(m.maintainer or "—")

        prov_parts = [p.classification]
        if p.repo_uri:
            prov_parts.append(p.repo_uri)
        if p.keyring:
            prov_parts.append(f"keyring: {p.keyring}")
        elif p.notes:
            prov_parts.append(p.notes[0])
        self.meta_provenance_detail.setText("  |  ".join(prov_parts))
        if m.archive_format == "deb":
            inst_ver = p.installed_version
            if not inst_ver:
                inst_map = query_installed_deb_versions()
                inst_ver = inst_map.get(m.name, "")
            rel = classify_install_relation(m.version, inst_ver)
            self.meta_installed.setText(format_install_status(rel, inst_ver))
        else:
            self.meta_installed.setText(format_non_deb_install_label(m.archive_format))

        # Electron .asar summary strip
        if report.asar_manifests:
            lines: list[str] = []
            for am in report.asar_manifests:
                integ = "yes" if am.has_integrity_blocks else "no"
                lines.append(
                    f"• {am.archive_path}: {len(am.entries)} files, "
                    f"{len(am.unpacked_paths)} unpacked, integrity={integ}"
                )
                opaque_blobs = [
                    e
                    for e in am.entries.values()
                    if e.category == "opaque_blob"
                    and e.size >= HIGH_ENTROPY_MIN_SIZE
                    and not e.has_benign_magic
                    and e.entropy is not None
                    and e.entropy >= HIGH_ENTROPY_THRESHOLD
                ]
                for blob in sorted(opaque_blobs, key=lambda x: x.path):
                    lines.append(
                        f"    ⚠ High-entropy opaque blob: {blob.path} "
                        f"(H={blob.entropy:.2f}, {format_bytes(blob.size)})"
                    )
            self.asar_summary_label.setText("\n".join(lines))
            self.asar_card.setVisible(True)
        else:
            self.asar_summary_label.clear()
            self.asar_card.setVisible(False)

        self.findings_table.set_findings(report.findings)

    def _export_current_json(self) -> None:
        if self.current_report is None:
            return
        default_name = f"{self.current_report.metadata.name}_{self.current_report.metadata.version}_audit.json"
        dest, _ = QFileDialog.getSaveFileName(
            self,
            "Export DoorScan JSON Report",
            str(Path.home() / default_name),
            "JSON Files (*.json);;All Files (*)",
        )
        if not dest:
            return
        try:
            Path(dest).write_text(format_report_json(self.current_report), encoding="utf-8")
            self.status_label.setText(f"Exported JSON report to {dest}")
        except OSError as exc:
            QMessageBox.critical(self, "Export Failed", str(exc))

    # ------------------------------------------------------------------
    # Page 1: Compare / Diff
    # ------------------------------------------------------------------
    def _build_diff_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        # Row 1: Disk files selector
        disk_row = QHBoxLayout()
        disk_row.addWidget(QLabel("Disk Files:"))
        self.diff_old_edit = QLineEdit()
        self.diff_old_edit.setPlaceholderText("Older archive (.deb / .AppImage / .tar.* / .zip / .sh / .run)")
        disk_row.addWidget(self.diff_old_edit, 1)
        old_browse = QPushButton("Browse…")
        old_browse.clicked.connect(lambda: self._pick_diff_file(self.diff_old_edit))
        disk_row.addWidget(old_browse)

        self.diff_new_edit = QLineEdit()
        self.diff_new_edit.setPlaceholderText("Newer archive (.deb / .AppImage / .tar.* / .zip / .sh / .run)")
        disk_row.addWidget(self.diff_new_edit, 1)
        new_browse = QPushButton("Browse…")
        new_browse.clicked.connect(lambda: self._pick_diff_file(self.diff_new_edit))
        disk_row.addWidget(new_browse)

        compare_files_btn = QPushButton("Compare Files")
        compare_files_btn.clicked.connect(self._run_disk_diff)
        disk_row.addWidget(compare_files_btn)
        layout.addLayout(disk_row)

        # Row 2: History DB selector
        hist_row = QHBoxLayout()
        hist_row.addWidget(QLabel("From History:"))
        self.diff_pkg_combo = QComboBox()
        self.diff_pkg_combo.setMinimumWidth(180)
        self.diff_pkg_combo.currentTextChanged.connect(self._on_diff_pkg_changed)
        hist_row.addWidget(self.diff_pkg_combo)

        hist_row.addWidget(QLabel("Old:"))
        self.diff_old_ver_combo = QComboBox()
        self.diff_old_ver_combo.setMinimumWidth(170)
        hist_row.addWidget(self.diff_old_ver_combo)

        hist_row.addWidget(QLabel("New:"))
        self.diff_new_ver_combo = QComboBox()
        self.diff_new_ver_combo.setMinimumWidth(170)
        hist_row.addWidget(self.diff_new_ver_combo)

        compare_hist_btn = QPushButton("Compare Stored")
        compare_hist_btn.clicked.connect(self._run_stored_diff)
        hist_row.addWidget(compare_hist_btn)
        hist_row.addStretch(1)
        layout.addLayout(hist_row)

        # Summary banner
        self.diff_banner = QFrame()
        self.diff_banner.setObjectName("DiffBanner")
        banner_layout = QVBoxLayout(self.diff_banner)
        banner_layout.setContentsMargins(14, 10, 14, 10)
        banner_layout.setSpacing(4)
        self.diff_banner_title = QLabel("Select two archives or two history versions to compare.")
        self.diff_banner_title.setStyleSheet("font-weight: 700; font-size: 14px;")
        self.diff_banner_detail = QLabel("")
        self.diff_banner_detail.setFont(monospace_font(9))
        self.diff_banner_detail.setWordWrap(True)
        banner_layout.addWidget(self.diff_banner_title)
        banner_layout.addWidget(self.diff_banner_detail)
        layout.addWidget(self.diff_banner)

        # Tabbed diff details
        self.diff_tabs = QTabWidget()

        # Tab 0: Findings Delta
        self.diff_findings_table = QTableWidget(0, 6)
        self.diff_findings_table.setHorizontalHeaderLabels(
            ["Delta", "Severity", "Rule ID", "Score", "Summary", "Target Path"]
        )
        self.diff_findings_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.diff_findings_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.diff_findings_table.setAlternatingRowColors(True)
        self.diff_findings_table.verticalHeader().setVisible(False)
        fh = self.diff_findings_table.horizontalHeader()
        for idx in (0, 1, 2, 3):
            fh.setSectionResizeMode(idx, QHeaderView.ResizeMode.ResizeToContents)
        fh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        fh.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.diff_tabs.addTab(self.diff_findings_table, "Findings Delta")

        # Tab 1: Maintainer Scripts
        scripts_tab = QWidget()
        st_layout = QVBoxLayout(scripts_tab)
        st_top = QHBoxLayout()
        st_top.addWidget(QLabel("Script:"))
        self.script_diff_combo = QComboBox()
        self.script_diff_combo.currentIndexChanged.connect(self._on_script_diff_selected)
        st_top.addWidget(self.script_diff_combo)
        st_top.addStretch(1)
        st_layout.addLayout(st_top)
        self.script_diff_view = DiffTextView()
        self.script_diff_view.setPlaceholderText("No maintainer script differences.")
        st_layout.addWidget(self.script_diff_view, 1)
        self.diff_tabs.addTab(scripts_tab, "Maintainer Scripts")

        # Tab 2: .asar Changes
        asar_tab = QSplitter(Qt.Orientation.Vertical)
        self.asar_diff_summary = QPlainTextEdit()
        self.asar_diff_summary.setReadOnly(True)
        self.asar_diff_summary.setFont(monospace_font(9))
        self.asar_diff_summary.setPlaceholderText("No Electron .asar changes.")
        asar_tab.addWidget(self.asar_diff_summary)

        self.asar_js_diff_view = DiffTextView()
        self.asar_js_diff_view.setPlaceholderText("No non-hashed JS added-line diffs.")
        asar_tab.addWidget(self.asar_js_diff_view)
        asar_tab.setStretchFactor(0, 3)
        asar_tab.setStretchFactor(1, 2)
        self.diff_tabs.addTab(asar_tab, ".asar Changes")

        # Tab 3: File Inventory Delta
        self.inventory_diff_text = QPlainTextEdit()
        self.inventory_diff_text.setReadOnly(True)
        self.inventory_diff_text.setFont(monospace_font(9))
        self.inventory_diff_text.setPlaceholderText("No file inventory diff loaded.")
        self.diff_tabs.addTab(self.inventory_diff_text, "File Inventory Delta")

        layout.addWidget(self.diff_tabs, 1)
        return page

    def _pick_diff_file(self, target_edit: QLineEdit) -> None:
        start_dir = str(Path.home() / "Downloads") if (Path.home() / "Downloads").is_dir() else str(Path.home())
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Archive for Diff",
            start_dir,
            ARCHIVE_FILE_FILTER,
        )
        if file_path:
            target_edit.setText(file_path)

    def _refresh_diff_history_selectors(self) -> None:
        rows = self.store.list_history(limit=500)
        pkgs = sorted({str(r["package_name"]) for r in rows})
        current = self.diff_pkg_combo.currentText()
        self.diff_pkg_combo.blockSignals(True)
        self.diff_pkg_combo.clear()
        self.diff_pkg_combo.addItems(pkgs)
        if current in pkgs:
            self.diff_pkg_combo.setCurrentText(current)
        self.diff_pkg_combo.blockSignals(False)
        self._on_diff_pkg_changed(self.diff_pkg_combo.currentText())

    def _on_diff_pkg_changed(self, pkg_name: str) -> None:
        self.diff_old_ver_combo.clear()
        self.diff_new_ver_combo.clear()
        if not pkg_name:
            return
        rows = self.store.list_history(package_name=pkg_name, limit=100)
        # rows are newest-first
        for r in rows:
            label = f"#{r['id']}  {r['version']}  [{r['risk_level']} {r['score']}]"
            self.diff_old_ver_combo.addItem(label, r["id"])
            self.diff_new_ver_combo.addItem(label, r["id"])
        if len(rows) >= 2:
            self.diff_new_ver_combo.setCurrentIndex(0)  # latest
            self.diff_old_ver_combo.setCurrentIndex(1)  # previous
        elif len(rows) == 1:
            self.diff_new_ver_combo.setCurrentIndex(0)
            self.diff_old_ver_combo.setCurrentIndex(0)

    def _run_disk_diff(self) -> None:
        old_p = self.diff_old_edit.text().strip()
        new_p = self.diff_new_edit.text().strip()
        if not old_p or not new_p:
            QMessageBox.information(self, "Compare Files", "Select both an older and a newer archive file.")
            return
        worker = DiffWorker(old_path=old_p, new_path=new_p, query_apt=True)
        self._start_worker(worker, lambda pair: self.display_diff(pair[0], pair[1]))

    def _run_stored_diff(self) -> None:
        old_id = self.diff_old_ver_combo.currentData()
        new_id = self.diff_new_ver_combo.currentData()
        if old_id is None or new_id is None:
            QMessageBox.information(self, "Compare Stored", "No stored versions selected.")
            return
        old_r = self.store.get_by_id(int(old_id))
        new_r = self.store.get_by_id(int(new_id))
        if old_r is None or new_r is None:
            QMessageBox.warning(self, "Compare Stored", "Could not load selected entries from history.db.")
            return
        worker = DiffWorker(old_report=old_r, new_report=new_r)
        self._start_worker(worker, lambda pair: self.display_diff(pair[0], pair[1]))

    def display_diff(self, old_report: AuditReport, new_report: AuditReport) -> None:
        """Render a complete comparison between old_report and new_report."""
        new_copy = copy.deepcopy(new_report)
        if new_copy.diff is None or new_copy.diff.previous_sha256 != old_report.metadata.sha256:
            new_copy.diff = diff_reports(old_report, new_copy)
            evaluate_risk(new_copy)
        self.current_diff_pair = (old_report, new_copy)
        d = new_copy.diff
        assert d is not None

        # Findings delta (keyed by rule_id + path)
        def _fkey(f: Finding) -> tuple[str, str]:
            return (f.rule_id, f.path or "")

        old_fmap = {_fkey(f): f for f in old_report.findings}
        new_fmap = {_fkey(f): f for f in new_copy.findings}
        new_keys = [k for k in new_fmap if k not in old_fmap]
        resolved_keys = [k for k in old_fmap if k not in new_fmap]
        unchanged_keys = [k for k in new_fmap if k in old_fmap]

        # Opaque high-entropy blob delta
        old_blobs = _high_entropy_blobs_in_report(old_report)
        new_blobs = _high_entropy_blobs_in_report(new_copy)
        added_blobs = sorted(set(new_blobs) - set(old_blobs))
        removed_blobs = sorted(set(old_blobs) - set(new_blobs))

        # Rollup counts across all ASAR diffs (JS, CSS, V8 bytecode)
        rollup_totals: dict[str, list[int]] = {}
        for ad in d.asar_diffs:
            for r in ad.chunk_rollups:
                acc = rollup_totals.setdefault(r.group, [0, 0, 0])
                acc[0] += r.added_count
                acc[1] += r.removed_count
                acc[2] += r.net_bytes

        score_delta = new_copy.score - old_report.score
        bump_str = "major bump" if d.is_major_bump else "minor/patch update"
        self.diff_banner_title.setText(
            f"{new_copy.metadata.name}: {old_report.metadata.version} → {new_copy.metadata.version} ({bump_str})  |  "
            f"Risk: {old_report.risk_level} ({old_report.score}) → {new_copy.risk_level} ({new_copy.score}, {score_delta:+d})"
        )

        banner_lines = [
            f"Findings Delta : +{len(new_keys)} new, -{len(resolved_keys)} resolved, {len(unchanged_keys)} unchanged",
            f"Unpacked Size  : {'+' if d.unpacked_size_delta >= 0 else ''}{format_bytes(d.unpacked_size_delta)} ({d.unpacked_size_pct:+.1f}%)",
        ]
        if rollup_totals:
            rollup_parts = [
                f"{grp} +{vals[0]}/-{vals[1]} ({'+' if vals[2] >= 0 else ''}{format_bytes(vals[2])})"
                for grp, vals in sorted(rollup_totals.items())
            ]
            banner_lines.append("Chunk Rollups  : " + " | ".join(rollup_parts))
        if added_blobs:
            banner_lines.append("Added Opaque Blobs   : " + ", ".join(added_blobs[:4]))
        if removed_blobs:
            banner_lines.append("Removed Opaque Blobs : " + ", ".join(removed_blobs[:4]))
        self.diff_banner_detail.setText("\n".join(banner_lines))

        # Populate Tab 0: Findings Delta
        rows_data: list[tuple[str, Finding]] = (
            [("NEW", new_fmap[k]) for k in new_keys]
            + [("RESOLVED", old_fmap[k]) for k in resolved_keys]
            + [("UNCHANGED", new_fmap[k]) for k in unchanged_keys]
        )
        self.diff_findings_table.setRowCount(len(rows_data))
        for r_idx, (status, f) in enumerate(rows_data):
            st_item = QTableWidgetItem(status)
            st_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if status == "NEW":
                st_item.setForeground(QColor("#e5485b"))
            elif status == "RESOLVED":
                st_item.setForeground(QColor("#28995a"))
            sev_item = QTableWidgetItem(f.severity)
            sev_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            bg, fg, _ = severity_colors(f.severity)
            sev_item.setBackground(QColor(bg))
            sev_item.setForeground(QColor(fg))

            rule_item = QTableWidgetItem(f.rule_id)
            rule_item.setFont(monospace_font(9))
            pts_txt = f"+{f.score}" if f.score else ("floor" if f.category == "compound_escalation" else "0")
            score_item = QTableWidgetItem(pts_txt)
            score_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            sum_item = QTableWidgetItem(f.title)
            path_item = QTableWidgetItem(f.path or "")
            path_item.setFont(monospace_font(9))

            self.diff_findings_table.setItem(r_idx, 0, st_item)
            self.diff_findings_table.setItem(r_idx, 1, sev_item)
            self.diff_findings_table.setItem(r_idx, 2, rule_item)
            self.diff_findings_table.setItem(r_idx, 3, score_item)
            self.diff_findings_table.setItem(r_idx, 4, sum_item)
            self.diff_findings_table.setItem(r_idx, 5, path_item)

        # Populate Tab 1: Maintainer Scripts
        self.script_diff_combo.blockSignals(True)
        self.script_diff_combo.clear()
        for sd in d.script_diffs:
            self.script_diff_combo.addItem(f"{sd.name} ({sd.status})", sd)
        self.script_diff_combo.blockSignals(False)
        if d.script_diffs:
            # Prefer first modified/added/removed script
            first_changed = next((i for i, s in enumerate(d.script_diffs) if s.status != "unchanged"), 0)
            self.script_diff_combo.setCurrentIndex(first_changed)
            self._on_script_diff_selected(first_changed)
        else:
            self.script_diff_view.setPlainText("No maintainer scripts present in either archive.")

        # Populate Tab 2: .asar Changes
        asar_lines: list[str] = []
        js_diff_lines: list[str] = []
        for ad in d.asar_diffs:
            asar_lines.append(f"=== {ad.archive_path} ===")
            if ad.integrity_removed:
                asar_lines.append("  [!] Header integrity blocks REMOVED")
            if ad.new_entries_missing_integrity:
                asar_lines.append(
                    f"  [!] New entries missing integrity: {', '.join(ad.new_entries_missing_integrity[:10])}"
                )
            for rollup in ad.chunk_rollups:
                sign = "+" if rollup.net_bytes >= 0 else ""
                asar_lines.append(
                    f"  Rollup — {rollup.group}: +{rollup.added_count}/-{rollup.removed_count} rotated "
                    f"(net {sign}{format_bytes(rollup.net_bytes)})"
                )
            if ad.new_or_modified_high_entropy:
                asar_lines.append(
                    "  [!] New/modified high-entropy blobs: " + ", ".join(ad.new_or_modified_high_entropy)
                )
            if ad.new_native_entries:
                asar_lines.append("  [!] New native addons: " + ", ".join(ad.new_native_entries))
            for g in ad.grown_native_entries:
                sym_part = f" | new symbols: {', '.join(g.new_symbols)}" if g.new_symbols else ""
                asar_lines.append(
                    f"  [!] Native addon changed: {g.path} ({g.size_delta:+d} B / {g.pct_delta:+.1f}%){sym_part}"
                )
            if ad.new_wasm_entries:
                asar_lines.append("  New .wasm modules: " + ", ".join(ad.new_wasm_entries))
            if ad.added_entries:
                asar_lines.append(f"  Added non-hashed ({len(ad.added_entries)}): " + ", ".join(ad.added_entries[:20]))
            if ad.removed_entries:
                asar_lines.append(
                    f"  Removed non-hashed ({len(ad.removed_entries)}): " + ", ".join(ad.removed_entries[:20])
                )
            if ad.modified_entries:
                asar_lines.append(f"  Modified non-hashed ({len(ad.modified_entries)}):")
                for mod in ad.modified_entries[:20]:
                    asar_lines.append(f"    ~ {mod.path} ({mod.size_delta:+d} B, {mod.pct_delta:+.1f}%)")
            for rel_js, added_js in sorted(ad.js_added_lines.items()):
                js_diff_lines.append(f"+++ {ad.archive_path}:{rel_js}")
                for ln in added_js[:20]:
                    clipped = f"{ln[:300]}… ({len(ln) - 300} chars truncated)" if len(ln) > 300 else ln
                    js_diff_lines.append(f"+{clipped}")
                if len(added_js) > 20:
                    js_diff_lines.append(f"@@ ... ({len(added_js) - 20} more lines truncated) @@")
            asar_lines.append("")

        self.asar_diff_summary.setPlainText("\n".join(asar_lines) if asar_lines else "No Electron .asar changes.")
        self.asar_js_diff_view.setPlainText(
            "\n".join(js_diff_lines) if js_diff_lines else "No added lines in non-hashed JS files."
        )

        # Populate Tab 3: File Inventory Delta
        inv_lines: list[str] = [
            f"Archive Size Delta  : {'+' if d.archive_size_delta >= 0 else ''}{format_bytes(d.archive_size_delta)}",
            f"Unpacked Size Delta : {'+' if d.unpacked_size_delta >= 0 else ''}{format_bytes(d.unpacked_size_delta)} ({d.unpacked_size_pct:+.1f}%)",
            f"Totals              : +{len(d.added_files)} added, -{len(d.removed_files)} removed, ~{len(d.modified_files)} modified",
            "",
        ]
        suid_new = [f.path for f in new_copy.files if f.is_suid or f.is_sgid]
        if suid_new:
            inv_lines.append(f"SUID/SGID Executables ({len(suid_new)}):")
            inv_lines.extend(f"  ! {p}" for p in suid_new[:20])
            inv_lines.append("")
        if d.new_persistence_files:
            inv_lines.append(f"Added Persistence / Privilege Paths ({len(d.new_persistence_files)}):")
            inv_lines.extend(f"  + {p}" for p in d.new_persistence_files[:30])
            inv_lines.append("")
        if d.new_native_binaries:
            inv_lines.append(f"Added Native / ELF Binaries ({len(d.new_native_binaries)}):")
            inv_lines.extend(f"  + {p}" for p in d.new_native_binaries[:30])
            inv_lines.append("")
        if d.grown_native_binaries:
            inv_lines.append(f"Grown / Modified Native .node Modules ({len(d.grown_native_binaries)}):")
            for g in d.grown_native_binaries[:20]:
                sym_txt = f" [new symbols: {', '.join(g.new_symbols)}]" if g.new_symbols else ""
                inv_lines.append(f"  ~ {g.path} ({g.size_delta:+d} B / {g.pct_delta:+.1f}%){sym_txt}")
            inv_lines.append("")
        if d.added_files:
            inv_lines.append(f"Added Files ({len(d.added_files)}):")
            inv_lines.extend(f"  + {p}" for p in d.added_files[:40])
            inv_lines.append("")
        if d.removed_files:
            inv_lines.append(f"Removed Files ({len(d.removed_files)}):")
            inv_lines.extend(f"  - {p}" for p in d.removed_files[:40])
        self.inventory_diff_text.setPlainText("\n".join(inv_lines))

    def _on_script_diff_selected(self, idx: int) -> None:
        sd = self.script_diff_combo.itemData(idx)
        if sd is None:
            self.script_diff_view.clear()
            return
        if sd.status == "unchanged":
            self.script_diff_view.setPlainText(f"Script '{sd.name}' is unchanged between versions.")
        else:
            self.script_diff_view.setPlainText(sd.unified_diff or f"Script '{sd.name}': {sd.status}")

    # ------------------------------------------------------------------
    # Page 2: History
    # ------------------------------------------------------------------
    def _build_history_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        self.history_search = QLineEdit()
        self.history_search.setPlaceholderText("Search history by package, version, risk level, or SHA-256…")
        self.history_search.setClearButtonEnabled(True)
        self.history_search.textChanged.connect(self._render_history_rows)
        bar.addWidget(self.history_search, 1)

        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh_history)
        bar.addWidget(refresh_btn)
        layout.addLayout(bar)

        self.history_table = QTableWidget(0, 8)
        self.history_table.setHorizontalHeaderLabels(
            ["ID", "Risk", "Score", "Decision", "Package", "Version", "Provenance", "Inspected At"]
        )
        self.history_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.history_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.history_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.history_table.setAlternatingRowColors(True)
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.history_table.customContextMenuRequested.connect(self._show_history_context_menu)
        self.history_table.cellDoubleClicked.connect(self._open_history_row)
        hh = self.history_table.horizontalHeader()
        for col in (0, 1, 2, 3, 6):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        for col in (4, 5, 7):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.history_table, 1)

        hint = QLabel("Double-click an entry to inspect it, or right-click to compare with the previous version.")
        hint.setObjectName("MutedLabel")
        layout.addWidget(hint)
        return page

    def refresh_history(self) -> None:
        self._history_rows = self.store.list_history(limit=500)
        self._render_history_rows()
        self._refresh_diff_history_selectors()

    def _render_history_rows(self) -> None:
        needle = self.history_search.text().strip().lower()
        filtered = [
            r
            for r in self._history_rows
            if not needle
            or needle
            in " ".join(
                [
                    str(r["package_name"]),
                    str(r["version"]),
                    str(r["risk_level"]),
                    str(r["provenance_class"]),
                    str(r["sha256"]),
                ]
            ).lower()
        ]
        self.history_table.setRowCount(len(filtered))
        for idx, r in enumerate(filtered):
            id_item = QTableWidgetItem(str(r["id"]))
            id_item.setData(Qt.ItemDataRole.UserRole, r)
            id_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            risk_item = QTableWidgetItem(str(r["risk_level"]))
            risk_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            bg, fg, _ = severity_colors(str(r["risk_level"]))
            risk_item.setBackground(QColor(bg))
            risk_item.setForeground(QColor(fg))

            score_item = QTableWidgetItem(str(r["score"]))
            score_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            dec_raw = str(r.get("decision") or "").strip()
            dec_item = QTableWidgetItem(dec_raw.upper() if dec_raw else "—")
            dec_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if dec_raw:
                d_bg, d_fg, _ = decision_colors(dec_raw)
                dec_item.setBackground(QColor(d_bg))
                dec_item.setForeground(QColor(d_fg))

            pkg_item = QTableWidgetItem(str(r["package_name"]))
            ver_item = QTableWidgetItem(str(r["version"]))
            prov_item = QTableWidgetItem(str(r["provenance_class"]))
            time_item = QTableWidgetItem(str(r["inspected_at"]))

            self.history_table.setItem(idx, 0, id_item)
            self.history_table.setItem(idx, 1, risk_item)
            self.history_table.setItem(idx, 2, score_item)
            self.history_table.setItem(idx, 3, dec_item)
            self.history_table.setItem(idx, 4, pkg_item)
            self.history_table.setItem(idx, 5, ver_item)
            self.history_table.setItem(idx, 6, prov_item)
            self.history_table.setItem(idx, 7, time_item)

    def _row_meta_at(self, row: int) -> dict[str, Any] | None:
        item = self.history_table.item(row, 0)
        if item is None:
            return None
        data = item.data(Qt.ItemDataRole.UserRole)
        return data if isinstance(data, dict) else None

    def _open_history_row(self, row: int, _col: int = 0) -> None:
        meta = self._row_meta_at(row)
        if meta is None:
            return
        report = self.store.get_by_id(int(meta["id"]))
        if report is None:
            return
        self.display_report(report)
        self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)

    def _show_history_context_menu(self, pos: QPoint) -> None:
        row = self.history_table.rowAt(pos.y())
        if row < 0:
            return
        self.history_table.selectRow(row)
        meta = self._row_meta_at(row)
        if meta is None:
            return

        menu = QMenu(self)
        act_open = menu.addAction("Open in Overview")
        act_cmp = menu.addAction("Compare with Previous Version")
        act_copy = menu.addAction("Copy SHA-256")
        menu.addSeparator()
        act_del = menu.addAction("Delete Entry")

        chosen = menu.exec(self.history_table.viewport().mapToGlobal(pos))
        if chosen == act_open:
            self._open_history_row(row)
        elif chosen == act_cmp:
            self.compare_history_entry_with_previous(int(meta["id"]), str(meta["package_name"]))
        elif chosen == act_copy:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(str(meta["sha256"]))
            self.status_label.setText("Copied SHA-256 to clipboard.")
        elif chosen == act_del:
            self.delete_history_entry(int(meta["id"]))

    def compare_history_entry_with_previous(self, entry_id: int, package_name: str) -> None:
        new_r = self.store.get_by_id(entry_id)
        old_r = self.store.get_previous_before_id(package_name, entry_id)
        if new_r is None:
            return
        if old_r is None:
            QMessageBox.information(
                self,
                "Compare with Previous",
                f"No earlier version of '{package_name}' found in history.db.",
            )
            return
        self.display_diff(old_r, new_r)
        self.sidebar.setCurrentRow(self.PAGE_DIFF)

    def delete_history_entry(self, entry_id: int) -> bool:
        deleted = self.store.delete_entry(entry_id)
        if deleted:
            self.refresh_history()
            self.status_label.setText(f"Deleted history entry #{entry_id}.")
        return deleted

    # ------------------------------------------------------------------
    # Page 1: Downloads (~/Downloads & ~/Downloads/deb_files)
    # ------------------------------------------------------------------
    def _build_downloads_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        self.dl_refresh_btn = QPushButton("Refresh Downloads")
        self.dl_refresh_btn.clicked.connect(self.refresh_downloads)
        bar.addWidget(self.dl_refresh_btn)

        self.dl_scan_selected_btn = QPushButton("Inspect / Audit Selected")
        self.dl_scan_selected_btn.setEnabled(False)
        self.dl_scan_selected_btn.clicked.connect(self._inspect_selected_download)
        bar.addWidget(self.dl_scan_selected_btn)

        self.dl_scan_all_btn = QPushButton("Audit All New")
        self.dl_scan_all_btn.setEnabled(False)
        self.dl_scan_all_btn.clicked.connect(self._audit_all_new_downloads)
        bar.addWidget(self.dl_scan_all_btn)

        self.dl_install_btn = QPushButton("Approve && Install…")
        self.dl_install_btn.setObjectName("PrimaryButton")
        self.dl_install_btn.setEnabled(False)
        self.dl_install_btn.clicked.connect(self._install_selected_download)
        bar.addWidget(self.dl_install_btn)

        self.dl_reject_btn = QPushButton("Reject && Quarantine…")
        self.dl_reject_btn.setObjectName("DangerButton")
        self.dl_reject_btn.setEnabled(False)
        self.dl_reject_btn.clicked.connect(self._reject_selected_download)
        bar.addWidget(self.dl_reject_btn)

        self.dl_search = QLineEdit()
        self.dl_search.setPlaceholderText("Filter downloads by filename, package, status, or risk…")
        self.dl_search.setClearButtonEnabled(True)
        self.dl_search.textChanged.connect(self._render_download_rows)
        bar.addWidget(self.dl_search, 1)

        self.dl_summary_label = QLabel("Click 'Refresh Downloads' to scan watched folders.")
        self.dl_summary_label.setObjectName("MutedLabel")
        bar.addWidget(self.dl_summary_label)
        layout.addLayout(bar)

        self.downloads_table = QTableWidget(0, 9)
        self.downloads_table.setHorizontalHeaderLabels(
            ["Status", "Risk", "Score", "Installed", "File", "Package / Version", "Size", "Diff Status", "Modified"]
        )
        self.downloads_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.downloads_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.downloads_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.downloads_table.setAlternatingRowColors(True)
        self.downloads_table.verticalHeader().setVisible(False)
        self.downloads_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.downloads_table.customContextMenuRequested.connect(self._show_downloads_context_menu)
        self.downloads_table.itemSelectionChanged.connect(self._on_download_selection_changed)
        self.downloads_table.cellDoubleClicked.connect(lambda _r, _c: self._inspect_selected_download())
        dh = self.downloads_table.horizontalHeader()
        for col in (0, 1, 2, 3, 6):
            dh.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        for col in (4, 5, 7, 8):
            dh.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.downloads_table, 1)

        dirs = self.download_dirs if self.download_dirs is not None else default_watch_dirs()
        hint = QLabel(
            f"Monitored folders: {', '.join(str(d) for d in dirs)} — double-click any archive to inspect or audit."
        )
        hint.setObjectName("MutedLabel")
        layout.addWidget(hint)
        return page

    def refresh_downloads(self) -> None:
        worker = DownloadsScanWorker(directories=self.download_dirs, db_path=self.db_path)
        self._start_worker(worker, self.display_downloads)

    def display_downloads(self, items: list[DownloadItem]) -> None:
        """Populate the Downloads table from a list of DownloadItems (UI-thread safe)."""
        self._download_items = list(items)
        new_cnt = sum(1 for it in self._download_items if it.status == "new")
        aud_cnt = len(self._download_items) - new_cnt
        self.dl_summary_label.setText(f"{len(self._download_items)} archives ({new_cnt} new, {aud_cnt} audited)")
        self.dl_scan_all_btn.setEnabled(new_cnt > 0)
        self._render_download_rows()

    def _render_download_rows(self) -> None:
        needle = self.dl_search.text().strip().lower()
        filtered = [
            it
            for it in self._download_items
            if not needle
            or needle
            in " ".join(
                [
                    it.filename,
                    it.package_name,
                    it.version,
                    it.status,
                    it.risk_level,
                    it.install_label,
                    it.directory,
                ]
            ).lower()
        ]
        self.downloads_table.setRowCount(len(filtered))
        for idx, it in enumerate(filtered):
            st_item = QTableWidgetItem("AUDITED" if it.status == "audited" else "NEW")
            st_item.setData(Qt.ItemDataRole.UserRole, it)
            st_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if it.status == "new":
                bg_n, fg_n, _ = severity_colors("INFO")
                st_item.setBackground(QColor(bg_n))
                st_item.setForeground(QColor(fg_n))

            risk_item = QTableWidgetItem(it.risk_level or "—")
            risk_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if it.risk_level:
                bg, fg, _ = severity_colors(it.risk_level)
                risk_item.setBackground(QColor(bg))
                risk_item.setForeground(QColor(fg))

            score_item = QTableWidgetItem(str(it.score) if it.score is not None else "—")
            score_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            inst_item = QTableWidgetItem(it.install_label)
            self._style_install_item(inst_item, it.install_status)

            file_item = QTableWidgetItem(it.filename)
            file_item.setToolTip(it.path)

            pkg_ver = f"{it.package_name} {it.version}".strip() if it.package_name else "—"
            pkg_item = QTableWidgetItem(pkg_ver)
            size_item = QTableWidgetItem(format_bytes(it.file_size))
            size_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            if it.has_previous_version and it.previous_version:
                diff_txt = f"diff vs {it.previous_version}"
            elif it.status == "audited":
                diff_txt = "baseline"
            else:
                diff_txt = "not audited yet"
            diff_item = QTableWidgetItem(diff_txt)
            mod_item = QTableWidgetItem(it.modified_at)

            self.downloads_table.setItem(idx, 0, st_item)
            self.downloads_table.setItem(idx, 1, risk_item)
            self.downloads_table.setItem(idx, 2, score_item)
            self.downloads_table.setItem(idx, 3, inst_item)
            self.downloads_table.setItem(idx, 4, file_item)
            self.downloads_table.setItem(idx, 5, pkg_item)
            self.downloads_table.setItem(idx, 6, size_item)
            self.downloads_table.setItem(idx, 7, diff_item)
            self.downloads_table.setItem(idx, 8, mod_item)

        self._on_download_selection_changed()

    def _selected_download_item(self) -> DownloadItem | None:
        rows = self.downloads_table.selectionModel().selectedRows()
        if not rows:
            return None
        item = self.downloads_table.item(rows[0].row(), 0)
        data = item.data(Qt.ItemDataRole.UserRole) if item else None
        return data if isinstance(data, DownloadItem) else None

    def _on_download_selection_changed(self) -> None:
        dl = self._selected_download_item()
        self.dl_scan_selected_btn.setEnabled(dl is not None)
        self.dl_install_btn.setEnabled(dl is not None and dl.archive_format == "deb")
        self.dl_reject_btn.setEnabled(dl is not None)

    def _inspect_selected_download(self) -> None:
        dl = self._selected_download_item()
        if dl is None:
            return
        if dl.status == "audited" and dl.history_id is not None:
            report = self.store.get_by_id(dl.history_id)
            if report is not None:
                self.display_report(report)
                self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)
                return
        self.inspect_file(dl.path)

    def _audit_all_new_downloads(self) -> None:
        pending = [it for it in self._download_items if it.status == "new"]
        for it in pending:
            worker = InspectWorker(it.path, query_apt=True, save_history=True, db_path=self.db_path)
            self._start_worker(worker, lambda r: (self.display_report(r), self.refresh_history(), self.refresh_downloads()))

    def _show_downloads_context_menu(self, pos: QPoint) -> None:
        row = self.downloads_table.rowAt(pos.y())
        if row < 0:
            return
        self.downloads_table.selectRow(row)
        dl = self._selected_download_item()
        if dl is None:
            return

        menu = QMenu(self)
        act_open = menu.addAction("Open Audited Report" if dl.status == "audited" else "Audit Now (Read-Only)")
        act_rescan = menu.addAction("Re-scan Archive")
        act_cmp = menu.addAction("Compare with Previous Version")
        act_cmp.setEnabled(dl.has_previous_version and dl.history_id is not None)
        menu.addSeparator()
        act_install = menu.addAction("Approve && Install (pkexec)…")
        act_install.setEnabled(dl.archive_format == "deb")
        act_reject = menu.addAction("Reject && Quarantine…")
        act_copy = menu.addAction("Copy File Path")

        chosen = menu.exec(self.downloads_table.viewport().mapToGlobal(pos))
        if chosen == act_open:
            self._inspect_selected_download()
        elif chosen == act_rescan:
            self.inspect_file(dl.path)
        elif chosen == act_cmp and dl.history_id is not None:
            self.compare_history_entry_with_previous(dl.history_id, dl.package_name)
        elif chosen == act_install:
            self._install_selected_download()
        elif chosen == act_reject:
            self._reject_selected_download()
        elif chosen == act_copy:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(dl.path)
            self.status_label.setText("Copied download path to clipboard.")

    # ------------------------------------------------------------------
    # Page 2: Pending Updates (APT + Flatpak Permission Diffs)
    # ------------------------------------------------------------------
    def _build_updates_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        self.updates_tabs = QTabWidget()
        self.updates_tabs.addTab(self._build_apt_tab(), "APT Packages")
        self.updates_tabs.addTab(self._build_flatpak_tab(), "Flatpak Updates & Permissions")
        layout.addWidget(self.updates_tabs, 1)
        return page

    def _build_apt_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        self.apt_refresh_lists_btn = QPushButton("Refresh APT Lists…")
        self.apt_refresh_lists_btn.setToolTip("Run 'pkexec apt-get update' to refresh repository indexes (installs nothing)")
        self.apt_refresh_lists_btn.clicked.connect(self._refresh_apt_lists)
        bar.addWidget(self.apt_refresh_lists_btn)

        self.apt_check_btn = QPushButton("Check Upgradable")
        self.apt_check_btn.clicked.connect(lambda: self.run_apt_check(download=False))
        bar.addWidget(self.apt_check_btn)

        self.apt_download_btn = QPushButton("Download && Audit Cached")
        self.apt_download_btn.clicked.connect(lambda: self.run_apt_check(download=True))
        bar.addWidget(self.apt_download_btn)

        self.apt_inspect_btn = QPushButton("Inspect Selected")
        self.apt_inspect_btn.setEnabled(False)
        self.apt_inspect_btn.clicked.connect(self._inspect_selected_apt_row)
        bar.addWidget(self.apt_inspect_btn)

        self.apt_upgrade_btn = QPushButton("Approve && Upgrade…")
        self.apt_upgrade_btn.setObjectName("PrimaryButton")
        self.apt_upgrade_btn.setEnabled(False)
        self.apt_upgrade_btn.clicked.connect(self._upgrade_selected_apt_row)
        bar.addWidget(self.apt_upgrade_btn)

        self.apt_hold_btn = QPushButton("Hold Package…")
        self.apt_hold_btn.setEnabled(False)
        self.apt_hold_btn.clicked.connect(self._toggle_hold_selected_apt_row)
        bar.addWidget(self.apt_hold_btn)

        bar.addStretch(1)
        self.apt_summary_label = QLabel("Click 'Check Upgradable Packages' to inspect pending APT updates.")
        self.apt_summary_label.setObjectName("MutedLabel")
        bar.addWidget(self.apt_summary_label)
        layout.addLayout(bar)

        self.apt_table = QTableWidget(0, 6)
        self.apt_table.setHorizontalHeaderLabels(
            ["Provenance", "Package", "Version Transition", "Origin", "Audit Status", "Risk"]
        )
        self.apt_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.apt_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.apt_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.apt_table.setAlternatingRowColors(True)
        self.apt_table.verticalHeader().setVisible(False)
        self.apt_table.itemSelectionChanged.connect(self._on_apt_selection_changed)
        self.apt_table.cellDoubleClicked.connect(lambda _r, _c: self._inspect_selected_apt_row())
        ah = self.apt_table.horizontalHeader()
        for col in (0, 5):
            ah.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        for col in (1, 2, 3, 4):
            ah.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.apt_table, 1)

        return page

    def _build_flatpak_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 10, 8, 8)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        self.fpk_updates_btn = QPushButton("Check Flatpak Updates")
        self.fpk_updates_btn.clicked.connect(lambda: self.run_flatpak_check(include_installed=False))
        bar.addWidget(self.fpk_updates_btn)

        self.fpk_installed_btn = QPushButton("Audit Installed Flatpaks")
        self.fpk_installed_btn.clicked.connect(lambda: self.run_flatpak_check(include_installed=True))
        bar.addWidget(self.fpk_installed_btn)

        self.fpk_update_selected_btn = QPushButton("Approve && Update…")
        self.fpk_update_selected_btn.setObjectName("PrimaryButton")
        self.fpk_update_selected_btn.setEnabled(False)
        self.fpk_update_selected_btn.clicked.connect(self._update_selected_flatpak)
        bar.addWidget(self.fpk_update_selected_btn)

        bar.addStretch(1)
        fpk_default = (
            "Click 'Check Flatpak Updates' or 'Audit Installed Flatpaks' to inspect sandbox permissions."
            if is_flatpak_available()
            else "flatpak CLI not detected on this system."
        )
        self.fpk_summary_label = QLabel(fpk_default)
        self.fpk_summary_label.setObjectName("MutedLabel")
        bar.addWidget(self.fpk_summary_label)
        layout.addLayout(bar)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self.flatpak_table = QTableWidget(0, 7)
        self.flatpak_table.setHorizontalHeaderLabels(
            ["Type", "Risk", "Score", "Application", "Version / Branch", "Remote", "Permissions"]
        )
        self.flatpak_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.flatpak_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.flatpak_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.flatpak_table.setAlternatingRowColors(True)
        self.flatpak_table.verticalHeader().setVisible(False)
        self.flatpak_table.itemSelectionChanged.connect(self._on_flatpak_selection_changed)
        fh = self.flatpak_table.horizontalHeader()
        for col in (0, 1, 2):
            fh.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        for col in (3, 4, 5, 6):
            fh.setSectionResizeMode(col, QHeaderView.ResizeMode.Stretch)
        splitter.addWidget(self.flatpak_table)

        detail_wrap = QWidget()
        d_layout = QVBoxLayout(detail_wrap)
        d_layout.setContentsMargins(0, 4, 0, 0)
        d_layout.setSpacing(4)
        d_hdr = QLabel("Sandbox Permission Diff & Risk Findings")
        d_hdr.setObjectName("MutedLabel")
        d_layout.addWidget(d_hdr)
        self.flatpak_perm_view = DiffTextView()
        self.flatpak_perm_view.setPlaceholderText(
            "Select a Flatpak entry above to view sandbox permissions and any newly added escalations."
        )
        d_layout.addWidget(self.flatpak_perm_view, 1)
        splitter.addWidget(detail_wrap)

        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        layout.addWidget(splitter, 1)
        return page

    def run_flatpak_check(self, *, include_installed: bool = False) -> None:
        worker = FlatpakCheckWorker(include_installed=include_installed)
        self._start_worker(worker, self.display_flatpak_audits)

    def display_flatpak_audits(self, items: list[FlatpakAppAudit]) -> None:
        """Populate the Flatpak Updates & Permissions tab (UI-thread safe)."""
        self._flatpak_items = list(items)
        upd_cnt = sum(1 for it in self._flatpak_items if it.is_update)
        inst_cnt = len(self._flatpak_items) - upd_cnt
        if not self._flatpak_items:
            self.fpk_summary_label.setText("No pending Flatpak updates found.")
        else:
            self.fpk_summary_label.setText(
                f"{len(self._flatpak_items)} Flatpak entries ({upd_cnt} updates, {inst_cnt} installed audited)"
            )

        self.flatpak_table.setRowCount(len(self._flatpak_items))
        for idx, it in enumerate(self._flatpak_items):
            kind_item = QTableWidgetItem("UPDATE" if it.is_update else "INSTALLED")
            kind_item.setData(Qt.ItemDataRole.UserRole, it)
            kind_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            risk_item = QTableWidgetItem(it.risk_level)
            risk_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            bg, fg, _ = severity_colors(it.risk_level)
            risk_item.setBackground(QColor(bg))
            risk_item.setForeground(QColor(fg))

            score_item = QTableWidgetItem(str(it.score))
            score_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            app_label = f"{it.name} ({it.app_id})" if it.name and it.name != it.app_id else it.app_id
            app_item = QTableWidgetItem(app_label)

            if it.is_update:
                ver_txt = f"{it.installed_version or '?'} → {it.candidate_version or '?'} [{it.branch}]"
            else:
                ver_txt = f"{it.installed_version or '—'} [{it.branch}]"
            ver_item = QTableWidgetItem(ver_txt)

            remote_item = QTableWidgetItem(f"{it.origin or '—'} ({it.installation})")

            if it.permission_diff is not None:
                perm_txt = f"+{len(it.permission_diff.added)} added / -{len(it.permission_diff.removed)} removed"
            elif it.current_permissions is not None:
                perm_txt = f"{len(it.current_permissions.to_tokens())} active permissions"
            else:
                perm_txt = "—"
            perm_item = QTableWidgetItem(perm_txt)

            self.flatpak_table.setItem(idx, 0, kind_item)
            self.flatpak_table.setItem(idx, 1, risk_item)
            self.flatpak_table.setItem(idx, 2, score_item)
            self.flatpak_table.setItem(idx, 3, app_item)
            self.flatpak_table.setItem(idx, 4, ver_item)
            self.flatpak_table.setItem(idx, 5, remote_item)
            self.flatpak_table.setItem(idx, 6, perm_item)

        if self._flatpak_items:
            self.flatpak_table.selectRow(0)
        else:
            self.flatpak_perm_view.clear()

    def _on_flatpak_selection_changed(self) -> None:
        rows = self.flatpak_table.selectionModel().selectedRows()
        if not rows:
            self.fpk_update_selected_btn.setEnabled(False)
            self.flatpak_perm_view.clear()
            return
        item = self.flatpak_table.item(rows[0].row(), 0)
        audit = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(audit, FlatpakAppAudit):
            self.fpk_update_selected_btn.setEnabled(False)
            self.flatpak_perm_view.clear()
            return
        self.fpk_update_selected_btn.setEnabled(audit.is_update)

        lines: list[str] = [
            f"--- {audit.app_id} ({audit.origin}/{audit.installation}, branch {audit.branch})",
            f"+++ Risk: {audit.risk_level} (score: {audit.score})",
        ]
        if audit.findings:
            lines.append("@@ Risk Findings @@")
            for f in audit.findings:
                lines.append(f"  [{f.severity}] {f.rule_id} (+{f.score}): {f.title} — {f.evidence or f.detail}")
        else:
            lines.append("@@ No high-risk sandbox escalations detected @@")

        if audit.permission_diff is not None:
            pd = audit.permission_diff
            lines.append(f"@@ Permission Diff (+{len(pd.added)} / -{len(pd.removed)}, {pd.unchanged_count} unchanged) @@")
            for tok in pd.added:
                lines.append(f"+{tok}")
            for tok in pd.removed:
                lines.append(f"-{tok}")
            if not pd.added and not pd.removed:
                lines.append("  (No sandbox permission changes in this update)")
        elif audit.current_permissions is not None:
            tokens = audit.current_permissions.to_tokens()
            lines.append(f"@@ Active Sandbox Permissions ({len(tokens)}) @@")
            for tok in tokens:
                lines.append(f"  {tok}")
        self.flatpak_perm_view.setPlainText("\n".join(lines))

    def run_apt_check(self, *, download: bool = False) -> None:
        worker = AptCheckWorker(download=download, db_path=self.db_path, save_history=True)
        self._start_worker(worker, self._on_apt_check_finished)

    def _on_apt_check_finished(self, packages: list[UpgradablePackage]) -> None:
        self._held_apt_packages = list_held_apt_packages()
        self._apt_packages = sorted(
            packages,
            key=lambda p: (
                0 if p.provenance.classification != RepoClass.OFFICIAL.value else 1,
                p.name,
            ),
        )
        self.apt_table.setRowCount(len(self._apt_packages))
        official_cnt = sum(1 for p in self._apt_packages if p.provenance.classification == RepoClass.OFFICIAL.value)
        other_cnt = len(self._apt_packages) - official_cnt
        held_cnt = sum(1 for p in self._apt_packages if p.name in self._held_apt_packages)
        held_part = f", {held_cnt} held" if held_cnt else ""
        self.apt_summary_label.setText(
            f"{len(self._apt_packages)} upgradable ({official_cnt} official, {other_cnt} third-party/other{held_part})"
        )

        for idx, pkg in enumerate(self._apt_packages):
            prov_item = QTableWidgetItem(pkg.provenance.classification)
            prov_item.setData(Qt.ItemDataRole.UserRole, pkg)
            is_held = pkg.name in self._held_apt_packages
            name_item = QTableWidgetItem(f"{pkg.name} [HELD]" if is_held else pkg.name)
            ver_item = QTableWidgetItem(f"{pkg.current_version} → {pkg.candidate_version}")
            origin_item = QTableWidgetItem(pkg.provenance.origin or pkg.provenance.repo_uri or "—")

            if pkg.audit_report is not None:
                status_txt = f"Audited ({len(pkg.audit_report.findings)} findings)"
                risk_txt = f"{pkg.audit_report.risk_level} ({pkg.audit_report.score})"
                bg, fg, _ = severity_colors(pkg.audit_report.risk_level)
            elif pkg.cached_deb_path:
                status_txt = "Cached .deb ready"
                risk_txt = "Not audited"
                bg, fg = "", ""
            else:
                status_txt = "Not downloaded"
                risk_txt = "—"
                bg, fg = "", ""

            status_item = QTableWidgetItem(status_txt)
            risk_item = QTableWidgetItem(risk_txt)
            risk_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if bg and fg:
                risk_item.setBackground(QColor(bg))
                risk_item.setForeground(QColor(fg))

            self.apt_table.setItem(idx, 0, prov_item)
            self.apt_table.setItem(idx, 1, name_item)
            self.apt_table.setItem(idx, 2, ver_item)
            self.apt_table.setItem(idx, 3, origin_item)
            self.apt_table.setItem(idx, 4, status_item)
            self.apt_table.setItem(idx, 5, risk_item)

        self.refresh_history()

    def _on_apt_selection_changed(self) -> None:
        rows = self.apt_table.selectionModel().selectedRows()
        if not rows:
            self.apt_inspect_btn.setEnabled(False)
            self.apt_upgrade_btn.setEnabled(False)
            self.apt_hold_btn.setEnabled(False)
            return
        item = self.apt_table.item(rows[0].row(), 0)
        pkg = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(pkg, UpgradablePackage):
            self.apt_inspect_btn.setEnabled(False)
            self.apt_upgrade_btn.setEnabled(False)
            self.apt_hold_btn.setEnabled(False)
            return
        can_inspect = pkg.audit_report is not None or bool(pkg.cached_deb_path)
        self.apt_inspect_btn.setEnabled(can_inspect)
        self.apt_upgrade_btn.setEnabled(True)
        self.apt_hold_btn.setEnabled(True)
        is_held = pkg.name in self._held_apt_packages
        self.apt_hold_btn.setText("Unhold Package…" if is_held else "Hold Package…")

    def _inspect_selected_apt_row(self) -> None:
        rows = self.apt_table.selectionModel().selectedRows()
        if not rows:
            return
        item = self.apt_table.item(rows[0].row(), 0)
        pkg = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(pkg, UpgradablePackage):
            return
        if pkg.audit_report is not None:
            self.display_report(pkg.audit_report)
            self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)
        elif pkg.cached_deb_path:
            self.inspect_file(pkg.cached_deb_path)

    # ------------------------------------------------------------------
    # Page 4: Watcher Status (Read-Only)
    # ------------------------------------------------------------------
    def _build_watcher_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        card = QFrame()
        card.setObjectName("WatcherCard")
        c_layout = QVBoxLayout(card)
        c_layout.setContentsMargins(16, 14, 16, 14)
        c_layout.setSpacing(10)

        top = QHBoxLayout()
        hdr = QLabel("Background Downloads Watcher (Read-Only Status)")
        hdr.setStyleSheet("font-size: 15px; font-weight: 700;")
        top.addWidget(hdr)
        top.addSpacing(10)
        self.watcher_status_badge = SeverityBadge("INFO", None)
        top.addWidget(self.watcher_status_badge)
        top.addStretch(1)
        refresh_btn = QPushButton("Refresh Status")
        refresh_btn.clicked.connect(self.refresh_watcher_status)
        top.addWidget(refresh_btn)
        c_layout.addLayout(top)

        self.watcher_dirs_label = QLabel("")
        self.watcher_dirs_label.setFont(monospace_font(9))
        self.watcher_dirs_label.setWordWrap(True)
        c_layout.addWidget(self.watcher_dirs_label)

        cmd_lbl = QLabel("Enable / Disable User Service (copy & run in your terminal — DoorScan never mutates systemd):")
        cmd_lbl.setObjectName("MutedLabel")
        c_layout.addWidget(cmd_lbl)

        self.watcher_cmds = QPlainTextEdit()
        self.watcher_cmds.setReadOnly(True)
        self.watcher_cmds.setFont(monospace_font(9))
        self.watcher_cmds.setMaximumHeight(175)
        self.watcher_cmds.setPlainText(
            "# Install & enable user watcher service\n"
            "mkdir -p ~/.config/systemd/user\n"
            "cp packaging/systemd/doorscan-watcher.service ~/.config/systemd/user/\n"
            "systemctl --user daemon-reload\n"
            "systemctl --user enable --now doorscan-watcher.service\n\n"
            "# Check status / logs or disable\n"
            "systemctl --user status doorscan-watcher.service\n"
            "systemctl --user disable --now doorscan-watcher.service"
        )
        c_layout.addWidget(self.watcher_cmds)

        copy_row = QHBoxLayout()
        copy_btn = QPushButton("Copy Commands")
        copy_btn.clicked.connect(self._copy_watcher_commands)
        copy_row.addWidget(copy_btn)
        copy_row.addStretch(1)
        c_layout.addLayout(copy_row)

        layout.addWidget(card)
        layout.addStretch(1)
        return page

    def refresh_watcher_status(self) -> None:
        state = "unknown"
        try:
            proc = subprocess.run(
                ["systemctl", "--user", "is-active", "doorscan-watcher.service"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            out = (proc.stdout or proc.stderr or "").strip()
            state = out.splitlines()[0] if out else ("active" if proc.returncode == 0 else "inactive")
        except (OSError, subprocess.SubprocessError):
            state = "unavailable"

        if state == "active":
            self.watcher_status_badge.set_risk("LOW", None)
            self.watcher_status_badge.setText("ACTIVE")
        elif state in ("inactive", "dead"):
            self.watcher_status_badge.set_risk("MEDIUM", None)
            self.watcher_status_badge.setText("INACTIVE")
        else:
            self.watcher_status_badge.set_risk("INFO", None)
            self.watcher_status_badge.setText(state.upper())

        dir_lines = ["Monitored directories (default):"]
        for d in default_watch_dirs():
            exists = "exists" if d.is_dir() else "not created yet"
            dir_lines.append(f"  • {d}  ({exists})")
        self.watcher_dirs_label.setText("\n".join(dir_lines))

    def _copy_watcher_commands(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self.watcher_cmds.toPlainText())
        self.status_label.setText("Copied systemd --user commands to clipboard.")

    # ------------------------------------------------------------------
    # Explicit User-Confirmed Actions (Approve & Install, Hold, Reject)
    # ------------------------------------------------------------------
    def _confirm_privileged_action(
        self,
        *,
        title: str,
        summary: str,
        command: list[str],
        risk_level: str = "LOW",
        findings: list[Finding] | None = None,
    ) -> bool:
        import shlex

        high_risk = risk_level.upper() in (Severity.HIGH.value, Severity.CRITICAL.value)
        lines = [summary, "", f"Command:\n  {shlex.join(command)}"]
        if high_risk and findings:
            lines.append("")
            lines.append(f"WARNING — DoorScan rated this {risk_level.upper()}:")
            for f in findings[:5]:
                lines.append(f"  • [{f.severity}] {f.rule_id}: {f.title}")
            lines.append("")
            lines.append("Are you sure you want to proceed?")

        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setIcon(QMessageBox.Icon.Warning if high_risk else QMessageBox.Icon.Question)
        box.setText(f"{title} ({risk_level.upper()} risk)" if high_risk else title)
        box.setInformativeText("\n".join(lines))
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        return box.exec() == QMessageBox.StandardButton.Yes

    def _run_action_with_log(
        self,
        title: str,
        command: list[str],
        *,
        on_success: Any | None = None,
    ) -> None:
        dialog = ActionLogDialog(title, command, self)
        self._active_log_dialogs.append(dialog)
        dialog.show()

        worker = CommandRunnerWorker(title, command)
        worker.signals.output_line.connect(dialog.append_line)

        def _done(result: ActionResult) -> None:
            dialog.mark_finished(result.ok, result.message)
            if result.ok and on_success is not None:
                on_success(result)
            self.status_label.setText(result.message)

        def _err(err_msg: str) -> None:
            dialog.mark_finished(False, err_msg)

        dialog.finished.connect(lambda _code: self._active_log_dialogs.remove(dialog) if dialog in self._active_log_dialogs else None)
        self._start_worker(worker, _done, on_error=_err)

    def _approve_install_current_report(self) -> None:
        if self.current_report is None:
            return
        r = self.current_report
        m = r.metadata
        if m.archive_format != "deb" or not m.archive_path or not Path(m.archive_path).is_file():
            QMessageBox.information(self, "Approve & Install", "Only local .deb packages on disk can be installed via pkexec.")
            return
        try:
            cmd = build_install_deb_command(m.archive_path)
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Package", str(exc))
            return

        if not self._confirm_privileged_action(
            title=f"Install {m.name} {m.version}",
            summary=f"Install local .deb package '{m.name} {m.version}' using pkexec.",
            command=cmd,
            risk_level=r.risk_level,
            findings=r.findings,
        ):
            return

        def _mark_approved(_res: ActionResult) -> None:
            if m.sha256:
                self.store.set_decision(m.sha256, "approved")
                self.decision_badge.set_decision("approved")
            self.refresh_history()
            self.refresh_downloads()

        self._run_action_with_log(f"Install {m.name} {m.version}", cmd, on_success=_mark_approved)

    def reject_and_quarantine(
        self,
        *,
        sha256: str = "",
        archive_path: str | Path | None = None,
        move_to_quarantine: bool = False,
        quarantine_root: Path | None = None,
    ) -> Path | None:
        """Record 'rejected' in history.db and optionally move the file into quarantine."""
        moved_to: Path | None = None
        if move_to_quarantine and archive_path:
            p = Path(archive_path)
            if p.is_file():
                moved_to = quarantine_archive(p, dest_dir=quarantine_root)
        if sha256:
            self.store.set_decision(sha256, "rejected")
            if self.current_report and self.current_report.metadata.sha256 == sha256:
                self.decision_badge.set_decision("rejected")
                if moved_to is not None:
                    self.approve_install_btn.setEnabled(False)
        self.refresh_history()
        return moved_to

    def _reject_current_report(self) -> None:
        if self.current_report is None:
            return
        m = self.current_report.metadata
        file_exists = bool(m.archive_path) and Path(m.archive_path).is_file()
        # Only offer quarantine move if archive is under user's home (not /var/cache/apt/archives)
        can_quarantine = False
        if file_exists:
            try:
                Path(m.archive_path).resolve().relative_to(Path.home().resolve())
                can_quarantine = True
            except ValueError:
                can_quarantine = False

        box = QMessageBox(self)
        box.setWindowTitle("Reject / Quarantine Package")
        box.setIcon(QMessageBox.Icon.Warning)
        box.setText(f"Reject {m.name} {m.version}?")
        if can_quarantine:
            box.setInformativeText(
                f"This marks the audit as REJECTED in history.db and can move the file to:\n"
                f"  {quarantine_dir()}"
            )
            btn_move = box.addButton("Reject && Move to Quarantine", QMessageBox.ButtonRole.AcceptRole)
            btn_mark = box.addButton("Mark Rejected Only", QMessageBox.ButtonRole.ActionRole)
            box.addButton(QMessageBox.StandardButton.Cancel)
            box.exec()
            clicked = box.clickedButton()
            if clicked == btn_move:
                moved = self.reject_and_quarantine(
                    sha256=m.sha256,
                    archive_path=m.archive_path,
                    move_to_quarantine=True,
                )
                self.status_label.setText(f"Rejected and moved to {moved}")
                self.refresh_downloads()
            elif clicked == btn_mark:
                self.reject_and_quarantine(sha256=m.sha256, move_to_quarantine=False)
                self.status_label.setText(f"Marked {m.name} {m.version} as REJECTED.")
        else:
            box.setInformativeText("Mark this audit snapshot as REJECTED in history.db?")
            box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
            box.setDefaultButton(QMessageBox.StandardButton.No)
            if box.exec() == QMessageBox.StandardButton.Yes:
                self.reject_and_quarantine(sha256=m.sha256, move_to_quarantine=False)
                self.status_label.setText(f"Marked {m.name} {m.version} as REJECTED.")

    def _install_selected_download(self) -> None:
        dl = self._selected_download_item()
        if dl is None or dl.archive_format != "deb":
            return
        if dl.status != "audited" or dl.history_id is None:
            QMessageBox.information(
                self,
                "Audit First",
                "Audit this downloaded .deb first before approving installation. Launching read-only audit now.",
            )
            self.inspect_file(dl.path)
            return
        report = self.store.get_by_id(dl.history_id)
        if report is None:
            self.inspect_file(dl.path)
            return
        self.display_report(report)
        self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)
        self._approve_install_current_report()

    def _reject_selected_download(self) -> None:
        dl = self._selected_download_item()
        if dl is None:
            return
        box = QMessageBox(self)
        box.setWindowTitle("Reject & Quarantine Download")
        box.setIcon(QMessageBox.Icon.Warning)
        box.setText(f"Move '{dl.filename}' to quarantine?")
        box.setInformativeText(f"Destination: {quarantine_dir()}\n(Reversible — file is moved, not deleted.)")
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        if box.exec() != QMessageBox.StandardButton.Yes:
            return
        try:
            moved = self.reject_and_quarantine(
                sha256=dl.sha256,
                archive_path=dl.path,
                move_to_quarantine=True,
            )
            self.status_label.setText(f"Quarantined {dl.filename} → {moved}")
            self.refresh_downloads()
        except OSError as exc:
            QMessageBox.critical(self, "Quarantine Failed", str(exc))

    def _selected_apt_pkg(self) -> UpgradablePackage | None:
        rows = self.apt_table.selectionModel().selectedRows()
        if not rows:
            return None
        item = self.apt_table.item(rows[0].row(), 0)
        pkg = item.data(Qt.ItemDataRole.UserRole) if item else None
        return pkg if isinstance(pkg, UpgradablePackage) else None

    def _refresh_apt_lists(self) -> None:
        cmd = build_apt_update_command()
        if not self._confirm_privileged_action(
            title="Refresh APT Package Lists",
            summary="Refresh configured APT repository indexes via pkexec (no packages will be installed).",
            command=cmd,
            risk_level="LOW",
        ):
            return

        def _after_update(_res: ActionResult) -> None:
            self.run_apt_check(download=False)
            self.refresh_inbox()

        self._run_action_with_log("Refresh APT Package Lists", cmd, on_success=_after_update)

    def _upgrade_selected_apt_row(self) -> None:
        pkg = self._selected_apt_pkg()
        if pkg is None:
            return
        try:
            cmd = build_upgrade_apt_command(pkg.name)
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Package Name", str(exc))
            return

        risk = pkg.audit_report.risk_level if pkg.audit_report else "MEDIUM"
        findings = pkg.audit_report.findings if pkg.audit_report else []
        if not self._confirm_privileged_action(
            title=f"Upgrade {pkg.name}",
            summary=f"Upgrade APT package '{pkg.name}' ({pkg.current_version} → {pkg.candidate_version}) via pkexec.",
            command=cmd,
            risk_level=risk,
            findings=findings,
        ):
            return

        def _after_upgrade(_res: ActionResult) -> None:
            if pkg.audit_report and pkg.audit_report.metadata.sha256:
                self.store.set_decision(pkg.audit_report.metadata.sha256, "approved")
            self.run_apt_check(download=False)

        self._run_action_with_log(f"Upgrade {pkg.name}", cmd, on_success=_after_upgrade)

    def _toggle_hold_selected_apt_row(self) -> None:
        pkg = self._selected_apt_pkg()
        if pkg is None:
            return
        currently_held = pkg.name in self._held_apt_packages
        hold = not currently_held
        verb = "Hold" if hold else "Unhold"
        try:
            cmd = build_hold_command(pkg.name, hold=hold)
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Package Name", str(exc))
            return

        if not self._confirm_privileged_action(
            title=f"{verb} {pkg.name}",
            summary=f"{verb} APT package '{pkg.name}' via pkexec apt-mark.",
            command=cmd,
            risk_level="LOW",
        ):
            return

        def _after_hold(_res: ActionResult) -> None:
            if pkg.audit_report and pkg.audit_report.metadata.sha256:
                self.store.set_decision(pkg.audit_report.metadata.sha256, "held" if hold else "")
            self.run_apt_check(download=False)

        self._run_action_with_log(f"{verb} {pkg.name}", cmd, on_success=_after_hold)

    def _update_selected_flatpak(self) -> None:
        rows = self.flatpak_table.selectionModel().selectedRows()
        if not rows:
            return
        item = self.flatpak_table.item(rows[0].row(), 0)
        audit = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(audit, FlatpakAppAudit) or not audit.is_update:
            return
        try:
            cmd = build_flatpak_update_command(
                audit.app_id,
                branch=audit.branch,
                installation=audit.installation,
            )
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Flatpak Ref", str(exc))
            return

        if not self._confirm_privileged_action(
            title=f"Update Flatpak {audit.app_id}",
            summary=(
                f"Update Flatpak '{audit.app_id}' ({audit.installed_version or '?'} → "
                f"{audit.candidate_version or '?'}) from {audit.origin}."
            ),
            command=cmd,
            risk_level=audit.risk_level,
            findings=audit.findings,
        ):
            return

        self._run_action_with_log(
            f"Update {audit.app_id}",
            cmd,
            on_success=lambda _res: self.run_flatpak_check(include_installed=False),
        )
