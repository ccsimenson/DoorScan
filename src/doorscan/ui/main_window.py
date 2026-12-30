"""Main PyQt6 application window for DoorScan (org.doorscan.DoorScan)."""

from __future__ import annotations

import copy
from pathlib import Path
import subprocess
from typing import Any

from PyQt6.QtCore import QPoint, Qt, QThreadPool
from PyQt6.QtGui import QColor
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
from doorscan.apt import UpgradablePackage
from doorscan.binary import HIGH_ENTROPY_MIN_SIZE, HIGH_ENTROPY_THRESHOLD
from doorscan.diff import diff_reports
from doorscan.models import AuditReport, Finding, RepoClass, Severity
from doorscan.report import format_bytes, format_report_json
from doorscan.risk import evaluate_risk
from doorscan.store import HistoryStore
from doorscan.ui.theme import app_stylesheet, monospace_font, severity_colors
from doorscan.ui.widgets import DiffTextView, DropZone, FindingsTable, ProvenanceBadge, SeverityBadge
from doorscan.ui.workers import AptCheckWorker, DiffWorker, InspectWorker
from doorscan.watcher import default_watch_dirs

ARCHIVE_FILE_FILTER = (
    "Supported Packages (*.deb *.tar.gz *.tgz *.tar.xz *.txz *.tar.zst *.tzst *.tar.bz2 *.tar);;"
    "Debian Packages (*.deb);;Tarballs (*.tar.gz *.tgz *.tar.xz *.txz *.tar.zst *.tzst *.tar);;All Files (*)"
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
    """Primary DoorScan desktop window with 5 read-only audit & inspection views."""

    PAGE_OVERVIEW = 0
    PAGE_DIFF = 1
    PAGE_HISTORY = 2
    PAGE_APT = 3
    PAGE_WATCHER = 4

    def __init__(self, db_path: str | Path | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName(APP_ID)
        self.setWindowTitle(f"{APP_NAME} {__version__} — Read-Only Software Auditor")
        self.resize(1220, 780)
        self.setStyleSheet(app_stylesheet())

        self.db_path = Path(db_path) if db_path is not None else None
        self.store = HistoryStore(self.db_path)
        self.thread_pool = QThreadPool.globalInstance()
        self._active_workers: set[Any] = set()

        self.current_report: AuditReport | None = None
        self.current_diff_pair: tuple[AuditReport, AuditReport] | None = None
        self._history_rows: list[dict[str, Any]] = []
        self._apt_packages: list[UpgradablePackage] = []

        self._build_shell()
        self.refresh_history()
        self.refresh_watcher_status()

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
        self.sidebar.setFixedWidth(210)
        self.sidebar.addItems(
            [
                "Overview / Inspect",
                "Compare / Diff",
                "History",
                "APT Updates",
                "Watcher Status",
            ]
        )
        self.sidebar.setCurrentRow(self.PAGE_OVERVIEW)
        self.sidebar.currentRowChanged.connect(self._on_nav_changed)
        root_layout.addWidget(self.sidebar)

        # Stacked content area
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_overview_page())
        self.stack.addWidget(self._build_diff_page())
        self.stack.addWidget(self._build_history_page())
        self.stack.addWidget(self._build_apt_page())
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

    def _on_nav_changed(self, idx: int) -> None:
        if 0 <= idx < self.stack.count():
            self.stack.setCurrentIndex(idx)
            if idx == self.PAGE_HISTORY:
                self.refresh_history()
            elif idx == self.PAGE_DIFF:
                self._refresh_diff_history_selectors()
            elif idx == self.PAGE_WATCHER:
                self.refresh_watcher_status()

    def _set_busy(self, busy: bool, message: str = "") -> None:
        self.progress_bar.setVisible(busy)
        if message:
            self.status_label.setText(message)
        elif not busy:
            self.status_label.setText("Ready (read-only mode)")

    def _start_worker(self, worker: Any, on_finished: Any, on_error: Any | None = None) -> None:
        self._active_workers.add(worker)

        def _cleanup_finished(result: Any) -> None:
            self._active_workers.discard(worker)
            self._set_busy(bool(self._active_workers))
            on_finished(result)

        def _cleanup_error(err: str) -> None:
            self._active_workers.discard(worker)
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
    # Page 0: Overview / Inspect
    # ------------------------------------------------------------------
    def _build_overview_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        self.drop_zone = DropZone()
        self.drop_zone.file_dropped.connect(self.inspect_file)
        self.drop_zone.open_requested.connect(self._pick_file_to_inspect)
        layout.addWidget(self.drop_zone)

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
        top_row.addStretch(1)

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

        for row_idx, (lbl, val_w) in enumerate(
            [
                ("SHA-256:", self.meta_sha),
                ("Size:", self.meta_size),
                ("Maintainer:", self.meta_maintainer),
                ("Provenance:", self.meta_provenance_detail),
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

    def _on_inspect_finished(self, report: AuditReport) -> None:
        self.display_report(report)
        self.refresh_history()
        self.status_label.setText(
            f"Audited {report.metadata.name} {report.metadata.version} — {report.risk_level} (score {report.score})"
        )

    def display_report(self, report: AuditReport) -> None:
        """Populate the Overview page directly from an AuditReport (UI-thread safe)."""
        self.current_report = report
        m = report.metadata
        p = report.provenance

        self.pkg_title_label.setText(f"{m.name}  {m.version}  ({m.archive_format})")
        self.risk_badge.set_risk(report.risk_level, report.score)
        self.risk_badge.setVisible(True)
        self.prov_badge.set_provenance(p.classification, p.origin)
        self.prov_badge.setVisible(True)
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
        self.diff_old_edit.setPlaceholderText("Older archive (.deb / .tar.*)")
        disk_row.addWidget(self.diff_old_edit, 1)
        old_browse = QPushButton("Browse…")
        old_browse.clicked.connect(lambda: self._pick_diff_file(self.diff_old_edit))
        disk_row.addWidget(old_browse)

        self.diff_new_edit = QLineEdit()
        self.diff_new_edit.setPlaceholderText("Newer archive (.deb / .tar.*)")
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
            score_item = QTableWidgetItem(f"+{f.score}" if f.score else "floor")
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

        self.history_table = QTableWidget(0, 7)
        self.history_table.setHorizontalHeaderLabels(
            ["ID", "Risk", "Score", "Package", "Version", "Provenance", "Inspected At"]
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
        for col in (0, 1, 2, 5):
            hh.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        for col in (3, 4, 6):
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

            pkg_item = QTableWidgetItem(str(r["package_name"]))
            ver_item = QTableWidgetItem(str(r["version"]))
            prov_item = QTableWidgetItem(str(r["provenance_class"]))
            time_item = QTableWidgetItem(str(r["inspected_at"]))

            self.history_table.setItem(idx, 0, id_item)
            self.history_table.setItem(idx, 1, risk_item)
            self.history_table.setItem(idx, 2, score_item)
            self.history_table.setItem(idx, 3, pkg_item)
            self.history_table.setItem(idx, 4, ver_item)
            self.history_table.setItem(idx, 5, prov_item)
            self.history_table.setItem(idx, 6, time_item)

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
    # Page 3: APT Updates
    # ------------------------------------------------------------------
    def _build_apt_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        self.apt_check_btn = QPushButton("Check Upgradable Packages")
        self.apt_check_btn.clicked.connect(lambda: self.run_apt_check(download=False))
        bar.addWidget(self.apt_check_btn)

        self.apt_download_btn = QPushButton("Download && Audit Cached")
        self.apt_download_btn.clicked.connect(lambda: self.run_apt_check(download=True))
        bar.addWidget(self.apt_download_btn)

        self.apt_inspect_btn = QPushButton("Inspect Selected")
        self.apt_inspect_btn.setEnabled(False)
        self.apt_inspect_btn.clicked.connect(self._inspect_selected_apt_row)
        bar.addWidget(self.apt_inspect_btn)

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

    def run_apt_check(self, *, download: bool = False) -> None:
        worker = AptCheckWorker(download=download, db_path=self.db_path, save_history=True)
        self._start_worker(worker, self._on_apt_check_finished)

    def _on_apt_check_finished(self, packages: list[UpgradablePackage]) -> None:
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
        self.apt_summary_label.setText(
            f"{len(self._apt_packages)} upgradable ({official_cnt} official, {other_cnt} third-party/other)"
        )

        for idx, pkg in enumerate(self._apt_packages):
            prov_item = QTableWidgetItem(pkg.provenance.classification)
            prov_item.setData(Qt.ItemDataRole.UserRole, pkg)
            name_item = QTableWidgetItem(pkg.name)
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
            return
        item = self.apt_table.item(rows[0].row(), 0)
        pkg = item.data(Qt.ItemDataRole.UserRole) if item else None
        can_inspect = isinstance(pkg, UpgradablePackage) and (
            pkg.audit_report is not None or bool(pkg.cached_deb_path)
        )
        self.apt_inspect_btn.setEnabled(can_inspect)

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
