"""Reusable PyQt6 widgets for DoorScan (SeverityBadge, FindingsTable, DiffTextView, DropZone)."""

from __future__ import annotations

from pathlib import Path
import shlex

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QDragEnterEvent, QDragLeaveEvent, QDropEvent, QSyntaxHighlighter, QTextCharFormat, QTextDocument
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from doorscan.inspector import is_supported_archive
from doorscan.models import Finding, Severity
from doorscan.ui.theme import (
    apply_theme,
    decision_colors,
    diff_colors,
    monospace_font,
    provenance_colors,
    severity_colors,
)


class SeverityBadge(QLabel):
    """Color-coded pill badge showing risk level and numeric score."""

    def __init__(self, level: str = "LOW", score: int | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_risk(level, score)

    def set_risk(self, level: str, score: int | None = None) -> None:
        upper = level.upper() if level else "INFO"
        bg, fg, border = severity_colors(upper)
        text = f"{upper} · {score}" if score is not None else upper
        self.setText(text)
        self.setStyleSheet(
            f"QLabel {{ background-color: {bg}; color: {fg}; border: 1px solid {border}; "
            f"border-radius: 11px; padding: 3px 12px; font-weight: 700; font-size: 12px; }}"
        )


class ProvenanceBadge(QLabel):
    """Color-coded badge showing Official / Third-Party / Local provenance."""

    def __init__(self, classification: str = "local", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_provenance(classification)

    def set_provenance(self, classification: str, origin: str = "") -> None:
        key = (classification or "local").lower()
        bg, fg, border = provenance_colors(key)
        labels = {
            "official": "Official Distro",
            "third_party": "Third-Party Repo",
            "local": "Local / Unverified",
            "unknown": "Unknown",
        }
        text = labels.get(key, key)
        if origin:
            text = f"{text} ({origin})"
        self.setText(text)
        self.setStyleSheet(
            f"QLabel {{ background-color: {bg}; color: {fg}; border: 1px solid {border}; "
            f"border-radius: 10px; padding: 2px 10px; font-weight: 600; font-size: 11px; }}"
        )


class DecisionBadge(QLabel):
    """Color-coded badge showing user decision (APPROVED / REJECTED / HELD)."""

    def __init__(self, decision: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_decision(decision)

    def set_decision(self, decision: str) -> None:
        key = (decision or "").strip().lower()
        if not key:
            self.setText("")
            self.setVisible(False)
            return
        bg, fg, border = decision_colors(key)
        self.setText(key.upper())
        self.setStyleSheet(
            f"QLabel {{ background-color: {bg}; color: {fg}; border: 1px solid {border}; "
            f"border-radius: 10px; padding: 2px 10px; font-weight: 700; font-size: 11px; }}"
        )
        self.setVisible(True)


class ActionLogDialog(QDialog):
    """Live streaming command output dialog for explicit pkexec / flatpak actions."""

    def __init__(self, title: str, command: list[str], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(740, 460)
        apply_theme(self)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        top = QHBoxLayout()
        hdr = QLabel(title)
        hdr.setStyleSheet("font-size: 14px; font-weight: 700;")
        top.addWidget(hdr)
        top.addStretch(1)
        self.status_badge = SeverityBadge("INFO", None)
        self.status_badge.setText("RUNNING")
        top.addWidget(self.status_badge)
        layout.addLayout(top)

        cmd_lbl = QLabel(f"$ {shlex.join(command)}")
        cmd_lbl.setFont(monospace_font(9))
        cmd_lbl.setWordWrap(True)
        cmd_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        cmd_lbl.setObjectName("MutedLabel")
        layout.addWidget(cmd_lbl)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setFont(monospace_font(9))
        layout.addWidget(self.log_view, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self.close_btn = QPushButton("Close")
        self.close_btn.setObjectName("PrimaryButton")
        self.close_btn.setEnabled(False)
        self.close_btn.clicked.connect(self.accept)
        btn_row.addWidget(self.close_btn)
        layout.addLayout(btn_row)

    def append_line(self, line: str) -> None:
        self.log_view.appendPlainText(line)

    def mark_finished(self, ok: bool, message: str) -> None:
        if ok:
            self.status_badge.set_risk("LOW", None)
            self.status_badge.setText("SUCCESS")
        else:
            self.status_badge.set_risk("CRITICAL", None)
            self.status_badge.setText("FAILED")
        self.log_view.appendPlainText(f"\n--- {message} ---")
        self.close_btn.setEnabled(True)


class _SortableItem(QTableWidgetItem):
    """Table item with an explicit sort key (e.g. severity rank or numeric score)."""

    def __init__(self, text: str, sort_key: int | str) -> None:
        super().__init__(text)
        self._sort_key = sort_key

    def __lt__(self, other: object) -> bool:
        if isinstance(other, _SortableItem) and type(self._sort_key) is type(other._sort_key):
            return self._sort_key < other._sort_key  # type: ignore[operator]
        return super().__lt__(other)  # type: ignore[arg-type]


class FindingsTable(QWidget):
    """Sortable, filterable findings table with an expandable evidence detail pane."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._all_findings: list[Finding] = []
        self._filtered_findings: list[Finding] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        # Filter bar
        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)
        filter_row.addWidget(QLabel("Severity:"))
        self.severity_combo = QComboBox()
        self.severity_combo.addItems(["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
        self.severity_combo.currentTextChanged.connect(self._apply_filters)
        filter_row.addWidget(self.severity_combo)

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Filter by rule ID, path, summary, or evidence…")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filters)
        filter_row.addWidget(self.search_edit, 1)

        self.count_label = QLabel("0 findings")
        self.count_label.setObjectName("MutedLabel")
        filter_row.addWidget(self.count_label)
        layout.addLayout(filter_row)

        # Table + Evidence detail splitter
        splitter = QSplitter(Qt.Orientation.Vertical)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Severity", "Rule ID", "Score", "Summary", "Target Path"])
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setSortingEnabled(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        splitter.addWidget(self.table)

        evidence_wrap = QWidget()
        ev_layout = QVBoxLayout(evidence_wrap)
        ev_layout.setContentsMargins(0, 4, 0, 0)
        ev_layout.setSpacing(4)
        ev_title = QLabel("Finding Detail & Evidence")
        ev_title.setObjectName("MutedLabel")
        ev_layout.addWidget(ev_title)

        self.evidence_pane = QPlainTextEdit()
        self.evidence_pane.setReadOnly(True)
        self.evidence_pane.setFont(monospace_font(9))
        self.evidence_pane.setMaximumHeight(150)
        self.evidence_pane.setPlaceholderText("Select a finding above to inspect full detail and evidence.")
        ev_layout.addWidget(self.evidence_pane)
        splitter.addWidget(evidence_wrap)

        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 1)
        layout.addWidget(splitter, 1)

    def set_findings(self, findings: list[Finding]) -> None:
        self._all_findings = list(findings)
        self._apply_filters()

    def set_severity_filter(self, severity: str) -> None:
        idx = self.severity_combo.findText(severity, Qt.MatchFlag.MatchFixedString)
        if idx >= 0:
            self.severity_combo.setCurrentIndex(idx)

    def set_search_text(self, text: str) -> None:
        self.search_edit.setText(text)

    def visible_row_count(self) -> int:
        return self.table.rowCount()

    def _apply_filters(self) -> None:
        sev_filter = self.severity_combo.currentText().upper()
        needle = self.search_edit.text().strip().lower()

        filtered: list[Finding] = []
        for f in self._all_findings:
            if sev_filter != "ALL" and f.severity.upper() != sev_filter:
                continue
            if needle:
                hay = " ".join(
                    [
                        f.rule_id,
                        f.severity,
                        f.title,
                        f.detail,
                        f.path or "",
                        f.evidence or "",
                        f.category,
                    ]
                ).lower()
                if needle not in hay:
                    continue
            filtered.append(f)

        self._filtered_findings = filtered
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(filtered))

        for row, f in enumerate(filtered):
            rank = Severity(f.severity).rank if f.severity in Severity._value2member_map_ else 0
            sev_item = _SortableItem(f.severity, rank)
            sev_item.setData(Qt.ItemDataRole.UserRole, f)
            bg, fg, _ = severity_colors(f.severity)
            sev_item.setBackground(Qt.GlobalColor.transparent)
            sev_item.setData(Qt.ItemDataRole.BackgroundRole, _qcolor(bg))
            sev_item.setData(Qt.ItemDataRole.ForegroundRole, _qcolor(fg))
            sev_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

            rule_item = QTableWidgetItem(f.rule_id)
            rule_item.setFont(monospace_font(9))

            if f.score:
                score_text = f"+{f.score}"
            elif f.category == "compound_escalation":
                score_text = "floor"
            else:
                score_text = "0"
            score_item = _SortableItem(score_text, f.score)
            score_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            summary_item = QTableWidgetItem(f.title)
            target = f.path or ""
            if f.line is not None and target:
                target = f"{target}:{f.line}"
            path_item = QTableWidgetItem(target)
            path_item.setFont(monospace_font(9))

            self.table.setItem(row, 0, sev_item)
            self.table.setItem(row, 1, rule_item)
            self.table.setItem(row, 2, score_item)
            self.table.setItem(row, 3, summary_item)
            self.table.setItem(row, 4, path_item)

        self.table.setSortingEnabled(True)
        total = len(self._all_findings)
        shown = len(filtered)
        if shown == total:
            self.count_label.setText(f"{total} finding{'s' if total != 1 else ''}")
        else:
            self.count_label.setText(f"{shown} of {total} findings")

        if shown > 0:
            self.table.selectRow(0)
            self._on_selection_changed()
        else:
            self.evidence_pane.clear()

    def _on_selection_changed(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            self.evidence_pane.clear()
            return
        item = self.table.item(rows[0].row(), 0)
        if item is None:
            return
        finding = item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(finding, Finding):
            return
        pts_lbl = f"+{finding.score}" if finding.score else ("escalation floor" if finding.category == "compound_escalation" else "0")
        lines = [
            f"Rule     : {finding.rule_id} [{finding.severity}] ({pts_lbl})",
            f"Category : {finding.category}",
            f"Summary  : {finding.title}",
            f"Detail   : {finding.detail}",
        ]
        if finding.path:
            loc = f"{finding.path}:{finding.line}" if finding.line is not None else finding.path
            lines.append(f"Target   : {loc}")
        if finding.evidence:
            lines.append(f"Evidence : {finding.evidence}")
        self.evidence_pane.setPlainText("\n".join(lines))


def _qcolor(hex_str: str):
    from PyQt6.QtGui import QColor

    return QColor(hex_str)


class _UnifiedDiffHighlighter(QSyntaxHighlighter):
    """Highlights unified diff lines (+, -, @@, ---/+++)."""

    def __init__(self, doc: QTextDocument) -> None:
        super().__init__(doc)
        colors = diff_colors()

        def _fmt(key: str, bold: bool = False) -> QTextCharFormat:
            fg, bg = colors[key]
            fmt = QTextCharFormat()
            fmt.setForeground(fg)
            fmt.setBackground(bg)
            if bold:
                fmt.setFontWeight(700)
            return fmt

        self._add_fmt = _fmt("add")
        self._del_fmt = _fmt("del")
        self._hunk_fmt = _fmt("hunk", bold=True)
        self._hdr_fmt = _fmt("header", bold=True)

    def highlightBlock(self, text: str) -> None:
        if not text:
            return
        if text.startswith("+++") or text.startswith("---"):
            self.setFormat(0, len(text), self._hdr_fmt)
        elif text.startswith("@@"):
            self.setFormat(0, len(text), self._hunk_fmt)
        elif text.startswith("+"):
            self.setFormat(0, len(text), self._add_fmt)
        elif text.startswith("-"):
            self.setFormat(0, len(text), self._del_fmt)


class DiffTextView(QPlainTextEdit):
    """Read-only monospace unified diff viewer with +/-/@@ syntax highlighting."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setReadOnly(True)
        self.setFont(monospace_font(10))
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._highlighter = _UnifiedDiffHighlighter(self.document())


class DropZone(QFrame):
    """Drag-and-drop archive zone accepting .deb, .AppImage, .tar.*, .zip, .sh, and .run packages."""

    file_dropped = pyqtSignal(str)
    open_requested = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("DropZone")
        self.setAcceptDrops(True)
        self.setProperty("dragActive", False)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 7, 14, 7)
        layout.setSpacing(10)

        title = QLabel("Manual Scan: Drop a .deb, .AppImage, .tar.*, .zip, .sh, or .run file here")
        title.setStyleSheet("font-weight: 600; font-size: 12px;")
        subtitle = QLabel("·  read-only, never extracts or runs scripts")
        subtitle.setObjectName("MutedLabel")
        subtitle.setStyleSheet("font-size: 12px;")
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addStretch(1)

        self.open_btn = QPushButton("Open Package…")
        self.open_btn.setObjectName("PrimaryButton")
        self.open_btn.clicked.connect(self.open_requested.emit)
        layout.addWidget(self.open_btn)

    @staticmethod
    def accepts_path(path: str) -> bool:
        return is_supported_archive(Path(path))

    def _extract_supported_path(self, event: QDragEnterEvent | QDropEvent) -> str | None:
        mime = event.mimeData()
        if mime is None or not mime.hasUrls():
            return None
        for url in mime.urls():
            if url.isLocalFile():
                local = url.toLocalFile()
                if self.accepts_path(local):
                    return local
        return None

    def _set_drag_active(self, active: bool) -> None:
        self.setProperty("dragActive", active)
        self.style().unpolish(self)
        self.style().polish(self)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if self._extract_supported_path(event) is not None:
            self._set_drag_active(True)
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:  # noqa: N802
        self._set_drag_active(False)
        event.accept()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        self._set_drag_active(False)
        path = self._extract_supported_path(event)
        if path is not None:
            event.acceptProposedAction()
            self.file_dropped.emit(path)
        else:
            event.ignore()
