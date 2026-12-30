"""Three-color Blue & White theme (Crisp White, Royal/Navy Blue, Soft Ice Blue) for DoorScan."""

from __future__ import annotations

from PyQt6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PyQt6.QtWidgets import QApplication, QWidget

# --- Three-color Blue & White core palette ---
COLOR_WHITE = "#ffffff"
COLOR_ICE_BG = "#f4f8ff"       # Soft ice-blue window canvas & alternating rows
COLOR_ICE_SURFACE = "#eaf2ff"  # Table headers, secondary buttons, subtle badges
COLOR_ICE_BORDER = "#c6daf6"   # Crisp pale-blue dividers & card borders
COLOR_NAVY = "#163567"         # Deep navy sidebar & primary headings
COLOR_NAVY_DARK = "#10284e"    # Sidebar border & deep emphasis
COLOR_NAVY_TEXT = "#13294b"    # High-contrast navy body text (replaces black)
COLOR_ROYAL = "#2563eb"        # Primary royal-blue buttons & active selection
COLOR_ROYAL_HOVER = "#1d4ed8"  # Primary button hover
COLOR_ROYAL_PRESSED = "#1e40af"
COLOR_MUTED_BLUE = "#536f99"   # Legible muted steel-blue labels & placeholders

# (background_hex, foreground_hex, border_hex) per severity — tuned for crisp white surfaces
_SEVERITY_COLORS_LIGHT: dict[str, tuple[str, str, str]] = {
    "CRITICAL": ("#fde4e8", "#981b2d", "#dc3545"),
    "HIGH": ("#fff1e0", "#9a3f07", "#e67717"),
    "MEDIUM": ("#fef8dc", "#7c5800", "#d49b0a"),
    "LOW": ("#e5f7ed", "#135e36", "#259659"),
    "INFO": ("#e8f1ff", "#163567", "#3b82f6"),
}

_PROVENANCE_COLORS_LIGHT: dict[str, tuple[str, str, str]] = {
    "official": ("#e5f7ed", "#135e36", "#259659"),
    "third_party": ("#fef8dc", "#7c5800", "#d49b0a"),
    "local": ("#eaf2ff", "#163567", "#93b8ef"),
    "unknown": ("#eaf2ff", "#536f99", "#b7cef2"),
}

_DECISION_COLORS_LIGHT: dict[str, tuple[str, str, str]] = {
    "approved": ("#e5f7ed", "#135e36", "#259659"),
    "rejected": ("#fde4e8", "#981b2d", "#dc3545"),
    "held": ("#fef8dc", "#7c5800", "#d49b0a"),
}


def is_dark_palette(palette: QPalette | None = None) -> bool:
    """DoorScan uses a clean light blue-and-white palette regardless of host dark mode."""
    _ = palette
    return False


def severity_colors(level: str, *, dark: bool | None = None) -> tuple[str, str, str]:
    """Return (bg, fg, border) hex tuple for a severity level."""
    _ = dark
    return _SEVERITY_COLORS_LIGHT.get(level.upper(), _SEVERITY_COLORS_LIGHT["INFO"])


def provenance_colors(classification: str, *, dark: bool | None = None) -> tuple[str, str, str]:
    """Return (bg, fg, border) hex tuple for a provenance classification."""
    _ = dark
    return _PROVENANCE_COLORS_LIGHT.get(classification.lower(), _PROVENANCE_COLORS_LIGHT["local"])


def decision_colors(decision: str) -> tuple[str, str, str]:
    """Return (bg, fg, border) hex tuple for a user decision (approved/rejected/held)."""
    return _DECISION_COLORS_LIGHT.get(decision.lower(), _PROVENANCE_COLORS_LIGHT["local"])


def diff_colors(*, dark: bool | None = None) -> dict[str, tuple[QColor, QColor]]:
    """Return (fg_color, bg_color) pairs for unified diff highlighting on crisp white."""
    _ = dark
    return {
        "add": (QColor("#115e2c"), QColor("#e8faee")),
        "del": (QColor("#981b2d"), QColor("#fdecef")),
        "hunk": (QColor("#163567"), QColor("#e8f1ff")),
        "header": (QColor("#536f99"), QColor("#f4f8ff")),
    }


def monospace_font(point_size: int = 10) -> QFont:
    """Return the system's preferred monospace font."""
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    if point_size > 0:
        font.setPointSize(point_size)
    return font


def build_blue_white_palette() -> QPalette:
    """Explicit light blue-and-white QPalette so KDE Breeze Dark never leaks black fields."""
    pal = QPalette()
    pal.setColor(QPalette.ColorRole.Window, QColor(COLOR_ICE_BG))
    pal.setColor(QPalette.ColorRole.WindowText, QColor(COLOR_NAVY_TEXT))
    pal.setColor(QPalette.ColorRole.Base, QColor(COLOR_WHITE))
    pal.setColor(QPalette.ColorRole.AlternateBase, QColor(COLOR_ICE_BG))
    pal.setColor(QPalette.ColorRole.ToolTipBase, QColor(COLOR_NAVY))
    pal.setColor(QPalette.ColorRole.ToolTipText, QColor(COLOR_WHITE))
    pal.setColor(QPalette.ColorRole.Text, QColor(COLOR_NAVY_TEXT))
    pal.setColor(QPalette.ColorRole.PlaceholderText, QColor(COLOR_MUTED_BLUE))
    pal.setColor(QPalette.ColorRole.Button, QColor(COLOR_ICE_SURFACE))
    pal.setColor(QPalette.ColorRole.ButtonText, QColor(COLOR_NAVY))
    pal.setColor(QPalette.ColorRole.BrightText, QColor(COLOR_WHITE))
    pal.setColor(QPalette.ColorRole.Highlight, QColor(COLOR_ROYAL))
    pal.setColor(QPalette.ColorRole.HighlightedText, QColor(COLOR_WHITE))
    pal.setColor(QPalette.ColorRole.Link, QColor(COLOR_ROYAL))
    return pal


def apply_theme(target: QApplication | QWidget) -> None:
    """Apply the three-color blue-and-white palette and stylesheet."""
    target.setPalette(build_blue_white_palette())
    target.setStyleSheet(app_stylesheet())


def app_stylesheet(*, dark: bool | None = None) -> str:
    """Clean three-color Blue & White stylesheet (White, Royal/Navy Blue, Soft Ice Blue)."""
    _ = dark
    return f"""
    QMainWindow, QDialog {{
        background-color: {COLOR_ICE_BG};
        color: {COLOR_NAVY_TEXT};
    }}
    QWidget {{
        color: {COLOR_NAVY_TEXT};
    }}
    QStatusBar {{
        background-color: {COLOR_WHITE};
        border-top: 1px solid {COLOR_ICE_BORDER};
        color: {COLOR_MUTED_BLUE};
    }}
    QListWidget#DoorScanSidebar {{
        background-color: {COLOR_NAVY};
        color: {COLOR_WHITE};
        border: none;
        border-right: 1px solid {COLOR_NAVY_DARK};
        outline: none;
        padding: 12px 8px;
        font-size: 13px;
    }}
    QListWidget#DoorScanSidebar::item {{
        color: #dce9ff;
        padding: 10px 14px;
        border-radius: 7px;
        margin: 2px 0px;
    }}
    QListWidget#DoorScanSidebar::item:hover {{
        background-color: #204782;
        color: {COLOR_WHITE};
    }}
    QListWidget#DoorScanSidebar::item:selected {{
        background-color: {COLOR_ROYAL};
        color: {COLOR_WHITE};
        font-weight: 700;
    }}
    QFrame#MetadataCard, QFrame#AsarCard, QFrame#DiffBanner, QFrame#WatcherCard {{
        background-color: {COLOR_WHITE};
        border: 1px solid {COLOR_ICE_BORDER};
        border-radius: 9px;
    }}
    QFrame#DropZone {{
        background-color: {COLOR_ICE_SURFACE};
        border: 2px dashed #7aa7e8;
        border-radius: 10px;
    }}
    QFrame#DropZone[dragActive="true"] {{
        background-color: #dbeafe;
        border-color: {COLOR_ROYAL};
    }}
    QLabel#MutedLabel {{
        color: {COLOR_MUTED_BLUE};
    }}
    QPushButton {{
        background-color: {COLOR_ICE_SURFACE};
        color: {COLOR_NAVY};
        border: 1px solid {COLOR_ICE_BORDER};
        border-radius: 6px;
        padding: 6px 12px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background-color: #dceaff;
        border-color: #93b8ef;
    }}
    QPushButton:pressed {{
        background-color: #cde0ff;
    }}
    QPushButton:disabled {{
        background-color: #f1f5fb;
        color: #96abc8;
        border-color: #dce6f5;
    }}
    QPushButton#PrimaryButton {{
        background-color: {COLOR_ROYAL};
        color: {COLOR_WHITE};
        border: 1px solid {COLOR_ROYAL_HOVER};
    }}
    QPushButton#PrimaryButton:hover {{
        background-color: {COLOR_ROYAL_HOVER};
    }}
    QPushButton#PrimaryButton:pressed {{
        background-color: {COLOR_ROYAL_PRESSED};
    }}
    QPushButton#PrimaryButton:disabled {{
        background-color: #9ec0f8;
        border-color: #9ec0f8;
        color: #eef5ff;
    }}
    QPushButton#DangerButton {{
        background-color: #fde4e8;
        color: #981b2d;
        border: 1px solid #f2a7b3;
    }}
    QPushButton#DangerButton:hover {{
        background-color: #fbd0d7;
    }}
    QLineEdit, QComboBox, QPlainTextEdit {{
        background-color: {COLOR_WHITE};
        color: {COLOR_NAVY_TEXT};
        border: 1px solid {COLOR_ICE_BORDER};
        border-radius: 6px;
        padding: 5px 8px;
        selection-background-color: {COLOR_ROYAL};
        selection-color: {COLOR_WHITE};
    }}
    QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {{
        border-color: {COLOR_ROYAL};
    }}
    QComboBox QAbstractItemView {{
        background-color: {COLOR_WHITE};
        color: {COLOR_NAVY_TEXT};
        border: 1px solid {COLOR_ICE_BORDER};
        selection-background-color: {COLOR_ROYAL};
        selection-color: {COLOR_WHITE};
    }}
    QTableWidget {{
        background-color: {COLOR_WHITE};
        alternate-background-color: {COLOR_ICE_BG};
        color: {COLOR_NAVY_TEXT};
        border: 1px solid {COLOR_ICE_BORDER};
        border-radius: 7px;
        gridline-color: #e4eefc;
        selection-background-color: #dbeafe;
        selection-color: {COLOR_NAVY};
    }}
    QHeaderView::section {{
        background-color: {COLOR_ICE_SURFACE};
        color: {COLOR_NAVY};
        border: none;
        border-right: 1px solid {COLOR_ICE_BORDER};
        border-bottom: 1px solid {COLOR_ICE_BORDER};
        padding: 6px 8px;
        font-weight: 700;
    }}
    QTabWidget::pane {{
        background-color: {COLOR_WHITE};
        border: 1px solid {COLOR_ICE_BORDER};
        border-radius: 7px;
        top: -1px;
    }}
    QTabBar::tab {{
        background-color: {COLOR_ICE_SURFACE};
        color: {COLOR_MUTED_BLUE};
        border: 1px solid {COLOR_ICE_BORDER};
        border-bottom: none;
        border-top-left-radius: 6px;
        border-top-right-radius: 6px;
        padding: 7px 14px;
        margin-right: 3px;
        font-weight: 600;
    }}
    QTabBar::tab:selected {{
        background-color: {COLOR_WHITE};
        color: {COLOR_NAVY};
        border-bottom: 2px solid {COLOR_ROYAL};
    }}
    QMenu {{
        background-color: {COLOR_WHITE};
        color: {COLOR_NAVY_TEXT};
        border: 1px solid {COLOR_ICE_BORDER};
        padding: 4px;
    }}
    QMenu::item {{
        padding: 6px 18px;
        border-radius: 4px;
    }}
    QMenu::item:selected {{
        background-color: {COLOR_ROYAL};
        color: {COLOR_WHITE};
    }}
    QProgressBar {{
        background-color: {COLOR_ICE_SURFACE};
        border: 1px solid {COLOR_ICE_BORDER};
        border-radius: 4px;
        height: 10px;
    }}
    QProgressBar::chunk {{
        background-color: {COLOR_ROYAL};
        border-radius: 3px;
    }}
    """
