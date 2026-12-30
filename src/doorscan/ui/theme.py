"""Theme helpers, severity colors, and KDE Plasma light/dark palette support."""

from __future__ import annotations

from PyQt6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PyQt6.QtWidgets import QApplication

# (background_hex, foreground_hex, border_hex) per severity for dark & light palettes
_SEVERITY_COLORS_DARK: dict[str, tuple[str, str, str]] = {
    "CRITICAL": ("#5c141d", "#ffd6db", "#e5485b"),
    "HIGH": ("#5a2b0c", "#ffe2c6", "#f08c2e"),
    "MEDIUM": ("#4f3d08", "#fff0ba", "#d9a514"),
    "LOW": ("#133e27", "#ccf5dc", "#2fb36d"),
    "INFO": ("#16334d", "#cfe7ff", "#3f93e6"),
}

_SEVERITY_COLORS_LIGHT: dict[str, tuple[str, str, str]] = {
    "CRITICAL": ("#fde4e8", "#8f1323", "#d9384e"),
    "HIGH": ("#fff0e0", "#8c3d08", "#e0771d"),
    "MEDIUM": ("#fef7db", "#7a5900", "#c9970c"),
    "LOW": ("#e3f7eb", "#145c34", "#28995a"),
    "INFO": ("#e5f2ff", "#134778", "#2d7dd2"),
}

_PROVENANCE_COLORS_DARK: dict[str, tuple[str, str, str]] = {
    "official": ("#133e27", "#ccf5dc", "#2fb36d"),
    "third_party": ("#4f3d08", "#fff0ba", "#d9a514"),
    "local": ("#2c2f36", "#dfe3ec", "#6b7385"),
    "unknown": ("#2c2f36", "#dfe3ec", "#6b7385"),
}

_PROVENANCE_COLORS_LIGHT: dict[str, tuple[str, str, str]] = {
    "official": ("#e3f7eb", "#145c34", "#28995a"),
    "third_party": ("#fef7db", "#7a5900", "#c9970c"),
    "local": ("#eef0f4", "#374151", "#9ca3af"),
    "unknown": ("#eef0f4", "#374151", "#9ca3af"),
}


def is_dark_palette(palette: QPalette | None = None) -> bool:
    """Detect whether the active Qt/KDE Plasma palette is dark."""
    if palette is None:
        app = QApplication.instance()
        if app is None:
            return False
        palette = app.palette()
    bg = palette.color(QPalette.ColorRole.Window)
    return bg.lightness() < 128


def severity_colors(level: str, *, dark: bool | None = None) -> tuple[str, str, str]:
    """Return (bg, fg, border) hex tuple for a severity level."""
    use_dark = is_dark_palette() if dark is None else dark
    table = _SEVERITY_COLORS_DARK if use_dark else _SEVERITY_COLORS_LIGHT
    return table.get(level.upper(), table["INFO"])


def provenance_colors(classification: str, *, dark: bool | None = None) -> tuple[str, str, str]:
    """Return (bg, fg, border) hex tuple for a provenance classification."""
    use_dark = is_dark_palette() if dark is None else dark
    table = _PROVENANCE_COLORS_DARK if use_dark else _PROVENANCE_COLORS_LIGHT
    return table.get(classification.lower(), table["local"])


def diff_colors(*, dark: bool | None = None) -> dict[str, tuple[QColor, QColor]]:
    """Return (fg_color, bg_color) pairs for unified diff highlighting."""
    use_dark = is_dark_palette() if dark is None else dark
    if use_dark:
        return {
            "add": (QColor("#9bf0b5"), QColor("#173623")),
            "del": (QColor("#ff9ea8"), QColor("#451820")),
            "hunk": (QColor("#82c6ff"), QColor("#162c42")),
            "header": (QColor("#b8c0cc"), QColor("#262b33")),
        }
    return {
        "add": (QColor("#115e2c"), QColor("#e6faec")),
        "del": (QColor("#8f1323"), QColor("#fdecef")),
        "hunk": (QColor("#0f4c81"), QColor("#e8f3ff")),
        "header": (QColor("#4b5563"), QColor("#f3f4f6")),
    }


def monospace_font(point_size: int = 10) -> QFont:
    """Return the system's preferred monospace font (plays cleanly with KDE Plasma)."""
    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    if point_size > 0:
        font.setPointSize(point_size)
    return font


def app_stylesheet(*, dark: bool | None = None) -> str:
    """Subtle palette-respecting stylesheet tuned for KDE Plasma Breeze Light & Dark."""
    use_dark = is_dark_palette() if dark is None else dark
    border = "#3d4450" if use_dark else "#d0d5dd"
    card_bg = "#252930" if use_dark else "#f8f9fb"
    sidebar_bg = "#1e2228" if use_dark else "#f0f2f6"
    sidebar_sel_bg = "#2e4d73" if use_dark else "#dceafe"
    sidebar_sel_fg = "#ffffff" if use_dark else "#103a68"
    drop_hover = "#23364d" if use_dark else "#eaf3ff"
    muted = "#9aa4b2" if use_dark else "#5b6472"

    return f"""
    QListWidget#DoorScanSidebar {{
        background-color: {sidebar_bg};
        border: none;
        border-right: 1px solid {border};
        outline: none;
        padding: 8px 6px;
        font-size: 13px;
    }}
    QListWidget#DoorScanSidebar::item {{
        padding: 10px 12px;
        border-radius: 6px;
        margin: 2px 0px;
    }}
    QListWidget#DoorScanSidebar::item:selected {{
        background-color: {sidebar_sel_bg};
        color: {sidebar_sel_fg};
        font-weight: 600;
    }}
    QFrame#MetadataCard, QFrame#AsarCard, QFrame#DiffBanner, QFrame#WatcherCard {{
        background-color: {card_bg};
        border: 1px solid {border};
        border-radius: 8px;
    }}
    QFrame#DropZone {{
        background-color: {card_bg};
        border: 2px dashed {border};
        border-radius: 10px;
    }}
    QFrame#DropZone[dragActive="true"] {{
        background-color: {drop_hover};
        border-color: #3f93e6;
    }}
    QLabel#MutedLabel {{
        color: {muted};
    }}
    """
