"""DoorScan Stage 2 native PyQt6 desktop application launcher."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from doorscan import APP_ID, APP_NAME


def launch_gui(
    initial_path: str | Path | None = None,
    *,
    db_path: str | Path | None = None,
) -> int:
    """Create the QApplication, configure KDE/Wayland/X11 desktop metadata, and show MainWindow."""
    from PyQt6.QtGui import QIcon
    from PyQt6.QtWidgets import QApplication

    from doorscan.ui.main_window import MainWindow
    from doorscan.ui.theme import apply_theme

    app = QApplication.instance()
    created = False
    if app is None:
        app = QApplication(sys.argv)
        created = True

    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_NAME)
    app.setOrganizationName(APP_NAME)
    app.setOrganizationDomain("doorscan.org")
    app.setDesktopFileName(APP_ID)
    icon = QIcon.fromTheme("security-high")
    if not icon.isNull():
        app.setWindowIcon(icon)
    apply_theme(app)

    window = MainWindow(db_path=db_path)
    window.show()

    if initial_path:
        window.inspect_file(str(initial_path))

    if created:
        return int(app.exec())
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Standalone `doorscan-gui` CLI entrypoint."""
    parser = argparse.ArgumentParser(
        prog="doorscan-gui",
        description="DoorScan — Trust-first Linux software auditor (PyQt6 desktop UI)",
    )
    parser.add_argument("archive", nargs="?", help="Optional .deb or .tar.* archive to inspect on launch")
    parser.add_argument("--db", help="Override SQLite history database path")
    args = parser.parse_args(argv)
    return launch_gui(initial_path=args.archive, db_path=args.db)
