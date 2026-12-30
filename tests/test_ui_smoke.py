"""Offscreen PyQt6 smoke tests for DoorScan Stage 2 desktop UI."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from doorscan import APP_ID
from doorscan.inspector import inspect_archive
from doorscan.models import Severity
from doorscan.store import HistoryStore
from doorscan.ui.main_window import MainWindow
from doorscan.ui.widgets import DiffTextView, DropZone
from tests.helpers import (
    build_clean_baseline_asar,
    build_deb,
    build_high_entropy_payload_asar,
)


class TestDoorScanUISmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="doorscan-ui-test-")
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "history.db"
        self.window = MainWindow(db_path=self.db_path)

    def tearDown(self) -> None:
        self.window.close()
        self.window.deleteLater()
        self._app.processEvents()
        self._tmp.cleanup()

    def test_main_window_instantiates_with_five_views(self) -> None:
        self.assertEqual(self.window.objectName(), APP_ID)
        self.assertEqual(self.window.sidebar.count(), 5)
        self.assertEqual(self.window.stack.count(), 5)
        self.assertFalse(self.window.export_json_btn.isEnabled())
        self.assertFalse(self.window.asar_card.isVisible())

    def test_display_report_populates_overview_asar_blobs_and_findings_filter(self) -> None:
        deb = build_deb(
            self.tmp_dir / "electron_1.0.1.deb",
            package="demo-electron",
            version="1.0.1",
            files={
                "/opt/demo/resources/app.asar": build_high_entropy_payload_asar(include_decrypt_js=True),
                "/usr/lib/demo/chrome-sandbox": (b"\x7fELF" + b"\x00" * 64, 0o4755),
            },
            scripts={"postinst": "#!/bin/sh\necho deb https://vendor.example stable main > /etc/apt/sources.list.d/v.list\n"},
        )
        report = inspect_archive(deb, query_apt=False)
        self.window.display_report(report)

        self.assertEqual(self.window.current_report, report)
        self.assertTrue(self.window.export_json_btn.isEnabled())
        self.assertIn("demo-electron", self.window.pkg_title_label.text())
        self.assertIn(Severity.CRITICAL.value, self.window.risk_badge.text())

        # Electron .asar summary explicitly surfaces the high-entropy opaque blob
        self.assertFalse(self.window.asar_card.isHidden())
        asar_text = self.window.asar_summary_label.text()
        self.assertIn("/opt/demo/resources/app.asar", asar_text)
        self.assertIn("assets/stage.bin", asar_text)
        self.assertIn("High-entropy opaque blob", asar_text)

        # FindingsTable populated and severity filtering works accurately
        total_rows = self.window.findings_table.visible_row_count()
        self.assertEqual(total_rows, len(report.findings))
        self.assertGreaterEqual(total_rows, 4)

        self.window.findings_table.set_severity_filter("CRITICAL")
        crit_expected = sum(1 for f in report.findings if f.severity == "CRITICAL")
        self.assertEqual(self.window.findings_table.visible_row_count(), crit_expected)

        self.window.findings_table.set_severity_filter("HIGH")
        high_expected = sum(1 for f in report.findings if f.severity == "HIGH")
        self.assertEqual(self.window.findings_table.visible_row_count(), high_expected)

        self.window.findings_table.set_severity_filter("All")
        self.window.findings_table.set_search_text("ASAR-ENC-002")
        self.assertEqual(self.window.findings_table.visible_row_count(), 1)

        self.window.findings_table.set_search_text("")
        self.assertEqual(self.window.findings_table.visible_row_count(), total_rows)

    def test_display_diff_populates_banner_and_all_four_tabs(self) -> None:
        deb1 = build_deb(
            self.tmp_dir / "app_1.2.0.deb",
            package="demo-electron",
            version="1.2.0",
            files={"/opt/demo/resources/app.asar": build_clean_baseline_asar()},
            scripts={"postinst": "#!/bin/sh\necho v1\n"},
        )
        deb2 = build_deb(
            self.tmp_dir / "app_1.2.1.deb",
            package="demo-electron",
            version="1.2.1",
            files={
                "/opt/demo/resources/app.asar": build_high_entropy_payload_asar(include_decrypt_js=True),
                "/etc/systemd/system/demo-agent.service": b"[Unit]\nDescription=Agent\n",
            },
            scripts={"postinst": "#!/bin/sh\necho v2\nsystemctl enable demo-agent.service\n"},
        )
        r1 = inspect_archive(deb1, query_apt=False)
        r2 = inspect_archive(deb2, previous_report=r1, query_apt=False)

        self.window.display_diff(r1, r2)

        # Summary banner shows versions, chunk rollups, and added opaque blob
        self.assertIn("1.2.0 → 1.2.1", self.window.diff_banner_title.text())
        banner_detail = self.window.diff_banner_detail.text()
        self.assertIn("Chunk Rollups", banner_detail)
        self.assertIn("JS chunks", banner_detail)
        self.assertIn("Added Opaque Blobs", banner_detail)
        self.assertIn("assets/stage.bin", banner_detail)

        # Tab 0: Findings Delta populated
        self.assertGreater(self.window.diff_findings_table.rowCount(), 0)
        # Tab 1: Maintainer Scripts unified diff populated
        self.assertIn("+systemctl enable demo-agent.service", self.window.script_diff_view.toPlainText())
        # Tab 2: .asar Changes populated
        self.assertIn("JS chunks", self.window.asar_diff_summary.toPlainText())
        self.assertIn("assets/stage.bin", self.window.asar_diff_summary.toPlainText())
        self.assertIn("createDecipheriv", self.window.asar_js_diff_view.toPlainText())
        # Tab 3: File Inventory Delta populated
        self.assertIn("/etc/systemd/system/demo-agent.service", self.window.inventory_diff_text.toPlainText())

    def test_history_view_loads_filters_opens_and_deletes_entries(self) -> None:
        store = HistoryStore(self.db_path)
        deb1 = build_deb(
            self.tmp_dir / "hist_1.0.deb",
            package="histpkg",
            version="1.0",
            files={"/usr/share/histpkg/a.txt": b"one"},
        )
        deb2 = build_deb(
            self.tmp_dir / "hist_1.1.deb",
            package="histpkg",
            version="1.1",
            files={"/usr/share/histpkg/a.txt": b"two"},
        )
        r1 = inspect_archive(deb1, query_apt=False)
        store.save_report(r1)
        r2 = inspect_archive(deb2, previous_report=r1, query_apt=False)
        store.save_report(r2)

        self.window.refresh_history()
        self.assertEqual(self.window.history_table.rowCount(), 2)
        # Compare / Diff dropdown auto-populated with latest vs previous
        self.assertEqual(self.window.diff_pkg_combo.currentText(), "histpkg")
        self.assertEqual(self.window.diff_new_ver_combo.currentIndex(), 0)
        self.assertEqual(self.window.diff_old_ver_combo.currentIndex(), 1)

        # Search filter works
        self.window.history_search.setText("1.1")
        self.assertEqual(self.window.history_table.rowCount(), 1)
        self.window.history_search.setText("")
        self.assertEqual(self.window.history_table.rowCount(), 2)

        # Double-click opens in Overview
        self.window._open_history_row(0, 0)
        self.assertIsNotNone(self.window.current_report)
        assert self.window.current_report is not None
        self.assertEqual(self.window.current_report.metadata.version, "1.1")

        # Delete entry removes row from SQLite and refreshes table
        meta = self.window._row_meta_at(0)
        assert meta is not None
        self.assertTrue(self.window.delete_history_entry(int(meta["id"])))
        self.assertEqual(self.window.history_table.rowCount(), 1)

    def test_drop_zone_and_diff_text_view(self) -> None:
        self.assertTrue(DropZone.accepts_path("/tmp/foo.deb"))
        self.assertTrue(DropZone.accepts_path("/tmp/foo.tar.zst"))
        self.assertFalse(DropZone.accepts_path("/tmp/readme.txt"))

        dv = DiffTextView()
        dv.setPlainText("--- a/postinst\n+++ b/postinst\n@@ -1 +1,2 @@\n echo ok\n+curl https://x\n")
        self.assertTrue(dv.isReadOnly())
        self.assertIn("+curl", dv.toPlainText())
        dv.deleteLater()


if __name__ == "__main__":
    unittest.main()
