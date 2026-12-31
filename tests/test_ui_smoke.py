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
        self.dl_dir = self.tmp_dir / "Downloads"
        self.dl_dir.mkdir()
        self.window = MainWindow(
            db_path=self.db_path,
            download_dirs=[self.dl_dir],
            auto_refresh_inbox=False,
        )

    def tearDown(self) -> None:
        self.window.close()
        self.window.deleteLater()
        self._app.processEvents()
        self._tmp.cleanup()

    def test_main_window_instantiates_with_six_views(self) -> None:
        self.assertEqual(self.window.objectName(), APP_ID)
        self.assertEqual(self.window.sidebar.count(), 6)
        self.assertEqual(self.window.stack.count(), 6)
        self.assertEqual(self.window.updates_tabs.count(), 2)
        self.assertTrue(self.window.apt_refresh_lists_btn.isEnabled())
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

        # Switching to a second report refreshes the Evidence pane (no stale text from prior package)
        deb_other = build_deb(
            self.tmp_dir / "other_1.0.deb",
            package="other-pkg",
            version="1.0",
            files={"/etc/systemd/system/other.service": b"[Unit]\nDescription=Other\n"},
        )
        other_rep = inspect_archive(deb_other, query_apt=False)
        self.window.display_report(other_rep)
        ev_text = self.window.findings_table.evidence_pane.toPlainText()
        self.assertIn("PKG-PERSIST-001", ev_text)
        self.assertNotIn("demo-electron", ev_text)
        self.assertNotIn("ASAR-ENC", ev_text)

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

    def test_downloads_tab_displays_audited_and_new_items(self) -> None:
        from doorscan.downloads import scan_download_directories

        store = HistoryStore(self.db_path)
        deb_aud = build_deb(
            self.dl_dir / "audpkg_1.0.0_amd64.deb",
            package="audpkg",
            version="1.0.0",
            files={"/usr/share/audpkg/x.txt": b"v1"},
        )
        r = inspect_archive(deb_aud, query_apt=False)
        store.save_report(r)
        build_deb(
            self.dl_dir / "audpkg_1.1.0_amd64.deb",
            package="audpkg",
            version="1.1.0",
            files={"/usr/share/audpkg/x.txt": b"v2"},
        )

        items = scan_download_directories(
            [self.dl_dir],
            store=store,
            installed_map={"audpkg": "1.0.0"},
        )
        self.window.display_downloads(items)
        self.assertEqual(self.window.downloads_table.rowCount(), 2)
        self.assertEqual(self.window.downloads_table.columnCount(), 9)
        self.assertTrue(self.window.dl_scan_all_btn.isEnabled())
        self.assertIn("1 new, 1 audited", self.window.dl_summary_label.text())
        install_labels = {self.window.downloads_table.item(r, 3).text() for r in range(2)}
        self.assertIn("Installed (same)", install_labels)
        self.assertIn("Upgrade (installed 1.0.0)", install_labels)

        # Search filter works
        self.window.dl_search.setText("1.1.0")
        self.assertEqual(self.window.downloads_table.rowCount(), 1)
        self.window.dl_search.setText("")
        self.assertEqual(self.window.downloads_table.rowCount(), 2)

    def test_flatpak_tab_displays_permission_diff_and_escalations(self) -> None:
        from doorscan.flatpak import FlatpakAppAudit, diff_flatpak_permissions, parse_flatpak_permissions

        cur = parse_flatpak_permissions("[Context]\nshared=network;\nsockets=wayland;\n")
        inc = parse_flatpak_permissions(
            "[Context]\nshared=network;\nsockets=wayland;\nfilesystems=host;\n"
            "[Session Bus Policy]\norg.freedesktop.Flatpak=talk\n"
        )
        pdiff = diff_flatpak_permissions(cur, inc, app_id="org.demo.FlatApp")
        audit = FlatpakAppAudit(
            app_id="org.demo.FlatApp",
            name="Demo FlatApp",
            branch="stable",
            origin="flathub",
            installation="system",
            installed_version="1.0",
            candidate_version="1.1",
            is_update=True,
            current_permissions=cur,
            incoming_permissions=inc,
            permission_diff=pdiff,
            findings=pdiff.findings,
            score=pdiff.score,
            risk_level=pdiff.risk_level,
        )

        self.window.display_flatpak_audits([audit])
        self.assertEqual(self.window.flatpak_table.rowCount(), 1)
        self.assertIn("1 updates", self.window.fpk_summary_label.text())
        perm_txt = self.window.flatpak_perm_view.toPlainText()
        self.assertIn("+filesystem=host", perm_txt)
        self.assertIn("+talk-name=org.freedesktop.Flatpak", perm_txt)
        self.assertIn("FPK-ESC-001", perm_txt)
        self.assertTrue(self.window.fpk_update_selected_btn.isEnabled())

    def test_blue_white_theme_action_dialog_and_reject_quarantine(self) -> None:
        from doorscan.ui.theme import is_dark_palette
        from doorscan.ui.widgets import ActionLogDialog

        # Non-duplicated window title & light blue-and-white palette
        self.assertFalse(is_dark_palette())
        self.assertNotIn("DoorScan", self.window.windowTitle())

        # ActionLogDialog streaming & completion status
        dlg = ActionLogDialog("Test Action", ["echo", "hello"])
        self.assertFalse(dlg.close_btn.isEnabled())
        dlg.append_line("hello")
        dlg.mark_finished(True, "Test Action succeeded.")
        self.assertTrue(dlg.close_btn.isEnabled())
        self.assertEqual(dlg.status_badge.text(), "SUCCESS")
        dlg.deleteLater()

        # Reject & quarantine updates HistoryStore decision, badge, and moves file
        store = HistoryStore(self.db_path)
        deb = build_deb(
            self.dl_dir / "badpkg_1.0.0_amd64.deb",
            package="badpkg",
            version="1.0.0",
            files={"/usr/share/badpkg/a.txt": b"x"},
        )
        rep = inspect_archive(deb, query_apt=False)
        store.save_report(rep)
        self.window.display_report(rep)
        self.assertTrue(self.window.approve_install_btn.isEnabled())

        q_dir = self.tmp_dir / "quarantine"
        moved = self.window.reject_and_quarantine(
            sha256=rep.metadata.sha256,
            archive_path=deb,
            move_to_quarantine=True,
            quarantine_root=q_dir,
        )
        self.assertIsNotNone(moved)
        assert moved is not None
        self.assertFalse(deb.exists())
        self.assertTrue(moved.is_file())
        self.assertEqual(self.window.decision_badge.text(), "REJECTED")
        self.assertEqual(self.window.history_table.columnCount(), 8)
        self.assertEqual(self.window.history_table.item(0, 3).text(), "REJECTED")

    def test_inbox_triage_dashboard_renders_all_sections_and_drills_down(self) -> None:
        from doorscan.inbox import build_inbox_snapshot

        # Default landing view is the Inbox / Triage Dashboard (index 0)
        self.assertEqual(self.window.overview_stack.currentIndex(), 0)
        self.assertEqual(self.window.sidebar.item(0).text(), "Inbox / Triage")

        store = HistoryStore(self.db_path)
        deb_crit = build_deb(
            self.dl_dir / "flagged_1.0.0_amd64.deb",
            package="flaggedapp",
            version="1.0.0",
            files={"/opt/flagged/resources/app.asar": build_high_entropy_payload_asar(include_decrypt_js=True)},
        )
        rep = inspect_archive(deb_crit, query_apt=False)
        store.save_report(rep)

        build_deb(
            self.dl_dir / "unscanned_2.0.0_amd64.deb",
            package="unscannedapp",
            version="2.0.0",
            files={"/usr/share/unscanned/a.txt": b"hello"},
        )

        snap = build_inbox_snapshot(
            store,
            download_dirs=[self.dl_dir],
            query_apt=False,
            query_watcher=False,
        )
        snap.watcher_state = "active"
        snap.pending_apt_count = 3
        self.window.display_inbox_snapshot(snap)

        # 1. Top status strip
        self.assertEqual(self.window.inbox_watcher_badge.text(), "WATCHER: ACTIVE")
        self.assertIn("3 pending APT updates", self.window.inbox_updates_pill.text())
        self.assertIn("1 unscanned in Downloads", self.window.inbox_unscanned_pill.text())
        self.assertIn("1 FLAGGED", self.window.inbox_flagged_pill.text())

        # 2. Flagged items pinned first with plain-English reason
        self.assertFalse(self.window.inbox_flagged_table.isHidden())
        self.assertEqual(self.window.inbox_flagged_table.rowCount(), 1)
        self.assertIn("assets/stage.bin", self.window.inbox_flagged_table.item(0, 3).text())

        # 3. Unified waiting queue & 5. Recent audits populated
        self.assertEqual(self.window.inbox_queue_table.rowCount(), 2)
        self.assertEqual(self.window.inbox_recent_table.rowCount(), 1)

        # Double-clicking recent row drills down into Package Audit Report, and Back returns to Inbox
        self.window._open_recent_row(0, 0)
        self.assertEqual(self.window.overview_stack.currentIndex(), 1)
        self.assertIn("flaggedapp", self.window.pkg_title_label.text())
        self.assertTrue(self.window.rescan_report_btn.isEnabled())
        self.window.show_inbox_dashboard()
        self.assertEqual(self.window.overview_stack.currentIndex(), 0)

        # Auto-fit Flagged table height hugs 1 row and caps at 5 rows when 8 items exist
        h_one = self.window.inbox_flagged_table.maximumHeight()
        from doorscan.inbox import InboxFlaggedItem
        snap.flagged_items = [
            InboxFlaggedItem(
                package_name=f"pkg{i}",
                version="1.0",
                risk_level="HIGH",
                score=50,
                reason="Test reason",
                source="History",
            )
            for i in range(8)
        ]
        self.window.display_inbox_snapshot(snap)
        h_eight = self.window.inbox_flagged_table.maximumHeight()
        self.assertGreater(h_eight, h_one)
        self.assertLessEqual(h_eight, 210)


if __name__ == "__main__":
    unittest.main()
