"""Unit tests for pkexec action builders, validation, quarantine, streaming runner, and decisions."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

from doorscan.actions import (
    build_apt_update_command,
    build_flatpak_update_command,
    build_hold_command,
    build_install_deb_command,
    build_upgrade_apt_command,
    quarantine_archive,
    run_streaming_command,
)
from doorscan.inspector import inspect_archive
from doorscan.store import HistoryStore
from tests.helpers import build_deb


class TestActions(unittest.TestCase):
    def test_command_builders_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            deb = Path(tmp) / "pkg_1.0_amd64.deb"
            deb.write_bytes(b"fake")
            self.assertEqual(
                build_install_deb_command(deb),
                ["pkexec", "apt-get", "install", "-y", str(deb.resolve())],
            )
            txt = Path(tmp) / "not_a_deb.txt"
            txt.write_text("hi", encoding="utf-8")
            with self.assertRaises(ValueError):
                build_install_deb_command(txt)

        self.assertEqual(build_apt_update_command(), ["pkexec", "apt-get", "update"])
        self.assertEqual(
            build_upgrade_apt_command("curl"),
            ["pkexec", "apt-get", "install", "--only-upgrade", "-y", "curl"],
        )
        self.assertEqual(
            build_hold_command("claude-desktop", hold=True),
            ["pkexec", "apt-mark", "hold", "claude-desktop"],
        )
        self.assertEqual(
            build_hold_command("claude-desktop", hold=False),
            ["pkexec", "apt-mark", "unhold", "claude-desktop"],
        )
        with self.assertRaises(ValueError):
            build_upgrade_apt_command("curl; rm -rf /")
        with self.assertRaises(ValueError):
            build_hold_command("../evil")

        self.assertEqual(
            build_flatpak_update_command("com.example.App", branch="stable", installation="user"),
            ["flatpak", "update", "-y", "--user", "com.example.App//stable"],
        )
        with self.assertRaises(ValueError):
            build_flatpak_update_command("bad app;id")

    def test_quarantine_archive_moves_and_avoids_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            dl = d / "Downloads"
            q = d / "rejected"
            dl.mkdir()

            f1 = dl / "suspect.deb"
            f1.write_bytes(b"first")
            moved1 = quarantine_archive(f1, dest_dir=q)
            self.assertFalse(f1.exists())
            self.assertTrue(moved1.is_file())
            self.assertEqual(moved1.name, "suspect.deb")

            # Collision creates suspect_1.deb instead of clobbering
            f2 = dl / "suspect.deb"
            f2.write_bytes(b"second")
            moved2 = quarantine_archive(f2, dest_dir=q)
            self.assertEqual(moved2.name, "suspect_1.deb")
            self.assertEqual(moved1.read_bytes(), b"first")
            self.assertEqual(moved2.read_bytes(), b"second")

    def test_run_streaming_command(self) -> None:
        seen: list[str] = []
        res = run_streaming_command(
            "Test Echo",
            [sys.executable, "-c", "print('line1'); print('line2')"],
            on_line=seen.append,
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(seen, ["line1", "line2"])

    def test_store_decision_tracking_and_legacy_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            db_path = d / "legacy_schema.db"
            # Simulate an older history.db created before `decision` columns existed
            with sqlite3.connect(str(db_path)) as conn:
                conn.execute(
                    """
                    CREATE TABLE audits (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        package_name TEXT NOT NULL,
                        version TEXT NOT NULL,
                        archive_format TEXT NOT NULL,
                        archive_path TEXT NOT NULL,
                        sha256 TEXT NOT NULL UNIQUE,
                        inspected_at TEXT NOT NULL,
                        risk_level TEXT NOT NULL,
                        score INTEGER NOT NULL,
                        provenance_class TEXT NOT NULL,
                        report_json TEXT NOT NULL
                    )
                    """
                )
                conn.commit()

            store = HistoryStore(db_path)
            deb = build_deb(
                d / "dec_1.0.deb",
                package="decpkg",
                version="1.0",
                files={"/usr/share/decpkg/a.txt": b"x"},
            )
            r = inspect_archive(deb, query_apt=False)
            store.save_report(r)
            self.assertEqual(store.get_decision(r.metadata.sha256), "")

            self.assertTrue(store.set_decision(r.metadata.sha256, "approved"))
            self.assertEqual(store.get_decision(r.metadata.sha256), "approved")
            rows = store.list_history("decpkg")
            self.assertEqual(rows[0]["decision"], "approved")

            with self.assertRaises(ValueError):
                store.set_decision(r.metadata.sha256, "invalid_state")


if __name__ == "__main__":
    unittest.main()
