"""Tests for APT checker, DPkg::Pre-Install-Pkgs warn-only hook, and inotify watcher."""

from __future__ import annotations

import io
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

from doorscan.apt import find_cached_debs, parse_apt_upgradable_output
from doorscan.cli import main as cli_main, parse_dpkg_pre_install_stream
from doorscan.store import HistoryStore
from doorscan.watcher import (
    IN_CLOSE_WRITE,
    LinuxInotifyWatcher,
    audit_incoming_file,
    parse_inotify_buffer,
    should_audit_path,
)
from tests.helpers import build_deb, build_high_entropy_payload_asar


class TestAptAndWatcher(unittest.TestCase):
    def test_parse_apt_upgradable_output(self) -> None:
        sample = (
            "Listing... Done\n"
            "curl/noble-updates 8.5.0-2ubuntu10.4 amd64 [upgradable from: 8.5.0-2ubuntu10.3]\n"
            "google-chrome-stable/stable 132.0.6834.83-1 amd64 [upgradable from: 131.0.6778.264-1]\n"
        )
        parsed = parse_apt_upgradable_output(sample)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["name"], "curl")
        self.assertEqual(parsed[0]["candidate_version"], "8.5.0-2ubuntu10.4")
        self.assertEqual(parsed[1]["current_version"], "131.0.6778.264-1")

    def test_find_cached_debs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            p = d / "demo-pkg_1.0.0_amd64.deb"
            p.write_bytes(b"fake")
            found = find_cached_debs(d)
            self.assertEqual(found.get("demo-pkg"), p)

    def test_parse_dpkg_pre_install_v2_stream(self) -> None:
        lines = [
            "VERSION 2",
            "APT::Architecture=amd64",
            "",
            "/var/cache/apt/archives/foo_1.0_amd64.deb",
            "/var/cache/apt/archives/bar_2.0_amd64.deb",
        ]
        paths = parse_dpkg_pre_install_stream(lines)
        self.assertEqual(
            paths,
            [
                Path("/var/cache/apt/archives/foo_1.0_amd64.deb"),
                Path("/var/cache/apt/archives/bar_2.0_amd64.deb"),
            ],
        )

    def test_apt_hook_warn_only_never_prompts_on_non_tty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            high_risk_deb = build_deb(
                d / "risky_1.0.0_amd64.deb",
                package="risky-app",
                version="1.0.0",
                files={"/opt/risky/resources/app.asar": build_high_entropy_payload_asar(include_decrypt_js=True)},
            )
            fake_stdin = io.StringIO(f"VERSION 2\nAPT::Architecture=amd64\n\n{high_risk_deb}\n")
            fake_stderr = io.StringIO()
            with mock.patch("sys.stdin", fake_stdin), mock.patch("sys.stderr", fake_stderr):
                # Even if --interactive is passed, non-TTY stdin MUST NOT prompt or block!
                rc = cli_main(["apt-hook", "--interactive", "--no-apt", "--db", str(d / "h.db")])
            self.assertEqual(rc, 0)
            self.assertIn("ASAR-ENC-002", fake_stderr.getvalue())

    def test_watcher_filters_temp_files(self) -> None:
        self.assertTrue(should_audit_path("/home/user/Downloads/app.deb"))
        self.assertTrue(should_audit_path("/home/user/Downloads/app-1.0.tar.gz"))
        self.assertTrue(should_audit_path("/home/user/Downloads/app-1.0.tar.zst"))
        self.assertFalse(should_audit_path("/home/user/Downloads/app.deb.crdownload"))
        self.assertFalse(should_audit_path("/home/user/Downloads/app.tar.gz.part"))
        self.assertFalse(should_audit_path("/home/user/Downloads/.hidden.deb"))
        self.assertFalse(should_audit_path("/home/user/Downloads/notes.pdf"))

    def test_parse_inotify_buffer(self) -> None:
        name = b"test.deb\x00\x00\x00\x00"
        buf = struct.pack("<iIII", 1, IN_CLOSE_WRITE, 0, len(name)) + name
        events = parse_inotify_buffer(buf)
        self.assertEqual(events, [(1, IN_CLOSE_WRITE, "test.deb")])

    def test_live_linux_inotify_watcher_and_audit_incoming(self) -> None:
        import errno

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            watch_dir = d / "Downloads"
            watch_dir.mkdir()
            store = HistoryStore(d / "history.db")

            deb_path: Path | None = None
            try:
                with LinuxInotifyWatcher([watch_dir]) as watcher:
                    deb_path = build_deb(
                        watch_dir / "incoming_1.0.deb",
                        package="incoming-pkg",
                        version="1.0",
                        files={"/usr/share/incoming/readme.txt": b"hello"},
                    )
                    events = watcher.poll_events(timeout=1.0)
                    self.assertIn(deb_path.resolve(), events)
            except OSError as exc:
                if exc.errno != errno.EMFILE:
                    raise
                # Host fs.inotify.max_user_instances is momentarily saturated; still verify audit_incoming_file
                deb_path = build_deb(
                    watch_dir / "incoming_1.0.deb",
                    package="incoming-pkg",
                    version="1.0",
                    files={"/usr/share/incoming/readme.txt": b"hello"},
                )

            assert deb_path is not None
            report = audit_incoming_file(deb_path, store, notify=False, query_apt=False)
            self.assertIsNotNone(report)
            assert report is not None
            self.assertEqual(report.metadata.name, "incoming-pkg")
            self.assertEqual(len(store.list_history("incoming-pkg")), 1)


if __name__ == "__main__":
    unittest.main()
