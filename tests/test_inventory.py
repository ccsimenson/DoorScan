"""Tests for file inventory, persistence paths, SUID/SGID, and path traversal safety."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from doorscan.inspector import inspect_archive
from doorscan.inventory import detect_persistence_tags, normalize_archive_path
from doorscan.models import Severity
from tests.helpers import build_tarball, make_elf64_binary


class TestInventory(unittest.TestCase):
    def test_persistence_tags(self) -> None:
        self.assertIn("systemd", detect_persistence_tags("/etc/systemd/system/foo.service"))
        self.assertIn("autostart", detect_persistence_tags("/etc/xdg/autostart/foo.desktop"))
        self.assertIn("cron", detect_persistence_tags("/etc/cron.d/foo"))
        self.assertIn("dbus", detect_persistence_tags("/usr/share/dbus-1/system-services/foo.service"))
        self.assertIn("polkit", detect_persistence_tags("/usr/share/polkit-1/actions/foo.policy"))
        self.assertIn("udev", detect_persistence_tags("/etc/udev/rules.d/99-foo.rules"))
        self.assertEqual(detect_persistence_tags("/usr/share/doc/foo/README"), [])

    def test_unsafe_path_detection(self) -> None:
        _, unsafe = normalize_archive_path("../../etc/cron.d/evil")
        self.assertTrue(unsafe)
        norm, safe = normalize_archive_path("./usr/bin/tool")
        self.assertFalse(safe)
        self.assertEqual(norm, "/usr/bin/tool")

    def test_tarball_traversal_suid_and_elf_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = build_tarball(
                Path(tmp) / "sneaky-1.0.0.tar.gz",
                {
                    "../etc/cron.d/backdoor": b"* * * * * root /tmp/x\n",
                    "usr/bin/suid_tool": (make_elf64_binary(["main"]), 0o4755),
                    "etc/systemd/system/agent.service": b"[Unit]\nDescription=Agent\n",
                },
                fmt="tar.gz",
            )
            report = inspect_archive(tar_path, query_apt=False)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("PKG-TRAV-001", rule_ids)
            self.assertIn("PKG-SUID-001", rule_ids)
            self.assertIn("PKG-PERSIST-001", rule_ids)
            self.assertEqual(report.risk_level, Severity.CRITICAL.value)

            elf_entry = next(f for f in report.files if f.path == "/usr/bin/suid_tool")
            self.assertTrue(elf_entry.is_elf)
            self.assertTrue(elf_entry.is_suid)

    def test_standard_chrome_sandbox_downgraded_while_oversized_stays_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            # Standard 15 KB 04755 chrome-sandbox -> PKG-SUID-002 (INFO, +0)
            t_small = build_tarball(
                d / "electron-1.0.0.tar.gz",
                {"usr/lib/demo/chrome-sandbox": (make_elf64_binary(["main"], min_size=15 * 1024), 0o4755)},
            )
            r_small = inspect_archive(t_small, query_apt=False)
            ids_small = {f.rule_id for f in r_small.findings}
            self.assertIn("PKG-SUID-002", ids_small)
            self.assertNotIn("PKG-SUID-001", ids_small)
            self.assertEqual(r_small.score, 0)
            self.assertEqual(r_small.risk_level, Severity.LOW.value)

            # Oversized (>= 512 KB) chrome-sandbox -> stays PKG-SUID-001 (HIGH, +35)
            t_big = build_tarball(
                d / "electron-big-1.0.0.tar.gz",
                {"usr/lib/demo/chrome-sandbox": (make_elf64_binary(["main"], min_size=600 * 1024), 0o4755)},
            )
            r_big = inspect_archive(t_big, query_apt=False)
            ids_big = {f.rule_id for f in r_big.findings}
            self.assertIn("PKG-SUID-001", ids_big)
            self.assertNotIn("PKG-SUID-002", ids_big)
            self.assertEqual(r_big.score, 35)

    def test_license_rtf_and_wasm_in_resources_do_not_false_positive(self) -> None:
        from doorscan.inventory import is_benign_resource_file
        from tests.helpers import make_high_entropy_bytes

        self.assertTrue(is_benign_resource_file("/usr/share/code/resources/app/LICENSE.rtf"))
        self.assertTrue(is_benign_resource_file("/usr/share/code/resources/app/ThirdPartyNotices.txt"))

        with tempfile.TemporaryDirectory() as tmp:
            t = build_tarball(
                Path(tmp) / "wasm-res-1.0.0.tar.gz",
                {"opt/app/resources/vsda_bg.wasm": make_high_entropy_bytes(24 * 1024, seed=3)},
            )
            rep = inspect_archive(t, query_apt=False)
            ids = {f.rule_id for f in rep.findings}
            self.assertIn("ASAR-WASM-001", ids)
            self.assertNotIn("ASAR-ENC-001", ids)


if __name__ == "__main__":
    unittest.main()
