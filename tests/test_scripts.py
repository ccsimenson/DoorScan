"""Tests for maintainer script pattern scanning and unified diffing."""

from __future__ import annotations

import unittest

from doorscan.scripts import analyze_script, diff_scripts


class TestMaintainerScripts(unittest.TestCase):
    def test_detects_risky_patterns_and_ignores_comments(self) -> None:
        script = "\n".join(
            [
                "#!/bin/sh",
                "# Comment mentioning curl and /etc/apt/sources.list.d should be ignored",
                "set -e",
                "curl -fsSL https://example.com/key.gpg > /etc/apt/sources.list.d/vendor.list",
                "chmod u+s /usr/local/bin/helper",
                "systemctl enable vendor-agent.service",
                "useradd -r vendoruser",
            ]
        )
        info = analyze_script("postinst", script)
        ids = {f.rule_id for f in info.findings}
        self.assertIn("SCR-APT-001", ids)
        self.assertIn("SCR-NET-001", ids)
        self.assertIn("SCR-SUID-001", ids)
        self.assertIn("SCR-PERSIST-001", ids)
        self.assertIn("SCR-USER-001", ids)
        # Ensure comment line 2 never triggered
        self.assertTrue(all(f.line != 2 for f in info.findings))

    def test_groups_repeated_rule_hits_into_compact_line_ranges(self) -> None:
        script = "\n".join(
            [
                "#!/bin/sh",
                "APT_KEYRING=/usr/share/keyrings/vendor.asc",
                "APT_SRC=/etc/apt/sources.list.d/vendor.list",
                "echo ok",
                "ls /etc/apt/sources.list",
                "ls /etc/apt/sources.list.d/*.list",
                "ls /etc/apt/sources.list.d/*.sources",
            ]
        )
        info = analyze_script("postinst", script)
        apt_findings = [f for f in info.findings if f.rule_id == "SCR-APT-001"]
        self.assertEqual(len(apt_findings), 1)
        self.assertIn("2-3, 5-7", apt_findings[0].detail)
        self.assertIn("+4 more", apt_findings[0].evidence or "")

    def test_diff_scripts(self) -> None:
        old = {"postinst": analyze_script("postinst", "#!/bin/sh\necho v1\n")}
        new = {
            "postinst": analyze_script("postinst", "#!/bin/sh\necho v2\nsystemctl enable demo.service\n"),
            "prerm": analyze_script("prerm", "#!/bin/sh\nsystemctl stop demo.service\n"),
        }
        diffs = {d.name: d for d in diff_scripts(old, new)}
        self.assertEqual(diffs["postinst"].status, "modified")
        self.assertIn("systemctl enable demo.service", diffs["postinst"].added_lines)
        self.assertEqual(diffs["prerm"].status, "added")


if __name__ == "__main__":
    unittest.main()
