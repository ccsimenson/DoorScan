"""Unit tests for Flatpak permission parsing/diffing/risk rules and Downloads scanner."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from doorscan.downloads import scan_download_directories
from doorscan.flatpak import (
    diff_flatpak_permissions,
    evaluate_flatpak_permissions,
    parse_flatpak_list_tsv,
    parse_flatpak_permissions,
    parse_flatpak_updates_tsv,
)
from doorscan.inspector import inspect_archive
from doorscan.models import Severity
from doorscan.store import HistoryStore
from tests.helpers import build_deb, build_tarball


class TestFlatpakPermissions(unittest.TestCase):
    def test_parse_flatpak_ini_permissions(self) -> None:
        ini = (
            "[Context]\n"
            "shared=network;ipc;\n"
            "sockets=wayland;fallback-x11;pulseaudio;\n"
            "devices=dri;\n"
            "filesystems=xdg-download;!host;\n"
            "\n"
            "[Session Bus Policy]\n"
            "org.freedesktop.Notifications=talk\n"
            "org.freedesktop.Flatpak=none\n"
            "\n"
            "[System Bus Policy]\n"
            "org.freedesktop.UDisks2=talk\n"
        )
        perms = parse_flatpak_permissions(ini)
        tokens = perms.to_tokens()
        self.assertIn("share=network", tokens)
        self.assertIn("socket=wayland", tokens)
        self.assertIn("filesystem=xdg-download", tokens)
        # Negated `!host` and `=none` bus policies must NOT be treated as granted permissions
        self.assertNotIn("filesystem=!host", tokens)
        self.assertNotIn("filesystem=host", tokens)
        self.assertNotIn("none-name=org.freedesktop.Flatpak", tokens)
        self.assertIn("talk-name=org.freedesktop.Notifications", tokens)
        self.assertIn("system-talk-name=org.freedesktop.UDisks2", tokens)

    def test_permission_diff_escalates_on_newly_added_host_and_dbus(self) -> None:
        cur = parse_flatpak_permissions(
            "[Context]\nshared=network;\nsockets=wayland;\nfilesystems=xdg-download;\n"
        )
        inc = parse_flatpak_permissions(
            "[Context]\n"
            "shared=network;\n"
            "sockets=wayland;ssh-auth;\n"
            "devices=all;\n"
            "filesystems=xdg-download;host;\n"
            "[Session Bus Policy]\n"
            "org.freedesktop.Flatpak=talk\n"
        )
        pdiff = diff_flatpak_permissions(cur, inc, app_id="org.example.App")
        self.assertIn("filesystem=host", pdiff.added)
        self.assertIn("device=all", pdiff.added)
        self.assertIn("socket=ssh-auth", pdiff.added)
        self.assertIn("talk-name=org.freedesktop.Flatpak", pdiff.added)
        self.assertEqual(pdiff.removed, [])

        rule_ids = {f.rule_id for f in pdiff.findings}
        for expected in ("FPK-FS-001", "FPK-BUS-001", "FPK-DEV-001", "FPK-SOCK-001", "FPK-ESC-001"):
            self.assertIn(expected, rule_ids)
        self.assertEqual(pdiff.risk_level, Severity.CRITICAL.value)

    def test_permission_diff_clean_when_permissions_unchanged_or_reduced(self) -> None:
        cur = parse_flatpak_permissions("[Context]\nshared=network;\nfilesystems=home;\n")
        inc = parse_flatpak_permissions("[Context]\nshared=network;\n")
        pdiff = diff_flatpak_permissions(cur, inc, app_id="org.example.Clean")
        self.assertEqual(pdiff.added, [])
        self.assertEqual(pdiff.removed, ["filesystem=home"])
        self.assertEqual(pdiff.score, 0)
        self.assertEqual(pdiff.risk_level, Severity.LOW.value)

    def test_evaluate_baseline_permissions_and_tsv_parsers(self) -> None:
        perms = parse_flatpak_permissions(
            "[Context]\nshared=network;\ndevices=all;\nfilesystems=home;\n"
        )
        findings, score, level = evaluate_flatpak_permissions(perms, app_id="org.example.Tool")
        self.assertEqual({f.rule_id for f in findings}, {"FPK-FS-002", "FPK-DEV-001", "FPK-NET-001"})
        self.assertEqual(score, 60)
        self.assertEqual(level, Severity.HIGH.value)

        installed = parse_flatpak_list_tsv(
            "com.example.App\tExample\t1.2.0\tstable\tflathub\tsystem\tabc123\n"
        )
        self.assertEqual(len(installed), 1)
        self.assertEqual(installed[0]["app_id"], "com.example.App")

        updates = parse_flatpak_updates_tsv(
            "com.example.App\tExample\t1.3.0\tstable\tflathub\tdef456\n",
            installation="system",
        )
        self.assertEqual(len(updates), 1)
        self.assertEqual(updates[0]["candidate_version"], "1.3.0")


class TestDownloadsScanner(unittest.TestCase):
    def test_scans_downloads_and_matches_history_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            dl = d / "Downloads"
            deb_sub = dl / "deb_files"
            gz_sub = dl / "gz_files"
            deb_sub.mkdir(parents=True)
            gz_sub.mkdir(parents=True)
            store = HistoryStore(d / "history.db")

            # Audited v1 in Downloads/deb_files
            deb1 = build_deb(
                deb_sub / "myapp_1.0.0_amd64.deb",
                package="myapp",
                version="1.0.0",
                files={"/usr/share/myapp/a.txt": b"v1"},
            )
            r1 = inspect_archive(deb1, query_apt=False)
            store.save_report(r1)

            # Unaudited v2 in Downloads + temp browser download that must be ignored
            deb2 = build_deb(
                dl / "myapp_1.1.0_amd64.deb",
                package="myapp",
                version="1.1.0",
                files={"/usr/share/myapp/a.txt": b"v2"},
            )
            (dl / "partial.deb.crdownload").write_bytes(b"incomplete")
            tar1 = build_tarball(gz_sub / "tool-2.0.0.tar.zst", {"tool/bin/run": b"#!/bin/sh\n"}, fmt="tar.zst")

            items = scan_download_directories([dl, deb_sub, gz_sub], store=store)
            by_name = {it.filename: it for it in items}

            self.assertEqual(set(by_name.keys()), {deb1.name, deb2.name, tar1.name})
            self.assertEqual(by_name[deb1.name].status, "audited")
            self.assertEqual(by_name[deb1.name].risk_level, Severity.LOW.value)
            self.assertEqual(by_name[deb2.name].status, "new")
            self.assertTrue(by_name[deb2.name].has_previous_version)
            self.assertEqual(by_name[deb2.name].previous_version, "1.0.0")
            self.assertEqual(by_name[tar1.name].archive_format, "tar.zst")

    def test_guess_name_version_vendor_deb_quirks(self) -> None:
        from doorscan.downloads import guess_name_version_from_filename

        cases = [
            ("LM-Studio-0.4.26-4-x64.deb", ("LM-Studio", "0.4.26-4")),
            ("discord-1.0.141.deb", ("discord", "1.0.141")),
            ("epson-pc-fax2-1.0.1x86_64.deb", ("epson-pc-fax2", "1.0.1")),
            ("cursor_3.0.16_amd64.deb", ("cursor", "3.0.16")),
            ("code_1.143.1-1792691907_amd64.deb", ("code", "1.143.1-1792691907")),
            ("epson-inkjet-printer-escpr2_1.2.44-1_amd64.deb", ("epson-inkjet-printer-escpr2", "1.2.44-1")),
            ("Zenflow.deb", ("Zenflow", "unknown")),
            ("docker-desktop-amd64.deb", ("docker-desktop", "unknown")),
            ("ProtonMail-desktop-beta.deb", ("ProtonMail-desktop-beta", "unknown")),
        ]
        for filename, expected in cases:
            with self.subTest(filename=filename):
                self.assertEqual(guess_name_version_from_filename(Path(filename), "deb"), expected)

    def test_dpkg_installed_status_classification_in_downloads(self) -> None:
        from doorscan.provenance import classify_install_relation, parse_dpkg_installed_tsv

        parsed = parse_dpkg_installed_tsv(
            "myapp\tinstall ok installed\t1.0.0\n"
            "removedpkg\tdeinstall ok config-files\t2.0.0\n"
        )
        self.assertEqual(parsed, {"myapp": "1.0.0"})
        self.assertEqual(classify_install_relation("1.0.0", "1.0.0"), "installed_same")
        self.assertEqual(classify_install_relation("1.1.0", "1.0.0"), "upgrade")
        self.assertEqual(classify_install_relation("0.9.0", "1.0.0"), "older")
        self.assertEqual(classify_install_relation("1.0.0", ""), "not_installed")

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            dl = d / "Downloads"
            dl.mkdir()
            build_deb(dl / "myapp_1.0.0_amd64.deb", package="myapp", version="1.0.0", files={"/usr/share/m/a": b"1"})
            build_deb(dl / "myapp_1.1.0_amd64.deb", package="myapp", version="1.1.0", files={"/usr/share/m/a": b"2"})
            build_deb(dl / "other_2.0.0_amd64.deb", package="other", version="2.0.0", files={"/usr/share/o/a": b"3"})

            items = scan_download_directories(
                [dl],
                store=None,
                installed_map={"myapp": "1.0.0", "other": "3.0.0"},
            )
            by_name = {it.filename: it for it in items}
            self.assertEqual(by_name["myapp_1.0.0_amd64.deb"].install_status, "installed_same")
            self.assertEqual(by_name["myapp_1.1.0_amd64.deb"].install_status, "upgrade")
            self.assertEqual(by_name["other_2.0.0_amd64.deb"].install_status, "older")


if __name__ == "__main__":
    unittest.main()
