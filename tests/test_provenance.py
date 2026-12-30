"""Tests for APT provenance parsing (.list, DEB822 .sources, apt-cache policy)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from doorscan.models import RepoClass
from doorscan.provenance import (
    load_apt_sources,
    parse_apt_policy,
    resolve_provenance,
)


class TestProvenance(unittest.TestCase):
    def test_parse_list_and_deb822_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            sources_dir = d / "sources.list.d"
            sources_dir.mkdir()

            (sources_dir / "ubuntu.sources").write_text(
                "Types: deb\n"
                "URIs: http://archive.ubuntu.com/ubuntu/\n"
                "Suites: noble noble-updates\n"
                "Components: main universe\n"
                "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n",
                encoding="utf-8",
            )
            (sources_dir / "vendor.sources").write_text(
                "Types: deb\n"
                "URIs: https://packages.vendor.example/apt\n"
                "Suites: stable\n"
                "Components: main\n"
                "Signed-By: /usr/share/keyrings/vendor.gpg\n",
                encoding="utf-8",
            )
            (sources_dir / "legacy.list").write_text(
                "deb [arch=amd64 signed-by=/etc/apt/keyrings/legacy.asc] https://repo.legacy.example/deb stable main\n",
                encoding="utf-8",
            )

            entries = load_apt_sources(sources_list=d / "missing.list", sources_dir=sources_dir)
            self.assertEqual(len(entries), 3)

            official_policy = parse_apt_policy(
                "curl:\n"
                "  Installed: 8.5.0-2ubuntu10.3\n"
                "  Candidate: 8.5.0-2ubuntu10.4\n"
                "  Version table:\n"
                "     8.5.0-2ubuntu10.4 500\n"
                "        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n"
            )
            prov_off = resolve_provenance(
                "curl",
                archive_format="deb",
                policy=official_policy,
                sources=entries,
                query_system=False,
            )
            self.assertEqual(prov_off.classification, RepoClass.OFFICIAL.value)
            self.assertEqual(prov_off.keyring, "/usr/share/keyrings/ubuntu-archive-keyring.gpg")

            vendor_policy = parse_apt_policy(
                "vendor-app:\n"
                "  Installed: 1.0.0\n"
                "  Candidate: 1.1.0\n"
                "  Version table:\n"
                "     1.1.0 500\n"
                "        500 https://packages.vendor.example/apt stable/main amd64 Packages\n"
            )
            prov_3p = resolve_provenance(
                "vendor-app",
                archive_format="deb",
                policy=vendor_policy,
                sources=entries,
                query_system=False,
            )
            self.assertEqual(prov_3p.classification, RepoClass.THIRD_PARTY.value)
            self.assertEqual(prov_3p.keyring, "/usr/share/keyrings/vendor.gpg")

            local_policy = parse_apt_policy(
                "side-loaded:\n"
                "  Installed: (none)\n"
                "  Candidate: (none)\n"
            )
            prov_local = resolve_provenance(
                "side-loaded",
                archive_format="deb",
                policy=local_policy,
                sources=entries,
                query_system=False,
            )
            self.assertEqual(prov_local.classification, RepoClass.LOCAL.value)


if __name__ == "__main__":
    unittest.main()
