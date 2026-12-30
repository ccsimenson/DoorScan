"""Tests for SQLite local history store and auto-diff lookup."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from doorscan.inspector import inspect_archive
from doorscan.store import HistoryStore
from tests.helpers import build_deb


class TestHistoryStore(unittest.TestCase):
    def test_save_dedup_and_get_latest_previous(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            store = HistoryStore(d / "history.db")

            deb1 = build_deb(
                d / "pkg_1.0.deb",
                package="samplepkg",
                version="1.0",
                files={"/usr/share/samplepkg/hello.txt": b"v1"},
            )
            deb2 = build_deb(
                d / "pkg_1.1.deb",
                package="samplepkg",
                version="1.1",
                files={"/usr/share/samplepkg/hello.txt": b"v2 updated"},
            )

            r1 = inspect_archive(deb1, query_apt=False)
            store.save_report(r1)
            # Re-saving identical SHA-256 deduplicates
            store.save_report(r1)
            self.assertEqual(len(store.list_history("samplepkg")), 1)

            r2_initial = inspect_archive(deb2, query_apt=False)
            prev = store.get_latest_previous("samplepkg", exclude_sha256=r2_initial.metadata.sha256)
            self.assertIsNotNone(prev)
            assert prev is not None
            self.assertEqual(prev.metadata.version, "1.0")

            r2 = inspect_archive(deb2, previous_report=prev, query_apt=False)
            self.assertIsNotNone(r2.diff)
            assert r2.diff is not None
            self.assertEqual(r2.diff.previous_version, "1.0")
            store.save_report(r2)

            rows = store.list_history("samplepkg")
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["version"], "1.1")

            loaded = store.get_by_sha256(r2.metadata.sha256)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.metadata.version, "1.1")

    def test_reads_legacy_uncompressed_text_rows(self) -> None:
        import json
        import sqlite3

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            db_path = d / "legacy.db"
            store = HistoryStore(db_path)
            deb = build_deb(
                d / "leg_1.0.deb",
                package="legacypkg",
                version="1.0",
                files={"/usr/share/legacypkg/a.txt": b"hi"},
            )
            r = inspect_archive(deb, query_apt=False)
            with sqlite3.connect(str(db_path)) as conn:
                conn.execute(
                    """
                    INSERT INTO audits (
                        package_name, version, archive_format, archive_path,
                        sha256, inspected_at, risk_level, score, provenance_class, report_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r.metadata.name,
                        r.metadata.version,
                        r.metadata.archive_format,
                        r.metadata.archive_path,
                        r.metadata.sha256,
                        r.inspected_at,
                        r.risk_level,
                        r.score,
                        r.provenance.classification,
                        json.dumps(r.to_dict()),
                    ),
                )
                conn.commit()
            loaded = store.get_by_sha256(r.metadata.sha256)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.metadata.name, "legacypkg")


if __name__ == "__main__":
    unittest.main()
