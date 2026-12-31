"""SQLite local history store (~/.local/share/doorscan/history.db)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any
import zlib

from doorscan.models import AuditReport

VALID_DECISIONS: frozenset[str] = frozenset({"", "approved", "rejected", "held", "reviewed"})
TRIAGED_DECISIONS: frozenset[str] = frozenset({"approved", "rejected", "reviewed"})


def _encode_report_payload(report: AuditReport) -> bytes:
    """Serialize and zlib-compress an AuditReport for compact SQLite storage."""
    raw = json.dumps(report.to_dict(), separators=(",", ":")).encode("utf-8")
    return zlib.compress(raw, level=6)


def _decode_report_payload(raw: str | bytes | bytearray) -> AuditReport:
    """Decode either legacy plain-JSON TEXT or zlib-compressed BLOB payloads transparently."""
    if isinstance(raw, (bytes, bytearray)):
        text = zlib.decompress(raw).decode("utf-8")
    else:
        text = raw
    return AuditReport.from_dict(json.loads(text))


def default_db_path() -> Path:
    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data) if xdg_data else Path.home() / ".local" / "share"
    return base / "doorscan" / "history.db"


class HistoryStore:
    """SQLite-backed store remembering previously inspected package versions."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audits (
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
                    report_json TEXT NOT NULL,
                    decision TEXT NOT NULL DEFAULT '',
                    decision_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
            # In-place migration for existing history.db files created prior to decision tracking
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(audits)").fetchall()}
            if "decision" not in cols:
                conn.execute("ALTER TABLE audits ADD COLUMN decision TEXT NOT NULL DEFAULT ''")
            if "decision_at" not in cols:
                conn.execute("ALTER TABLE audits ADD COLUMN decision_at TEXT NOT NULL DEFAULT ''")
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_audits_pkg_time
                ON audits (package_name, id DESC)
                """
            )
            conn.commit()

    def save_report(self, report: AuditReport) -> int:
        """Persist an AuditReport (zlib-compressed), deduplicating by archive SHA-256."""
        payload = _encode_report_payload(report)
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audits (
                    package_name, version, archive_format, archive_path,
                    sha256, inspected_at, risk_level, score, provenance_class, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    package_name = excluded.package_name,
                    version = excluded.version,
                    archive_format = excluded.archive_format,
                    archive_path = excluded.archive_path,
                    inspected_at = excluded.inspected_at,
                    risk_level = excluded.risk_level,
                    score = excluded.score,
                    provenance_class = excluded.provenance_class,
                    report_json = excluded.report_json
                """,
                (
                    report.metadata.name,
                    report.metadata.version,
                    report.metadata.archive_format,
                    report.metadata.archive_path,
                    report.metadata.sha256,
                    report.inspected_at,
                    report.risk_level,
                    report.score,
                    report.provenance.classification,
                    payload,
                ),
            )
            conn.commit()
            return int(cur.lastrowid or 0)

    def get_latest_previous(
        self,
        package_name: str,
        exclude_sha256: str = "",
        archive_format: str = "",
    ) -> AuditReport | None:
        """Return the most recently saved snapshot for package_name (optionally matching archive_format)."""
        clauses = ["package_name = ?"]
        params: list[Any] = [package_name]
        if exclude_sha256:
            clauses.append("sha256 != ?")
            params.append(exclude_sha256)
        if archive_format:
            clauses.append("archive_format = ?")
            params.append(archive_format)
        where_sql = " AND ".join(clauses)
        with self._connect() as conn:
            row = conn.execute(
                f"""
                SELECT report_json FROM audits
                WHERE {where_sql}
                ORDER BY id DESC LIMIT 1
                """,
                params,
            ).fetchone()
        if not row:
            return None
        return _decode_report_payload(row["report_json"])

    def get_by_sha256(self, sha256: str) -> AuditReport | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM audits WHERE sha256 = ?",
                (sha256,),
            ).fetchone()
        if not row:
            return None
        return _decode_report_payload(row["report_json"])

    def get_by_id(self, entry_id: int) -> AuditReport | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM audits WHERE id = ?",
                (entry_id,),
            ).fetchone()
        if not row:
            return None
        return _decode_report_payload(row["report_json"])

    def delete_entry(self, entry_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM audits WHERE id = ?", (entry_id,))
            conn.commit()
            return cur.rowcount > 0

    def set_decision(self, sha256: str, decision: str) -> bool:
        """Record a user audit decision ('approved', 'rejected', 'held', or '') for sha256."""
        norm = decision.strip().lower()
        if norm not in VALID_DECISIONS:
            raise ValueError(f"Invalid decision: {decision!r}")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds") if norm else ""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE audits SET decision = ?, decision_at = ? WHERE sha256 = ?",
                (norm, now, sha256),
            )
            conn.commit()
            return cur.rowcount > 0

    def get_decision(self, sha256: str) -> str:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT decision FROM audits WHERE sha256 = ?",
                (sha256,),
            ).fetchone()
        return str(row["decision"]) if row else ""

    def get_previous_before_id(self, package_name: str, entry_id: int) -> AuditReport | None:
        """Return the most recent earlier snapshot for package_name prior to entry_id."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT report_json FROM audits
                WHERE package_name = ? AND id < ?
                ORDER BY id DESC LIMIT 1
                """,
                (package_name, entry_id),
            ).fetchone()
        if not row:
            return None
        return _decode_report_payload(row["report_json"])

    def list_history(
        self,
        package_name: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if package_name:
                rows = conn.execute(
                    """
                    SELECT id, package_name, version, archive_format, archive_path,
                           sha256, inspected_at, risk_level, score, provenance_class,
                           decision, decision_at
                    FROM audits
                    WHERE package_name = ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (package_name, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, package_name, version, archive_format, archive_path,
                           sha256, inspected_at, risk_level, score, provenance_class,
                           decision, decision_at
                    FROM audits
                    ORDER BY id DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]
