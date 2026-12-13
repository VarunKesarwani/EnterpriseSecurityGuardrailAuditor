from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any


class ScanStore:
    def __init__(self, database_path: Path):
        self.database_path = database_path
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    source_format TEXT NOT NULL,
                    resource_count INTEGER NOT NULL,
                    finding_count INTEGER NOT NULL,
                    risk_score INTEGER NOT NULL,
                    baseline_version TEXT NOT NULL,
                    scan_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    finding_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_findings_scan_id ON findings(scan_id);
                CREATE TABLE IF NOT EXISTS reviews (
                    finding_id TEXT PRIMARY KEY REFERENCES findings(finding_id) ON DELETE CASCADE,
                    decision TEXT NOT NULL CHECK(decision IN ('Approved','Rejected')),
                    reviewer TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    reviewed_at TEXT NOT NULL
                );
            """)

    def save_scan(self, source_format: str, scan: dict[str, Any]) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO scans(scan_id,source_format,resource_count,finding_count,risk_score,baseline_version,scan_json) VALUES(?,?,?,?,?,?,?)",
                (scan["scanId"], source_format, scan["resourceCount"], scan["findingCount"],
                 scan["riskScore"], scan["baselineVersion"], json.dumps(scan)),
            )
            for finding in scan["findings"]:
                connection.execute(
                    "INSERT INTO findings(finding_id,scan_id,rule_id,severity,finding_json) VALUES(?,?,?,?,?)",
                    (finding["id"], scan["scanId"], finding["ruleId"], finding["severity"], json.dumps(finding)),
                )

    def record_review(self, finding_id: str, decision: str, reviewer: str, reason: str) -> dict[str, str] | None:
        from datetime import datetime, timezone

        reviewed_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as connection:
            exists = connection.execute("SELECT 1 FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            if not exists:
                return None
            connection.execute(
                "INSERT INTO reviews(finding_id,decision,reviewer,reason,reviewed_at) VALUES(?,?,?,?,?) "
                "ON CONFLICT(finding_id) DO UPDATE SET decision=excluded.decision, reviewer=excluded.reviewer, reason=excluded.reason, reviewed_at=excluded.reviewed_at",
                (finding_id, decision, reviewer, reason, reviewed_at),
            )
        return {"decision": decision, "reviewer": reviewer, "reason": reason, "reviewedAt": reviewed_at}

    def list_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT scan_id,created_at,source_format,resource_count,finding_count,risk_score,baseline_version FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [{"scanId": r[0], "createdAt": r[1], "format": r[2], "resourceCount": r[3],
                 "findingCount": r[4], "riskScore": r[5], "baselineVersion": r[6]} for r in rows]

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute("SELECT scan_json FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
            if row is None:
                return None
            scan = json.loads(row[0])
            reviews = connection.execute(
                "SELECT f.finding_id,r.decision,r.reviewer,r.reason,r.reviewed_at FROM findings f "
                "LEFT JOIN reviews r ON r.finding_id=f.finding_id WHERE f.scan_id=?", (scan_id,)
            ).fetchall()
        review_map = {r[0]: {"decision": r[1], "reviewer": r[2], "reason": r[3], "reviewedAt": r[4]} for r in reviews if r[1]}
        for finding in scan["findings"]:
            review = review_map.get(finding["id"])
            finding["reviewStatus"] = review["decision"] if review else "Pending"
            if review:
                finding["review"] = review
        return scan

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute("SELECT finding_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        return json.loads(row[0]) if row else None

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
