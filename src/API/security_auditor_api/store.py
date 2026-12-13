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
                CREATE TABLE IF NOT EXISTS remediation_workflow (
                    finding_id TEXT PRIMARY KEY REFERENCES findings(finding_id) ON DELETE CASCADE,
                    status TEXT NOT NULL CHECK(status IN ('Open','In Progress','Resolved','Accepted Risk','Suppressed')),
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    expires_at TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS remediation_workflow_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id TEXT NOT NULL REFERENCES findings(finding_id) ON DELETE CASCADE,
                    status TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    expires_at TEXT,
                    created_at TEXT NOT NULL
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

    def set_remediation(self, finding_id: str, status: str, actor: str, reason: str,
                        expires_at: str | None = None) -> dict[str, str | None] | None:
        from datetime import datetime, timezone

        updated_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as connection:
            exists = connection.execute("SELECT 1 FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            if not exists:
                return None
            connection.execute(
                "INSERT INTO remediation_workflow(finding_id,status,actor,reason,expires_at,updated_at) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(finding_id) DO UPDATE SET status=excluded.status,actor=excluded.actor,reason=excluded.reason,expires_at=excluded.expires_at,updated_at=excluded.updated_at",
                (finding_id, status, actor, reason, expires_at, updated_at),
            )
            connection.execute(
                "INSERT INTO remediation_workflow_events(finding_id,status,actor,reason,expires_at,created_at) VALUES(?,?,?,?,?,?)",
                (finding_id, status, actor, reason, expires_at, updated_at),
            )
        return {"status": status, "actor": actor, "reason": reason, "expiresAt": expires_at, "updatedAt": updated_at}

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
            remediation = connection.execute(
                "SELECT f.finding_id,w.status,w.actor,w.reason,w.expires_at,w.updated_at FROM findings f "
                "LEFT JOIN remediation_workflow w ON w.finding_id=f.finding_id WHERE f.scan_id=?", (scan_id,)
            ).fetchall()
            remediation_events = connection.execute(
                "SELECT e.finding_id,e.status,e.actor,e.reason,e.expires_at,e.created_at FROM remediation_workflow_events e "
                "JOIN findings f ON f.finding_id=e.finding_id WHERE f.scan_id=? ORDER BY e.event_id", (scan_id,)
            ).fetchall()
        review_map = {r[0]: {"decision": r[1], "reviewer": r[2], "reason": r[3], "reviewedAt": r[4]} for r in reviews if r[1]}
        remediation_map = {r[0]: {"status": r[1] or "Open", "actor": r[2], "reason": r[3],
                                  "expiresAt": r[4], "updatedAt": r[5]} for r in remediation}
        event_map: dict[str, list[dict[str, Any]]] = {}
        for event in remediation_events:
            event_map.setdefault(event[0], []).append({"status": event[1], "actor": event[2], "reason": event[3],
                                                        "expiresAt": event[4], "createdAt": event[5]})
        for finding in scan["findings"]:
            review = review_map.get(finding["id"])
            finding["reviewStatus"] = review["decision"] if review else "Pending"
            if review:
                finding["review"] = review
            finding["remediation"] = remediation_map[finding["id"]]
            finding["remediationHistory"] = event_map.get(finding["id"], [])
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
