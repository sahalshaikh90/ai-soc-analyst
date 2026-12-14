"""Repository layer: ALL SQL in the platform lives here.

Agents and the API never build SQL strings themselves; they call these
functions. This keeps queries consistent and makes persistence easy to mock
in tests (the design proposal, Chapter 8.2).
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.db.database import get_connection, init_db

from app.models.contracts import (
    Incident,
    InvestigationResult,
    NormalizedLogEntries,
    NormalizedLogRecord,
    ReportRef,
    Severity,
    ThreatAlert,
)


def _iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat() if dt else None


class Repository:
    """Thin data-access facade over one SQLite file."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        init_db(self.db_path)

    def _conn(self) -> sqlite3.Connection:
        return get_connection(self.db_path)

    # ── uploads ──────────────────────────────────────────────────────────
    def find_upload_by_hash(self, sha256: str) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM uploads WHERE sha256 = ?", (sha256,)
            ).fetchone()
        return dict(row) if row else None

    def create_upload(
        self, original_name: str, size_bytes: int, sha256: str, stored_path: str
    ) -> int:
        with self._conn() as c:
            cur = c.execute(
                "INSERT INTO uploads (original_name, size_bytes, sha256, stored_path)"
                " VALUES (?, ?, ?, ?)",
                (original_name, size_bytes, sha256, stored_path),
            )
            return cur.lastrowid

    def get_upload(self, upload_id: int) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM uploads WHERE id = ?", (upload_id,)
            ).fetchone()
        return dict(row) if row else None

    # ── security logs ────────────────────────────────────────────────────
    def insert_log_records(
        self, upload_id: int, entries: NormalizedLogEntries, batch: int = 500
    ) -> int:
        rows = [
            (
                upload_id,
                _iso(r.timestamp),
                r.source_ip,
                r.username,
                r.event_type.value,
                r.outcome.value,
                r.raw_line,
                r.line_number,
            )
            for r in entries.records
        ]
        with self._conn() as c:
            c.executemany(
                "INSERT INTO security_logs (upload_id, log_timestamp, source_ip,"
                " username, event_type, outcome, raw_line, line_number)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
        return len(rows)

    def get_records_for_incident(
        self, ips: List[str], usernames: List[str], limit: int = 2000
    ) -> List[NormalizedLogRecord]:
        """Correlation query used by the Investigation Agent."""
        if not ips and not usernames:
            return []
        conds, params = [], []
        if ips:
            conds.append(
                "source_ip IN (%s)" % ",".join("?" * len(ips))
            )
            params.extend(ips)
        if usernames:
            conds.append(
                "username IN (%s)" % ",".join("?" * len(usernames))
            )
            params.extend(usernames)
        sql = (
            "SELECT * FROM security_logs WHERE "
            + " OR ".join(conds)
            + " ORDER BY log_timestamp LIMIT ?"
        )
        params.append(limit)
        with self._conn() as c:
            rows = c.execute(sql, params).fetchall()
        return [
            NormalizedLogRecord(
                timestamp=datetime.fromisoformat(r["log_timestamp"]),
                source_ip=r["source_ip"] or "",
                username=r["username"] or "",
                event_type=r["event_type"],
                outcome=r["outcome"],
                raw_line=r["raw_line"] or "",
                line_number=r["line_number"] or 0,
            )
            for r in rows
        ]

    def count_logs(self) -> int:
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0]

    # ── incidents ────────────────────────────────────────────────────────
    def next_incident_id(self) -> str:
        today = datetime.now().strftime("%Y%m%d")
        prefix = f"INC-{today}-"
        with self._conn() as c:
            row = c.execute(
                "SELECT incident_id FROM incidents WHERE incident_id LIKE ?"
                " ORDER BY incident_id DESC LIMIT 1",
                (prefix + "%",),
            ).fetchone()
        seq = int(row["incident_id"].rsplit("-", 1)[1]) + 1 if row else 1
        return f"{prefix}{seq:04d}"

    def create_incident(
        self, incident_id: str, upload_id: int, title: str, severity: Severity
    ) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO incidents (incident_id, upload_id, title, severity,"
                " status) VALUES (?, ?, ?, ?, 'investigating')",
                (incident_id, upload_id, title, severity.value),
            )

    def update_incident_status(self, incident_id: str, status: str) -> None:
        with self._conn() as c:
            c.execute(
                "UPDATE incidents SET status = ? WHERE incident_id = ?",
                (status, incident_id),
            )

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_incidents(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        sql, params = "SELECT * FROM incidents", []
        conds = []
        if status:
            conds.append("status = ?")
            params.append(status)
        if severity:
            conds.append("severity = ?")
            params.append(severity)
        if conds:
            sql += " WHERE " + " AND ".join(conds)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql, params).fetchall()]

    # ── detected threats ─────────────────────────────────────────────────
    def insert_threats(
        self, alerts: List[ThreatAlert], upload_id: int
    ) -> None:
        rows = [
            (
                a.alert_id,
                upload_id,
                None,  # incident link set later by grouping
                a.rule_id,
                a.threat_type,
                a.severity.value,
                a.source_ip,
                a.username,
                a.event_count,
                _iso(a.first_seen),
                _iso(a.last_seen),
                a.reason,
                json.dumps(a.evidence_line_numbers),
                int(a.anomaly),
            )
            for a in alerts
        ]
        with self._conn() as c:
            c.executemany(
                "INSERT OR REPLACE INTO detected_threats (alert_id, upload_id,"
                " incident_id, rule_id, threat_type, severity, source_ip,"
                " username, event_count, first_seen, last_seen, reason,"
                " evidence_line_numbers, anomaly) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )

    def link_threats_to_incident(self, incident_id: str, alert_ids: List[str]) -> None:
        with self._conn() as c:
            c.executemany(
                "UPDATE detected_threats SET incident_id = ? WHERE alert_id = ?",
                [(incident_id, aid) for aid in alert_ids],
            )

    def get_alerts_for_incident(self, incident_id: str) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM detected_threats WHERE incident_id = ?"
                " ORDER BY severity DESC, created_at",
                (incident_id,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["evidence_line_numbers"] = json.loads(
                d.get("evidence_line_numbers") or "[]"
            )
            out.append(d)
        return out

    def count_threats(self) -> int:
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM detected_threats").fetchone()[0]

    def suspicious_ips(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT source_ip, COUNT(*) AS alert_count,"
                " SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END)"
                "   AS high_count,"
                " MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen"
                " FROM detected_threats WHERE source_ip IS NOT NULL"
                " GROUP BY source_ip ORDER BY alert_count DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def threat_counts_by_severity(self) -> Dict[str, int]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT severity, COUNT(*) AS n FROM detected_threats"
                " GROUP BY severity"
            ).fetchall()
        counts = {s.value: 0 for s in Severity}
        for r in rows:
            counts[r["severity"]] = r["n"]
        return counts

    def threat_timeline(self, days: int = 14) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT date(created_at) AS day, COUNT(*) AS n"
                " FROM detected_threats WHERE created_at >= date('now', ?)"
                " GROUP BY day ORDER BY day",
                (f"-{days} days",),
            ).fetchall()
        return [dict(r) for r in rows]

    def threat_types_breakdown(self) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT threat_type, COUNT(*) AS n FROM detected_threats"
                " GROUP BY threat_type ORDER BY n DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    # ── investigations ───────────────────────────────────────────────────
    def save_investigation(self, result: InvestigationResult) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO investigations (incident_id, findings,"
                " attack_scenario, affected_users, affected_systems,"
                " recommendations, llm_used) VALUES (?,?,?,?,?,?,?)",
                (
                    result.incident_id,
                    result.model_dump_json(include={"findings"}),
                    result.attack_scenario,
                    json.dumps(result.affected_users),
                    json.dumps(result.affected_systems),
                    result.model_dump_json(include={"recommendations"}),
                    int(result.llm_used),
                ),
            )

    def get_investigation(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM investigations WHERE incident_id = ?"
                " ORDER BY id DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
        return dict(row) if row else None

    def set_recommendation_approval(
        self, incident_id: str, index: int, approved: bool
    ) -> Optional[Dict[str, Any]]:
        inv = self.get_investigation(incident_id)
        if not inv:
            return None
        parsed = json.loads(inv["recommendations"])
        recs = parsed.get("recommendations", parsed) if isinstance(parsed, dict) else parsed
        if not isinstance(recs, list):
            return None
        if not (0 <= index < len(recs)):
            return None
        recs[index]["approved"] = approved
        with self._conn() as c:
            c.execute(
                "UPDATE investigations SET recommendations = ? WHERE id = ?",
                (json.dumps(recs), inv["id"]),
            )
        return recs[index]

    # ── reports ──────────────────────────────────────────────────────────
    def save_report(self, ref: ReportRef) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO reports (incident_id, file_path, sha256, page_count,"
                " generated_at) VALUES (?,?,?,?,?)",
                (
                    ref.incident_id,
                    ref.file_path,
                    ref.sha256,
                    ref.page_count,
                    _iso(ref.generated_at) or datetime.now().isoformat(),
                ),
            )

    def get_report(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM reports WHERE incident_id = ?"
                " ORDER BY id DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
        return dict(row) if row else None

    # ── agent runs ───────────────────────────────────────────────────────
    def start_agent_run(
        self, run_id: str, upload_id: int, agent_name: str, summary: str = ""
    ) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO agent_runs (run_id, upload_id, agent_name, status,"
                " started_at, summary) VALUES (?,?,?,?,?,?)",
                (
                    run_id,
                    upload_id,
                    agent_name,
                    "running",
                    datetime.now().isoformat(),
                    summary,
                ),
            )

    def finish_agent_run(
        self,
        run_id: str,
        agent_name: str,
        status: str,
        summary: str = "",
        error: str = "",
    ) -> None:
        with self._conn() as c:
            c.execute(
                "UPDATE agent_runs SET status = ?, finished_at = ?, summary = ?,"
                " error_message = ? WHERE run_id = ? AND agent_name = ?"
                " AND status = 'running'",
                (
                    status,
                    datetime.now().isoformat(),
                    summary,
                    error[:2000],
                    run_id,
                    agent_name,
                ),
            )

    def list_agent_runs(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM agent_runs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # ── audit ────────────────────────────────────────────────────────────
    def audit(self, actor: str, action: str, target: str = "", detail: str = "") -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO audit_log (actor, action, target, detail)"
                " VALUES (?,?,?,?)",
                (actor, action, target, detail[:4000]),
            )

    def list_audit(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # ── dashboard overview ───────────────────────────────────────────────
    def overview_stats(self) -> Dict[str, Any]:
        with self._conn() as c:
            total_events = c.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0]
            total_uploads = c.execute("SELECT COUNT(*) FROM uploads").fetchone()[0]
            total_threats = c.execute("SELECT COUNT(*) FROM detected_threats").fetchone()[0]
            open_incidents = c.execute(
                "SELECT COUNT(*) FROM incidents WHERE status != 'closed'"
            ).fetchone()[0]
            total_incidents = c.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            total_reports = c.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            failed_runs = c.execute(
                "SELECT COUNT(*) FROM agent_runs WHERE status = 'failed'"
            ).fetchone()[0]
        return {
            "total_events": total_events,
            "total_uploads": total_uploads,
            "total_threats": total_threats,
            "open_incidents": open_incidents,
            "total_incidents": total_incidents,
            "total_reports": total_reports,
            "failed_agent_runs": failed_runs,
            "by_severity": self.threat_counts_by_severity(),
        }
