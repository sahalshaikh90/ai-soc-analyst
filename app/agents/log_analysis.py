"""Agent 1: Log Analysis Agent.

Turns untrusted, arbitrary log files into a clean typed dataset:
- CSV, JSON (array or line-delimited) and common text log formats.
- Column-alias mapping table per format (source_ip/src_ip/ip_address...).
- Strict per-row validation: bad rows are QUARANTINED with a reason, never
  silently dropped and never crash the pipeline.
- All field values sanitized (length caps, control characters stripped).
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from datetime import datetime
from typing import Dict, List, Optional

from app.models.contracts import (
    EventType,
    NormalizedLogEntries,
    NormalizedLogRecord,
    Outcome,
    QuarantinedRow,
)
from app.services.file_service import sanitize_raw_line, sanitize_text

# ── Column aliases: many real-world names -> one canonical field ─────────────
COLUMN_ALIASES: Dict[str, List[str]] = {
    "timestamp": ["timestamp", "time", "date", "datetime", "event_time", "@timestamp", "ts"],
    "source_ip": ["source_ip", "src_ip", "ip", "ip_address", "client_ip", "srcip", "remote_ip", "ipaddress"],
    "username": ["username", "user", "user_name", "account", "login", "account_name", "userid"],
    "event_type": ["event_type", "event", "type", "action", "eventid", "event_id", "category"],
    "outcome": ["outcome", "status", "result", "success", "auth_result"],
    "system": ["system", "host", "destination", "dest_host", "server", "hostname", "target_host"],
}

# Controlled vocabulary mapping for event types
EVENT_TYPE_MAP = {
    "login_success": EventType.LOGIN_SUCCESS,
    "login_failure": EventType.LOGIN_FAILURE,
    "logout": EventType.LOGOUT,
    "password_change": EventType.PASSWORD_CHANGE,
    "account_lockout": EventType.ACCOUNT_LOCKOUT,
    # common vendor wording
    "successful_login": EventType.LOGIN_SUCCESS,
    "failed_login": EventType.LOGIN_FAILURE,
    "logon_success": EventType.LOGIN_SUCCESS,
    "logon_failure": EventType.LOGIN_FAILURE,
    "authentication_success": EventType.LOGIN_SUCCESS,
    "authentication_failure": EventType.LOGIN_FAILURE,
    "auth_success": EventType.LOGIN_SUCCESS,
    "auth_failure": EventType.LOGIN_FAILURE,
    "signin_success": EventType.LOGIN_SUCCESS,
    "signin_failure": EventType.LOGIN_FAILURE,
    "4624": EventType.LOGIN_SUCCESS,   # Windows event IDs
    "4625": EventType.LOGIN_FAILURE,
    "4634": EventType.LOGOUT,
    "4724": EventType.PASSWORD_CHANGE,
    "4740": EventType.ACCOUNT_LOCKOUT,
}

TIMESTAMP_FORMATS = [
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S",
    "%Y-%m-%d",
]

# Text-log pattern, e.g.:
# 2026-12-14 08:01:02 FAILED login from 203.0.113.5 user=admin
TEXT_LOG_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"(?P<outcome>FAILED|SUCCESS|SUCCESSFUL)?\s*"
    r"(?:login|logon|auth(?:entication)?)?\s*(?:from|for user|user=|user)?\s*"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})?\s*"
    r"(?:user=|user )?(?P<user>[\w.\-@]+)?",
    re.I,
)


class LogAnalysisAgent:
    """Parses + normalizes security log files (CSV / JSON / text)."""

    name = "log_analysis"

    def analyze(self, path) -> NormalizedLogEntries:
        """Analyze a file on disk. Always returns a result object; never
        raises on bad content (bad files yield quarantine entries)."""
        try:
            raw = open(path, "r", encoding="utf-8", errors="replace").read()
        except OSError as exc:
            return NormalizedLogEntries(
                quarantined=[QuarantinedRow(line_number=0, reason=f"unreadable file: {exc}")],
                format="unknown",
            )
        return self.analyze_text(raw)

    def analyze_text(self, raw: str) -> NormalizedLogEntries:
        fmt = self._sniff_format(raw)
        if fmt == "json":
            return self._parse_json(raw)
        if fmt == "csv":
            return self._parse_csv(raw)
        return self._parse_text(raw)

    # ── format sniffing ──────────────────────────────────────────────────
    def _sniff_format(self, raw: str) -> str:
        stripped = raw.lstrip()
        if not stripped:
            return "empty"
        if stripped[0] in "[{":
            return "json"
        first_line = stripped.splitlines()[0]
        if first_line.count(",") >= 2 and "=" not in first_line.split(",")[0]:
            return "csv"
        return "text"

    # ── JSON (array or line-delimited) ───────────────────────────────────
    def _parse_json(self, raw: str) -> NormalizedLogEntries:
        entries = NormalizedLogEntries(format="json")
        stripped = raw.strip()
        try:
            if stripped[0] == "[":
                docs = json.loads(stripped)
                lines_enum = list(enumerate(docs, start=1))
            else:
                docs, keep_lines = [], []
                for i, line in enumerate(stripped.splitlines(), start=1):
                    if not line.strip():
                        continue
                    try:
                        docs.append(json.loads(line))
                        keep_lines.append(i)
                    except json.JSONDecodeError:
                        entries.quarantined.append(
                            QuarantinedRow(line_number=i, reason="invalid JSON line",
                                           raw_line=sanitize_raw_line(line))
                        )
                lines_enum = list(zip(keep_lines, docs))
        except json.JSONDecodeError as exc:
            entries.quarantined.append(
                QuarantinedRow(line_number=0, reason=f"invalid JSON document: {exc.msg}")
            )
            return entries

        entries.total_lines = len(lines_enum) + len(entries.quarantined)
        for ln, doc in lines_enum:
            if not isinstance(doc, dict):
                entries.quarantined.append(
                    QuarantinedRow(line_number=ln, reason="JSON value is not an object"))
                continue
            rec = self._normalize_row(doc, ln)
            if isinstance(rec, NormalizedLogRecord):
                entries.records.append(rec)
            else:
                entries.quarantined.append(rec)
        entries.valid_count = len(entries.records)
        return entries

    # ── CSV ──────────────────────────────────────────────────────────────
    def _parse_csv(self, raw: str) -> NormalizedLogEntries:
        entries = NormalizedLogEntries(format="csv")
        reader = csv.reader(io.StringIO(raw))
        rows = list(reader)
        if not rows:
            entries.quarantined.append(QuarantinedRow(line_number=0, reason="empty file"))
            return entries
        header = [h.strip().lower() for h in rows[0]]
        colmap = self._map_columns(header)
        if not colmap:
            entries.quarantined.append(
                QuarantinedRow(line_number=1, reason="no recognizable columns in header",
                               raw_line=",".join(header)[:200]))
            return entries

        entries.total_lines = len(rows)  # header counts as a line
        for i, row in enumerate(rows[1:], start=2):
            if not any(cell.strip() for cell in row):
                continue  # blank line
            doc = {header[j]: row[j] if j < len(row) else ""
                   for j in range(len(header))}
            rec = self._normalize_row(doc, i)
            if isinstance(rec, NormalizedLogRecord):
                entries.records.append(rec)
            else:
                entries.quarantined.append(rec)
        entries.valid_count = len(entries.records)
        return entries

    # ── free text ────────────────────────────────────────────────────────
    def _parse_text(self, raw: str) -> NormalizedLogEntries:
        entries = NormalizedLogEntries(format="text")
        lines = raw.splitlines()
        entries.total_lines = len(lines)
        for i, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            m = TEXT_LOG_RE.search(line)
            if not m:
                entries.quarantined.append(
                    QuarantinedRow(line_number=i, reason="unparseable text line",
                                   raw_line=sanitize_raw_line(line)))
                continue
            outcome_raw = (m.group("outcome") or "").lower()
            if outcome_raw in ("failed", "failure"):
                outcome = Outcome.FAILURE
                event_type = EventType.LOGIN_FAILURE
            elif outcome_raw in ("success", "successful"):
                outcome = Outcome.SUCCESS
                event_type = EventType.LOGIN_SUCCESS
            else:
                outcome = Outcome.UNKNOWN
                event_type = EventType.OTHER
            entries.records.append(
                NormalizedLogRecord(
                    timestamp=self._parse_ts(m.group("ts")) or datetime.now(),
                    source_ip=sanitize_text(m.group("ip") or "unknown"),
                    username=sanitize_text(m.group("user") or "unknown"),
                    event_type=event_type,
                    outcome=outcome,
                    raw_line=sanitize_raw_line(line),
                    line_number=i,
                )
            )
        entries.valid_count = len(entries.records)
        return entries

    # ── shared normalization ─────────────────────────────────────────────
    def _map_columns(self, header: List[str]) -> Dict[str, str]:
        """Map canonical field -> actual column name in this file."""
        colmap = {}
        for canon, aliases in COLUMN_ALIASES.items():
            for col in header:
                if col in aliases or col.replace(" ", "_") in aliases:
                    colmap[canon] = col
                    break
        return colmap

    def _normalize_row(self, doc: dict, line_number: int):
        """Normalize one parsed row dict. Returns a record OR a QuarantinedRow."""
        # canonical keys from aliases
        norm: Dict[str, str] = {}
        lower = {k.strip().lower(): v for k, v in doc.items() if isinstance(k, str)}
        for canon, aliases in COLUMN_ALIASES.items():
            for key, val in lower.items():
                if key in aliases or key.replace(" ", "_") in aliases:
                    norm[canon] = "" if val is None else str(val)
                    break

        ts = self._parse_ts(norm.get("timestamp", ""))
        if ts is None:
            return QuarantinedRow(line_number=line_number,
                                  reason="missing or invalid timestamp")

        ip = self._clean_ip(norm.get("source_ip", ""))
        if not ip:
            return QuarantinedRow(line_number=line_number,
                                  reason="missing or invalid source IP")

        username = sanitize_text(norm.get("username") or "unknown")
        event_type, outcome = self._classify_event(
            norm.get("event_type", ""), norm.get("outcome", "")
        )

        return NormalizedLogRecord(
            timestamp=ts,
            source_ip=ip,
            username=username,
            event_type=event_type,
            outcome=outcome,
            raw_line=sanitize_raw_line(json.dumps(doc, default=str)[:MAX_JSON_LINE]),
            line_number=line_number,
        )

    def _parse_ts(self, value: str) -> Optional[datetime]:
        value = (value or "").strip()
        if not value:
            return None
        # ISO with timezone -> strip tz for simplicity (local analysis)
        iso = value.replace("Z", "").split("+")[0]
        for fmt in TIMESTAMP_FORMATS:
            try:
                return datetime.strptime(iso, fmt)
            except ValueError:
                continue
        try:
            return datetime.fromisoformat(iso)
        except ValueError:
            return None

    def _clean_ip(self, value: str) -> str:
        value = (value or "").strip()
        if not value:
            return ""
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return ""

    def _classify_event(self, event_raw: str, outcome_raw: str):
        """Map raw event/outcome values to the controlled vocabulary."""
        event_key = (event_raw or "").strip().lower().replace(" ", "_").replace("-", "_")
        outcome_key = (outcome_raw or "").strip().lower()

        event_type = EVENT_TYPE_MAP.get(event_key)
        if event_type is None:
            # try word-boundary search (e.g. "Failed Login Attempt")
            for word, et in (
                ("fail", EventType.LOGIN_FAILURE),
                ("success", EventType.LOGIN_SUCCESS),
                ("logout", EventType.LOGOUT),
                ("lockout", EventType.ACCOUNT_LOCKOUT),
                ("password", EventType.PASSWORD_CHANGE),
            ):
                if word in event_key:
                    event_type = et
                    break
            else:
                event_type = EventType.OTHER

        if outcome_key in ("success", "successful", "true", "ok", "1", "allowed", "granted"):
            outcome = Outcome.SUCCESS
        elif outcome_key in ("failure", "failed", "fail", "false", "error", "0",
                             "denied", "rejected", "invalid"):
            outcome = Outcome.FAILURE
        elif "fail" in outcome_key:  # e.g. a status column holding "login_failure"
            outcome = Outcome.FAILURE
        elif "success" in outcome_key:
            outcome = Outcome.SUCCESS
        else:
            # derive outcome from the event type when the column is absent
            outcome = (
                Outcome.FAILURE if event_type == EventType.LOGIN_FAILURE
                else Outcome.SUCCESS if event_type == EventType.LOGIN_SUCCESS
                else Outcome.UNKNOWN
            )
        return event_type, outcome


MAX_JSON_LINE = 2000
