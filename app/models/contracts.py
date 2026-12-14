"""Typed data contracts shared by all agents, the API and the dashboard.

These Pydantic models are the single source of truth for what travels between
workflow stages (design proposal, Table 3). Agents never exchange free text:
every payload crossing an agent boundary is one of these validated models.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


SEVERITY_ORDER = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class EventType(str, Enum):
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    LOGOUT = "logout"
    PASSWORD_CHANGE = "password_change"
    ACCOUNT_LOCKOUT = "account_lockout"
    OTHER = "other"


class Outcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


# ── Stage 1: upload → Log Analysis Agent ─────────────────────────────────────
class UploadReceipt(BaseModel):
    file_id: int
    original_name: str
    size_bytes: int
    sha256: str
    stored_path: str
    duplicated: bool = False


# ── Stage 2: Log Analysis Agent → Threat Detection Agent ────────────────────
class NormalizedLogRecord(BaseModel):
    timestamp: datetime
    source_ip: str
    username: str
    event_type: EventType
    outcome: Outcome
    raw_line: str = ""
    line_number: int = 0


class QuarantinedRow(BaseModel):
    line_number: int
    reason: str
    raw_line: str = ""


class NormalizedLogEntries(BaseModel):
    records: List[NormalizedLogRecord] = Field(default_factory=list)
    quarantined: List[QuarantinedRow] = Field(default_factory=list)
    total_lines: int = 0
    valid_count: int = 0
    skipped_duplicates: int = 0
    format: str = "unknown"


# ── Stage 3: Threat Detection Agent → Orchestrator ──────────────────────────
class ThreatAlert(BaseModel):
    alert_id: str = ""
    rule_id: str
    threat_type: str          # brute_force | credential_stuffing | ...
    severity: Severity
    source_ip: Optional[str] = None
    username: Optional[str] = None
    event_count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    reason: str
    evidence_line_numbers: List[int] = Field(default_factory=list)
    anomaly: bool = False     # True when the ML model reinforced this alert


class ThreatAlerts(BaseModel):
    alerts: List[ThreatAlert] = Field(default_factory=list)
    detection_config: dict = Field(default_factory=dict)


# ── Stage 4: Orchestrator → Investigation Agent ─────────────────────────────
class Incident(BaseModel):
    incident_id: str          # INC-YYYYMMDD-NNNN
    title: str
    severity: Severity
    status: str = "new"       # new | investigating | reported | closed
    alert_ids: List[str] = Field(default_factory=list)
    created_at: Optional[datetime] = None


class IncidentBundle(BaseModel):
    incident: Incident
    alerts: List[ThreatAlert]
    records: List[NormalizedLogRecord]


# ── Stage 5: Investigation Agent → Report Generator Agent ───────────────────
class InvestigationFinding(BaseModel):
    claim: str
    evidence_line_numbers: List[int] = Field(default_factory=list)


class Recommendation(BaseModel):
    action: str
    priority: str = "P2"      # P1 | P2 | P3
    requires_approval: bool = True
    approved: Optional[bool] = None


class InvestigationResult(BaseModel):
    incident_id: str
    findings: List[InvestigationFinding] = Field(default_factory=list)
    attack_scenario: str = ""
    affected_users: List[str] = Field(default_factory=list)
    affected_systems: List[str] = Field(default_factory=list)
    recommendations: List[Recommendation] = Field(default_factory=list)
    llm_used: bool = False


# ── Stage 6: Report Generator Agent → database ──────────────────────────────
class ReportRef(BaseModel):
    incident_id: str
    file_path: str
    sha256: str
    generated_at: Optional[datetime] = None
    page_count: int = 0


# ── Orchestrator run summary (API response) ─────────────────────────────────
class PipelineSummary(BaseModel):
    upload_id: int
    status: str               # completed | no_threats | duplicate | failed
    message: str = ""
    total_lines: int = 0
    valid_events: int = 0
    quarantined_count: int = 0
    alerts_count: int = 0
    incidents: List[Incident] = Field(default_factory=list)
    agent_runs: List[dict] = Field(default_factory=list)
