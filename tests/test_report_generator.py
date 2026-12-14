"""Unit tests for Agent 4: Report Generator (PDF content + registration)."""
from datetime import datetime

from app.agents.investigation import InvestigationAgent
from app.agents.report_generator import ReportGeneratorAgent
from app.models.contracts import (
    EventType,
    Incident,
    IncidentBundle,
    InvestigationResult,
    InvestigationFinding,
    NormalizedLogRecord,
    Outcome,
    Recommendation,
    Severity,
    ThreatAlert,
)


def make_incident_row():
    return {
        "incident_id": "INC-20261214-0001",
        "title": "Brute Force — 203.0.113.55",
        "severity": "critical",
        "status": "reported",
        "created_at": "2026-12-14 10:00:00",
    }


def make_investigation():
    return InvestigationResult(
        incident_id="INC-20261214-0001",
        findings=[InvestigationFinding(
            claim="12 failed logins followed by a success.",
            evidence_line_numbers=[1, 5, 13],
        )],
        attack_scenario="An attacker brute forced the admin account and succeeded.",
        affected_users=["admin"],
        affected_systems=["app-server-01"],
        recommendations=[
            Recommendation(action="Reset admin credentials.", priority="P1"),
            Recommendation(action="Block the source IP after review.", priority="P1"),
        ],
        llm_used=False,
    )


def make_alerts():
    return [{
        "alert_id": "ALT-1", "rule_id": "BRUTE_FORCE",
        "threat_type": "brute_force", "severity": "critical",
        "source_ip": "203.0.113.55", "username": "admin",
        "event_count": 13, "first_seen": "2026-12-14T09:00:00",
        "last_seen": "2026-12-14T09:03:00",
        "reason": "12 failed logins in 3 minutes followed by success.",
        "evidence_line_numbers": [1, 2, 3], "anomaly": 0,
    }]


def test_pdf_generation(tmp_path):
    agent = ReportGeneratorAgent(tmp_path)
    ref = agent.generate(make_incident_row(), make_investigation(), make_alerts())
    path = tmp_path / "INC-20261214-0001.pdf"
    assert path.exists() and path.stat().st_size > 1000
    assert ref.incident_id == "INC-20261214-0001"
    assert ref.sha256 and len(ref.sha256) == 64
    assert ref.page_count >= 1
    assert ref.generated_at is not None


def test_pdf_contains_required_sections(tmp_path):
    agent = ReportGeneratorAgent(tmp_path)
    agent.generate(make_incident_row(), make_investigation(), make_alerts())
    from pypdf import PdfReader
    reader = PdfReader(str(tmp_path / "INC-20261214-0001.pdf"))
    text = " ".join(p.extract_text() for p in reader.pages)
    for required in [
        "SECURITY INCIDENT REPORT",
        "INC-20261214-0001",
        "CRITICAL",                       # severity
        "brute_force",                    # attack category
        "203.0.113.55",                   # suspicious IP
        "Executive Summary",
        "Investigation Findings",
        "Attack Scenario",
        "Recommended Mitigation Steps",
        "Reset admin credentials.",       # recommendation text
        "RECOMMENDATIONS ONLY",           # human-approval note
        "machine-generated",              # footer disclaimer
    ]:
        assert required in text, f"missing in PDF: {required}"


def test_pdf_escapes_malicious_content(tmp_path):
    """Log-derived strings with XML specials must not break the PDF build."""
    inv = make_investigation()
    inv.findings[0].claim = "Weird <script>alert(1)</script> & payload"
    agent = ReportGeneratorAgent(tmp_path)
    ref = agent.generate(make_incident_row(), inv, make_alerts())
    assert (tmp_path / "INC-20261214-0001.pdf").exists()


def test_llm_flag_rendered(tmp_path):
    inv = make_investigation()
    inv.llm_used = True
    agent = ReportGeneratorAgent(tmp_path)
    agent.generate(make_incident_row(), inv, make_alerts())
    from pypdf import PdfReader
    reader = PdfReader(str(tmp_path / "INC-20261214-0001.pdf"))
    text = " ".join(p.extract_text() for p in reader.pages)
    assert "LLM assistance" in text
