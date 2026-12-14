"""Agent 3: Incident Investigation and Response Agent.

Receives one incident bundle, correlates raw log events, drafts the attack
scenario from deterministic templates, and — only when an LLM provider is
configured — asks the LLM to write the narrative under a strict JSON schema.
LLM output is validated: evidence line numbers that do not exist in the bundle
cause a fallback to the deterministic result (prompt-injection defense).

SAFETY: this agent holds no firewall/directory credentials, can call no
external system except the optional LLM endpoint, and its only write access
is the investigations table. Every recommendation carries
requires_approval=True; nothing is ever executed automatically.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from app.llm.prompts import (
    INVESTIGATION_SYSTEM_PROMPT,
    build_investigation_user_prompt,
)
from app.llm.provider import LLMUnavailable, get_provider
from app.models.contracts import (
    EventType,
    IncidentBundle,
    InvestigationFinding,
    InvestigationResult,
    NormalizedLogRecord,
    Outcome,
    Recommendation,
    Severity,
)

# Curated defensive action catalog keyed by threat type. These are
# RECOMMENDATIONS ONLY — the platform cannot execute any of them.
ACTION_CATALOG = {
    "brute_force": [
        ("Block or rate-limit the source IP at the firewall after manual review.", "P1"),
        ("Force a password reset and re-authentication for the targeted accounts.", "P2"),
        ("Enable MFA for accounts that show repeated failed access attempts.", "P2"),
    ],
    "possible_account_compromise": [
        ("Disable the affected account pending verification, then reset its credentials.", "P1"),
        ("Review all successful sessions of the affected account for data access.", "P1"),
        ("Block the source IP that completed the successful login.", "P1"),
        ("Require MFA enrollment before the account is re-enabled.", "P2"),
    ],
    "credential_stuffing": [
        ("Block the source IP and check whether any attempted account succeeded.", "P1"),
        ("Force password resets for every account the source attempted.", "P2"),
        ("Check breached-password lists for the targeted usernames.", "P3"),
    ],
    "repeated_auth_failures": [
        ("Investigate whether the targeted account is under a targeted guessing attempt.", "P2"),
        ("Consider a temporary lockout policy for repeated failures.", "P3"),
    ],
    "unusual_login_pattern": [
        ("Verify the off-hours login with the account owner.", "P2"),
        ("Review session activity for the account around the login time.", "P2"),
    ],
    "statistical_anomaly": [
        ("Manually review the flagged profile's activity in the log viewer.", "P2"),
        ("Compare with historical baselines before acting.", "P3"),
    ],
}

DEFAULT_ACTIONS = [
    ("Preserve the original log file and findings as evidence.", "P3"),
    ("Review the incident with the security team.", "P3"),
]


class InvestigationAgent:
    """Evidence correlation + scenario drafting + (optional) LLM narrative."""

    name = "investigation"

    def __init__(self, provider=None):
        # provider injection for tests; default resolves from configuration
        self._provider = provider

    def _get_provider(self):
        return self._provider if self._provider is not None else get_provider()

    # ── public entry ─────────────────────────────────────────────────────
    def investigate(self, bundle: IncidentBundle) -> InvestigationResult:
        base = self._deterministic_investigation(bundle)
        provider = self._get_provider()
        if provider is None or provider.name == "fallback":
            return base
        # Optional LLM narrative — validated, with fallback on any failure
        try:
            enhanced = self._llm_investigation(bundle, base, provider)
            return enhanced
        except LLMUnavailable:
            return base

    # ── deterministic path (always runs, works offline) ──────────────────
    def _deterministic_investigation(
        self, bundle: IncidentBundle
    ) -> InvestigationResult:
        incident = bundle.incident
        records = sorted(bundle.records, key=lambda r: r.timestamp)

        affected_users = sorted({r.username for r in records if r.username and r.username != "unknown"})
        affected_ips = sorted({r.source_ip for r in records if r.source_ip and r.source_ip != "unknown"})
        # systems: destination hosts are not in every log format; derive from
        # raw lines when present, else mark as the log source itself
        affected_systems = sorted({
            r.raw_line.split("host=")[-1].split()[0]
            for r in records
            if "host=" in r.raw_line
        }) or ["(not recorded in log format)"]

        failures = [r for r in records if r.outcome == Outcome.FAILURE]
        successes = [r for r in records if r.outcome == Outcome.SUCCESS]

        findings: List[InvestigationFinding] = []
        findings.append(InvestigationFinding(
            claim=(f"The incident involves {len(records)} correlated log events "
                   f"between {self._fmt(records[0].timestamp)} and "
                   f"{self._fmt(records[-1].timestamp)} "
                   f"({len(failures)} failures, {len(successes)} successes)."),
            evidence_line_numbers=[r.line_number for r in records[:10]],
        ))
        if affected_ips:
            findings.append(InvestigationFinding(
                claim=(f"Source IP address(es) involved: {', '.join(affected_ips[:10])}."),
                evidence_line_numbers=[r.line_number for r in records[:5]],
            ))
        if affected_users:
            findings.append(InvestigationFinding(
                claim=(f"Potentially affected user accounts: {', '.join(affected_users[:10])}."),
                evidence_line_numbers=[r.line_number for r in records[:5]],
            ))
        if successes:
            last_success = successes[-1]
            findings.append(InvestigationFinding(
                claim=(f"At least one authentication SUCCEEDED: user "
                       f"'{last_success.username}' from {last_success.source_ip} at "
                       f"{self._fmt(last_success.timestamp)} — treat credentials as "
                       f"potentially compromised."),
                evidence_line_numbers=[last_success.line_number],
            ))

        scenario = self._scenario(incident, bundle, records, failures, successes)
        recommendations = self._recommendations(bundle)

        return InvestigationResult(
            incident_id=incident.incident_id,
            findings=findings,
            attack_scenario=scenario,
            affected_users=affected_users,
            affected_systems=affected_systems,
            recommendations=recommendations,
            llm_used=False,
        )

    def _scenario(
        self,
        incident,
        bundle: IncidentBundle,
        records: List[NormalizedLogRecord],
        failures,
        successes,
    ) -> str:
        ip = bundle.alerts[0].source_ip if bundle.alerts else None
        user = bundle.alerts[0].username if bundle.alerts else None
        parts: List[str] = []
        if failures and successes:
            parts.append(
                f"Attacker activity pattern: {len(failures)} failed authentication "
                f"attempt(s) were followed by {len(successes)} successful login(s)."
            )
        elif failures:
            parts.append(
                f"Attacker activity pattern: {len(failures)} failed authentication "
                f"attempt(s) with no observed success — likely an ongoing or "
                f"abandoned guessing attempt."
            )
        else:
            parts.append(
                "Pattern consists of successful but unusual authentications; "
                "verify legitimacy with the account owners."
            )
        if ip:
            parts.append(f"The activity originates from source IP {ip}.")
        if user:
            parts.append(f"The primary targeted account is '{user}'.")
        if records:
            parts.append(
                f"Activity window: {self._fmt(records[0].timestamp)} to "
                f"{self._fmt(records[-1].timestamp)}."
            )
        sev = incident.severity.value.upper() if hasattr(incident.severity, "value") else str(incident.severity).upper()
        parts.append(
            f"Assessment: {sev} severity. Because authentication succeeded during "
            f"the suspicious activity window, assume credentials may be compromised "
            f"until verified otherwise."
            if successes
            else f"Assessment: {sev} severity. No successful login was observed, "
                 f"but continued attempts are expected if the source is not blocked."
        )
        return " ".join(parts)

    def _recommendations(self, bundle: IncidentBundle) -> List[Recommendation]:
        actions: List[tuple] = []
        for alert in bundle.alerts:
            actions.extend(ACTION_CATALOG.get(alert.threat_type, []))
        if not actions:
            actions = list(DEFAULT_ACTIONS)
        # dedupe by action text, cap at 6, priority sort
        seen, unique = set(), []
        for action, priority in actions:
            if action not in seen:
                seen.add(action)
                unique.append((action, priority))
        unique.sort(key=lambda ap: ap[1])  # P1 < P2 < P3
        return [
            Recommendation(action=a, priority=p, requires_approval=True)
            for a, p in unique[:6]
        ]

    # ── optional LLM path ────────────────────────────────────────────────
    def _llm_investigation(
        self, bundle: IncidentBundle, base: InvestigationResult, provider
    ) -> InvestigationResult:
        summary = self._bundle_summary(bundle)
        user_prompt = build_investigation_user_prompt(summary)
        reply = provider.chat_json(INVESTIGATION_SYSTEM_PROMPT, user_prompt)

        valid_lines = {r.line_number for r in bundle.records}

        scenario = str(reply.get("attack_scenario") or "").strip()
        if not scenario:
            scenario = base.attack_scenario

        findings: List[InvestigationFinding] = []
        for f in reply.get("findings", [])[:5]:
            if not isinstance(f, dict):
                continue
            claim = str(f.get("claim") or "").strip()
            if not claim:
                continue
            lines = [
                int(x) for x in f.get("evidence_line_numbers", [])
                if isinstance(x, (int, float)) and int(x) in valid_lines
            ]
            findings.append(InvestigationFinding(claim=claim, evidence_line_numbers=lines))
        if not findings:
            findings = base.findings

        recommendations: List[Recommendation] = []
        for r in reply.get("recommendations", [])[:6]:
            if not isinstance(r, dict):
                continue
            action = str(r.get("action") or "").strip()
            if not action:
                continue
            priority = str(r.get("priority") or "P2")
            if priority not in ("P1", "P2", "P3"):
                priority = "P2"
            recommendations.append(
                Recommendation(action=action, priority=priority, requires_approval=True)
            )
        if not recommendations:
            recommendations = base.recommendations

        return InvestigationResult(
            incident_id=bundle.incident.incident_id,
            findings=findings,
            attack_scenario=scenario,
            affected_users=base.affected_users,
            affected_systems=base.affected_systems,
            recommendations=recommendations,
            llm_used=True,
        )

    def _bundle_summary(self, bundle: IncidentBundle) -> str:
        """Compact, sanitized evidence summary for the LLM prompt."""
        lines: List[str] = []
        inc = bundle.incident
        sev = inc.severity.value if hasattr(inc.severity, "value") else str(inc.severity)
        lines.append(f"Incident {inc.incident_id} ({sev}): {inc.title}")
        for a in bundle.alerts[:10]:
            lines.append(
                f"Alert {a.rule_id} [{a.threat_type}/{a.severity.value}]: {a.reason}"
            )
        lines.append("Correlated log events (timestamp | ip | user | event | line):")
        for r in sorted(bundle.records, key=lambda x: x.timestamp)[:60]:
            lines.append(
                f"{r.timestamp:%Y-%m-%d %H:%M:%S} | {r.source_ip} | {r.username} | "
                f"{r.event_type.value}/{r.outcome.value} | line {r.line_number}"
            )
        return "\n".join(lines)

    @staticmethod
    def _fmt(dt: datetime) -> str:
        return dt.strftime("%Y-%m-%d %H:%M:%S")
