# Agent Reference

Five agents, each a bounded unit of work with typed inputs/outputs
(`app/models/contracts.py`). "Agent" here means a testable module with a
single responsibility — not an autonomous chatbot.

---

## Agent 1 — Log Analysis (`app/agents/log_analysis.py`)

**Input:** a stored upload file (untrusted data).
**Output:** `NormalizedLogEntries` — records[] + quarantined[].

- Accepts CSV (with header), JSON (array or line-delimited), and syslog-style
  text (`2026-12-14 08:00:01 FAILED login from 1.2.3.4 user=admin`).
- Column alias table maps vendor names (`src_ip`, `ip_address`, `client_ip`…)
  to the canonical schema: timestamp, source_ip, username, event_type, outcome.
- Event vocabulary: login_success, login_failure, logout, password_change,
  account_lockout, other (Windows event IDs 4624/4625/4740 etc. are mapped).
- Invalid rows (bad timestamp, invalid/missing IP) are **quarantined with the
  line number and reason** — never silently dropped, never crash the pipeline.
- All values sanitized: control characters stripped, fields capped at 256
  chars, raw evidence lines capped at 2000 (prompt-injection first defense).

## Agent 2 — Threat Detection (`app/agents/threat_detection.py`)

**Input:** `NormalizedLogEntries`. **Output:** `ThreatAlerts`.

Two stages, deliberately LLM-free:

**Deterministic rules** (all thresholds in `config/detection_rules.yaml`):

| Rule | Logic | Default severity |
|---|---|---|
| BRUTE_FORCE | ≥10 failures from one IP within 5 min (sliding window) | high → critical if a success follows |
| REPEATED_FAILURES | ≥15 failures against one username across sources / 30 min | medium |
| CREDENTIAL_STUFFING | 1 IP touching ≥10 distinct accounts / 10 min | high |
| OFF_HOURS_LOGIN | successful login outside business hours (8–18) or weekends | low |
| ACCOUNT_COMPROMISE | ≥5 failures followed by a success for the same user / 30 min | critical |

**ML anomaly detection** — Isolation Forest over per-IP and per-user feature
profiles (event counts, failures, distinct accounts, average inter-event gap),
contamination 0.05. Flags statistical outliers the rules don't cover.

**Suppression** (false-positive reduction): allowlisted IPs/CIDRs (suppress or
downgrade), allowlisted usernames, and a 60-minute re-alert cooldown per
(rule, IP, user) tuple.

Every alert carries: rule_id, threat_type, severity, plain-language reason,
event count, first/last seen, and evidence line numbers.

## Agent 3 — Investigation & Response (`app/agents/investigation.py`)

**Input:** `IncidentBundle` (incident + alerts + correlated raw events).
**Output:** `InvestigationResult`.

1. **Correlation (deterministic):** pulls all log events for the incident's
   IPs/usernames, builds the timeline, derives affected users/systems.
2. **Scenario drafting:** templates keyed by threat type narrate the pattern
   (e.g. failures-then-success = treat credentials as compromised).
3. **Optional LLM narrative:** if a provider is configured, the evidence
   summary is sent wrapped in UNTRUSTED DATA delimiters; the reply must be
   JSON matching the schema, and every evidence line number is checked against
   the bundle — hallucinated references reject the LLM output and the
   deterministic result is used. Any provider error → same fallback.
4. **Recommendations:** curated defensive action catalog per threat type.
   Every recommendation has `requires_approval=True`. The agent has no
   capability to execute anything (see architecture.md, security section).

## Agent 4 — Report Generator (`app/agents/report_generator.py`)

**Input:** incident row + `InvestigationResult` + alerts. **Output:** `ReportRef`.

ReportLab PDF with: header block (incident ID, dates, severity, status,
category), executive summary, suspicious IP table, findings with evidence
line references, attack scenario, affected assets, prioritized recommendation
table (with approval state), evidence appendix, and a machine-generated
footer. Reports are saved as `data/reports/INC-*.pdf`, SHA-256 hashed and
registered in the `reports` table (incident history).

## Agent 5 — SOC Orchestrator (`app/agents/orchestrator.py`)

LangGraph `StateGraph`: `analyze → detect → investigate → report → summarize`
with conditional edges (skip on analysis failure / zero alerts). Falls back to
an identical pure-Python pipeline if LangGraph is missing.

Duties:
- **Status tracking** — every node start/finish recorded in `agent_runs`
  (agent, status, timing, summary, error).
- **Error handling** — exceptions mark the run failed, write an audit entry,
  and degrade the pipeline cleanly (no half-written incidents).
- **No duplicate work** — upload dedup by SHA-256; per-incident reuse.
- **Audit trail** — uploads, completions, failures, fallbacks, report
  generations, and every human approval/rejection are appended to `audit_log`.

The orchestrator performs no security analysis itself; it routes typed data
and records what happened.

## Optional LLM provider (`app/llm/provider.py`)

One interface, `chat_json(system, user)`. Two implementations:
`OpenAICompatibleProvider` (any OpenAI-style endpoint, configured via `.env`)
and `FallbackProvider` (raises `LLMUnavailable`, callers use templates).
Empty configuration OR an unreachable endpoint both end in the fallback path —
the platform never requires an LLM.
