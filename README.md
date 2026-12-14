# 🛡️ AI-Powered SOC Analyst Agent

A locally hosted, multi-agent Security Operations Center (SOC) automation platform.
It ingests security logs, detects threats with **deterministic rules + machine
learning** (not just an LLM), investigates incidents, recommends responses, and
generates professional PDF reports — all on a Windows laptop with 8 GB RAM.

**Defensive-only.** Every response action is a recommendation that requires
explicit human approval. The platform contains no capability to block IPs,
disable accounts, or touch any production system.

---

## What it does

Upload a CSV / JSON / text authentication log and the five-agent pipeline runs
automatically:

```
Log Analysis Agent      parse + normalize (quarantine bad rows)
      ↓ NormalizedLogEntries
Threat Detection Agent  5 deterministic rules + Isolation Forest, severity + reasons
      ↓ ThreatAlerts
Investigation Agent     evidence correlation, attack scenario, recommendations
      ↓ InvestigationResult          (optional LLM narrative, rule-based fallback)
Report Generator Agent  professional PDF per incident
      ↓ ReportRef
SOC Orchestrator        LangGraph coordination, audit trail, status tracking
```

Everything lands in a 7-table SQLite database and appears in a dark-themed
Streamlit dashboard with real data only — no hardcoded statistics.

## Quick start (Windows PowerShell)

```powershell
# 1. Create and activate a virtual environment (Python 3.11+)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. (Optional) configure the LLM — works fully without it
Copy-Item .env.example .env   # then edit if you have an OpenAI-compatible endpoint

# 4. Generate the sample logs
python scripts\generate_sample_logs.py

# 5. Start the backend (terminal 1)
uvicorn app.main:app --port 8000

# 6. Start the dashboard (terminal 2)
streamlit run dashboard/app.py
```

Open **http://localhost:8501**, go to **Upload Logs**, and analyze
`sample_logs/mixed_activity.csv` — you will get 9 alerts across 8 incidents,
including a critical "failures followed by success" account compromise, with
downloadable PDF reports.

Full step-by-step guide with troubleshooting: [docs/installation.md](docs/installation.md)

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Layers, agent contracts, workflow |
| [docs/installation.md](docs/installation.md) | Windows PowerShell setup guide |
| [docs/agents.md](docs/agents.md) | Each agent's responsibilities, I/O, config |
| [docs/api.md](docs/api.md) | REST endpoint reference |
| [docs/testing.md](docs/testing.md) | Test scenarios and how to run them |
| [docs/demo.md](docs/demo.md) | 10-minute demonstration script |
| [docs/limitations.md](docs/limitations.md) | Honest scope limits and future work |
| [config/detection_rules.yaml](config/detection_rules.yaml) | All detection thresholds (tunable, no code) |

## Key properties

- **No paid APIs required** — with no LLM configured, everything runs in
  rule-based mode with identical structure and functionality.
- **Detection is not LLM-dependent** — rules + Isolation Forest produce
  explainable, reproducible alerts; the LLM only (optionally) polishes the
  investigation narrative, and its output is schema-validated with evidence
  cross-checks.
- **Prompt-injection resistant** — log content is untrusted data at every
  stage: sanitized on ingest, never interpreted as instructions, and the only
  LLM output accepted is JSON that matches a strict schema.
- **Human approval gate** — recommendations are approved/rejected in the
  dashboard; approvals are audit-logged decisions, never executed actions.
- **Tested** — 82 automated tests (unit + integration) covering all 11 required
  scenarios, 91% coverage of the application package.

## Tech stack

Python 3.11+ · FastAPI · Pydantic v2 · pandas · scikit-learn · LangGraph ·
SQLite · Streamlit · ReportLab · pytest

## Security notice

This is a **defensive** security platform for education, portfolio use, and
authorized environments only. Test with the bundled synthetic logs or logs you
are explicitly authorized to analyze. Never point it at third-party systems.
