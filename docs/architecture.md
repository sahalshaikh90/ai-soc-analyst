# Architecture

## Five layers

```
┌─────────────────────────────────────────────────────────────┐
│ Layer 1 — Presentation (Streamlit, port 8501)                │
│   Overview · Upload · Incidents · Agent Activity             │
│   Renders ONLY data from the API — no fake statistics        │
└────────────────────────── HTTP/JSON ─────────────────────────┘
┌─────────────────────────────────────────────────────────────┐
│ Layer 2 — Backend API (FastAPI, port 8000)                   │
│   Pydantic validation · upload checks · pipeline trigger     │
└────────────────────── Python calls ──────────────────────────┘
┌─────────────────────────────────────────────────────────────┐
│ Layer 3 — Orchestration (LangGraph StateGraph)               │
│   SOC Orchestrator → Log Analysis → Threat Detection →       │
│   Investigation → Report Generator                           │
└────────────────── provider interface ────────────────────────┘
┌─────────────────────────────────────────────────────────────┐
│ Layer 4 — External LLM (OPTIONAL)                            │
│   OpenAI-compatible endpoint or rule-based fallback          │
└──────────────────────── SQL (repository) ────────────────────┘
┌─────────────────────────────────────────────────────────────┐
│ Layer 5 — Data (SQLite: data/soc_ai.db, 7 tables)            │
│   uploads · security_logs · incidents · detected_threats ·   │
│   investigations · reports · agent_runs · audit_log          │
└─────────────────────────────────────────────────────────────┘
```

The layering is deliberate: the UI is replaceable (Streamlit), business logic
is UI-framework-independent, AI logic is vendor-independent (one provider
interface), and all state lives in one queryable place (SQLite).

## Agent data contracts

Agents never exchange free text. Every payload crossing an agent boundary is a
validated Pydantic model defined in `app/models/contracts.py`:

| Stage | Model | Key fields |
|---|---|---|
| API → Log Analysis | `UploadReceipt` | file_id, sha256, stored_path, duplicated |
| Log Analysis → Detection | `NormalizedLogEntries` | records[], quarantined[] |
| Detection → Orchestrator | `ThreatAlerts` | alerts[] (rule_id, severity, reason, evidence) |
| Orchestrator → Investigation | `IncidentBundle` | incident, alerts, correlated records |
| Investigation → Reports | `InvestigationResult` | findings, scenario, recommendations |
| Reports → DB | `ReportRef` | file_path, sha256, page_count |

If an agent produces malformed output, validation fails loudly at the boundary
instead of corrupting the database or dashboard.

## Workflow (LangGraph state machine)

```
        ┌─────────┐     ┌─────────┐     ┌──────────────┐     ┌────────┐     ┌───────────┐
upload →│ analyze │ →   │ detect  │ →   │ investigate  │ →   │ report │ →   │ summarize │
        └─────────┘     └─────────┘     └──────────────┘     └────────┘     └───────────┘
             │ no upload     │ 0 alerts                                (status, incidents,
             └───────────────┴────────────→ summarize ←──────────────────── agent runs)
```

Conditional edges: analysis failure or zero alerts skip straight to summarize
(no half-written incidents). If LangGraph is not installed, an equivalent
pure-Python pipeline runs the same nodes in the same order.

## Failure handling

- **LLM unavailable / malformed** → Investigation Agent falls back to the
  deterministic template narrative; `llm_used=false` recorded; pipeline
  continues.
- **Agent exception** → the run is marked `failed` in `agent_runs` with the
  error message, an audit entry is written, and the pipeline degrades cleanly.
- **Duplicate upload** → SHA-256 content hash matches a previous upload → the
  existing receipt is returned with `duplicated=true`; nothing is reprocessed.
- **Missing upload** → the failure is recorded FK-safe (NULL upload link).

## Database schema (7 tables)

- `uploads` — one row per file; `sha256` UNIQUE (dedup key)
- `security_logs` — normalized events; indexed on ip / user / timestamp
- `incidents` — `INC-YYYYMMDD-NNNN` unique IDs, severity, status lifecycle
- `detected_threats` — alerts with rule, severity, reason, evidence, incident link
- `investigations` — findings (JSON), scenario, affected assets, recommendations
- `reports` — PDF path, sha256, page count
- `agent_runs` — per-node execution history (status, timing, error)
- `audit_log` — append-only record of every security-relevant event

All SQL lives in `app/db/repository.py` — agents never build SQL strings.

## Security design decisions

1. **Detection without an LLM.** Rules (YAML-tunable) + Isolation Forest give
   explainable, reproducible, offline detection. The LLM only writes narrative
   prose, validated against a strict JSON schema; hallucinated evidence
   references are rejected and trigger the fallback.
2. **Untrusted data, never instructions.** Uploads are extension/size/binary/
   UTF-8 checked, stored by content hash, sanitized (control chars stripped,
   lengths capped), and — on the LLM path — wrapped in explicit
   BEGIN/END UNTRUSTED DATA delimiters with a system prompt that forbids
   following instructions found in data.
3. **No execution capability.** The codebase contains no firewall, directory,
   or remote-execution clients. The only outbound call possible is the optional
   LLM HTTP endpoint. Approving a recommendation records a decision in the
   audit log — nothing more, because nothing more exists.
