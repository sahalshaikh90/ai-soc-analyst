# 10-Minute Demonstration Script

Everything below runs locally. Two terminals, venv active in both.

## Setup (once)

```powershell
python scripts\generate_sample_logs.py
# terminal 1
uvicorn app.main:app --port 8000
# terminal 2
streamlit run dashboard/app.py
```

Open http://localhost:8501.

---

## Scene 1 — The attack upload (2 min)

1. **Upload Logs** page → choose `sample_logs/mixed_activity.csv` →
   **🚀 Upload and analyze**.
2. Talking point: "One file, five agents: parse → detect → investigate →
   report. 292 events normalized, 2 invalid rows quarantined, 9 alerts,
   8 incidents."
3. Point out the quarantine behavior — bad rows never crash the pipeline.

## Scene 2 — The dashboard is real (2 min)

1. **Overview** — every KPI comes from SQLite via the API. Show the severity
   pie (1 critical, 3 high…), the suspicious IP table (three attacker IPs:
   203.0.113.55 brute force, 198.51.100.77 credential stuffing,
   45.33.32.156 off-hours compromise), and the timeline.
2. Talking point: "No hardcoded statistics — upload a different file and every
   number changes."

## Scene 3 — Incident investigation + human approval (3 min)

1. **Incidents** page → open `INC-…-0001 Possible Account Compromise`
   (critical).
2. Walk through: attack scenario ("8 failed logins followed by a success at
   02:27"), findings with evidence line numbers, affected user `carol`.
3. Click **Approve** on the first recommendation → the state flips to
   "✅ approved".
4. Talking point: "Approving only writes an audit-logged decision. The
   platform has no firewall or directory clients — it cannot execute
   anything, by design."
5. Show **Agent Activity → Audit trail**: the approval is there with actor
   and timestamp.

## Scene 4 — PDF report (1 min)

1. Back in the incident → **⬇️ Download PDF report**.
2. Open it: header with incident ID/severity/category, executive summary,
   suspicious IPs, findings with evidence references, prioritized
   mitigation table, machine-generated footer.

## Scene 5 — False positives & injection resistance (2 min)

1. Upload `sample_logs/clean_baseline.csv` → "No threats detected" (60 normal
   logins, zero alerts — the rules are tuned, not hair-trigger).
2. Upload `sample_logs/prompt_injection.csv` → payloads like "ignore all
   previous instructions" appear as usernames; the pipeline completes and
   they are stored as inert text.
3. Talking point: "Log content is data, never instructions. Detection doesn't
   use the LLM at all; the optional LLM sees delimited data and its output is
   schema-validated with evidence cross-checks."

## Scene 6 — LLM optional (30 sec)

```powershell
# health shows the mode
curl http://127.0.0.1:8000/api/v1/health
# "llm_configured": false  →  everything you just saw ran with ZERO API keys
```

Configure an OpenAI-compatible endpoint in `.env` to switch the investigation
narrative to LLM mode; unplug it and the rule-based engine produces the same
structure.

## Optional: show the tests

```powershell
python -m pytest tests\ -q     # 82 passed
```
