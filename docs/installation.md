# Installation Guide (Windows PowerShell)

Target: Windows 10/11, 8 GB RAM, Python 3.11 or newer. No Docker, no cloud
services, no paid APIs.

## 1. Install Python 3.11+

Download from https://www.python.org/downloads/ and tick **"Add python.exe to
PATH"** during installation. Verify:

```powershell
python --version    # must print 3.11.x or newer
```

## 2. Get the project and create a virtual environment

```powershell
cd C:\path\to\ai-soc-analyst
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks the activation script, allow local scripts once:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

## 3. Install dependencies

```powershell
pip install -r requirements.txt
```

This installs FastAPI, uvicorn, Pydantic, pandas, scikit-learn, LangGraph,
Streamlit, ReportLab, httpx, pytest. Typical size: ~400 MB.

## 4. (Optional) Configure the LLM provider

The platform is **fully functional without any LLM** — investigations use the
rule-based engine. To add a narrative LLM (any OpenAI-compatible endpoint):

```powershell
Copy-Item .env.example .env
notepad .env
```

Set in `.env`:

```
LLM_PROVIDER=openai-compatible
LLM_BASE_URL=https://your-endpoint.example.com/v1
LLM_API_KEY=your-key-here
LLM_MODEL=your-model-name
```

`.env` is git-ignored; never commit real keys.

## 5. Generate the synthetic sample logs

```powershell
python scripts\generate_sample_logs.py
```

Creates five files in `sample_logs\` (mixed attacks, clean baseline,
prompt-injection test data).

## 6. Start the backend (terminal 1)

```powershell
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --port 8000
```

Verify: open http://127.0.0.1:8000/api/v1/health — you should see
`{"status":"ok",...}`. Interactive API docs: http://127.0.0.1:8000/docs

## 7. Start the dashboard (terminal 2)

```powershell
.\.venv\Scripts\Activate.ps1
streamlit run dashboard/app.py
```

Browser opens at http://localhost:8501 automatically. The sidebar must show
**"Backend online"**.

## 8. First run

1. **Upload Logs** page → click **🚀 Upload and analyze** on
   `mixed_activity.csv` (or pick a sample below the uploader).
2. Watch the pipeline result: alerts grouped into incidents.
3. **Overview** — KPI cards, severity pie, suspicious IPs, threat timeline.
4. **Incidents** — open an incident: scenario, findings, recommendations;
   Approve/Reject a recommendation (audit-logged); download the PDF report.
5. **Agent Activity** — every agent run with status and timing + audit trail.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `python` not recognized | Reinstall Python with "Add to PATH", reopen the terminal |
| Activation script blocked | `Set-ExecutionPolicy RemoteSigned -Scope CurrentUser` |
| Dashboard shows "Backend offline" | Start uvicorn first (step 6); check port 8000 is free |
| Port 8000 already in use | `uvicorn app.main:app --port 8001` and set `SOC_API_URL=http://127.0.0.1:8001` before streamlit |
| pip install fails on scikit-learn | Upgrade pip first: `python -m pip install --upgrade pip` |
| PDF fonts look different | Cosmetic only; the report falls back to Helvetica if Arial/DejaVu is absent |

## Run the tests

```powershell
python -m pytest tests\ -q
```

Expected: `82 passed`. See [testing.md](testing.md) for details.
