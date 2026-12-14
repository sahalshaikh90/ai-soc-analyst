"""FastAPI application: upload, pipeline, incidents, reports, dashboard data.

Every response is a Pydantic model (the shared contracts), so the Streamlit
dashboard and any future client share exact schemas. The API is the ONLY
component the dashboard talks to — enforcing the no-fake-statistics rule
structurally (dashboard has no data source but this API).
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.agents.orchestrator import SOCOrchestrator
from app.config import get_settings
from app.db.repository import Repository
from app.models.contracts import PipelineSummary, UploadReceipt
from app.services.file_service import (
    UploadRejected,
    store_upload,
    validate_upload,
)

app = FastAPI(
    title="AI-Powered SOC Analyst Agent API",
    version="1.0.0",
    description="Defensive multi-agent security operations platform. "
    "All response actions are recommendations requiring human approval.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── dependency wiring ────────────────────────────────────────────────────────
def get_repo() -> Repository:
    settings = get_settings()
    settings.ensure_dirs()
    return Repository(settings.db_path)


def get_orchestrator(repo: Repository = Depends(get_repo)) -> SOCOrchestrator:
    return SOCOrchestrator(repo)


# ── health ───────────────────────────────────────────────────────────────────
@app.get("/api/v1/health")
def health():
    settings = get_settings()
    return {
        "status": "ok",
        "time": datetime.now().isoformat(),
        "llm_configured": bool(
            settings.llm_provider and settings.llm_base_url and settings.llm_api_key
        ),
        "upload_max_size_mb": settings.upload_max_size_mb,
        "allowed_extensions": list(settings.allowed_extensions),
    }


# ── upload + analyze ─────────────────────────────────────────────────────────
@app.post("/api/v1/uploads", response_model=UploadReceipt, status_code=201)
def upload_log(
    file: UploadFile = File(...),
    repo: Repository = Depends(get_repo),
):
    """Validate and store a log file. Duplicate content (same SHA-256)
    returns the existing upload with duplicated=true — no reprocessing."""
    try:
        data = file.file.read()
    except OSError as exc:
        raise HTTPException(400, f"Could not read upload: {exc}") from exc
    try:
        stored_name, size, digest = validate_upload(file.filename or "", data)
    except UploadRejected as exc:
        raise HTTPException(422, str(exc)) from exc

    existing = repo.find_upload_by_hash(digest)
    if existing:
        repo.audit("analyst", "duplicate_upload_blocked", existing["sha256"][:16],
                   f"original_name={file.filename}")
        return UploadReceipt(
            file_id=existing["id"],
            original_name=existing["original_name"],
            size_bytes=existing["size_bytes"],
            sha256=existing["sha256"],
            stored_path=existing["stored_path"],
            duplicated=True,
        )

    path = store_upload(data, stored_name)
    upload_id = repo.create_upload(file.filename or stored_name, size, digest, str(path))
    repo.audit("analyst", "upload_accepted", f"upload:{upload_id}",
               f"name={file.filename} size={size} sha256={digest[:16]}")
    return UploadReceipt(
        file_id=upload_id,
        original_name=file.filename or stored_name,
        size_bytes=size,
        sha256=digest,
        stored_path=str(path),
    )


@app.post("/api/v1/uploads/{upload_id}/analyze", response_model=PipelineSummary)
def analyze_upload(
    upload_id: int,
    repo: Repository = Depends(get_repo),
    orchestrator: SOCOrchestrator = Depends(get_orchestrator),
):
    """Run the full multi-agent pipeline for an upload."""
    if not repo.get_upload(upload_id):
        raise HTTPException(404, "Upload not found")
    summary = orchestrator.run_pipeline(upload_id)
    if summary.status == "failed":
        raise HTTPException(500, summary.message or "pipeline failed")
    return summary


# ── dashboard data ───────────────────────────────────────────────────────────
@app.get("/api/v1/stats/overview")
def overview_stats(repo: Repository = Depends(get_repo)):
    stats = repo.overview_stats()
    stats["timeline"] = repo.threat_timeline()
    stats["threat_types"] = repo.threat_types_breakdown()
    return stats


@app.get("/api/v1/threats/suspicious-ips")
def suspicious_ips(repo: Repository = Depends(get_repo)):
    return repo.suspicious_ips()


@app.get("/api/v1/incidents")
def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 100,
    repo: Repository = Depends(get_repo),
):
    return repo.list_incidents(status=status, severity=severity, limit=limit)


@app.get("/api/v1/incidents/{incident_id}")
def incident_detail(incident_id: str, repo: Repository = Depends(get_repo)):
    incident = repo.get_incident(incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    alerts = repo.get_alerts_for_incident(incident_id)
    investigation = repo.get_investigation(incident_id)
    report = repo.get_report(incident_id)

    inv_out = None
    if investigation:
        inv_out = {
            "findings": json.loads(investigation["findings"]).get("findings", []),
            "attack_scenario": investigation["attack_scenario"],
            "affected_users": json.loads(investigation["affected_users"] or "[]"),
            "affected_systems": json.loads(investigation["affected_systems"] or "[]"),
            "recommendations": json.loads(investigation["recommendations"]).get(
                "recommendations", []
            ),
            "llm_used": bool(investigation["llm_used"]),
        }
    return {
        "incident": incident,
        "alerts": alerts,
        "investigation": inv_out,
        "report": report,
    }


@app.post("/api/v1/incidents/{incident_id}/recommendations/{index}/approve")
def approve_recommendation(
    incident_id: str,
    index: int,
    approved: bool = True,
    repo: Repository = Depends(get_repo),
):
    """Record the analyst's approval decision. This EXECUTES NOTHING — it is
    an audit-logged decision record only (human approval gate)."""
    rec = repo.set_recommendation_approval(incident_id, index, approved)
    if rec is None:
        raise HTTPException(404, "Recommendation not found")
    action = "recommendation_approved" if approved else "recommendation_rejected"
    repo.audit("analyst", action, f"{incident_id}#{index}", rec.get("action", ""))
    return {"incident_id": incident_id, "index": index, "recommendation": rec}


@app.get("/api/v1/incidents/{incident_id}/report")
def download_report(incident_id: str, repo: Repository = Depends(get_repo)):
    report = repo.get_report(incident_id)
    if not report:
        raise HTTPException(404, "No report generated for this incident")
    path = Path(report["file_path"])
    if not path.exists():
        raise HTTPException(410, "Report file is missing on disk")
    return FileResponse(
        path, media_type="application/pdf",
        filename=f"{incident_id}_report.pdf",
    )


@app.get("/api/v1/agents/runs")
def agent_runs(limit: int = 100, repo: Repository = Depends(get_repo)):
    return repo.list_agent_runs(limit=limit)


@app.get("/api/v1/audit")
def audit_log(limit: int = 100, repo: Repository = Depends(get_repo)):
    return repo.list_audit(limit=limit)
