"""API client used by the Streamlit dashboard.

The dashboard talks ONLY to the FastAPI backend — it has no other data
source, which structurally guarantees the no-fake-statistics rule.
"""
from __future__ import annotations

import os
from pathlib import Path

import requests

API_URL = os.environ.get("SOC_API_URL", "http://127.0.0.1:8000")


class APIClient:
    def __init__(self, base_url: str = API_URL, timeout: float = 120.0):
        self.base = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path, **kwargs):
        r = requests.get(f"{self.base}{path}", timeout=self.timeout, **kwargs)
        r.raise_for_status()
        return r.json()

    def health(self):
        try:
            return self._get("/api/v1/health")
        except requests.RequestException:
            return None

    def upload_log(self, file_bytes: bytes, filename: str) -> dict:
        r = requests.post(
            f"{self.base}/api/v1/uploads",
            files={"file": (filename, file_bytes)},
            timeout=self.timeout,
        )
        if r.status_code == 422:
            return {"error": r.json().get("detail", "upload rejected")}
        r.raise_for_status()
        return r.json()

    def analyze(self, upload_id: int) -> dict:
        r = requests.post(f"{self.base}/api/v1/uploads/{upload_id}/analyze",
                          timeout=self.timeout * 2)
        if r.status_code in (404, 500):
            try:
                return {"error": r.json().get("detail", "analysis failed")}
            except Exception:  # noqa: BLE001
                return {"error": f"analysis failed ({r.status_code})"}
        r.raise_for_status()
        return r.json()

    def overview(self) -> dict:
        return self._get("/api/v1/stats/overview")

    def suspicious_ips(self) -> list:
        return self._get("/api/v1/threats/suspicious-ips")

    def incidents(self, status=None, severity=None, limit=None) -> list:
        params = {k: v for k, v in {"status": status, "severity": severity,
                                    "limit": limit}.items() if v}
        return self._get("/api/v1/incidents", params=params)

    def incident_detail(self, incident_id: str) -> dict:
        return self._get(f"/api/v1/incidents/{incident_id}")

    def agent_runs(self, limit: int = 50) -> list:
        return self._get("/api/v1/agents/runs", params={"limit": limit})

    def audit(self, limit: int = 50) -> list:
        return self._get("/api/v1/audit", params={"limit": limit})

    def approve_recommendation(self, incident_id: str, index: int, approved: bool) -> dict:
        r = requests.post(
            f"{self.base}/api/v1/incidents/{incident_id}/recommendations/{index}/approve",
            params={"approved": "true" if approved else "false"},
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()

    def report_bytes(self, incident_id: str) -> bytes:
        r = requests.get(f"{self.base}/api/v1/incidents/{incident_id}/report",
                         timeout=self.timeout)
        r.raise_for_status()
        return r.content
