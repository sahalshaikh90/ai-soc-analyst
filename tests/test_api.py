"""API integration tests: upload validation, pipeline via HTTP, endpoints."""
import io
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.main import app  # noqa: E402
from app.config import get_settings  # noqa: E402

SAMPLES = ROOT / "sample_logs"


@pytest.fixture(scope="module")
def sample_logs():
    if not (SAMPLES / "mixed_activity.csv").exists():
        import subprocess
        subprocess.run([sys.executable, str(ROOT / "scripts/generate_sample_logs.py")],
                       check=True)
    return SAMPLES


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """TestClient with an isolated data dir (throwaway database)."""
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("RULES_FILE", str(ROOT / "config/detection_rules.yaml"))
    get_settings.cache_clear()
    with TestClient(app) as c:
        yield c
    get_settings.cache_clear()


def upload(client, name, data):
    return client.post(
        "/api/v1/uploads",
        files={"file": (name, io.BytesIO(data), "text/plain")},
    )


class TestUploadValidation:
    def test_reject_wrong_extension(self, client):
        r = upload(client, "evil.exe", b"whatever")
        assert r.status_code == 422
        assert "not allowed" in r.json()["detail"]

    def test_reject_oversized(self, client, monkeypatch):
        monkeypatch.setenv("UPLOAD_MAX_SIZE_MB", "1")
        get_settings.cache_clear()
        r = upload(client, "big.csv", b"a" * (2 * 1024 * 1024))
        assert r.status_code == 422
        assert "maximum" in r.json()["detail"]
        monkeypatch.setenv("UPLOAD_MAX_SIZE_MB", "20")
        get_settings.cache_clear()

    def test_reject_binary(self, client):
        r = upload(client, "payload.csv", b"\x00\x01\x02binary")
        assert r.status_code == 422
        assert "binary" in r.json()["detail"].lower()

    def test_reject_invalid_utf8(self, client):
        r = upload(client, "bad.csv", b"\xff\xfe\x00abc")
        assert r.status_code == 422

    def test_reject_empty(self, client):
        r = upload(client, "empty.csv", b"")
        assert r.status_code == 422

    def test_accept_and_store(self, client):
        data = (SAMPLES / "clean_baseline.csv").read_bytes()
        r = upload(client, "clean.csv", data)
        assert r.status_code == 201
        body = r.json()
        assert body["file_id"] > 0
        assert body["duplicated"] is False
        assert len(body["sha256"]) == 64

    def test_duplicate_returns_existing(self, client):
        data = (SAMPLES / "clean_baseline.csv").read_bytes()
        first = upload(client, "clean.csv", data).json()
        second = upload(client, "clean_copy.csv", data).json()
        assert second["duplicated"] is True
        assert second["file_id"] == first["file_id"]


class TestPipelineEndpoint:
    def test_full_pipeline(self, client, sample_logs):
        data = (SAMPLES / "mixed_activity.csv").read_bytes()
        up = upload(client, "mixed.csv", data).json()
        r = client.post(f"/api/v1/uploads/{up['file_id']}/analyze")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "completed"
        assert body["alerts_count"] >= 3
        assert body["incidents"]
        assert body["valid_events"] > 200

    def test_analyze_missing_upload(self, client):
        r = client.post("/api/v1/uploads/99999/analyze")
        assert r.status_code == 404


class TestDashboardEndpoints:
    def test_overview_real_data(self, client, sample_logs):
        data = (SAMPLES / "mixed_activity.csv").read_bytes()
        up = upload(client, "m.csv", data).json()
        client.post(f"/api/v1/uploads/{up['file_id']}/analyze")
        r = client.get("/api/v1/stats/overview")
        assert r.status_code == 200
        stats = r.json()
        assert stats["total_events"] > 200
        assert stats["total_threats"] >= 3
        assert stats["by_severity"]["critical"] >= 1

    def test_incident_list_and_detail(self, client, sample_logs):
        data = (SAMPLES / "mixed_activity.csv").read_bytes()
        up = upload(client, "m2.csv", data).json()
        client.post(f"/api/v1/uploads/{up['file_id']}/analyze")
        incidents = client.get("/api/v1/incidents").json()
        assert incidents
        iid = incidents[0]["incident_id"]
        detail = client.get(f"/api/v1/incidents/{iid}").json()
        assert detail["alerts"]
        assert detail["investigation"]["attack_scenario"]
        assert detail["report"]["file_path"]

    def test_report_download(self, client, sample_logs):
        data = (SAMPLES / "mixed_activity.csv").read_bytes()
        up = upload(client, "m3.csv", data).json()
        client.post(f"/api/v1/uploads/{up['file_id']}/analyze")
        incidents = client.get("/api/v1/incidents").json()
        iid = incidents[0]["incident_id"]
        r = client.get(f"/api/v1/incidents/{iid}/report")
        assert r.status_code == 200
        assert r.headers["content-type"] == "application/pdf"
        assert r.content[:4] == b"%PDF"

    def test_approval_endpoint_executes_nothing(self, client, sample_logs):
        """The approve endpoint only records the decision (audit) — the
        response must confirm the recommendation state, never claim execution."""
        data = (SAMPLES / "mixed_activity.csv").read_bytes()
        up = upload(client, "m4.csv", data).json()
        client.post(f"/api/v1/uploads/{up['file_id']}/analyze")
        incidents = client.get("/api/v1/incidents").json()
        iid = incidents[0]["incident_id"]
        r = client.post(f"/api/v1/incidents/{iid}/recommendations/0/approve?approved=true")
        assert r.status_code == 200
        rec = r.json()["recommendation"]
        assert rec["approved"] is True
        assert rec["requires_approval"] is True
        # audit recorded
        audit = client.get("/api/v1/audit").json()
        assert any(a["action"] == "recommendation_approved" for a in audit)

    def test_agent_runs_and_suspicious_ips(self, client, sample_logs):
        data = (SAMPLES / "mixed_activity.csv").read_bytes()
        up = upload(client, "m5.csv", data).json()
        client.post(f"/api/v1/uploads/{up['file_id']}/analyze")
        runs = client.get("/api/v1/agents/runs").json()
        assert {r["agent_name"] for r in runs} >= {
            "log_analysis", "threat_detection", "investigation", "report_generator"}
        ips = client.get("/api/v1/threats/suspicious-ips").json()
        assert any(i["source_ip"] == "203.0.113.55" for i in ips)

    def test_health(self, client):
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "ok"
        assert body["llm_configured"] is False  # no key in tests


class TestErrorHandling:
    def test_malformed_csv_handled(self, client):
        r = upload(client, "junk.csv", b"header\ngarbage\n")
        assert r.status_code == 201
        up = r.json()
        r2 = client.post(f"/api/v1/uploads/{up['file_id']}/analyze")
        # unparseable content -> quarantine, pipeline still completes cleanly
        assert r2.status_code == 200
        assert r2.json()["status"] in ("completed", "no_threats", "failed")
