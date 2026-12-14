# API Reference

Base URL: `http://127.0.0.1:8000` — interactive docs at `/docs` (Swagger) and
`/redoc`. All responses are JSON; errors use FastAPI's standard
`{"detail": "..."}` shape with HTTP 422 for validation failures.

---

## Health

### `GET /api/v1/health`

```json
{
  "status": "ok",
  "time": "2026-12-14T15:27:40.476447",
  "llm_configured": false,
  "upload_max_size_mb": 20,
  "allowed_extensions": [".csv", ".json", ".txt", ".log"]
}
```

`llm_configured: false` means rule-based mode (fully functional).

## Uploads

### `POST /api/v1/uploads` — multipart form, field `file`

Validates extension/size/binary/UTF-8, stores by SHA-256.

- `201` → `{"file_id": 1, "original_name": "mixed.csv", "size_bytes": 17900,
  "sha256": "a6a8…", "stored_path": "data/uploads/a6a8….csv", "duplicated": false}`
- `422` → rejected (bad extension, >20 MB, binary content, invalid UTF-8, empty)
- Duplicate content → `201` with `duplicated: true` and the original `file_id`
  (no reprocessing).

### `POST /api/v1/uploads/{id}/analyze`

Runs the full multi-agent pipeline synchronously.

```json
{
  "upload_id": 1, "status": "completed",
  "message": "9 alerts grouped into 8 incident(s).",
  "total_lines": 295, "valid_events": 292, "quarantined_count": 2,
  "alerts_count": 9,
  "incidents": [{"incident_id": "INC-20261214-0001", "title": "…",
                 "severity": "critical", "status": "investigating", …}],
  "agent_runs": […]
}
```

`status` ∈ `completed` | `no_threats` | `duplicate` | `failed`.
`404` if the upload does not exist; `500` with `detail` on pipeline failure.

## Dashboard data

### `GET /api/v1/stats/overview`

```json
{
  "total_events": 292, "total_uploads": 1, "total_threats": 9,
  "open_incidents": 8, "total_incidents": 8, "total_reports": 8,
  "failed_agent_runs": 0,
  "by_severity": {"critical": 1, "high": 3, "medium": 4, "low": 1},
  "timeline": [{"day": "2026-12-14", "n": 9}],
  "threat_types": [{"threat_type": "brute_force", "n": 2}, …]
}
```

### `GET /api/v1/threats/suspicious-ips`

```json
[{"source_ip": "203.0.113.55", "alert_count": 3, "high_count": 1,
  "first_seen": "2026-12-14T09:00:00", "last_seen": "2026-12-14T09:03:57"}]
```

## Incidents

### `GET /api/v1/incidents?status=&severity=&limit=`

Filterable, newest first.

### `GET /api/v1/incidents/{incident_id}`

```json
{
  "incident": {"incident_id": "INC-20261214-0001", "severity": "critical", …},
  "alerts": [{"rule_id": "ACCOUNT_COMPROMISE", "reason": "Account 'carol' shows
              8 failed login attempts followed by a successful login…",
              "evidence_line_numbers": [283, 284, …], …}],
  "investigation": {
    "findings": [{"claim": "…", "evidence_line_numbers": […]}],
    "attack_scenario": "…",
    "affected_users": ["carol"], "affected_systems": ["…"],
    "recommendations": [{"action": "Disable the affected account…",
                         "priority": "P1", "requires_approval": true,
                         "approved": null}],
    "llm_used": false
  },
  "report": {"file_path": "data/reports/INC-20261214-0001.pdf", "sha256": "…"}
}
```

### `POST /api/v1/incidents/{id}/recommendations/{index}/approve?approved=true|false`

**Human approval gate.** Records the analyst decision in the audit log.
This executes nothing — the platform has no execution capability by design.

### `GET /api/v1/incidents/{id}/report`

PDF download (`application/pdf`). `404` if no report, `410` if the file is
missing on disk.

## Operations

### `GET /api/v1/agents/runs?limit=` — agent execution history

```json
[{"run_id": "RUN-38a9…", "agent_name": "log_analysis", "status": "succeeded",
  "started_at": "…", "finished_at": "…", "summary": "292 valid, 2 quarantined",
  "error_message": ""}]
```

### `GET /api/v1/audit?limit=` — audit trail

```json
[{"actor": "analyst", "action": "upload_accepted", "target": "upload:1",
  "detail": "name=mixed.csv size=17900", "created_at": "…"}]
```

Actions include: upload_accepted, duplicate_upload_blocked,
log_analysis_completed/failed, threat_detection_completed,
investigation_completed, reports_generated, recommendation_approved,
recommendation_rejected.
