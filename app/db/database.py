"""SQLite database core: connection factory and schema creation.

Design decisions:
- SQLite needs no server process, which fits the local-first constraint.
- WAL mode allows the Streamlit dashboard to read while the API writes.
- Foreign keys are enforced; every table carries timestamps.
- "Migrations" are idempotent CREATE TABLE IF NOT EXISTS statements, which is
  deliberately simple for a single-file local database.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS uploads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    original_name TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL UNIQUE,
    stored_path TEXT NOT NULL,
    uploaded_at TEXT NOT NULL DEFAULT (datetime('now')),
    uploaded_by TEXT NOT NULL DEFAULT 'analyst'
);

CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id INTEGER NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    log_timestamp TEXT NOT NULL,
    source_ip TEXT,
    username TEXT,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    raw_line TEXT,
    line_number INTEGER
);
CREATE INDEX IF NOT EXISTS idx_logs_ip ON security_logs(source_ip);
CREATE INDEX IF NOT EXISTS idx_logs_user ON security_logs(username);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON security_logs(log_timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_upload ON security_logs(upload_id);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL UNIQUE,
    upload_id INTEGER REFERENCES uploads(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    closed_at TEXT
);

CREATE TABLE IF NOT EXISTS detected_threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL UNIQUE,
    upload_id INTEGER REFERENCES uploads(id) ON DELETE CASCADE,
    incident_id TEXT REFERENCES incidents(incident_id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT,
    username TEXT,
    event_count INTEGER,
    first_seen TEXT,
    last_seen TEXT,
    reason TEXT,
    evidence_line_numbers TEXT,
    anomaly INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_threats_incident ON detected_threats(incident_id);
CREATE INDEX IF NOT EXISTS idx_threats_upload ON detected_threats(upload_id);

CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    findings TEXT NOT NULL,
    attack_scenario TEXT NOT NULL,
    affected_users TEXT,
    affected_systems TEXT,
    recommendations TEXT,
    llm_used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    page_count INTEGER,
    generated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS agent_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    upload_id INTEGER REFERENCES uploads(id) ON DELETE CASCADE,
    agent_name TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    error_message TEXT,
    summary TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_run ON agent_runs(run_id);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    detail TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def get_connection(db_path: Path) -> sqlite3.Connection:
    """Open a connection with sensible pragmas (WAL, foreign keys)."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(db_path: Path) -> None:
    """Create all tables and indexes if they do not exist."""
    conn = get_connection(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()
