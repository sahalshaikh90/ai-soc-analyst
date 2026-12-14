# Limitations and Future Work

Honest scope boundaries — design decisions, not defects.

## Current limitations

1. **Authentication-centric detection.** Parsers and rules target login-style
   events (SSH-style, Windows security CSV, generic web JSON). Firewall, DNS,
   or endpoint telemetry need new format mappings and rules; the alias-table
   parser design anticipates this but does not ship it.
2. **No real-time ingestion.** Files are processed on upload. There is no
   folder watcher or syslog listener (a contained future extension of the
   upload path).
3. **Single analyst, single machine.** SQLite + synchronous pipeline assume
   one user. Multi-user/hosted deployments would need PostgreSQL,
   authentication, and background workers.
4. **Simple ML model by design.** Isolation Forest over per-IP/per-user
   aggregate profiles catches concentration and shape anomalies, not
   sequences. No time-series modeling or per-tenant baselines yet.
5. **LLM is narrative-only.** The LLM rewrites validated findings into prose
   under a strict schema; it never decides severity or actions. Deeper LLM
   reasoning would need a different trust model and more validation.
6. **Synchronous pipeline endpoint.** `/analyze` runs the pipeline inline —
   fine for the expected sizes (295-row sample: <1 s; 10k rows: seconds). Very
   large files would warrant a background-task upgrade (the design allows it
   without interface changes).
7. **Windows-local deployment.** Pure Python and portable in principle, but
   the install guide, paths, and demo target Windows specifically; other
   platforms are untested.
8. **Educational grade.** No SLA, no HA, no multi-tenancy. Detection
   thresholds are sensible defaults that each environment must tune in
   `config/detection_rules.yaml`.
9. **Approvals are decision records.** "Approve" logs the analyst's decision;
   executing it (blocking the IP, disabling the account) happens in your
   real firewall/directory tooling, outside this platform. That is deliberate
   — it keeps the platform incapable of offensive or destructive action.

## Natural next steps

- Folder-watcher / syslog ingestion for continuous monitoring
- More parsers (Windows EVTX, Apache/nginx access logs, AWS CloudTrail)
- Time-series anomaly baselines per user/IP; sequence models for attack chains
- MITRE ATT&CK mapping per threat type
- Scheduled email/Slack delivery of incident reports
- A Dockerfile and systemd/NSSM service definitions for always-on deployment
