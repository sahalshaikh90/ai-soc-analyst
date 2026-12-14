"""Agent 5: SOC Orchestrator — the coordinator.

Primary implementation is a LangGraph StateGraph whose nodes are the four
specialist agents plus grouping and persistence helpers. If LangGraph is not
installed, an equivalent pure-Python pipeline runs the same nodes in the same
order, so the platform works everywhere (the graceful-degradation principle
from the design proposal, Chapter 4.3).

Duties: coordinate agents, pass typed payloads, track per-agent status in
agent_runs, handle errors without half-written incidents, skip duplicate
processing (content-hash dedup), and maintain the audit trail.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from app.agents.investigation import InvestigationAgent
from app.agents.log_analysis import LogAnalysisAgent
from app.agents.report_generator import ReportGeneratorAgent
from app.agents.threat_detection import ThreatDetectionAgent
from app.config import get_settings
from app.db.repository import Repository
from app.models.contracts import (
    Incident,
    IncidentBundle,
    InvestigationResult,
    NormalizedLogEntries,
    PipelineSummary,
    Severity,
    ThreatAlert,
)

try:
    from langgraph.graph import END, StateGraph
    LANGGRAPH_AVAILABLE = True
except ImportError:  # pragma: no cover
    LANGGRAPH_AVAILABLE = False


class SOCOrchestrator:
    """Coordinates the full pipeline for one uploaded log file."""

    name = "orchestrator"

    def __init__(self, repo: Repository, detection_rules_path=None, provider=None):
        self.repo = repo
        settings = get_settings()
        rules_path = detection_rules_path or settings.rules_file
        self.log_agent = LogAnalysisAgent()
        self.detect_agent = ThreatDetectionAgent.from_yaml(rules_path)
        self.investigation_agent = InvestigationAgent(provider=provider)
        self.report_agent = ReportGeneratorAgent(settings.reports_dir)

    # ── public entry: run the whole workflow for an upload ───────────────
    def run_pipeline(self, upload_id: int) -> PipelineSummary:
        run_id = f"RUN-{uuid.uuid4().hex[:12]}"
        state: Dict[str, Any] = {"upload_id": upload_id, "run_id": run_id}

        if LANGGRAPH_AVAILABLE:
            graph = self._build_graph()
            try:
                final = graph.invoke(state, {"recursion_limit": 25})
                return final["summary"]
            except Exception as exc:  # noqa: BLE001 - graph-level guard
                return self._fail(state, f"pipeline error: {exc}")
        # pure-Python fallback pipeline (identical node order)
        return self._run_python_pipeline(state)

    # ── LangGraph wiring ─────────────────────────────────────────────────
    def _build_graph(self):
        from typing import TypedDict

        class PipelineState(TypedDict, total=False):
            upload_id: int
            run_id: str
            entries: NormalizedLogEntries
            alerts: List[ThreatAlert]
            incidents: List[Incident]
            investigations: List[InvestigationResult]
            summary: PipelineSummary
            skip: bool

        g = StateGraph(PipelineState)
        g.add_node("analyze", self._node_analyze)
        g.add_node("detect", self._node_detect)
        g.add_node("investigate", self._node_investigate)
        g.add_node("report", self._node_report)
        g.add_node("summarize", self._node_summarize)
        g.set_entry_point("analyze")
        g.add_conditional_edges(
            "analyze",
            lambda s: "detect" if not s.get("skip") else "summarize",
            {"detect": "detect", "summarize": "summarize"},
        )
        g.add_conditional_edges(
            "detect",
            lambda s: "investigate" if s.get("alerts") else "summarize",
            {"investigate": "investigate", "summarize": "summarize"},
        )
        g.add_edge("investigate", "report")
        g.add_edge("report", "summarize")
        g.add_edge("summarize", END)
        return g.compile()

    def _run_python_pipeline(self, state: Dict[str, Any]) -> PipelineSummary:
        state = self._node_analyze(state)
        if not state.get("skip"):
            state = self._node_detect(state)
            if state.get("alerts"):
                state = self._node_investigate(state)
                state = self._node_report(state)
        return self._node_summarize(state)

    # ── nodes (shared by both implementations) ───────────────────────────
    def _node_analyze(self, state: Dict[str, Any]) -> Dict[str, Any]:
        upload_id = state["upload_id"]
        run_id = state["run_id"]
        try:
            upload = self.repo.get_upload(upload_id)
            if not upload:
                # record the failure with a NULL upload link (FK-safe)
                self.repo.start_agent_run(run_id, None, self.log_agent.name)
                self.repo.finish_agent_run(run_id, self.log_agent.name, "failed",
                                           error="upload not found")
                self.repo.audit("system", "pipeline_rejected", f"upload:{upload_id}",
                                "upload not found")
                return {**state, "skip": True,
                        "summary": PipelineSummary(upload_id=upload_id, status="failed",
                                                   message="upload not found")}
            self.repo.start_agent_run(run_id, upload_id, self.log_agent.name)
            entries = self.log_agent.analyze(upload["stored_path"])
            self.repo.insert_log_records(upload_id, entries)
            self.repo.finish_agent_run(
                run_id, self.log_agent.name, "succeeded",
                summary=f"{entries.valid_count} valid, {len(entries.quarantined)} quarantined",
            )
            self.repo.audit("system", "log_analysis_completed", f"upload:{upload_id}",
                            f"format={entries.format} valid={entries.valid_count}")
            return {**state, "entries": entries}
        except Exception as exc:  # noqa: BLE001
            self.repo.finish_agent_run(run_id, self.log_agent.name, "failed",
                                       error=str(exc))
            self.repo.audit("system", "log_analysis_failed", f"upload:{upload_id}", str(exc))
            return {**state, "skip": True,
                    "summary": PipelineSummary(upload_id=upload_id, status="failed",
                                               message=f"log analysis failed: {exc}")}

    def _node_detect(self, state: Dict[str, Any]) -> Dict[str, Any]:
        run_id = state["run_id"]
        upload_id = state["upload_id"]
        self.repo.start_agent_run(run_id, upload_id, self.detect_agent.name)
        try:
            result = self.detect_agent.detect(state["entries"])
            if result.alerts:
                self.repo.insert_threats(result.alerts, upload_id)
            self.repo.finish_agent_run(
                run_id, self.detect_agent.name, "succeeded",
                summary=f"{len(result.alerts)} alerts",
            )
            self.repo.audit("system", "threat_detection_completed",
                            f"upload:{upload_id}",
                            f"alerts={len(result.alerts)}")
            return {**state, "alerts": result.alerts}
        except Exception as exc:  # noqa: BLE001
            self.repo.finish_agent_run(run_id, self.detect_agent.name, "failed",
                                       error=str(exc))
            self.repo.audit("system", "threat_detection_failed",
                            f"upload:{upload_id}", str(exc))
            return {**state, "alerts": []}

    def _node_investigate(self, state: Dict[str, Any]) -> Dict[str, Any]:
        run_id = state["run_id"]
        upload_id = state["upload_id"]
        self.repo.start_agent_run(run_id, upload_id, self.investigation_agent.name)
        alerts: List[ThreatAlert] = state["alerts"]
        entries: NormalizedLogEntries = state["entries"]
        try:
            settings = get_settings()
            max_incidents = settings.max_incident_investigations

            # group alerts: one incident per (primary entity, threat family)
            groups: Dict[tuple, List[ThreatAlert]] = {}
            for a in alerts:
                key = (a.source_ip or a.username or "unknown", a.threat_type)
                groups.setdefault(key, []).append(a)

            incidents: List[Incident] = []
            investigations: List[InvestigationResult] = []
            for (entity, threat_type), group in list(groups.items())[:max_incidents]:
                incident_id = self.repo.next_incident_id()
                top_sev = max((a.severity for a in group), key=lambda s: s.value)
                title = f"{threat_type.replace('_', ' ').title()} — {entity}"
                self.repo.create_incident(incident_id, upload_id, title, top_sev)
                self.repo.link_threats_to_incident(incident_id, [a.alert_id for a in group])

                ips = sorted({a.source_ip for a in group if a.source_ip})
                users = sorted({a.username for a in group if a.username})
                records = self.repo.get_records_for_incident(ips, users)
                if not records:  # correlation by entity from the entries
                    records = [r for r in entries.records
                               if r.source_ip in ips or r.username in users][:2000]

                incident = Incident(incident_id=incident_id, title=title,
                                    severity=top_sev, status="investigating",
                                    alert_ids=[a.alert_id for a in group])
                bundle = IncidentBundle(incident=incident, alerts=group, records=records)
                result = self.investigation_agent.investigate(bundle)
                self.repo.save_investigation(result)
                self.repo.update_incident_status(incident_id, "reported")

                incidents.append(incident)
                investigations.append(result)

            self.repo.finish_agent_run(
                run_id, self.investigation_agent.name, "succeeded",
                summary=f"{len(incidents)} incidents investigated",
            )
            self.repo.audit("system", "investigation_completed", f"upload:{upload_id}",
                            f"incidents={len(incidents)}")
            return {**state, "incidents": incidents, "investigations": investigations}
        except Exception as exc:  # noqa: BLE001
            self.repo.finish_agent_run(run_id, self.investigation_agent.name, "failed",
                                       error=str(exc))
            self.repo.audit("system", "investigation_failed", f"upload:{upload_id}", str(exc))
            return {**state, "incidents": [], "investigations": []}

    def _node_report(self, state: Dict[str, Any]) -> Dict[str, Any]:
        run_id = state["run_id"]
        upload_id = state["upload_id"]
        self.repo.start_agent_run(run_id, upload_id, self.report_agent.name)
        try:
            count = 0
            for incident in state.get("incidents", []):
                inc_row = self.repo.get_incident(incident.incident_id)
                if not inc_row:
                    continue
                alerts = self.repo.get_alerts_for_incident(incident.incident_id)
                investigation = next(
                    (i for i in state.get("investigations", [])
                     if i.incident_id == incident.incident_id),
                    None,
                )
                if investigation is None:
                    continue
                ref = self.report_agent.generate(inc_row, investigation, alerts)
                self.repo.save_report(ref)
                count += 1
            self.repo.finish_agent_run(run_id, self.report_agent.name, "succeeded",
                                       summary=f"{count} reports generated")
            self.repo.audit("system", "reports_generated", f"upload:{upload_id}",
                            f"count={count}")
            return state
        except Exception as exc:  # noqa: BLE001
            self.repo.finish_agent_run(run_id, self.report_agent.name, "failed",
                                       error=str(exc))
            self.repo.audit("system", "report_generation_failed",
                            f"upload:{upload_id}", str(exc))
            return state

    def _node_summarize(self, state: Dict[str, Any]) -> Dict[str, Any]:
        entries: Optional[NormalizedLogEntries] = state.get("entries")
        alerts = state.get("alerts") or []
        incidents = state.get("incidents") or []
        if entries is None:
            summary = state.get("summary") or PipelineSummary(
                upload_id=state["upload_id"], status="failed", message="no analysis"
            )
        elif not alerts:
            summary = PipelineSummary(
                upload_id=state["upload_id"], status="no_threats",
                message="No threats detected in this upload.",
                total_lines=entries.total_lines,
                valid_events=entries.valid_count,
                quarantined_count=len(entries.quarantined),
            )
        else:
            summary = PipelineSummary(
                upload_id=state["upload_id"], status="completed",
                message=f"{len(alerts)} alerts grouped into {len(incidents)} incident(s).",
                total_lines=entries.total_lines,
                valid_events=entries.valid_count,
                quarantined_count=len(entries.quarantined),
                alerts_count=len(alerts),
                incidents=incidents,
            )
        summary.agent_runs = [
            r for r in self.repo.list_agent_runs(limit=50)
            if r.get("run_id") == state["run_id"]
        ]
        return {**state, "summary": summary}

    def _fail(self, state: Dict[str, Any], message: str) -> PipelineSummary:
        return PipelineSummary(upload_id=state["upload_id"], status="failed",
                               message=message)
