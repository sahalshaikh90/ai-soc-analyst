"""AI-Powered SOC Analyst Agent — Streamlit dashboard.

Dark cybersecurity theme, real backend data only. Every number rendered here
comes from the FastAPI API — there are no hardcoded statistics anywhere.

Run:  streamlit run dashboard/app.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
from api_client import APIClient  # noqa: E402

# ── dark cyber theme ─────────────────────────────────────────────────────────
st.set_page_config(
    page_title="AI SOC Analyst",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

BG = "#0B1220"
CARD = "#121B2C"
ACCENT = "#22D3EE"
GRID = "#1E2A3F"
TEXT = "#E2E8F0"
MUTED = "#8CA0B8"

SEVERITY_COLORS = {
    "critical": "#FF4D5E",
    "high": "#FF9E3D",
    "medium": "#FFD43B",
    "low": "#4DABF7",
}

st.markdown(
    f"""
    <style>
        .stApp {{ background-color: {BG}; color: {TEXT}; }}
        section[data-testid="stSidebar"] {{ background-color: {CARD}; }}
        h1, h2, h3 {{ color: {TEXT} !important; }}
        .stMetric {{
            background-color: {CARD};
            border: 1px solid {GRID};
            border-radius: 10px;
            padding: 14px 18px;
        }}
        .stMetric label {{ color: {MUTED} !important; }}
        .stMetric div[data-testid="stMetricValue"] {{ color: {TEXT}; font-weight: 700; }}
        div[data-testid="stDataFrame"] {{ background-color: {CARD}; }}
        .stTabs [data-baseweb="tab-list"] {{ gap: 8px; }}
        .stTabs [data-baseweb="tab"] {{
            background-color: {CARD}; color: {MUTED};
            border-radius: 6px 6px 0 0; padding: 6px 16px;
        }}
        .stTabs [aria-selected="true"] {{ color: {ACCENT} !important;
            border-bottom: 2px solid {ACCENT}; }}
        .stButton > button {{
            background-color: {CARD}; color: {TEXT};
            border: 1px solid {GRID}; border-radius: 6px;
        }}
        .stButton > button:hover {{ border-color: {ACCENT}; color: {ACCENT}; }}
        .stDownloadButton > button {{
            background-color: #0E7490; color: white;
            border: none; border-radius: 6px;
        }}
        .pill {{
            display: inline-block; padding: 2px 10px; border-radius: 999px;
            font-size: 12px; font-weight: 600; margin-right: 6px;
        }}
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def client() -> APIClient:
    return APIClient()


def severity_pill(sev: str) -> str:
    color = SEVERITY_COLORS.get(str(sev).lower(), MUTED)
    return (f'<span class="pill" style="background:{color}22;color:{color};'
            f'border:1px solid {color}55">{str(sev).upper()}</span>')


# ── sidebar: connection + navigation ────────────────────────────────────────
with st.sidebar:
    st.markdown(
        f'<h2 style="color:{ACCENT};margin-bottom:0">🛡️ AI SOC Analyst</h2>'
        f'<p style="color:{MUTED};font-size:13px">Multi-agent security operations</p>',
        unsafe_allow_html=True,
    )
    health = client().health()
    if health:
        llm = "LLM: active" if health["llm_configured"] else "LLM: rule-based mode"
        st.success(f"Backend online — {llm}")
    else:
        st.error("Backend offline. Start it with:\n`uvicorn app.main:app --port 8000`")
        st.stop()

    page = st.radio(
        "Navigate",
        ["Overview", "Upload Logs", "Incidents", "Agent Activity"],
        label_visibility="collapsed",
    )
    st.markdown(
        f'<hr style="border-color:{GRID}">'
        f'<p style="color:{MUTED};font-size:12px">All response actions require '
        f'human approval. The system never executes them.</p>',
        unsafe_allow_html=True,
    )


def kpi_cards():
    stats = client().overview()
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Security events", f"{stats['total_events']:,}")
    c2.metric("Detected threats", f"{stats['total_threats']:,}")
    c3.metric("Open incidents", stats["open_incidents"])
    c4.metric("Critical", stats["by_severity"].get("critical", 0))
    c5.metric("High", stats["by_severity"].get("high", 0))
    c6.metric("Reports", stats["total_reports"])
    return stats


# ═══════════════════════════════════ OVERVIEW ══════════════════════════════
if page == "Overview":
    st.markdown(f"<h1>Security Operations Overview</h1>", unsafe_allow_html=True)
    stats = kpi_cards()
    st.markdown("---")

    left, right = st.columns([3, 2])

    with left:
        st.markdown("#### Threat timeline (14 days)")
        tl = stats.get("timeline") or []
        if tl:
            fig = px.line(
                pd.DataFrame(tl), x="day", y="n", markers=True,
                color_discrete_sequence=[ACCENT],
            )
            fig.update_layout(
                paper_bgcolor=CARD, plot_bgcolor=CARD, font_color=MUTED,
                height=260, margin=dict(l=10, r=10, t=10, b=10),
                xaxis=dict(gridcolor=GRID), yaxis=dict(gridcolor=GRID),
                showlegend=False,
            )
            st.plotly_chart(fig, width='stretch')
        else:
            st.info("No threats recorded yet — upload a log file to begin.")

        st.markdown("#### Threat types")
        tt = stats.get("threat_types") or []
        if tt:
            fig = px.bar(
                pd.DataFrame(tt).sort_values("n"),
                x="n", y="threat_type", orientation="h",
                color_discrete_sequence=["#0E7490"],
            )
            fig.update_layout(
                paper_bgcolor=CARD, plot_bgcolor=CARD, font_color=MUTED,
                height=240, margin=dict(l=10, r=10, t=10, b=10),
                xaxis=dict(gridcolor=GRID), yaxis=dict(gridcolor=GRID),
                showlegend=False,
            )
            st.plotly_chart(fig, width='stretch')

    with right:
        st.markdown("#### Alerts by severity")
        sev_df = pd.DataFrame(
            [{"severity": k, "count": v} for k, v in stats["by_severity"].items()
             if v > 0] or [{"severity": "none", "count": 0}]
        )
        fig = px.pie(
            sev_df, names="severity", values="count", hole=0.6,
            color_discrete_sequence=[
                SEVERITY_COLORS.get(s, MUTED) for s in sev_df["severity"]],
        )
        fig.update_layout(
            paper_bgcolor=CARD, font_color=MUTED, height=260,
            margin=dict(l=10, r=10, t=10, b=10), showlegend=True,
        )
        st.plotly_chart(fig, width='stretch')

        st.markdown("#### Suspicious IP addresses")
        ips = client().suspicious_ips()
        if ips:
            df = pd.DataFrame(ips)
            df.columns = ["Source IP", "Alerts", "High/Critical", "First seen", "Last seen"]
            st.dataframe(df, width='stretch', hide_index=True)
        else:
            st.info("No suspicious IPs recorded yet.")

        st.markdown("#### Recent incidents")
        incidents = client().incidents(limit=8)
        if incidents:
            for inc in incidents:
                st.markdown(
                    f"{severity_pill(inc['severity'])} "
                    f"`{inc['incident_id']}` — {inc['title'][:52]}",
                    unsafe_allow_html=True,
                )
        else:
            st.info("No incidents yet.")


# ══════════════════════════════════ UPLOAD ══════════════════════════════════
elif page == "Upload Logs":
    st.markdown("<h1>Log Upload & Analysis</h1>", unsafe_allow_html=True)
    st.markdown(
        f'<p style="color:{MUTED}">Upload a security log (CSV, JSON, TXT, LOG, '
        f'max {health["upload_max_size_mb"]} MB). The multi-agent pipeline runs '
        f'automatically: parse → detect → investigate → report.</p>',
        unsafe_allow_html=True,
    )

    uploaded = st.file_uploader(
        "Choose a log file",
        type=["csv", "json", "txt", "log"],
        help="Supported: CSV with header, JSON array or JSON-lines, syslog-style text.",
    )
    if uploaded is not None:
        st.markdown(f"**File:** `{uploaded.name}` ({uploaded.size:,} bytes)")
        if st.button("🚀 Upload and analyze", type="primary"):
            with st.spinner("Uploading…"):
                receipt = client().upload_log(uploaded.getvalue(), uploaded.name)
            if "error" in receipt:
                st.error(f"Upload rejected: {receipt['error']}")
            elif receipt.get("duplicated"):
                st.warning(
                    f"Identical file already analyzed (upload #{receipt['file_id']}, "
                    f"SHA-256 {receipt['sha256'][:16]}…). Showing cached results — "
                    f"no reprocessing needed."
                )
            else:
                st.success(
                    f"Stored as upload #{receipt['file_id']} "
                    f"(SHA-256 {receipt['sha256'][:16]}…)"
                )

            if "error" not in receipt:
                with st.spinner("Agents working: analysis → detection → "
                                "investigation → reporting…"):
                    result = client().analyze(receipt["file_id"])
                if "error" in result:
                    st.error(f"Pipeline failed: {result['error']}")
                elif result["status"] == "no_threats":
                    st.info(
                        f"✅ Analysis complete — no threats detected. "
                        f"{result['valid_events']:,} events processed, "
                        f"{result['quarantined_count']} invalid rows quarantined."
                    )
                else:
                    st.success(
                        f"Pipeline complete: {result['alerts_count']} alerts → "
                        f"{len(result['incidents'])} incident(s)."
                    )
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Lines read", f"{result['total_lines']:,}")
                    c2.metric("Valid events", f"{result['valid_events']:,}")
                    c3.metric("Quarantined", result["quarantined_count"])
                    st.markdown("**Incidents created:**")
                    for inc in result["incidents"]:
                        st.markdown(
                            f"{severity_pill(inc['severity'])} `{inc['incident_id']}` "
                            f"— {inc['title']}",
                            unsafe_allow_html=True,
                        )
                    st.info("Select 'Incidents' in the left sidebar to inspect details.")

    st.markdown("---")
    st.markdown("#### Try the built-in samples")
    samples = Path(__file__).resolve().parent.parent / "sample_logs"
    if samples.exists():
        for f in sorted(samples.glob("*.csv")) + sorted(samples.glob("*.json")):
            col1, col2 = st.columns([3, 1])
            col1.write(f"📄 `{f.name}` ({f.stat().st_size:,} bytes)")
            if col2.button("Use", key=f"use_{f.name}"):
                st.session_state["pending_sample"] = str(f)
    if "pending_sample" in st.session_state:
        p = Path(st.session_state["pending_sample"])
        st.info(f"Sample selected: {p.name}. Click below to run the pipeline.")
        if st.button(f"🚀 Analyze {p.name}", type="primary"):
            receipt = client().upload_log(p.read_bytes(), p.name)
            if "error" not in receipt:
                with st.spinner("Agents working…"):
                    result = client().analyze(receipt["file_id"])
                if result.get("status") == "completed":
                    st.success(f"{result['alerts_count']} alerts → "
                               f"{len(result['incidents'])} incident(s). See Incidents page.")
                elif result.get("status") == "no_threats":
                    st.info("No threats detected in this sample.")
                else:
                    st.error(f"Pipeline failed: {result.get('error')}")


# ═════════════════════════════════ INCIDENTS ════════════════════════════════
elif page == "Incidents":
    st.markdown("<h1>Security Incidents</h1>", unsafe_allow_html=True)
    incidents = client().incidents(limit=200)

    f1, f2 = st.columns([1, 1])
    sev_filter = f1.selectbox(
        "Severity", ["all", "critical", "high", "medium", "low"])
    status_filter = f2.selectbox(
        "Status", ["all", "new", "investigating", "reported", "closed"])

    def match(inc):
        if sev_filter != "all" and inc["severity"] != sev_filter:
            return False
        if status_filter != "all" and inc["status"] != status_filter:
            return False
        return True

    shown = [i for i in incidents if match(i)] if incidents else []
    if not shown:
        st.info("No incidents match. Upload logs to generate incidents.")
    else:
        for inc in shown:
            with st.expander(
                f"{severity_pill(inc['severity'])} `{inc['incident_id']}` — "
                f"{inc['title']} · {inc['status']}",
                expanded=False,
            ):
                st.markdown(inc['title'], unsafe_allow_html=False)
                detail = client().incident_detail(inc["incident_id"])
                inv = detail.get("investigation") or {}

                st.markdown("##### Attack scenario")
                st.write(inv.get("attack_scenario", "(no investigation)"))

                st.markdown("##### Alerts")
                for a in detail.get("alerts", []):
                    st.markdown(
                        f"{severity_pill(a['severity'])} **{a['rule_id']}** — "
                        f"{a['reason']}",
                        unsafe_allow_html=True,
                    )

                if inv:
                    c1, c2 = st.columns(2)
                    c1.markdown("**Affected users:** "
                                + (", ".join(inv["affected_users"]) or "—"))
                    c2.markdown("**Affected systems:** "
                                + (", ".join(inv["affected_systems"]) or "—"))

                    st.markdown("##### Recommended response actions")
                    st.caption("Approving records your decision in the audit log. "
                               "The platform executes nothing automatically.")
                    for idx, rec in enumerate(inv.get("recommendations", [])):
                        approved_state = rec.get("approved")
                        state = "✅ approved" if approved_state is True else (
                            "⛔ rejected" if approved_state is False else "⏳ pending")
                        row = st.columns([4, 1, 1, 1])
                        row[0].write(f"[{rec['priority']}] {rec['action']}")
                        row[1].write(state)
                        if row[2].button("Approve", key=f"{inc['incident_id']}_{idx}_ok"):
                            client().approve_recommendation(inc["incident_id"], idx, True)
                            st.rerun()
                        if row[3].button("Reject", key=f"{inc['incident_id']}_{idx}_no"):
                            client().approve_recommendation(inc["incident_id"], idx, False)
                            st.rerun()

                report = detail.get("report")
                if report:
                    st.download_button(
                        "⬇️ Download PDF report",
                        data=client().report_bytes(inc["incident_id"]),
                        file_name=f"{inc['incident_id']}_report.pdf",
                        mime="application/pdf",
                        key=f"dl_{inc['incident_id']}",
                    )


# ═════════════════════════════ AGENT ACTIVITY ══════════════════════════════
else:
    st.markdown("<h1>Agent Execution & Audit</h1>", unsafe_allow_html=True)
    runs = client().agent_runs(limit=60)
    if runs:
        df = pd.DataFrame(runs)
        show = df[["run_id", "agent_name", "status", "started_at",
                   "finished_at", "summary"]].copy()
        show["duration"] = "—"
        st.dataframe(show, width='stretch', hide_index=True)

        st.markdown("#### Agent success rate")
        ok = (df["status"] == "succeeded").sum()
        fail = (df["status"] == "failed").sum()
        fig = px.pie(
            values=[ok, fail], names=["succeeded", "failed"], hole=0.6,
            color_discrete_sequence=["#10B981", "#FF4D5E"],
        )
        fig.update_layout(
            paper_bgcolor=CARD, font_color=MUTED, height=220,
            margin=dict(l=10, r=10, t=10, b=10),
        )
        st.plotly_chart(fig, width='stretch')
    else:
        st.info("No agent runs recorded yet.")

    st.markdown("---")
    st.markdown("#### Audit trail")
    audit = client().audit(limit=40)
    if audit:
        adf = pd.DataFrame(audit)[["created_at", "actor", "action", "target", "detail"]]
        st.dataframe(adf, width='stretch', hide_index=True)
    else:
        st.info("No audit entries yet.")
