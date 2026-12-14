"""Agent 4: Security Report Generator Agent.

Renders each investigated incident into a professional PDF with ReportLab:
header (incident ID, dates, severity, category), executive summary,
suspicious IPs, evidence, findings, attack scenario, recommended mitigation
steps, and a machine-generated footer. Reports are hashed and registered in
the reports table (incident history).
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import List, Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.models.contracts import (
    InvestigationResult,
    ReportRef,
    Severity,
)

# Severity colors (defensive red/amber palette, readable on white)
SEVERITY_COLORS = {
    Severity.CRITICAL: colors.HexColor("#B3261E"),
    Severity.HIGH: colors.HexColor("#C77700"),
    Severity.MEDIUM: colors.HexColor("#8A6D00"),
    Severity.LOW: colors.HexColor("#4A6785"),
}

# Try to register a font that supports broad Unicode; fall back to Helvetica.
for candidate in (
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "C:/Windows/Fonts/arial.ttf",
):
    try:
        pdfmetrics.registerFont(TTFont("SOCBody", candidate))
        BODY_FONT = "SOCBody"
        break
    except Exception:  # noqa: BLE001 - font registration is best-effort
        continue
else:
    BODY_FONT = "Helvetica"


class ReportGeneratorAgent:
    """Produces incident PDF reports."""

    name = "report_generator"

    def __init__(self, reports_dir: Path):
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def generate(
        self,
        incident: dict,
        investigation: InvestigationResult,
        alerts: List[dict],
    ) -> ReportRef:
        """incident: row from incidents table; alerts: rows from
        detected_threats for this incident."""
        incident_id = incident["incident_id"]
        out_path = self.reports_dir / f"{incident_id}.pdf"

        doc = SimpleDocTemplate(
            str(out_path),
            pagesize=A4,
            topMargin=18 * mm,
            bottomMargin=18 * mm,
            leftMargin=18 * mm,
            rightMargin=18 * mm,
            title=f"SOC Incident Report {incident_id}",
            author="AI-Powered SOC Analyst Agent",
        )
        story = self._build_story(incident, investigation, alerts)
        doc.build(story, onFirstPage=self._footer, onLaterPages=self._footer)

        import hashlib
        digest = hashlib.sha256(out_path.read_bytes()).hexdigest()

        return ReportRef(
            incident_id=incident_id,
            file_path=str(out_path),
            sha256=digest,
            generated_at=datetime.now(),
            page_count=self._count_pages(out_path),
        )

    # ── content ──────────────────────────────────────────────────────────
    def _build_story(self, incident, investigation, alerts):
        styles = self._styles()
        sev = Severity(incident["severity"])
        story = []

        # Title block
        story.append(Paragraph("SECURITY INCIDENT REPORT", styles["TitleC"]))
        story.append(Spacer(1, 4))
        story.append(Paragraph(
            f"{incident['incident_id']} — {incident['title']}",
            styles["SubTitle"],
        ))
        story.append(Spacer(1, 8))

        header_rows = [
            ["Incident ID", incident["incident_id"]],
            ["Report generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
            ["Incident created", str(incident.get("created_at", ""))[:19]],
            ["Severity", sev.value.upper()],
            ["Status", str(incident.get("status", ""))],
            ["Attack category", ", ".join(sorted({a["threat_type"] for a in alerts})) or "n/a"],
        ]
        t = Table(header_rows, colWidths=[45 * mm, 115 * mm])
        t.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (0, -1), BODY_FONT),
            ("FONTNAME", (1, 0), (1, -1), BODY_FONT),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("TEXTCOLOR", (0, 1), (0, 1), SEVERITY_COLORS[sev]),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F2F4F7")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5DBE1")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(t)
        story.append(Spacer(1, 12))

        # Executive summary
        story.append(Paragraph("1. Executive Summary", styles["H1S"]))
        story.append(Paragraph(self._esc(
            f"This report documents security incident {incident['incident_id']}, "
            f"classified as {sev.value.upper()} severity. "
            f"{investigation.attack_scenario}"
        ), styles["Body"]))
        story.append(Spacer(1, 8))

        # Suspicious IPs
        story.append(Paragraph("2. Suspicious IP Addresses", styles["H1S"]))
        ips = sorted({a["source_ip"] for a in alerts if a.get("source_ip")})
        if ips:
            ip_rows = [["IP address", "Alert count"]]
            for ip in ips:
                n = sum(1 for a in alerts if a.get("source_ip") == ip)
                ip_rows.append([ip, str(n)])
            t = Table(ip_rows, colWidths=[80 * mm, 40 * mm], hAlign="LEFT")
            t.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), BODY_FONT),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EBEF")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5DBE1")),
            ]))
            story.append(t)
        else:
            story.append(Paragraph("No specific source IPs were recorded.", styles["Body"]))
        story.append(Spacer(1, 8))

        # Findings
        story.append(Paragraph("3. Investigation Findings", styles["H1S"]))
        for i, f in enumerate(investigation.findings, start=1):
            lines = ", ".join(str(x) for x in f.evidence_line_numbers[:8]) or "—"
            story.append(Paragraph(
                self._esc(f"{i}. {f.claim}") +
                f' <font size="8" color="#666666">[evidence lines: {lines}]</font>',
                styles["Body"],
            ))
        story.append(Spacer(1, 8))

        # Attack scenario
        story.append(Paragraph("4. Attack Scenario", styles["H1S"]))
        story.append(Paragraph(self._esc(investigation.attack_scenario), styles["Body"]))
        story.append(Spacer(1, 8))

        # Affected assets
        story.append(Paragraph("5. Affected Users and Systems", styles["H1S"]))
        users = ", ".join(investigation.affected_users) or "—"
        systems = ", ".join(investigation.affected_systems) or "—"
        story.append(Paragraph(self._esc(f"Affected users: {users}"), styles["Body"]))
        story.append(Paragraph(self._esc(f"Affected systems: {systems}"), styles["Body"]))
        story.append(Spacer(1, 8))

        # Recommendations
        story.append(Paragraph("6. Recommended Mitigation Steps", styles["H1S"]))
        story.append(Paragraph(
            "All actions below are RECOMMENDATIONS ONLY. The platform cannot and "
            "does not execute any action; each requires explicit analyst approval.",
            styles["Note"],
        ))
        rec_rows = [["#", "Priority", "Recommended action", "Approval"]]
        for i, r in enumerate(investigation.recommendations, start=1):
            state = "approved" if r.approved else ("rejected" if r.approved is False else "pending")
            rec_rows.append([str(i), r.priority, r.action, state])
        t = Table(rec_rows, colWidths=[8 * mm, 18 * mm, 110 * mm, 24 * mm], hAlign="LEFT")
        t.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), BODY_FONT),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EBEF")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D5DBE1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(t)
        story.append(Spacer(1, 8))

        # Evidence appendix
        story.append(Paragraph("7. Evidence (Alert Reasons)", styles["H1S"]))
        for a in alerts:
            story.append(Paragraph(
                self._esc(f"[{a['severity'].upper()}] {a['rule_id']}: {a['reason']}"),
                styles["Evidence"],
            ))
        story.append(Spacer(1, 10))
        story.append(Paragraph(
            "This report was generated automatically by the AI-Powered SOC Analyst "
            "Agent. It requires human validation before any action is taken. "
            + ("Investigation narrative produced with LLM assistance."
               if investigation.llm_used else
               "Investigation narrative produced by the rule-based engine (no LLM configured)."),
            styles["Note"],
        ))
        return story

    def _styles(self):
        base = getSampleStyleSheet()
        styles = {
            "TitleC": ParagraphStyle(
                "TitleC", parent=base["Title"], fontName=BODY_FONT,
                fontSize=20, alignment=TA_CENTER,
                textColor=colors.HexColor("#1A2330"), spaceAfter=2,
            ),
            "SubTitle": ParagraphStyle(
                "SubTitle", parent=base["Title"], fontName=BODY_FONT,
                fontSize=12, alignment=TA_CENTER,
                textColor=colors.HexColor("#5B6570"), spaceAfter=10,
            ),
            "H1S": ParagraphStyle(
                "H1S", parent=base["Heading2"], fontName=BODY_FONT,
                fontSize=12, textColor=colors.HexColor("#1F2A3A"),
                spaceBefore=10, spaceAfter=4,
            ),
            "Body": ParagraphStyle(
                "Body", parent=base["BodyText"], fontName=BODY_FONT,
                fontSize=9.5, leading=13, alignment=TA_LEFT,
            ),
            "Note": ParagraphStyle(
                "Note", parent=base["BodyText"], fontName=BODY_FONT,
                fontSize=8.5, leading=12, textColor=colors.HexColor("#6B7280"),
            ),
            "Evidence": ParagraphStyle(
                "Evidence", parent=base["BodyText"], fontName=BODY_FONT,
                fontSize=8.5, leading=12, leftIndent=8,
                textColor=colors.HexColor("#374151"),
            ),
        }
        return styles

    @staticmethod
    def _esc(text: str) -> str:
        """Escape XML specials for ReportLab paragraphs."""
        return (
            str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    def _footer(self, canvas, doc):
        canvas.saveState()
        canvas.setFont(BODY_FONT, 7.5)
        canvas.setFillColor(colors.HexColor("#8A9199"))
        canvas.drawString(
            18 * mm,
            10 * mm,
            f"AI-Powered SOC Analyst Agent — {doc.title} — machine-generated, requires human validation",
        )
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    @staticmethod
    def _count_pages(path: Path) -> int:
        try:
            from pypdf import PdfReader
            return len(PdfReader(str(path)).pages)
        except Exception:  # noqa: BLE001 - page count is informational
            return 0
