"""On-demand PDF incident report generation from persisted evidence."""

from datetime import datetime, timezone
from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.app.core.dependencies import get_database, require_permission
from backend.app.services.audit import write_audit

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


def _p(value: Any, style: ParagraphStyle) -> Paragraph:
    safe = escape(str(value if value not in (None, "") else "—")).replace("\n", "<br/>")
    return Paragraph(safe, style)


def _date(value: Any) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if isinstance(value, datetime) else "—"


def _page_footer(canvas: Any, document: Any) -> None:
    canvas.saveState()
    canvas.setStrokeColor(colors.HexColor("#d9e2ec"))
    canvas.line(18 * mm, 15 * mm, 192 * mm, 15 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#65758b"))
    canvas.drawString(18 * mm, 10 * mm, "BLACKSIGNAL · Authorized defensive security use")
    canvas.drawRightString(192 * mm, 10 * mm, f"Page {document.page}")
    canvas.restoreState()


@router.get("/incidents")
async def reportable_incidents(
    database: Any = Depends(get_database),
    _: dict[str, Any] = Depends(require_permission("reports:read")),
) -> dict[str, Any]:
    """List incidents available for PDF export."""

    rows = await database.incidents.find(
        {}, {"title": 1, "severity": 1, "status": 1, "risk_score": 1, "updated_at": 1, "simulated": 1, "contains_simulated_data": 1}
    ).sort("updated_at", -1).limit(100).to_list(length=100)
    items = [
        {key: value for key, value in item.items() if key != "_id"} | {"incident_id": item["_id"]}
        for item in rows
    ]
    return {"items": items, "total": len(items)}


@router.get("/incidents/{incident_id}.pdf")
async def incident_pdf(
    incident_id: str,
    user: dict[str, Any] = Depends(require_permission("reports:generate")),
    database: Any = Depends(get_database),
) -> StreamingResponse:
    """Build and return a PDF report containing incident context and linked evidence."""

    incident = await database.incidents.find_one({"_id": incident_id})
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    alerts = await database.alerts.find(
        {"_id": {"$in": incident.get("related_alert_ids", [])}}
    ).sort("timestamp", 1).to_list(length=500)
    event_ids = list(dict.fromkeys(
        event_id for alert in alerts for event_id in alert.get("related_event_ids", [])
    ))[:300]
    events = await database.events.find({"_id": {"$in": event_ids}}).sort("timestamp", 1).to_list(length=300)

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=22 * mm,
        bottomMargin=22 * mm,
        title=f"BLACKSIGNAL Incident Report {incident_id}",
        author="BLACKSIGNAL",
    )
    base_styles = getSampleStyleSheet()
    title_style = ParagraphStyle("BS_Title", parent=base_styles["Title"], fontName="Helvetica-Bold", fontSize=20, leading=25, textColor=colors.HexColor("#10243a"), alignment=TA_LEFT, spaceAfter=4)
    subtitle_style = ParagraphStyle("BS_Subtitle", parent=base_styles["Normal"], fontSize=9, leading=13, textColor=colors.HexColor("#51657d"), spaceAfter=12)
    heading_style = ParagraphStyle("BS_Heading", parent=base_styles["Heading2"], fontName="Helvetica-Bold", fontSize=11, leading=15, textColor=colors.HexColor("#0e7490"), spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle("BS_Body", parent=base_styles["BodyText"], fontSize=8.5, leading=12, textColor=colors.HexColor("#26364a"), spaceAfter=5)
    small_style = ParagraphStyle("BS_Small", parent=body_style, fontSize=7.5, leading=10)
    cell_style = ParagraphStyle("BS_Cell", parent=small_style, spaceAfter=0)

    story: list[Any] = [
        _p("BLACKSIGNAL · INCIDENT REPORT", subtitle_style),
        _p(incident.get("title", "Incident investigation"), title_style),
        _p(f"Generated {_date(datetime.now(timezone.utc))} · Prepared by {user['username']}", subtitle_style),
    ]
    if incident.get("contains_simulated_data", incident.get("simulated", False)):
        story.extend([
            Table([[Paragraph("SIMULATED DATA — This report contains synthetic lab records. Review each event’s simulated label; the report may also include real evidence.", cell_style)]], colWidths=[174 * mm], style=TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fff4d6")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#e3ae46")),
                ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ])),
            Spacer(1, 8),
        ])

    story.append(_p("Executive summary", heading_style))
    story.append(_p(incident.get("description", "No summary was recorded."), body_style))

    story.append(_p("Incident details", heading_style))
    detail_rows = [
        ["Severity", incident.get("severity", "—"), "Risk score", incident.get("risk_score", "—")],
        ["Status", incident.get("status", "—"), "Assigned analyst", incident.get("assigned_analyst") or "Unassigned"],
        ["Created", _date(incident.get("created_at")), "Last updated", _date(incident.get("updated_at"))],
        ["Affected assets", ", ".join(incident.get("affected_assets", [])) or "—", "Affected users", ", ".join(incident.get("affected_users", [])) or "—"],
    ]
    table = Table([[ _p(v, cell_style) for v in row] for row in detail_rows], colWidths=[27 * mm, 60 * mm, 31 * mm, 56 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#edf3f8")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#edf3f8")),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d9e2ec")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(table)

    story.append(_p("Related alerts", heading_style))
    if alerts:
        alert_rows = [[_p("Time", cell_style), _p("Detection", cell_style), _p("Severity", cell_style), _p("Risk", cell_style)]]
        for alert in alerts:
            alert_rows.append([
                _p(_date(alert.get("timestamp")), cell_style),
                _p(alert.get("title", "Alert"), cell_style),
                _p(alert.get("severity", "—"), cell_style),
                _p(alert.get("risk_score", "—"), cell_style),
            ])
        table = Table(alert_rows, colWidths=[36 * mm, 91 * mm, 25 * mm, 22 * mm], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#10243a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d9e2ec")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(table)
    else:
        story.append(_p("No alerts are linked to this incident.", body_style))

    story.append(_p("Evidence timeline", heading_style))
    if events:
        evidence_rows = [[_p(value, cell_style) for value in ("Timestamp", "Host / user", "Event", "Source / address")]]
        for event in events:
            evidence_rows.append([
                _p(_date(event.get("timestamp")), cell_style),
                _p(f"{event.get('hostname', '—')} / {event.get('username') or '—'}", cell_style),
                _p(event.get("event_type", "—"), cell_style),
                _p(f"{event.get('source', '—')} / {event.get('source_ip') or '—'}", cell_style),
            ])
        table = Table(evidence_rows, colWidths=[36 * mm, 49 * mm, 49 * mm, 40 * mm], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#10243a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d9e2ec")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(table)
    else:
        story.append(_p("No linked event evidence was found.", body_style))

    story.append(_p("Correlation and analyst notes", heading_style))
    explanations = incident.get("correlation_explanations", [])
    for explanation in explanations:
        story.append(_p(f"Correlation: {explanation}", small_style))
    for note in incident.get("investigation_notes", []):
        story.append(_p(f"{_date(note.get('timestamp'))} · {note.get('author', 'Analyst')}: {note.get('content', '')}", small_style))
    if not explanations and not incident.get("investigation_notes"):
        story.append(_p("No investigation notes have been recorded.", body_style))

    story.append(_p("Resolution and recommended next steps", heading_style))
    story.append(_p(incident.get("resolution") or incident.get("closure_reason") or "No resolution has been recorded yet.", body_style))
    story.append(_p("Recommendations: verify account ownership and expected activity; review adjacent authentication and endpoint events; document validated findings; follow the organization’s approved containment procedures if investigation confirms unauthorized access.", body_style))

    document.build(story, onFirstPage=_page_footer, onLaterPages=_page_footer)
    buffer.seek(0)
    await write_audit(database, user["username"], "incident_report_generated", "incident", incident_id)
    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="blacksignal-incident-{incident_id[:12]}.pdf"'},
    )
