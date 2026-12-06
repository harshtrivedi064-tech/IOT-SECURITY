"""Threat intelligence report listing, deep enrichment, and multi-format export endpoints."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse, Response

from app.database.db import (
    get_dashboard_stats,
    get_event,
    get_recent_ip_history,
    get_report_by_event_id,
    list_reports,
    upsert_report,
)
from app.threat_intel.llm_analyzer import analyze_threat
from app.threat_intel.mitre_mapper import map_mitre
from app.threat_intel.report_generator import (
    build_incident_report,
    render_report_markdown,
    render_summary_csv,
    render_summary_markdown,
)
from app.utils.security import require_api_key

router = APIRouter(prefix="/api/reports", tags=["Threat Reports"])


@router.get("")
def get_reports(limit: int = 100) -> list[dict[str, Any]]:
    rows = list_reports(limit=limit)
    return [build_incident_report(row) for row in rows]


@router.get("/export/summary")
def export_summary(
    format: Literal["markdown", "json", "csv"] = "markdown",
    limit: int = 200,
) -> Response:
    events = list_reports(limit=limit)
    stats = get_dashboard_stats()

    if format == "csv":
        content = render_summary_csv(events)
        return PlainTextResponse(
            content,
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="iot_threat_summary.csv"'},
        )
    if format == "json":
        import json

        payload = json.dumps({"stats": stats, "incidents": events}, indent=2)
        return PlainTextResponse(
            payload,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="iot_threat_summary.json"'},
        )

    md = render_summary_markdown(stats, events)
    return PlainTextResponse(
        md,
        media_type="text/markdown",
        headers={"Content-Disposition": 'attachment; filename="iot_threat_summary.md"'},
    )


@router.get("/{event_id}")
def get_report(event_id: int) -> dict[str, Any]:
    event = get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Report not found")
    saved = get_report_by_event_id(event_id)
    return build_incident_report(event, saved_report=saved)


@router.post("/{event_id}/analyze", dependencies=[Depends(require_api_key)])
async def regenerate_report(event_id: int, use_llm: bool = True) -> dict[str, Any]:
    event = get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Report not found")

    mitre = map_mitre(event.get("attack_type", "suspicious_activity"), event)
    iocs = event.get("iocs") or {}
    history = get_recent_ip_history(event["source_ip"])

    intel = await analyze_threat(
        event=event,
        attack_type=event.get("attack_type", "suspicious_activity"),
        confidence=float(event.get("confidence", 0.5)),
        risk_score=int(event.get("risk_score", 50)),
        severity=event.get("severity", "medium"),
        mitre=mitre,
        iocs=iocs,
        ip_history=history,
        use_external_llm=use_llm,
    )

    title = f"Incident Report #{event_id}: {event.get('attack_type', 'threat').replace('_', ' ').title()} ({event.get('source_ip')})"
    saved = upsert_report(
        event_id=event_id,
        title=title,
        executive_summary=intel["summary"],
        attack_narrative=intel["attack_narrative"],
        mitre=mitre,
        iocs=iocs,
        containment=intel["recommended_actions"],
        llm_provider=intel.get("provider", "deterministic-soc-engine"),
        llm_analysis=intel,
    )

    refreshed = get_event(event_id)
    return build_incident_report(refreshed or event, saved_report=saved)


@router.get("/{event_id}/export")
def export_report(
    event_id: int,
    format: Literal["markdown", "json"] = "markdown",
) -> Response:
    event = get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Report not found")
    saved = get_report_by_event_id(event_id)
    report = build_incident_report(event, saved_report=saved)

    if format == "json":
        import json

        return PlainTextResponse(
            json.dumps(report, indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="incident_report_{event_id}.json"'
            },
        )

    md = render_report_markdown(report)
    return PlainTextResponse(
        md,
        media_type="text/markdown",
        headers={
            "Content-Disposition": f'attachment; filename="incident_report_{event_id}.md"'
        },
    )
