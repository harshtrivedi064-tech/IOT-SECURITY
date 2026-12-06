"""Alert triage, filtering, assignment, and bulk response endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.database.db import (
    bulk_update_alerts,
    get_alert,
    list_alerts,
    update_alert,
)
from app.database.models import AlertUpdate, BulkAlertUpdate
from app.utils.security import require_api_key, sanitize_text

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.get("")
def get_alerts(
    limit: int = 100,
    severity: str | None = None,
    status: str | None = None,
    attack_type: str | None = None,
    protocol: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    return list_alerts(
        limit=limit,
        severity=severity,
        status=status,
        attack_type=attack_type,
        protocol=protocol,
        search=search,
    )


@router.get("/{alert_id}")
def get_alert_detail(alert_id: int) -> dict[str, Any]:
    alert = get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/{alert_id}", dependencies=[Depends(require_api_key)])
def patch_alert(alert_id: int, body: AlertUpdate) -> dict[str, Any]:
    existing = get_alert(alert_id)
    if existing is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    updated = update_alert(
        alert_id,
        status=body.status,
        assigned_to=sanitize_text(body.assigned_to, 64) if body.assigned_to is not None else None,
        notes=sanitize_text(body.notes, 2000) if body.notes is not None else None,
        analyst_verdict=sanitize_text(body.analyst_verdict, 256)
        if body.analyst_verdict is not None
        else None,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return updated


@router.post("/bulk-update", dependencies=[Depends(require_api_key)])
def bulk_patch_alerts(body: BulkAlertUpdate) -> dict[str, Any]:
    updated_count = bulk_update_alerts(
        body.alert_ids,
        status=body.status,
        assigned_to=sanitize_text(body.assigned_to, 64) if body.assigned_to is not None else None,
        notes=sanitize_text(body.notes, 2000) if body.notes is not None else None,
    )
    return {"updated": updated_count, "status": body.status}
