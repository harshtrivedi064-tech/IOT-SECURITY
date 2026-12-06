"""Core ingestion, dashboard telemetry, honeypot control, containment, ML, and WebSocket routes."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect

from app.collector.honeypot import honeypot_manager
from app.collector.log_collector import process_event, stream_manager
from app.config import settings
from app.database.db import (
    block_ip,
    get_dashboard_stats,
    list_blocked_ips,
    list_events,
    unblock_ip,
)
from app.database.models import (
    BatchIngestRequest,
    BlockIPRequest,
    EventIn,
    HoneypotProbeRequest,
)
from app.ml_engine.classifier import get_model_diagnostics, load_model
from app.ml_engine.train import train_model
from app.utils.security import normalize_ip, require_api_key, sanitize_text

router = APIRouter(prefix="/api", tags=["SOC Core"])


@router.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.version,
        "honeypot": honeypot_manager.status(),
        "ws_clients": stream_manager.client_count,
    }


@router.post("/ingest", dependencies=[Depends(require_api_key)])
async def ingest(event: EventIn, use_llm: bool = False) -> dict[str, Any]:
    return await process_event(event, write_log=True, use_external_llm=use_llm, broadcast=True)


@router.post("/ingest/batch", dependencies=[Depends(require_api_key)])
async def ingest_batch(payload: BatchIngestRequest, use_llm: bool = False) -> dict[str, Any]:
    results = []
    for item in payload.events:
        results.append(
            await process_event(item, write_log=True, use_external_llm=use_llm, broadcast=True)
        )
    return {"ingested": len(results), "events": results}


@router.post("/ingest/jsonl", dependencies=[Depends(require_api_key)])
async def ingest_jsonl_upload(request: Request) -> dict[str, Any]:
    raw_bytes = await request.body()
    text = raw_bytes.decode("utf-8", errors="replace")
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            body_obj = json.loads(text)
            if isinstance(body_obj, dict) and "content" in body_obj:
                text = str(body_obj["content"])
        except json.JSONDecodeError:
            pass
    ingested = []
    errors = []

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
            res = await process_event(obj, write_log=True, broadcast=True)
            ingested.append(res["id"])
        except Exception as exc:
            errors.append({"line": line_no, "error": str(exc)})
        if len(ingested) >= 200:
            break

    return {"ingested": len(ingested), "event_ids": ingested, "errors": errors}


@router.get("/events")
def get_events(limit: int = 100) -> list[dict[str, Any]]:
    return list_events(limit=limit)


@router.get("/stats")
def stats() -> dict[str, Any]:
    data = get_dashboard_stats()
    data["honeypot"] = honeypot_manager.status()
    data["ws_clients"] = stream_manager.client_count
    return data


@router.get("/honeypot/status")
def honeypot_status() -> dict[str, Any]:
    return honeypot_manager.status()


@router.post("/honeypot/start", dependencies=[Depends(require_api_key)])
async def honeypot_start() -> dict[str, Any]:
    return await honeypot_manager.start()


@router.post("/honeypot/stop", dependencies=[Depends(require_api_key)])
async def honeypot_stop() -> dict[str, Any]:
    return await honeypot_manager.stop()


@router.post("/honeypot/probe", dependencies=[Depends(require_api_key)])
async def honeypot_probe(req: HoneypotProbeRequest) -> dict[str, Any]:
    try:
        return await honeypot_manager.probe(
            protocol=req.protocol,
            username=req.username,
            password=req.password,
            command=req.command,
            path=req.path,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Probe failed: {exc}") from exc


@router.get("/blocklist")
def get_blocklist(active_only: bool = True) -> list[dict[str, Any]]:
    return list_blocked_ips(active_only=active_only)


@router.post("/blocklist", dependencies=[Depends(require_api_key)])
def add_blocklist(req: BlockIPRequest) -> dict[str, Any]:
    try:
        valid_ip = normalize_ip(req.ip, strict=True)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return block_ip(
        ip=valid_ip,
        reason=sanitize_text(req.reason, max_length=500) or "Blocked via SOC dashboard",
        risk_score=req.risk_score,
        blocked_by=sanitize_text(req.blocked_by, max_length=64) or "soc-analyst",
        duration_hours=req.duration_hours,
    )


@router.delete("/blocklist/{ip}", dependencies=[Depends(require_api_key)])
def remove_blocklist(ip: str) -> dict[str, Any]:
    valid_ip = normalize_ip(ip, strict=False)
    removed = unblock_ip(valid_ip)
    if not removed:
        raise HTTPException(status_code=404, detail=f"IP {valid_ip} is not actively blocked.")
    return {"unblocked": True, "ip": valid_ip}


@router.get("/ml/info")
def ml_info() -> dict[str, Any]:
    return get_model_diagnostics()


@router.post("/ml/retrain", dependencies=[Depends(require_api_key)])
def ml_retrain() -> dict[str, Any]:
    train_model()
    load_model(force_reload=True)
    return {"retrained": True, "model": get_model_diagnostics()}


@router.websocket("/ws/events")
async def websocket_events(websocket: WebSocket) -> None:
    await stream_manager.connect(websocket)
    try:
        await websocket.send_json(
            {
                "type": "hello",
                "message": "Connected to SentinelIoT live telemetry stream",
                "honeypot": honeypot_manager.status(),
            }
        )
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        await stream_manager.disconnect(websocket)
    except Exception:
        await stream_manager.disconnect(websocket)
