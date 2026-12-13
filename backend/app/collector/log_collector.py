"""Event ingestion pipeline, JSONL telemetry writer/reader, and live WebSocket broadcaster."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from fastapi import WebSocket

from app.collector.normalizer import normalize_event
from app.config import settings
from app.database.db import (
    block_ip,
    get_recent_ip_history,
    insert_event_and_alert,
    is_ip_blocked,
)
from app.database.models import EventIn
from app.ml_engine.classifier import explain_prediction
from app.ml_engine.risk_scorer import calculate_risk
from app.threat_intel.ioc_extractor import extract_iocs
from app.threat_intel.llm_analyzer import analyze_threat
from app.threat_intel.mitre_mapper import map_mitre
from app.utils.security import is_documentation_ip, is_internal_ip, utc_now_iso


class EventStreamManager:
    """Tracks connected WebSocket dashboard clients and broadcasts live threat events."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.add(websocket)

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(websocket)

    @property
    def client_count(self) -> int:
        return len(self._connections)

    async def broadcast(self, message: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self._connections)

        stale: list[WebSocket] = []
        payload = json.dumps(message)
        for ws in targets:
            try:
                await ws.send_text(payload)
            except Exception:
                stale.append(ws)

        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections.discard(ws)


stream_manager = EventStreamManager()


def append_raw_log(event: EventIn, log_path: Path | None = None) -> None:
    target = log_path or settings.log_path
    target.parent.mkdir(parents=True, exist_ok=True)
    record = event.model_dump()
    record["timestamp"] = record.get("timestamp") or utc_now_iso()
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def _maybe_auto_block(ip: str, risk_score: int, attack_type: str) -> bool:
    """Containment automation: block public IPs that cross the configured risk threshold."""
    threshold = settings.auto_block_threshold
    internal = is_internal_ip(ip) and not is_documentation_ip(ip)  # demo ranges may be contained
    if threshold <= 0 or risk_score < threshold or internal or ip == "0.0.0.0":
        return False
    if is_ip_blocked(ip):
        return False
    block_ip(
        ip=ip,
        reason=f"Auto-contained: {attack_type.replace('_', ' ')} with risk {risk_score}/100",
        risk_score=risk_score,
        blocked_by="sentinel-auto-response",
        duration_hours=settings.auto_block_hours,
    )
    return True


async def process_event(
    raw_event: EventIn | dict[str, Any],
    *,
    write_log: bool = True,
    use_external_llm: bool = False,
    broadcast: bool = True,
) -> dict[str, Any]:
    """Run the full Honeypot -> Normalizer -> ML -> Risk -> Threat Intel -> DB pipeline."""
    event = normalize_event(raw_event)
    timestamp = event.timestamp or utc_now_iso()

    if write_log:
        append_raw_log(event)

    ml_info = explain_prediction(event)
    attack_type = ml_info["attack_type"]
    confidence = float(ml_info["confidence"])

    ip_history = get_recent_ip_history(event.source_ip)
    risk_score, severity, risk_breakdown = calculate_risk(
        event,
        attack_type,
        confidence,
        ip_history=ip_history,
    )

    anomaly_score = float(ml_info.get("anomaly_score", 0.0))
    mitre = map_mitre(attack_type, event)
    iocs = extract_iocs(event)
    event_dict = event.model_dump()

    intel = await analyze_threat(
        event=event_dict,
        attack_type=attack_type,
        confidence=confidence,
        risk_score=risk_score,
        severity=severity,
        mitre=mitre,
        iocs=iocs,
        ip_history=ip_history,
        use_external_llm=use_external_llm,
    )

    title = f"Incident: {attack_type.replace('_', ' ').title()} from {event.source_ip}"
    event_id, alert_id = insert_event_and_alert(
        timestamp=timestamp,
        source_ip=event.source_ip,
        protocol=event.protocol,
        event_type=event.event_type,
        failed_logins=event.failed_logins,
        unique_ports=event.unique_ports,
        shell_command=event.shell_command,
        payload_url=event.payload_url,
        sensor_name=event.sensor_name,
        destination_port=event.destination_port,
        username=event.username,
        raw_payload=event.raw_payload,
        password=event.password,
        session_id=event.session_id,
        anomaly_score=anomaly_score,
        attack_type=attack_type,
        confidence=confidence,
        risk_score=risk_score,
        severity=severity,
        tactic=mitre["tactic"],
        mitre_technique=mitre["technique_id"],
        iocs=iocs,
        summary=intel["summary"],
        recommended_actions=intel["recommended_actions"],
        llm_analysis=intel,
        ml_breakdown={"ml": ml_info, "risk": risk_breakdown},
        report_data={
            "title": title,
            "executive_summary": intel["summary"],
            "attack_narrative": intel["attack_narrative"],
            "mitre": mitre,
            "provider": intel.get("provider", "deterministic-soc-engine"),
        },
    )

    auto_blocked = _maybe_auto_block(event.source_ip, risk_score, attack_type)

    result = {
        "id": event_id,
        "alert_id": alert_id,
        "timestamp": timestamp,
        "source_ip": event.source_ip,
        "protocol": event.protocol,
        "event_type": event.event_type,
        "sensor_name": event.sensor_name,
        "destination_port": event.destination_port,
        "failed_logins": event.failed_logins,
        "unique_ports": event.unique_ports,
        "shell_command": event.shell_command,
        "payload_url": event.payload_url,
        "attack_type": attack_type,
        "confidence": confidence,
        "risk_score": risk_score,
        "severity": severity,
        "mitre": mitre,
        "iocs": iocs,
        "summary": intel["summary"],
        "recommended_actions": intel["recommended_actions"],
        "blocked": is_ip_blocked(event.source_ip),
        "auto_blocked": auto_blocked,
        "anomaly_score": anomaly_score,
        "is_novel": bool(ml_info.get("is_novel", False)),
    }

    if broadcast:
        await stream_manager.broadcast({"type": "new_event", "event": result})
        if auto_blocked:
            await stream_manager.broadcast(
                {
                    "type": "auto_block",
                    "ip": event.source_ip,
                    "risk_score": risk_score,
                    "attack_type": attack_type,
                    "hours": settings.auto_block_hours,
                }
            )

    return result


async def import_jsonl_logs(log_path: Path, limit: int = 200) -> list[dict[str, Any]]:
    """Read JSONL telemetry lines and ingest them through the live pipeline."""
    if not log_path.exists():
        return []

    results: list[dict[str, Any]] = []
    with log_path.open("r", encoding="utf-8") as handle:
        for idx, line in enumerate(handle):
            if idx >= limit:
                break
            stripped = line.strip()
            if not stripped:
                continue
            payload = json.loads(stripped)
            results.append(await process_event(payload, write_log=False, broadcast=True))
    return results
