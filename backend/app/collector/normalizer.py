"""Telemetry normalization for honeypot sockets, JSONL logs, and REST ingestion."""

from __future__ import annotations

import re
from typing import Any

from app.database.models import EventIn
from app.utils.security import normalize_ip, sanitize_text, utc_now_iso

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

_PROTOCOL_DEFAULT_PORTS: dict[str, int] = {
    "telnet": 23,
    "ssh": 22,
    "http": 80,
    "https": 443,
    "mqtt": 1883,
    "rtsp": 554,
}


def normalize_event(raw: EventIn | dict[str, Any]) -> EventIn:
    """Normalize heterogeneous event payloads into a canonical EventIn model."""
    data = raw.model_dump() if isinstance(raw, EventIn) else dict(raw)

    source_ip = normalize_ip(str(data.get("source_ip") or data.get("src_ip") or "0.0.0.0"))
    protocol = sanitize_text(str(data.get("protocol") or "unknown"), max_length=32).lower() or "unknown"
    event_type = sanitize_text(
        str(data.get("event_type") or data.get("eventid") or "connection"), max_length=64
    ).lower()

    shell_command = sanitize_text(
        str(data.get("shell_command") or data.get("command") or data.get("input") or ""),
        max_length=2000,
    )
    payload_url = sanitize_text(str(data.get("payload_url") or ""), max_length=2000)

    # Auto-extract payload URL from shell command or raw payload if not explicitly supplied
    raw_payload = sanitize_text(str(data.get("raw_payload") or ""), max_length=4000)
    if not payload_url:
        match = _URL_RE.search(f"{shell_command} {raw_payload}")
        if match:
            payload_url = sanitize_text(match.group(0), max_length=2000)

    if shell_command and event_type in {"connection", "session"}:
        event_type = "command_execution"

    failed_logins = max(0, min(int(data.get("failed_logins") or 0), 100000))
    unique_ports = max(0, min(int(data.get("unique_ports") or 1), 65535))
    destination_port = max(
        0,
        min(
            int(data.get("destination_port") or _PROTOCOL_DEFAULT_PORTS.get(protocol, 0)),
            65535,
        ),
    )

    return EventIn(
        source_ip=source_ip,
        protocol=protocol,
        event_type=event_type,
        failed_logins=failed_logins,
        unique_ports=unique_ports,
        shell_command=shell_command,
        payload_url=payload_url,
        sensor_name=sanitize_text(str(data.get("sensor_name") or "api-ingest"), max_length=64),
        destination_port=destination_port,
        username=sanitize_text(str(data.get("username") or ""), max_length=128),
        password=sanitize_text(str(data.get("password") or ""), max_length=128),
        session_id=sanitize_text(str(data.get("session_id") or ""), max_length=64),
        raw_payload=raw_payload,
        timestamp=sanitize_text(str(data.get("timestamp") or utc_now_iso()), max_length=64),
    )
