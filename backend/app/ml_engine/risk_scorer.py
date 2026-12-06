"""Multi-factor IoT Threat Risk Scoring Engine."""

from __future__ import annotations

import re
from typing import Any

_CRITICAL_CMD_RE = re.compile(
    r"\b(wget|curl|tftp|ftpget|busybox|chmod\s+\+?x|rm\s+-rf|/bin/sh|/bin/bash|nc\s|ncat|python|perl)\b",
    re.IGNORECASE,
)

_ATTACK_BASE_WEIGHTS: dict[str, int] = {
    "malware_drop": 30,
    "command_injection": 28,
    "brute_force": 18,
    "port_scan": 14,
    "suspicious_activity": 10,
}


def _get_field(event: Any, key: str, default: Any = "") -> Any:
    if isinstance(event, dict):
        return event.get(key, default)
    return getattr(event, key, default)


def calculate_risk(
    event: Any,
    attack_type: str,
    confidence: float,
    ip_history: dict[str, Any] | None = None,
) -> tuple[int, str, dict[str, Any]]:
    """Compute a 0-100 risk score, severity label, and transparent breakdown."""
    failed_logins = int(_get_field(event, "failed_logins", 0) or 0)
    unique_ports = int(_get_field(event, "unique_ports", 0) or 0)
    shell_command = str(_get_field(event, "shell_command", "") or "").strip()
    payload_url = str(_get_field(event, "payload_url", "") or "").strip()
    protocol = str(_get_field(event, "protocol", "unknown") or "unknown").lower()

    base_score = _ATTACK_BASE_WEIGHTS.get(attack_type, 10)
    login_score = min(failed_logins * 4, 28)
    port_score = min(unique_ports * 2, 22)
    cmd_matches = _CRITICAL_CMD_RE.findall(shell_command)
    command_score = 15 + min(len(cmd_matches) * 3, 12) if shell_command else 0
    payload_score = 20 if payload_url else 0
    protocol_bonus = 5 if protocol in {"telnet", "mqtt", "rtsp", "upnp"} else 0

    history_events = int((ip_history or {}).get("event_count", 0))
    repeat_bonus = min(history_events * 2, 12)
    if (ip_history or {}).get("is_blocked"):
        repeat_bonus = max(repeat_bonus, 10)

    raw_total = (
        base_score
        + login_score
        + port_score
        + command_score
        + payload_score
        + protocol_bonus
        + repeat_bonus
    )
    confidence_multiplier = 0.75 + 0.25 * max(0.0, min(1.0, float(confidence)))
    risk_score = min(100, max(5, int(round(raw_total * confidence_multiplier))))

    if risk_score >= 80:
        severity = "critical"
    elif risk_score >= 60:
        severity = "high"
    elif risk_score >= 35:
        severity = "medium"
    else:
        severity = "low"

    breakdown = {
        "attack_base": base_score,
        "failed_logins_factor": login_score,
        "unique_ports_factor": port_score,
        "shell_command_factor": command_score,
        "payload_url_factor": payload_score,
        "iot_protocol_exposure": protocol_bonus,
        "repeat_offender_bonus": repeat_bonus,
        "confidence_multiplier": round(confidence_multiplier, 3),
        "raw_total": raw_total,
        "final_score": risk_score,
    }
    return risk_score, severity, breakdown
