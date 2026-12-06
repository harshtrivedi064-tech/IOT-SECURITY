"""Threat Intelligence Analyzer supporting Gemini/OpenAI enrichment with deterministic SOC fallback."""

from __future__ import annotations

import json
from typing import Any

import httpx

from app.config import settings


def _build_deterministic_analysis(
    event: dict[str, Any],
    attack_type: str,
    confidence: float,
    risk_score: int,
    severity: str,
    mitre: dict[str, str],
    iocs: dict[str, Any],
    ip_history: dict[str, Any] | None = None,
) -> dict[str, Any]:
    source_ip = event.get("source_ip", "unknown")
    protocol = str(event.get("protocol", "unknown")).upper()
    failed_logins = int(event.get("failed_logins", 0) or 0)
    unique_ports = int(event.get("unique_ports", 0) or 0)
    shell_command = str(event.get("shell_command", "") or "").strip()
    payload_url = str(event.get("payload_url", "") or "").strip()
    families = iocs.get("malware_families", [])
    prior_count = int((ip_history or {}).get("event_count", 0))

    attack_label = attack_type.replace("_", " ")
    family_note = (
        f" Indicators match known IoT botnet signatures ({', '.join(families)})."
        if families
        else ""
    )
    history_note = (
        f" Source IP {source_ip} is a repeat offender with {prior_count} prior recorded event(s)."
        if prior_count > 0
        else ""
    )

    summary = (
        f"Detected {attack_label} ({confidence * 100:.1f}% ML confidence) from {source_ip} "
        f"targeting {protocol}. Risk score {risk_score}/100 ({severity.upper()}). "
        f"Failed logins: {failed_logins}; unique ports probed: {unique_ports}. "
        f"Mapped to MITRE ATT&CK {mitre.get('technique_id')} ({mitre.get('tactic')})."
        f"{family_note}{history_note}"
    )

    narrative_parts = [
        f"An IoT honeypot sensor observed {attack_label} activity originating from {source_ip} over {protocol}.",
        f"The ML attack classifier assigned '{attack_type}' with {confidence * 100:.1f}% confidence, and the multi-factor risk engine computed {risk_score}/100 ({severity}).",
    ]
    if failed_logins > 0:
        narrative_parts.append(
            f"Authentication telemetry recorded {failed_logins} failed login attempt(s), consistent with automated credential spraying against default embedded credentials."
        )
    if unique_ports > 1:
        narrative_parts.append(
            f"Network probing spanned {unique_ports} distinct destination port(s), suggesting automated service discovery."
        )
    if shell_command:
        narrative_parts.append(f"Captured post-auth/payload command execution: `{shell_command}`.")
    if payload_url:
        narrative_parts.append(f"Staging infrastructure referenced payload URL `{payload_url}`.")
    if families:
        narrative_parts.append(f"Signature correlation flagged IoT threat family: {', '.join(families)}.")

    actions = [
        f"Block or rate-limit source IP {source_ip} at perimeter firewall and IoT gateway ACLs."
        if risk_score >= 60
        else f"Monitor source IP {source_ip} across firewall and honeypot logs for escalation.",
        "Preserve raw JSONL honeypot session telemetry and extracted IOCs for forensic audit.",
        "Verify exposed IoT management interfaces (Telnet/SSH/HTTP/MQTT) are segmented and default credentials disabled.",
    ]
    if payload_url or iocs.get("urls"):
        actions.append("Sinkhole/block extracted staging URLs and check outbound DNS/HTTP proxy logs for internal IoT beacons.")
    if attack_type in {"command_injection", "malware_drop"}:
        actions.append("Audit embedded firmware endpoints for unpatched command-injection CVEs and verify device filesystem integrity.")

    return {
        "provider": "deterministic-soc-engine",
        "summary": summary,
        "attack_narrative": " ".join(narrative_parts),
        "iot_impact": (
            "High risk of botnet recruitment (e.g., Mirai/Mozi), unauthorized lateral pivoting, or DDoS amplification."
            if risk_score >= 60
            else "Low-to-moderate reconnaissance or credential probing impact if exposed management ports remain unhardened."
        ),
        "recommended_actions": actions,
    }


async def analyze_threat(
    event: dict[str, Any],
    attack_type: str,
    confidence: float,
    risk_score: int,
    severity: str,
    mitre: dict[str, str],
    iocs: dict[str, Any],
    ip_history: dict[str, Any] | None = None,
    use_external_llm: bool = False,
) -> dict[str, Any]:
    """Generate structured SOC threat intelligence, optionally calling Gemini or OpenAI."""
    deterministic = _build_deterministic_analysis(
        event=event,
        attack_type=attack_type,
        confidence=confidence,
        risk_score=risk_score,
        severity=severity,
        mitre=mitre,
        iocs=iocs,
        ip_history=ip_history,
    )

    if not use_external_llm:
        return deterministic

    prompt = (
        "You are a senior IoT SOC threat intelligence analyst. Return ONLY valid JSON with keys: "
        "summary (string), attack_narrative (string), iot_impact (string), recommended_actions (array of 3-5 short strings).\n"
        f"Telemetry: {json.dumps({**event, 'attack_type': attack_type, 'confidence': confidence, 'risk_score': risk_score, 'severity': severity, 'mitre': mitre, 'iocs': iocs})}"
    )

    try:
        if settings.gemini_api_key:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{settings.gemini_model}:generateContent"
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    url,
                    params={"key": settings.gemini_api_key},
                    json={
                        "contents": [{"parts": [{"text": prompt}]}],
                        "generationConfig": {"responseMimeType": "application/json"},
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                text = data["candidates"][0]["content"]["parts"][0]["text"]
                parsed = json.loads(text)
                return {
                    "provider": f"gemini:{settings.gemini_model}",
                    "summary": parsed.get("summary", deterministic["summary"]),
                    "attack_narrative": parsed.get("attack_narrative", deterministic["attack_narrative"]),
                    "iot_impact": parsed.get("iot_impact", deterministic["iot_impact"]),
                    "recommended_actions": parsed.get("recommended_actions", deterministic["recommended_actions"]),
                }

        if settings.openai_api_key:
            async with httpx.AsyncClient(timeout=12.0) as client:
                resp = await client.post(
                    f"{settings.openai_base_url}/chat/completions",
                    headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                    json={
                        "model": settings.openai_model,
                        "response_format": {"type": "json_object"},
                        "messages": [
                            {"role": "system", "content": "Output concise SOC threat intelligence as JSON."},
                            {"role": "user", "content": prompt},
                        ],
                    },
                )
                resp.raise_for_status()
                text = resp.json()["choices"][0]["message"]["content"]
                parsed = json.loads(text)
                return {
                    "provider": f"openai:{settings.openai_model}",
                    "summary": parsed.get("summary", deterministic["summary"]),
                    "attack_narrative": parsed.get("attack_narrative", deterministic["attack_narrative"]),
                    "iot_impact": parsed.get("iot_impact", deterministic["iot_impact"]),
                    "recommended_actions": parsed.get("recommended_actions", deterministic["recommended_actions"]),
                }
    except Exception:
        # Graceful fallback so ingestion and reporting never fail on external API errors
        pass

    return deterministic
