"""Threat Intelligence Report builder and Markdown/JSON/CSV exporter."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from app.threat_intel.mitre_mapper import map_mitre


def build_incident_report(event: dict[str, Any], saved_report: dict[str, Any] | None = None) -> dict[str, Any]:
    mitre = map_mitre(event.get("attack_type", "suspicious_activity"), event)
    iocs = event.get("iocs") or {}
    llm = event.get("llm_analysis") or {}
    recommended = event.get("recommended_actions") or [
        "Inspect related sessions from source IP.",
        "Preserve raw honeypot telemetry.",
        "Harden IoT services and rotate default credentials.",
    ]

    title = (
        (saved_report or {}).get("title")
        or f"Incident Report #{event['id']}: {(event.get('attack_type') or 'threat').replace('_', ' ').title()} ({event.get('source_ip')})"
    )
    executive_summary = (saved_report or {}).get("executive_summary") or event.get("summary") or ""
    attack_narrative = (
        (saved_report or {}).get("attack_narrative")
        or llm.get("attack_narrative")
        or executive_summary
    )

    return {
        **event,
        "title": title,
        "executive_summary": executive_summary,
        "attack_narrative": attack_narrative,
        "mitre": mitre,
        "iocs": iocs,
        "recommended_actions": recommended,
        "iot_impact": llm.get("iot_impact", ""),
        "llm_provider": (saved_report or {}).get("llm_provider") or llm.get("provider", "deterministic-soc-engine"),
    }


def render_report_markdown(report: dict[str, Any]) -> str:
    mitre = report.get("mitre", {})
    iocs = report.get("iocs", {})
    actions = report.get("recommended_actions", [])
    lines = [
        f"# {report.get('title', 'IoT Threat Intelligence Report')}",
        "",
        f"- **Event ID:** `{report.get('id')}`",
        f"- **Timestamp (UTC):** `{report.get('timestamp')}`",
        f"- **Source IP:** `{report.get('source_ip')}`",
        f"- **Protocol / Port:** `{str(report.get('protocol', 'unknown')).upper()}` / `{report.get('destination_port', 0)}`",
        f"- **Attack Classification:** `{report.get('attack_type')}` (confidence `{float(report.get('confidence', 0)) * 100:.1f}%`)",
        f"- **Risk Score / Severity:** `{report.get('risk_score')}/100` (`{str(report.get('severity', 'medium')).upper()}`)",
        f"- **MITRE ATT&CK:** `{mitre.get('technique_id')}` — {mitre.get('technique_name')} ({mitre.get('tactic')})",
        f"- **Analysis Engine:** `{report.get('llm_provider', 'deterministic-soc-engine')}`",
        "",
        "## Executive Summary",
        report.get("executive_summary", ""),
        "",
        "## Attack Narrative",
        report.get("attack_narrative", ""),
        "",
    ]

    if report.get("iot_impact"):
        lines.extend(["## IoT Risk & Impact", report["iot_impact"], ""])

    lines.extend(["## Technical Telemetry", "```json", json.dumps({
        "failed_logins": report.get("failed_logins", 0),
        "unique_ports": report.get("unique_ports", 0),
        "username": report.get("username", ""),
        "shell_command": report.get("shell_command", ""),
        "payload_url": report.get("payload_url", ""),
        "sensor_name": report.get("sensor_name", ""),
    }, indent=2), "```", ""])

    lines.append("## Indicators of Compromise (IOCs)")
    for key in ["source_ip", "ips", "urls", "domains", "hashes", "cves", "malware_families"]:
        val = iocs.get(key)
        if val:
            lines.append(f"- **{key}:** `{val}`")
    lines.append("")

    lines.append("## Recommended Containment Actions")
    for idx, action in enumerate(actions, start=1):
        lines.append(f"{idx}. {action}")
    lines.append("")
    return "\n".join(lines)


def render_summary_csv(events: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "id",
        "timestamp",
        "source_ip",
        "protocol",
        "event_type",
        "attack_type",
        "confidence",
        "risk_score",
        "severity",
        "tactic",
        "mitre_technique",
        "failed_logins",
        "unique_ports",
        "shell_command",
        "payload_url",
        "alert_status",
    ])
    for ev in events:
        writer.writerow([
            ev.get("id", ""),
            ev.get("timestamp", ""),
            ev.get("source_ip", ""),
            ev.get("protocol", ""),
            ev.get("event_type", ""),
            ev.get("attack_type", ""),
            ev.get("confidence", ""),
            ev.get("risk_score", ""),
            ev.get("severity", ""),
            ev.get("tactic", ""),
            ev.get("mitre_technique", ""),
            ev.get("failed_logins", 0),
            ev.get("unique_ports", 0),
            ev.get("shell_command", ""),
            ev.get("payload_url", ""),
            ev.get("alert_status", ""),
        ])
    return buf.getvalue()


def render_summary_markdown(stats: dict[str, Any], events: list[dict[str, Any]]) -> str:
    lines = [
        "# SentinelIoT — SOC Executive Threat Intelligence Briefing",
        "",
        "## Overview Metrics",
        f"- **Total Telemetry Events:** {stats.get('total_events', 0)}",
        f"- **Critical / High Threats:** {stats.get('critical', 0)} critical / {stats.get('high', 0)} high",
        f"- **Open Alerts:** {stats.get('open_alerts', 0)} (Resolved: {stats.get('resolved_alerts', 0)})",
        f"- **Active Blocked IPs:** {stats.get('blocked_ips', 0)}",
        f"- **Average Risk Score:** {stats.get('avg_risk_score', 0)}/100",
        "",
        "## Attack Category Distribution",
    ]
    for item in stats.get("attack_types", []):
        lines.append(f"- `{item['attack_type']}`: {item['count']}")
    lines.extend(["", "## Top Attacker IPs"])
    for attacker in stats.get("top_attackers", []):
        lines.append(
            f"- `{attacker['source_ip']}` — {attacker['event_count']} events | max risk {attacker['max_risk']}/100 | blocked: {attacker['is_blocked']}"
        )
    lines.extend(["", "## Recent High-Priority Incidents"])
    for ev in events[:15]:
        lines.append(
            f"- **#{ev['id']}** [{str(ev.get('severity', '')).upper()}] `{ev.get('source_ip')}` "
            f"({ev.get('attack_type')}, risk {ev.get('risk_score')}) — {ev.get('summary', '')}"
        )
    lines.append("")
    return "\n".join(lines)
