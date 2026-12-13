"""Turns raw honeypot events into actionable threat intelligence.

Outputs: attacker profiles, botnet campaigns (clustered by shared infrastructure /
behaviour), credential statistics, a MITRE ATT&CK matrix, and machine-readable
feeds (firewall blocklist, IOC CSV, STIX 2.1 bundle) that other tools can consume.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from app.database.db import connect
from app.utils.security import safe_json_loads

TACTIC_ORDER = [
    "Reconnaissance", "Initial Access", "Execution", "Persistence",
    "Credential Access", "Discovery", "Command and Control",
]
KILL_CHAIN = {  # attack type -> (rank, label)
    "port_scan": (1, "Reconnaissance"),
    "suspicious_activity": (1, "Reconnaissance"),
    "brute_force": (2, "Initial Access"),
    "command_injection": (3, "Execution"),
    "malware_drop": (4, "Installation / C2"),
}
_NAMESPACE = uuid.UUID("5a1e0f7e-3c5a-4d0b-9b0e-0c2f6f6a1b11")
MAX_EVENTS = 5000

_COLUMNS = (
    "id, timestamp, source_ip, protocol, attack_type, risk_score, severity, mitre_technique, tactic, "
    "username, password, payload_url, shell_command, iocs, sensor_name, session_id, anomaly_score"
)


def _load_events(limit: int = MAX_EVENTS) -> list[dict[str, Any]]:
    with connect() as con:
        rows = con.execute(f"SELECT {_COLUMNS} FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    events = []
    for row in rows:
        d = dict(row)
        d["iocs"] = safe_json_loads(d.get("iocs"), {})
        d["is_demo"] = str(d.get("sensor_name") or "").upper().startswith("DEMO")
        events.append(d)
    return events


def _blocked_ips() -> set[str]:
    with connect() as con:
        return {r["ip"] for r in con.execute("SELECT ip FROM blocked_ips WHERE active = 1").fetchall()}


def _is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast)


def _is_routable_or_demo(ip: str) -> bool:
    """Public IPs plus RFC5737 documentation ranges used by the demo data."""
    if _is_public(ip):
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _top(counter: Counter, n: int = 5) -> list[dict[str, Any]]:
    return [{"value": k, "count": c} for k, c in counter.most_common(n) if k]


# ------------------------------------------------------------------ attacker profiles
def attacker_profiles(limit: int = 50, include_demo: bool = True) -> list[dict[str, Any]]:
    events = [e for e in _load_events() if include_demo or not e["is_demo"]]
    blocked = _blocked_ips()
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in events:
        grouped[e["source_ip"]].append(e)

    profiles = []
    for ip, evs in grouped.items():
        evs_sorted = sorted(evs, key=lambda e: e["timestamp"] or "")
        types = Counter(e["attack_type"] for e in evs)
        stage_rank, stage = max((KILL_CHAIN.get(t, (1, "Reconnaissance")) for t in types), key=lambda x: x[0])
        families = sorted({f for e in evs for f in (e["iocs"] or {}).get("malware_families", [])})
        risk_values = [int(e["risk_score"] or 0) for e in evs]
        profiles.append({
            "ip": ip,
            "first_seen": evs_sorted[0]["timestamp"],
            "last_seen": evs_sorted[-1]["timestamp"],
            "events": len(evs),
            "sessions": len({e["session_id"] or e["id"] for e in evs}),
            "protocols": sorted({e["protocol"] for e in evs if e["protocol"]}),
            "attack_types": dict(types),
            "kill_chain_stage": stage,
            "kill_chain_rank": stage_rank,
            "max_risk": max(risk_values),
            "avg_risk": round(sum(risk_values) / len(risk_values), 1),
            "techniques": sorted({e["mitre_technique"] for e in evs if e["mitre_technique"]}),
            "malware_families": families,
            "usernames": _top(Counter(e["username"] for e in evs if e["username"]), 3),
            "passwords": _top(Counter(e["password"] for e in evs if e["password"]), 3),
            "payload_urls": sorted({e["payload_url"] for e in evs if e["payload_url"]})[:5],
            "is_blocked": ip in blocked,
            "is_demo": all(e["is_demo"] for e in evs),
            "threat_level": "critical" if max(risk_values) >= 80 else "high" if max(risk_values) >= 60
            else "medium" if max(risk_values) >= 35 else "low",
        })
    profiles.sort(key=lambda p: (p["max_risk"], p["events"]), reverse=True)
    return profiles[: max(1, min(limit, 500))]


# ------------------------------------------------------------------------- campaigns
def _signature(cmd: str) -> str:
    return re.sub(r"\d+", "N", re.sub(r"https?://\S+", "URL", cmd.lower())).strip()[:80]


def campaigns(min_events: int = 2, include_demo: bool = True) -> list[dict[str, Any]]:
    """Cluster events that share infrastructure (payload host), tooling, or credentials."""
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in _load_events():
        if e["is_demo"] and not include_demo:
            continue
        host = _host(e["payload_url"])
        first_cmd = (e["shell_command"] or "").split("\n")[0]
        if host:
            key = f"infra:{host}"
        elif e["attack_type"] == "command_injection" and len(first_cmd) > 10:
            key = f"cmd:{_signature(first_cmd)}"
        elif e["attack_type"] == "brute_force" and e["username"] and e["password"]:
            key = f"cred:{e['username']}:{e['password']}"
        else:
            continue
        groups[key].append(e)

    out = []
    for key, evs in groups.items():
        ips = sorted({e["source_ip"] for e in evs})
        if len(evs) < min_events and len(ips) < 2:
            continue
        kind = key.split(":", 1)[0]
        families = sorted({f for e in evs for f in (e["iocs"] or {}).get("malware_families", [])})
        ts = sorted(e["timestamp"] or "" for e in evs)
        label = {
            "infra": f"Malware distribution via {key.split(':', 1)[1]}",
            "cmd": "Command-injection wave (shared payload)",
            "cred": f"Credential spraying with {key.split(':', 1)[1].replace(':', ' / ')}",
        }[kind]
        if families and kind == "infra":
            names = " + ".join(f.split(" /")[0] for f in families)
            label = f"{names} campaign via {key.split(':', 1)[1]}"
        risks = [int(e["risk_score"] or 0) for e in evs]
        out.append({
            "id": hashlib.sha1(key.encode()).hexdigest()[:10],
            "name": label,
            "cluster_basis": {"infra": "shared payload host", "cmd": "shared command signature",
                              "cred": "shared credentials"}[kind],
            "events": len(evs),
            "attacker_ips": ips,
            "attacker_count": len(ips),
            "first_seen": ts[0], "last_seen": ts[-1],
            "max_risk": max(risks),
            "malware_families": families,
            "techniques": sorted({e["mitre_technique"] for e in evs if e["mitre_technique"]}),
            "protocols": sorted({e["protocol"] for e in evs}),
            "payload_urls": sorted({e["payload_url"] for e in evs if e["payload_url"]})[:5],
            "sample_command": next((e["shell_command"] for e in evs if e["shell_command"]), ""),
        })
    out.sort(key=lambda c: (c["attacker_count"], c["events"]), reverse=True)
    return out


# ------------------------------------------------------------------------ credentials
def credential_stats(include_demo: bool = True) -> dict[str, Any]:
    from app.ml_engine.feature_extractor import DEFAULT_PASSWORDS, DEFAULT_USERS

    users, pwds, pairs = Counter(), Counter(), Counter()
    total = default_hits = 0
    for e in _load_events():
        if e["is_demo"] and not include_demo:
            continue
        if not (e["username"] or e["password"]):
            continue
        total += 1
        users[e["username"]] += 1
        pwds[e["password"]] += 1
        pairs[f"{e['username']} / {e['password'] or '(empty)'}"] += 1
        if (e["username"] or "").lower() in DEFAULT_USERS and (e["password"] in DEFAULT_PASSWORDS):
            default_hits += 1
    return {
        "attempts": total,
        "default_credential_ratio": round(default_hits / total, 3) if total else 0.0,
        "top_usernames": _top(users, 8),
        "top_passwords": _top(pwds, 8),
        "top_pairs": _top(pairs, 8),
    }


# ----------------------------------------------------------------------------- MITRE
def mitre_matrix(include_demo: bool = True) -> dict[str, Any]:
    cells: dict[tuple[str, str], int] = Counter()
    for e in _load_events():
        if e["is_demo"] and not include_demo:
            continue
        if e["mitre_technique"]:
            cells[(e["tactic"] or "Discovery", e["mitre_technique"])] += 1
    tactics: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for (tactic, tid), count in sorted(cells.items(), key=lambda kv: -kv[1]):
        tactics[tactic].append({"technique_id": tid, "count": count,
                                "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"})
    ordered = [t for t in TACTIC_ORDER if t in tactics] + [t for t in tactics if t not in TACTIC_ORDER]
    return {"tactics": [{"tactic": t, "techniques": tactics[t], "total": sum(x["count"] for x in tactics[t])}
                        for t in ordered],
            "max_count": max(cells.values(), default=0)}


def summary(include_demo: bool = True) -> dict[str, Any]:
    profiles = attacker_profiles(500, include_demo)
    camps = campaigns(include_demo=include_demo)
    stages = Counter(p["kill_chain_stage"] for p in profiles)
    families = Counter(f for p in profiles for f in p["malware_families"])
    return {
        "attackers": len(profiles),
        "campaigns": len(camps),
        "critical_attackers": sum(1 for p in profiles if p["threat_level"] == "critical"),
        "blocked_attackers": sum(1 for p in profiles if p["is_blocked"]),
        "kill_chain": dict(stages),
        "malware_families": dict(families),
        "unique_payload_hosts": len({_host(u) for p in profiles for u in p["payload_urls"] if _host(u)}),
    }


# ------------------------------------------------------------------------------ feeds
def blocklist_text(min_risk: int = 60, include_demo: bool = True) -> str:
    """Plain-text, one-IP-per-line feed compatible with most firewalls / fail2ban lists."""
    lines = [
        "# SentinelIoT honeypot blocklist",
        f"# generated {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"# criteria: max risk >= {min_risk}; private/loopback addresses excluded",
    ]
    for p in attacker_profiles(500, include_demo):
        if p["max_risk"] >= min_risk and _is_routable_or_demo(p["ip"]):
            lines.append(f"{p['ip']}  # {p['kill_chain_stage']} risk={p['max_risk']}")
    return "\n".join(lines) + "\n"


def _ioc_rows(include_demo: bool = True) -> list[dict[str, Any]]:
    seen: dict[tuple[str, str], dict[str, Any]] = {}

    def add(kind: str, value: str, e: dict[str, Any], context: str) -> None:
        if not value:
            return
        row = seen.setdefault((kind, value), {"type": kind, "value": value, "count": 0,
                                              "first_seen": e["timestamp"], "last_seen": e["timestamp"],
                                              "context": context})
        row["count"] += 1
        row["first_seen"] = min(row["first_seen"] or "", e["timestamp"] or "") or row["first_seen"]
        row["last_seen"] = max(row["last_seen"] or "", e["timestamp"] or "")

    for e in _load_events():
        if e["is_demo"] and not include_demo:
            continue
        ctx = f"{e['attack_type']} / {e['mitre_technique']}"
        if _is_routable_or_demo(e["source_ip"]):
            add("ipv4", e["source_ip"], e, ctx)
        for url in (e["iocs"] or {}).get("urls", []):
            add("url", url, e, ctx)
        for dom in (e["iocs"] or {}).get("domains", []):
            add("domain", dom, e, ctx)
        for h in (e["iocs"] or {}).get("hashes", []):
            add("hash", h, e, ctx)
    return sorted(seen.values(), key=lambda r: (-r["count"], r["type"], r["value"]))


def iocs_csv(include_demo: bool = True) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["type", "value", "count", "first_seen", "last_seen", "context"])
    writer.writeheader()
    writer.writerows(_ioc_rows(include_demo))
    return buf.getvalue()


def _sid(kind: str, value: str) -> str:
    return f"{kind}--{uuid.uuid5(_NAMESPACE, f'{kind}:{value}')}"


def _stix_ts(value: str | None) -> str:
    try:
        dt = datetime.fromisoformat((value or "").replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    except ValueError:
        dt = datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _pat(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def stix_bundle(include_demo: bool = True) -> dict[str, Any]:
    """STIX 2.1 bundle: indicators for attacker infrastructure linked to ATT&CK patterns."""
    now = _stix_ts(None)
    identity_id = _sid("identity", "sentineliot")
    objects: list[dict[str, Any]] = [{
        "type": "identity", "spec_version": "2.1", "id": identity_id, "created": now, "modified": now,
        "name": "SentinelIoT Honeypot Platform", "identity_class": "system",
    }]
    technique_ids: dict[str, str] = {}
    events = [e for e in _load_events() if include_demo or not e["is_demo"]]
    for e in events:
        tid = e["mitre_technique"]
        if tid and tid not in technique_ids:
            sid = _sid("attack-pattern", tid)
            technique_ids[tid] = sid
            objects.append({
                "type": "attack-pattern", "spec_version": "2.1", "id": sid, "created": now, "modified": now,
                "name": f"{e['tactic'] or 'Technique'}: {tid}",
                "external_references": [{"source_name": "mitre-attack", "external_id": tid,
                                         "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"}],
            })

    indicator_ids: list[str] = []
    for row in _ioc_rows(include_demo):
        pattern = {
            "ipv4": f"[ipv4-addr:value = '{_pat(row['value'])}']",
            "url": f"[url:value = '{_pat(row['value'])}']",
            "domain": f"[domain-name:value = '{_pat(row['value'])}']",
            "hash": (f"[file:hashes.'SHA-256' = '{row['value']}']" if len(row["value"]) == 64
                     else f"[file:hashes.'SHA-1' = '{row['value']}']" if len(row["value"]) == 40
                     else f"[file:hashes.MD5 = '{row['value']}']"),
        }[row["type"]]
        sid = _sid("indicator", f"{row['type']}:{row['value']}")
        indicator_ids.append(sid)
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": sid, "created": now, "modified": now,
            "created_by_ref": identity_id, "name": f"{row['type']}: {row['value'][:80]}",
            "description": f"Observed {row['count']}x by IoT honeypot ({row['context']}).",
            "pattern": pattern, "pattern_type": "stix", "valid_from": _stix_ts(row["first_seen"]),
            "indicator_types": ["malicious-activity"], "labels": ["iot-honeypot"],
        })
        tech = row["context"].split(" / ")[-1]
        if tech in technique_ids:
            objects.append({
                "type": "relationship", "spec_version": "2.1",
                "id": _sid("relationship", f"{sid}:{tech}"), "created": now, "modified": now,
                "relationship_type": "indicates", "source_ref": sid, "target_ref": technique_ids[tech],
            })
    if indicator_ids:
        objects.append({
            "type": "report", "spec_version": "2.1", "id": _sid("report", "sentineliot-summary"),
            "created": now, "modified": now, "created_by_ref": identity_id,
            "name": "SentinelIoT honeypot observations", "published": now,
            "report_types": ["observed-data"], "object_refs": indicator_ids[:1000],
        })
    return {"type": "bundle", "id": _sid("bundle", now + json.dumps(len(objects))), "objects": objects}
