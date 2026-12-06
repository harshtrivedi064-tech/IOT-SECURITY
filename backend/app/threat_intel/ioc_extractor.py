"""Indicator of Compromise (IOC) and IoT malware signature extractor."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_MALWARE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Mirai", re.compile(r"\b(mirai|dvrHelper|bins/mirai|xc3511|vizxv|anko)\b", re.IGNORECASE)),
    ("Mozi", re.compile(r"\b(mozi\.m|mozi\.a|mozi)\b", re.IGNORECASE)),
    ("Gafgyt / Bashlite", re.compile(r"\b(gafgyt|bashlite|lizkebab|torlus|qbot)\b", re.IGNORECASE)),
    ("Hajime", re.compile(r"\b(hajime|\.i\b|atk)\b", re.IGNORECASE)),
    ("BusyBox Dropper", re.compile(r"\b(busybox\s+(wget|tftp|ftpget)|/tmp/\.?[a-zA-Z0-9_-]{1,12})\b", re.IGNORECASE)),
]


def _field(event: Any, key: str, default: Any = "") -> Any:
    if isinstance(event, dict):
        return event.get(key, default)
    return getattr(event, key, default)


def extract_iocs(event: Any) -> dict[str, Any]:
    source_ip = str(_field(event, "source_ip", "") or "")
    shell_command = str(_field(event, "shell_command", "") or "")
    payload_url = str(_field(event, "payload_url", "") or "")
    raw_payload = str(_field(event, "raw_payload", "") or "")
    username = str(_field(event, "username", "") or "")

    combined = " ".join(p for p in [shell_command, payload_url, raw_payload] if p)

    urls = sorted(set(_URL_RE.findall(combined)))
    domains: set[str] = set()
    for url in urls:
        parsed = urlparse(url)
        if parsed.hostname and not _IPV4_RE.fullmatch(parsed.hostname):
            domains.add(parsed.hostname.lower())

    ips = sorted(set(_IPV4_RE.findall(combined)))
    hashes = sorted(
        set(
            _SHA256_RE.findall(combined)
            + _SHA1_RE.findall(combined)
            + _MD5_RE.findall(combined)
        )
    )
    cves = sorted({m.upper() for m in _CVE_RE.findall(combined)})

    malware_families = [
        name for name, pattern in _MALWARE_PATTERNS
        if pattern.search(f"{combined} {username}")
    ]

    suspicious_commands = []
    if shell_command.strip():
        suspicious_commands.append(shell_command.strip())

    credentials = []
    if username.strip():
        credentials.append(username.strip())

    return {
        "source_ip": source_ip,
        "ips": ips,
        "urls": urls,
        "domains": sorted(domains),
        "hashes": hashes,
        "cves": cves,
        "malware_families": malware_families,
        "commands": suspicious_commands,
        "usernames": credentials,
    }
