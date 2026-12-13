"""Security, validation, and sanitization utilities."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any

from fastapi import Header, HTTPException

from app.config import settings

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sanitize_text(value: str | None, max_length: int = 2000) -> str:
    if not value:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", str(value))
    return cleaned.strip()[:max_length]


def normalize_ip(value: str, strict: bool = False) -> str:
    candidate = sanitize_text(value, max_length=64)
    if not candidate:
        if strict:
            raise ValueError("IP address cannot be empty.")
        return "0.0.0.0"

    # Strip IPv6-mapped IPv4 prefix if present (e.g. ::ffff:127.0.0.1)
    if candidate.startswith("::ffff:"):
        candidate = candidate[7:]

    try:
        parsed = ipaddress.ip_address(candidate)
        return str(parsed)
    except ValueError as exc:
        if strict:
            raise ValueError(f"Invalid IP address: {candidate}") from exc
        return candidate


def is_valid_ip(value: str) -> bool:
    try:
        normalize_ip(value, strict=True)
        return True
    except ValueError:
        return False


def is_internal_ip(value: str) -> bool:
    try:
        parsed = ipaddress.ip_address(normalize_ip(value, strict=True))
        return parsed.is_private or parsed.is_loopback or parsed.is_link_local
    except ValueError:
        return False


_DOC_RANGES = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


def is_documentation_ip(value: str) -> bool:
    """RFC 5737 TEST-NET ranges: non-routable, used by the demo scenarios."""
    try:
        return any(ipaddress.ip_address(normalize_ip(value, strict=True)) in net for net in _DOC_RANGES)
    except ValueError:
        return False


def safe_json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return default


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Optional API key guard enabled only when IOT_SEC_API_KEY is configured."""
    if settings.api_key and x_api_key != settings.api_key:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header.")
