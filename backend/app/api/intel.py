"""Threat-intelligence endpoints: attacker profiles, campaigns, credentials, ATT&CK, feeds."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter
from fastapi.responses import PlainTextResponse

from app.threat_intel import intel_engine as intel

router = APIRouter(prefix="/api/intel", tags=["Threat Intelligence"])


@router.get("/summary")
def get_summary(include_demo: bool = True) -> dict[str, Any]:
    return intel.summary(include_demo)


@router.get("/profiles")
def get_profiles(limit: int = 50, include_demo: bool = True) -> list[dict[str, Any]]:
    return intel.attacker_profiles(limit, include_demo)


@router.get("/campaigns")
def get_campaigns(include_demo: bool = True) -> list[dict[str, Any]]:
    return intel.campaigns(include_demo=include_demo)


@router.get("/credentials")
def get_credentials(include_demo: bool = True) -> dict[str, Any]:
    return intel.credential_stats(include_demo)


@router.get("/mitre")
def get_mitre(include_demo: bool = True) -> dict[str, Any]:
    return intel.mitre_matrix(include_demo)


@router.get("/feed/blocklist.txt")
def feed_blocklist(min_risk: int = 60, include_demo: bool = True) -> PlainTextResponse:
    return PlainTextResponse(intel.blocklist_text(max(0, min(min_risk, 100)), include_demo))


@router.get("/feed/iocs.csv")
def feed_iocs(include_demo: bool = True) -> PlainTextResponse:
    return PlainTextResponse(
        intel.iocs_csv(include_demo), media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sentineliot_iocs.csv"'},
    )


@router.get("/feed/stix.json")
def feed_stix(include_demo: bool = True) -> PlainTextResponse:
    return PlainTextResponse(
        json.dumps(intel.stix_bundle(include_demo), indent=2), media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="sentineliot_stix21.json"'},
    )
