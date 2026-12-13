"""Demo controls: scripted attack simulation and data reset."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.database.db import reset_data
from app.demo.scenarios import SCENARIOS
from app.demo.simulator import simulator
from app.utils.security import require_api_key

router = APIRouter(prefix="/api/demo", tags=["Demo"])


@router.get("/scenarios")
def list_scenarios() -> list[dict[str, str]]:
    return [{"id": k, **v} for k, v in SCENARIOS.items()]


@router.get("/status")
def status() -> dict[str, Any]:
    return simulator.status()


@router.post("/simulate", dependencies=[Depends(require_api_key)])
async def simulate(scenario: str = "full_kill_chain", speed: float = 1.0) -> dict[str, Any]:
    if scenario not in SCENARIOS:
        raise HTTPException(status_code=404, detail=f"Unknown scenario '{scenario}'")
    try:
        return simulator.start(scenario, min(speed, 20.0))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/reset", dependencies=[Depends(require_api_key)])
def reset(confirm: bool = False) -> dict[str, Any]:
    if not confirm:
        raise HTTPException(status_code=400, detail="Pass confirm=true to wipe all events, alerts and blocks.")
    if simulator.running:
        raise HTTPException(status_code=409, detail="Wait for the running simulation to finish.")
    return {"reset": True, **reset_data()}
