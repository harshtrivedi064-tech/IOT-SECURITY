"""Background runner that streams a scripted attack scenario through the live pipeline."""

from __future__ import annotations

import asyncio
from typing import Any

from app.collector.log_collector import process_event
from app.demo.scenarios import SCENARIOS, build_scenario


class AttackSimulator:
    def __init__(self) -> None:
        self.running = False
        self.scenario = ""
        self.progress = 0
        self.total = 0
        self.last_results: list[dict[str, Any]] = []
        self._task: asyncio.Task | None = None

    def status(self) -> dict[str, Any]:
        return {"running": self.running, "scenario": self.scenario, "progress": self.progress,
                "total": self.total, "recent": self.last_results[-5:]}

    def start(self, scenario: str, speed: float = 1.0) -> dict[str, Any]:
        if self.running:
            raise RuntimeError("A simulation is already running")
        steps = build_scenario(scenario)  # raises KeyError on unknown scenario
        self.running, self.scenario, self.progress, self.total = True, scenario, 0, len(steps)
        self.last_results = []
        self._task = asyncio.get_running_loop().create_task(self._run(steps, max(speed, 0.1)))
        return {"started": True, "scenario": scenario, "title": SCENARIOS[scenario]["title"], "steps": len(steps)}

    async def _run(self, steps, speed: float) -> None:
        try:
            for event, delay in steps:
                await asyncio.sleep(delay / speed)
                result = await process_event(dict(event), write_log=False, broadcast=True)
                self.last_results.append({k: result[k] for k in
                                          ("id", "source_ip", "attack_type", "risk_score", "severity", "auto_blocked")})
                self.progress += 1
        finally:
            self.running = False


simulator = AttackSimulator()
