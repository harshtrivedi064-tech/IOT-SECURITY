"""First-run demo history so a fresh dashboard is never empty (clearly labelled DEMO)."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from app.collector.log_collector import process_event
from app.database.db import connect
from app.demo.scenarios import build_scenario

WAVES = ("recon_sweep", "mirai_outbreak", "router_rce", "mirai_outbreak", "recon_sweep", "router_rce")


async def seed_if_empty(hours: int = 22) -> int:
    with connect() as con:
        if con.execute("SELECT COUNT(*) FROM events").fetchone()[0]:
            return 0
    rng = random.Random(2026)
    now = datetime.now(timezone.utc)
    count = 0
    for i, name in enumerate(WAVES):
        wave_start = now - timedelta(hours=hours * (1 - i / len(WAVES)))
        for j, (event, _delay) in enumerate(build_scenario(name, seed=rng.randint(1, 10_000))):
            ts = wave_start + timedelta(minutes=rng.randint(0, 3) + j * 2)
            await process_event({**event, "timestamp": ts.isoformat()}, write_log=False, broadcast=False)
            count += 1
    return count
