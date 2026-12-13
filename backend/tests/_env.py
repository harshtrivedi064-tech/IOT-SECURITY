"""Test helpers: point every already-imported app module at an isolated temp environment."""

from __future__ import annotations

import os
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


_PORT_KEYS = {
    "HONEYPOT_TELNET_PORT": "honeypot_telnet_port",
    "HONEYPOT_SSH_PORT": "honeypot_ssh_port",
    "HONEYPOT_HTTP_PORT": "honeypot_http_port",
    "HONEYPOT_MQTT_PORT": "honeypot_mqtt_port",
}


def point_to(tmp: Path, **extra_env: str) -> object:
    """Build a fresh Settings (dataclass defaults are frozen at import, so pass values
    explicitly) and swap it into every loaded ``app.*`` module."""
    import app.config as cfg

    overrides = {
        "db_path": tmp / "test.db",
        "log_path": tmp / "events.jsonl",
        "honeypot_autostart": False,
        "seed_demo_data": False,
        "auto_block_threshold": 80,
    }
    for env_key, field in _PORT_KEYS.items():
        if env_key in extra_env:
            overrides[field] = int(extra_env[env_key])

    fresh = cfg.Settings(**overrides)
    cfg.settings = fresh
    for name, module in list(sys.modules.items()):
        if name.startswith("app.") and getattr(module, "settings", None) is not None:
            module.settings = fresh
    return fresh
