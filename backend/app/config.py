"""Centralized application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
STORAGE_DIR = PROJECT_ROOT / "storage"

# Load backend/.env or root .env if present
load_dotenv(BACKEND_DIR / ".env")
load_dotenv(PROJECT_ROOT / ".env")


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_name: str = "SentinelIoT — Honeypot-to-Threat-Intel SOC"
    version: str = "2.0.0"

    project_root: Path = PROJECT_ROOT
    backend_dir: Path = BACKEND_DIR
    storage_dir: Path = STORAGE_DIR
    frontend_dir: Path = PROJECT_ROOT / "frontend"

    db_path: Path = Path(
        os.getenv("THREAT_INTEL_DB", str(STORAGE_DIR / "threat_intel.db"))
    )
    log_path: Path = Path(
        os.getenv("HONEYPOT_LOG_PATH", str(STORAGE_DIR / "logs" / "honeypot_events.jsonl"))
    )
    model_path: Path = Path(
        os.getenv("ML_MODEL_PATH", str(BACKEND_DIR / "models" / "attack_classifier.json"))
    )

    api_host: str = os.getenv("API_HOST", "127.0.0.1")
    api_port: int = int(os.getenv("API_PORT", "8000"))
    api_key: str = os.getenv("IOT_SEC_API_KEY", "").strip()

    honeypot_autostart: bool = _as_bool(os.getenv("HONEYPOT_AUTOSTART"), default=True)
    honeypot_host: str = os.getenv("HONEYPOT_HOST", "127.0.0.1")
    honeypot_telnet_port: int = int(os.getenv("HONEYPOT_TELNET_PORT", "2323"))
    honeypot_ssh_port: int = int(os.getenv("HONEYPOT_SSH_PORT", "2222"))
    honeypot_http_port: int = int(os.getenv("HONEYPOT_HTTP_PORT", "8088"))
    honeypot_mqtt_port: int = int(os.getenv("HONEYPOT_MQTT_PORT", "18830"))

    openai_api_key: str = os.getenv("OPENAI_API_KEY", "").strip()
    openai_base_url: str = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")

    # --- Automated response & demo behaviour ---
    # Auto-block public source IPs whose risk score reaches this value (0 disables).
    auto_block_threshold: int = int(os.getenv("AUTO_BLOCK_THRESHOLD", "80"))
    auto_block_hours: int = int(os.getenv("AUTO_BLOCK_HOURS", "24"))
    # Drop connections from blocked IPs at the honeypot sockets themselves.
    honeypot_enforce_blocklist: bool = _as_bool(os.getenv("HONEYPOT_ENFORCE_BLOCKLIST"), default=True)
    honeypot_max_connections: int = int(os.getenv("HONEYPOT_MAX_CONNECTIONS", "200"))
    # Seed clearly-labelled demo history into an EMPTY database on first start.
    seed_demo_data: bool = _as_bool(os.getenv("SEED_DEMO_DATA"), default=True)
    # Comma separated list of allowed browser origins for the API (CORS).
    cors_origins: tuple[str, ...] = tuple(
        o.strip()
        for o in os.getenv(
            "CORS_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000"
        ).split(",")
        if o.strip()
    )
    ingest_rate_per_minute: int = int(os.getenv("INGEST_RATE_PER_MINUTE", "600"))


settings = Settings()
