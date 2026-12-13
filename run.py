"""One-command launcher:  python run.py   (works on Windows, macOS and Linux)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"


def main() -> None:
    try:
        import fastapi, uvicorn  # noqa: F401, E401
    except ImportError:
        print("Installing dependencies...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", str(BACKEND / "requirements.txt")])
    sys.path.insert(0, str(BACKEND))
    import uvicorn
    from app.config import settings

    print(f"\n  SentinelIoT SOC  ->  http://{settings.api_host}:{settings.api_port}\n"
          f"  API docs         ->  http://{settings.api_host}:{settings.api_port}/docs\n")
    uvicorn.run("app.main:app", app_dir=str(BACKEND), host=settings.api_host, port=settings.api_port)


if __name__ == "__main__":
    main()
