"""FastAPI application factory, lifecycle orchestration, and static frontend hosting."""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.alerts import router as alerts_router
from app.api.demo import router as demo_router
from app.api.intel import router as intel_router
from app.api.reports import router as reports_router
from app.api.routes import router as core_router
from app.collector.honeypot import honeypot_manager
from app.config import settings
from app.database.db import init_db
from app.demo.seed import seed_if_empty
from app.ml_engine.classifier import load_model
from app.ml_engine.train import train_model

log = logging.getLogger("sentinel")

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
_WRITE_PREFIXES = ("/api/ingest", "/api/demo", "/api/honeypot/probe")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    try:
        load_model()
    except FileNotFoundError:
        train_model(verbose=False)
        load_model(force_reload=True)

    if settings.honeypot_autostart:
        await honeypot_manager.start()
    if settings.seed_demo_data:
        await seed_if_empty()
    if not settings.api_key:
        log.warning("IOT_SEC_API_KEY is empty: write endpoints are open. Set it before exposing the API.")

    try:
        yield
    finally:
        await honeypot_manager.stop()


def create_app() -> FastAPI:
    application = FastAPI(
        title=settings.app_name,
        version=settings.version,
        description="Real-time IoT honeypot telemetry collector, ML attack classifier, risk engine, "
        "and SOC threat-intelligence platform.",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-API-Key"],
    )

    hits: dict[str, deque[float]] = defaultdict(deque)

    @application.middleware("http")
    async def guard(request: Request, call_next):
        # Per-client rate limit on write-heavy endpoints (protects the pipeline from floods).
        if request.method == "POST" and request.url.path.startswith(_WRITE_PREFIXES):
            client = request.client.host if request.client else "unknown"
            now, bucket = time.monotonic(), hits[client]
            while bucket and now - bucket[0] > 60:
                bucket.popleft()
            if len(bucket) >= settings.ingest_rate_per_minute:
                return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
            bucket.append(now)
        response = await call_next(request)
        for key, value in _SECURITY_HEADERS.items():
            response.headers.setdefault(key, value)
        return response

    application.include_router(core_router)
    application.include_router(alerts_router)
    application.include_router(reports_router)
    application.include_router(intel_router)
    application.include_router(demo_router)

    if settings.frontend_dir.exists():
        application.mount("/", StaticFiles(directory=settings.frontend_dir, html=True), name="frontend")

    return application


app = create_app()
