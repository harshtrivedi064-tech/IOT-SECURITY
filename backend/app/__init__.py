"""FastAPI application factory, lifecycle orchestration, and static frontend hosting."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.api.alerts import router as alerts_router
from app.api.reports import router as reports_router
from app.api.routes import router as core_router
from app.collector.honeypot import honeypot_manager
from app.config import settings
from app.database.db import init_db
from app.ml_engine.classifier import load_model
from app.ml_engine.train import train_model


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    try:
        load_model()
    except FileNotFoundError:
        train_model()
        load_model(force_reload=True)

    if settings.honeypot_autostart:
        await honeypot_manager.start()

    try:
        yield
    finally:
        await honeypot_manager.stop()


def create_app() -> FastAPI:
    application = FastAPI(
        title=settings.app_name,
        version=settings.version,
        description="Real-time IoT Honeypot telemetry collector, ML attack classifier, risk engine, and SOC Threat Intelligence platform.",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(core_router)
    application.include_router(alerts_router)
    application.include_router(reports_router)

    if settings.frontend_dir.exists():
        application.mount(
            "/",
            StaticFiles(directory=settings.frontend_dir, html=True),
            name="frontend",
        )

    return application


app = create_app()
