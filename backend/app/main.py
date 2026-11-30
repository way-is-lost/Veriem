from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.routes import admin, auth, health
from app.core.config import Settings, get_settings
from app.core.errors import register_error_handlers


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: Settings = get_settings()
    app.state.settings = settings
    app.state.detector = None
    app.state.inference_queue = None
    # Model loading and integrity pinning will be wired in Milestone 2
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="Varmint Internal Image Verification Service",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    register_error_handlers(app)
    app.include_router(health.router, prefix="/api/v1")
    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(admin.router, prefix="/api/v1")
    return app


app = create_app()
