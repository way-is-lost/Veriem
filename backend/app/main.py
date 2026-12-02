from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.routes import admin, auth, health, reports, uploads, verify
from app.core.config import Settings, get_settings
from app.core.errors import register_error_handlers
from app.detection.base import InferenceQueue, StubDetector
from app.detection.ensemble import EnsembleDetector
from app.detection.smaug import SmaugDetector


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings: Settings = get_settings()
    app.state.settings = settings
    if not hasattr(app.state, "detector"):
        app.state.detector = None
    if not hasattr(app.state, "inference_queue"):
        app.state.inference_queue = None

    created_queue = False
    if not settings.testing_skip_model_load and app.state.inference_queue is None:
        if settings.dev_stub_detector:
            if settings.app_env != "development":
                raise RuntimeError("dev_stub_detector is strictly prohibited outside app_env=development.")
            detector = StubDetector()
        elif settings.detector_mode == "smaug":
            detector = SmaugDetector(
                model_dir=settings.model_dir_path,
                manifest_path=settings.model_manifest_path,
                device=settings.model_device,
                dtype=settings.model_dtype,
                crops=settings.model_crops,
            )
        elif settings.detector_mode == "ensemble":
            detector = EnsembleDetector(
                models_root=settings.models_root_path,
                manifest_path=settings.ensemble_manifest_path,
                intra_op_threads=settings.onnx_intra_op_threads,
            )
        else:
            raise ValueError(f"Unsupported detector_mode: {settings.detector_mode}")
        app.state.detector = detector
        app.state.inference_queue = InferenceQueue(
            detector,
            max_workers=settings.inference_max_workers,
            max_queue=settings.inference_max_queue,
        )
        created_queue = True
    try:
        yield
    finally:
        if created_queue and app.state.inference_queue is not None:
            app.state.inference_queue.shutdown()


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
    app.include_router(uploads.router, prefix="/api/v1")
    app.include_router(reports.router, prefix="/api/v1")
    app.include_router(verify.router, prefix="/api/v1")
    return app


app = create_app()
