from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.orm import Session as DBSession

from app.api.schemas import HealthResponse
from app.db.session import get_db

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health_check(request: Request, db: DBSession = Depends(get_db)) -> HealthResponse:
    db_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    detector = getattr(request.app.state, "detector", None)
    model_loaded = detector is not None
    model_device = getattr(detector, "device", None) if detector else None

    overall = "ok" if db_status == "ok" else "degraded"
    return HealthResponse(
        status=overall,
        database=db_status,
        model_loaded=model_loaded,
        model_device=model_device,
    )
