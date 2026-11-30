from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.security import AuthContext, get_client_ip, require_auth
from app.db.models import Report, Upload, User
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.pdf_report import generate_compliance_pdf
from app.services.report_service import build_downloadable_envelope

router = APIRouter(prefix="/reports", tags=["reports"])


def _fetch_authorized_report(
    db: DBSession, report_id: uuid.UUID, auth: AuthContext
) -> tuple[Report, Upload, User]:
    row = db.execute(
        select(Report, Upload, User)
        .join(Upload, Report.upload_id == Upload.id)
        .join(User, Upload.owner_id == User.id)
        .where(Report.id == report_id)
    ).first()
    if row is None:
        raise AppError(404, "report_not_found", "Report not found.")
    report, upload, owner = row
    if auth.user.role != "admin" and upload.owner_id != auth.user.id:
        raise AppError(403, "forbidden", "You do not have access to this report.")
    return report, upload, owner


@router.get("/{report_id}/download/json")
def download_report_json(
    report_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth),
    db: DBSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    report, upload, owner = _fetch_authorized_report(db, report_id, auth)
    inter_pem = settings.intermediate_ca_cert_path.read_text(encoding="utf-8")
    envelope = build_downloadable_envelope(report, inter_pem)
    body = json.dumps(envelope, indent=2, ensure_ascii=False).encode("utf-8")

    is_admin_other = auth.user.role == "admin" and upload.owner_id != auth.user.id
    record_audit_event(
        db,
        event_type="admin_download_other_report" if is_admin_other else "report_downloaded",
        outcome="success",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="report",
        target_id=report.id,
        ip_address=get_client_ip(request),
        details={
            "format": "json",
            "upload_id": str(upload.id),
            "owner_username": owner.username,
            "admin_cross_user": is_admin_other,
        },
    )
    db.commit()

    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="varmint-report-{report.id}.json"',
            "Cache-Control": "no-store, private",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{report_id}/download/pdf")
def download_report_pdf(
    report_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    report, upload, owner = _fetch_authorized_report(db, report_id, auth)
    pdf_bytes = generate_compliance_pdf(upload=upload, report=report, owner=owner)

    is_admin_other = auth.user.role == "admin" and upload.owner_id != auth.user.id
    record_audit_event(
        db,
        event_type="admin_download_other_report" if is_admin_other else "report_downloaded",
        outcome="success",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="report",
        target_id=report.id,
        ip_address=get_client_ip(request),
        details={
            "format": "pdf",
            "upload_id": str(upload.id),
            "owner_username": owner.username,
            "admin_cross_user": is_admin_other,
        },
    )
    db.commit()

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="varmint-report-{report.id}.pdf"',
            "Cache-Control": "no-store, private",
            "X-Content-Type-Options": "nosniff",
        },
    )
