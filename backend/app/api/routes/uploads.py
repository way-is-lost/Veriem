from __future__ import annotations

import asyncio
import io
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request, Response
from PIL import Image, ImageOps
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session as DBSession

from app.api.schemas import ReportSummary, UploadListResponse, UploadRecordItem
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.security import AuthContext, get_client_ip, require_auth, require_csrf
from app.crypto.storage import (
    StorageIntegrityError,
    decrypt_and_verify_image,
    delete_stored_blob,
    encrypt_and_store_image,
)
from app.db.models import Report, Upload, User
from app.db.session import get_db, get_session_factory
from app.detection.base import QueueFullError
from app.services.audit import record_audit_event
from app.services.image_validation import (
    parse_multipart_in_memory,
    read_bounded_request_body,
    validate_image_bytes,
)
from app.services.report_service import build_signed_report_data
from app.services.verdict import compute_verdict

router = APIRouter(prefix="/uploads", tags=["uploads"])


def _to_upload_item(upload: Upload, report: Report, owner: User) -> UploadRecordItem:
    det_meta: dict[str, object] = {}
    try:
        loaded = json.loads(report.canonical_payload or "{}")
        if isinstance(loaded, dict) and isinstance(loaded.get("detection"), dict):
            det_meta = loaded["detection"]
    except Exception:
        det_meta = {}

    raw_warnings = det_meta.get("warnings")
    warnings = [str(w) for w in raw_warnings] if isinstance(raw_warnings, list) else []

    return UploadRecordItem(
        id=upload.id,
        owner_id=upload.owner_id,
        owner_username=owner.username,
        owner_display_name=owner.display_name,
        original_filename=upload.original_filename,
        detected_mime=upload.detected_mime,
        byte_size=upload.byte_size,
        width_px=upload.width_px,
        height_px=upload.height_px,
        sha256_hex=upload.sha256_hex,
        enc_alg=upload.enc_alg,
        created_at=upload.created_at,
        report=ReportSummary(
            id=report.id,
            ai_probability=float(report.ai_probability),
            ai_percentage=float(report.ai_percentage),
            verdict_label=report.verdict_label,
            thresholds_json=report.thresholds_json,
            advisory_notice=report.advisory_notice,
            model_name=report.model_name,
            model_version=report.model_version,
            model_checksum_sha256=report.model_checksum_sha256,
            signature_alg=report.signature_alg,
            signature_b64=report.signature_b64,
            signing_cert_serial=report.signing_cert_serial,
            signing_cert_fingerprint_sha256=report.signing_cert_fingerprint_sha256,
            created_at=report.created_at,
            content_domain=str(det_meta["content_domain"]) if det_meta.get("content_domain") is not None else None,
            provenance=det_meta.get("provenance") if isinstance(det_meta.get("provenance"), dict) else None,
            signals=det_meta.get("signals") if isinstance(det_meta.get("signals"), dict) else None,
            warnings=warnings,
        ),
    )


def _persist_upload_and_report(
    *,
    owner_id: uuid.UUID,
    owner_username: str,
    ip_address: str | None,
    validated,
    detection,
    settings: Settings,
) -> UploadRecordItem:
    upload_id = uuid.uuid4()
    report_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    verdict = compute_verdict(detection.ai_probability, settings)

    enc_meta = encrypt_and_store_image(
        plaintext=validated.raw_bytes,
        upload_id=upload_id,
        storage_dir=settings.storage_dir_path,
        key_path=settings.storage_key_path,
    )

    try:
        factory = get_session_factory()
        with factory() as db:
            owner = db.get(User, owner_id)
            if owner is None or not owner.is_active:
                raise AppError(401, "session_revoked", "Account is no longer active.")

            _, signed = build_signed_report_data(
                report_id=report_id,
                upload_id=upload_id,
                created_at=now,
                owner=owner,
                validated=validated,
                detection=detection,
                verdict=verdict,
                settings=settings,
            )

            upload = Upload(
                id=upload_id,
                owner_id=owner.id,
                original_filename=validated.original_filename,
                detected_mime=validated.detected_mime,
                byte_size=validated.byte_size,
                width_px=validated.width_px,
                height_px=validated.height_px,
                sha256_hex=validated.sha256_hex,
                storage_object_id=enc_meta.storage_object_id,
                enc_alg=enc_meta.enc_alg,
                enc_nonce_b64=enc_meta.enc_nonce_b64,
                enc_key_id=enc_meta.enc_key_id,
                created_at=now,
            )
            report = Report(
                id=report_id,
                upload_id=upload_id,
                ai_probability=verdict.ai_probability,
                ai_percentage=verdict.ai_percentage,
                verdict_label=verdict.verdict_label,
                thresholds_json=verdict.thresholds,
                advisory_notice=verdict.advisory_notice,
                model_name=detection.model_name,
                model_version=detection.model_version,
                model_checksum_sha256=detection.model_checksum_sha256,
                canonical_payload=signed.canonical_payload,
                signature_alg=signed.signature_alg,
                signature_b64=signed.signature_b64,
                signing_cert_serial=signed.signing_cert_serial,
                signing_cert_fingerprint_sha256=signed.signing_cert_fingerprint_sha256,
                signing_cert_pem=signed.signing_cert_pem,
                created_at=now,
            )
            db.add(upload)
            db.flush()
            db.add(report)
            record_audit_event(
                db,
                event_type="upload_created",
                outcome="success",
                actor_user_id=owner.id,
                actor_username=owner_username,
                target_type="upload",
                target_id=upload_id,
                ip_address=ip_address,
                details={
                    "report_id": str(report_id),
                    "sha256": validated.sha256_hex,
                    "verdict": verdict.verdict_label,
                    "ai_percentage": verdict.ai_percentage_str,
                },
            )
            db.commit()
            return _to_upload_item(upload, report, owner)
    except Exception:
        delete_stored_blob(settings.storage_dir_path, enc_meta.storage_object_id)
        raise


@router.post("", response_model=UploadRecordItem, status_code=201)
async def create_upload(
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    settings: Settings = Depends(get_settings),
) -> UploadRecordItem:
    # Read bounded body purely in memory (never UploadFile / SpooledTemporaryFile)
    raw_body = await read_bounded_request_body(request, settings.max_upload_bytes + 131_072)
    content_type = request.headers.get("content-type", "")

    def _parse_and_validate():
        fields = parse_multipart_in_memory(content_type, raw_body)
        file_field = fields.get("file") or fields.get("image")
        if file_field is None:
            raise AppError(400, "missing_file", "Missing 'file' multipart field.")
        return validate_image_bytes(
            raw_bytes=file_field.data,
            filename=file_field.filename,
            settings=settings,
        )

    validated = await asyncio.to_thread(_parse_and_validate)
    try:
        queue = getattr(request.app.state, "inference_queue", None)
        if queue is None:
            raise AppError(503, "model_unavailable", "Detection engine is not initialized.")
        try:
            detection = await queue.submit(
                validated.pil_image,
                raw_bytes=validated.raw_bytes,
                detected_mime=validated.detected_mime,
            )
        except QueueFullError as exc:
            raise AppError(503, "inference_queue_full", str(exc), headers={"Retry-After": "5"}) from exc

        ip_addr = get_client_ip(request)
        return await asyncio.to_thread(
            _persist_upload_and_report,
            owner_id=auth.user.id,
            owner_username=auth.user.username,
            ip_address=ip_addr,
            validated=validated,
            detection=detection,
            settings=settings,
        )
    finally:
        validated.pil_image.close()


@router.get("", response_model=UploadListResponse)
def list_uploads(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    search: str | None = Query(default=None, max_length=128),
    verdict: str | None = Query(default=None, max_length=64),
    owner_id: uuid.UUID | None = Query(default=None),
    auth: AuthContext = Depends(require_auth),
    db: DBSession = Depends(get_db),
) -> UploadListResponse:
    stmt = (
        select(Upload, Report, User)
        .join(Report, Report.upload_id == Upload.id)
        .join(User, User.id == Upload.owner_id)
    )
    count_stmt = select(func.count(Upload.id)).join(Report, Report.upload_id == Upload.id)

    if auth.user.role != "admin":
        stmt = stmt.where(Upload.owner_id == auth.user.id)
        count_stmt = count_stmt.where(Upload.owner_id == auth.user.id)
    elif owner_id is not None:
        stmt = stmt.where(Upload.owner_id == owner_id)
        count_stmt = count_stmt.where(Upload.owner_id == owner_id)
        if owner_id != auth.user.id:
            record_audit_event(
                db,
                event_type="admin_list_other_uploads",
                outcome="success",
                actor_user_id=auth.user.id,
                actor_username=auth.user.username,
                target_type="user",
                target_id=owner_id,
            )
            db.commit()

    if verdict:
        stmt = stmt.where(Report.verdict_label == verdict)
        count_stmt = count_stmt.where(Report.verdict_label == verdict)

    if search:
        pattern = f"%{search.strip()}%"
        cond = or_(Upload.original_filename.ilike(pattern), Upload.sha256_hex.ilike(pattern))
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = int(db.execute(count_stmt).scalar_one())
    rows = db.execute(stmt.order_by(Upload.created_at.desc()).limit(limit).offset(offset)).all()
    items = [_to_upload_item(u, r, o) for u, r, o in rows]
    return UploadListResponse(items=items, total=total, limit=limit, offset=offset)


def _fetch_authorized_record(
    db: DBSession, upload_id: uuid.UUID, auth: AuthContext
) -> tuple[Upload, Report, User]:
    row = db.execute(
        select(Upload, Report, User)
        .join(Report, Report.upload_id == Upload.id)
        .join(User, User.id == Upload.owner_id)
        .where(Upload.id == upload_id)
    ).first()
    if row is None:
        raise AppError(404, "upload_not_found", "Upload record not found.")
    upload, report, owner = row
    if auth.user.role != "admin" and upload.owner_id != auth.user.id:
        raise AppError(403, "forbidden", "You do not have access to this upload.")
    return upload, report, owner


@router.get("/{upload_id}", response_model=UploadRecordItem)
def get_upload_detail(
    upload_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth),
    db: DBSession = Depends(get_db),
) -> UploadRecordItem:
    upload, report, owner = _fetch_authorized_record(db, upload_id, auth)
    if auth.user.role == "admin" and upload.owner_id != auth.user.id:
        record_audit_event(
            db,
            event_type="admin_view_other_upload",
            outcome="success",
            actor_user_id=auth.user.id,
            actor_username=auth.user.username,
            target_type="upload",
            target_id=upload.id,
            ip_address=get_client_ip(request),
            details={"owner_id": str(owner.id), "owner_username": owner.username},
        )
        db.commit()
    return _to_upload_item(upload, report, owner)


@router.get("/{upload_id}/image")
def get_upload_image(
    upload_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth),
    db: DBSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    upload, _report, owner = _fetch_authorized_record(db, upload_id, auth)
    ip_addr = get_client_ip(request)
    try:
        plaintext = decrypt_and_verify_image(
            storage_dir=settings.storage_dir_path,
            storage_object_id=upload.storage_object_id,
            upload_id=upload.id,
            nonce_b64=upload.enc_nonce_b64,
            expected_sha256_hex=upload.sha256_hex,
            key_path=settings.storage_key_path,
        )
    except StorageIntegrityError as exc:
        record_audit_event(
            db,
            event_type="integrity_mismatch",
            outcome="alert",
            actor_user_id=auth.user.id,
            actor_username=auth.user.username,
            target_type="upload",
            target_id=upload.id,
            ip_address=ip_addr,
            details={"reason": str(exc), "storage_object_id": str(upload.storage_object_id)},
        )
        db.commit()
        raise AppError(409, "integrity_mismatch", f"Stored image integrity check failed: {exc}") from exc

    if auth.user.role == "admin" and upload.owner_id != auth.user.id:
        record_audit_event(
            db,
            event_type="admin_download_other_image",
            outcome="success",
            actor_user_id=auth.user.id,
            actor_username=auth.user.username,
            target_type="upload",
            target_id=upload.id,
            ip_address=ip_addr,
            details={"owner_id": str(owner.id), "owner_username": owner.username},
        )
        db.commit()

    return Response(
        content=plaintext,
        media_type=upload.detected_mime,
        headers={
            "Cache-Control": "no-store, private",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
        },
    )


def _render_thumbnail_jpeg(plaintext: bytes) -> bytes:
    with Image.open(io.BytesIO(plaintext)) as img:
        img.load()
        oriented = ImageOps.exif_transpose(img).convert("RGB")
        oriented.thumbnail((128, 128), Image.Resampling.LANCZOS)
        out = io.BytesIO()
        oriented.save(out, format="JPEG", quality=82)
        return out.getvalue()


@router.get("/{upload_id}/thumbnail")
async def get_upload_thumbnail(
    upload_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_auth),
    db: DBSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    upload, _report, _owner = _fetch_authorized_record(db, upload_id, auth)
    ip_addr = get_client_ip(request)
    try:
        plaintext = await asyncio.to_thread(
            decrypt_and_verify_image,
            storage_dir=settings.storage_dir_path,
            storage_object_id=upload.storage_object_id,
            upload_id=upload.id,
            nonce_b64=upload.enc_nonce_b64,
            expected_sha256_hex=upload.sha256_hex,
            key_path=settings.storage_key_path,
        )
    except StorageIntegrityError as exc:
        record_audit_event(
            db,
            event_type="integrity_mismatch",
            outcome="alert",
            actor_user_id=auth.user.id,
            actor_username=auth.user.username,
            target_type="upload",
            target_id=upload.id,
            ip_address=ip_addr,
            details={"reason": str(exc), "storage_object_id": str(upload.storage_object_id)},
        )
        db.commit()
        raise AppError(409, "integrity_mismatch", f"Stored image integrity check failed: {exc}") from exc

    thumb_bytes = await asyncio.to_thread(_render_thumbnail_jpeg, plaintext)
    return Response(
        content=thumb_bytes,
        media_type="image/jpeg",
        headers={
            "Cache-Control": "private, max-age=300",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
        },
    )
