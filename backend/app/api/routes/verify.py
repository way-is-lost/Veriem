from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.api.schemas import VerifyCheckItem, VerifyReportResponse
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.security import AuthContext, get_client_ip, require_csrf
from app.crypto.signing import verify_signed_envelope
from app.db.models import Report, Upload
from app.db.session import get_db
from app.services.audit import record_audit_event
from app.services.image_validation import parse_multipart_in_memory, read_bounded_request_body

router = APIRouter(prefix="/verify", tags=["verify"])


@router.post("", response_model=VerifyReportResponse)
async def verify_report(
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    db: DBSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> VerifyReportResponse:
    # Bounded pure-RAM read (supports up to max image + 512 KB JSON)
    raw_body = await read_bounded_request_body(request, settings.max_upload_bytes + 524_288)
    content_type = request.headers.get("content-type", "")

    def _parse_and_verify() -> tuple[Any, dict[str, Any]]:
        image_sha: str | None = None
        envelope: dict[str, Any]
        if "application/json" in content_type.lower():
            try:
                envelope = json.loads(raw_body.decode("utf-8"))
            except Exception as exc:
                raise AppError(400, "invalid_json", f"Invalid signed report JSON: {exc}") from exc
        else:
            fields = parse_multipart_in_memory(content_type, raw_body)
            report_field = fields.get("report_json") or fields.get("report")
            if report_field is None:
                raise AppError(400, "missing_report_json", "Missing 'report_json' field.")
            try:
                envelope = json.loads(report_field.data.decode("utf-8"))
            except Exception as exc:
                raise AppError(400, "invalid_json", f"Invalid signed report JSON: {exc}") from exc

            img_field = fields.get("image") or fields.get("file")
            if img_field is not None and len(img_field.data) > 0:
                image_sha = hashlib.sha256(img_field.data).hexdigest()

        if not isinstance(envelope, dict):
            raise AppError(400, "invalid_json", "Signed report must be a JSON object.")

        outcome = verify_signed_envelope(
            envelope=envelope,
            root_ca_cert_path=settings.root_ca_cert_path,
            default_intermediate_cert_path=settings.intermediate_ca_cert_path,
            image_sha256_hex=image_sha,
        )
        return outcome, envelope

    outcome, envelope = await asyncio.to_thread(_parse_and_verify)

    # Optional RBAC-safe local DB cross-check (never leaks existence of other staff's records)
    local_match: bool | None = None
    if outcome.report_id:
        try:
            rid = uuid.UUID(outcome.report_id)
            row = db.execute(
                select(Report, Upload).join(Upload, Report.upload_id == Upload.id).where(Report.id == rid)
            ).first()
            if row is not None:
                rep, up = row
                if auth.user.role == "admin" or up.owner_id == auth.user.id:
                    local_match = (
                        outcome.overall_valid
                        and rep.signature_b64 == (envelope.get("signature") or {}).get("value_b64")
                        and rep.signing_cert_fingerprint_sha256 == outcome.signer_fingerprint_sha256
                    )
        except ValueError:
            local_match = None

    parsed_payload = envelope.get("payload") if isinstance(envelope.get("payload"), dict) else None

    record_audit_event(
        db,
        event_type="report_verification",
        outcome="success" if outcome.overall_valid else "failed",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="report",
        target_id=uuid.UUID(outcome.report_id) if outcome.report_id and _is_uuid(outcome.report_id) else None,
        ip_address=get_client_ip(request),
        details={
            "overall_valid": outcome.overall_valid,
            "ca_chain": outcome.ca_chain.passed,
            "signature": outcome.signature.passed,
            "image_hash": outcome.image_hash.passed if outcome.image_hash else None,
        },
    )
    db.commit()

    return VerifyReportResponse(
        overall_valid=outcome.overall_valid,
        ca_chain=VerifyCheckItem(passed=outcome.ca_chain.passed, reason=outcome.ca_chain.reason),
        signature=VerifyCheckItem(passed=outcome.signature.passed, reason=outcome.signature.reason),
        image_hash=(
            VerifyCheckItem(passed=outcome.image_hash.passed, reason=outcome.image_hash.reason)
            if outcome.image_hash
            else None
        ),
        report_id=outcome.report_id,
        upload_id=outcome.upload_id,
        signer_subject=outcome.signer_subject,
        signer_serial_hex=outcome.signer_serial_hex,
        signer_fingerprint_sha256=outcome.signer_fingerprint_sha256,
        local_record_match=local_match,
        parsed_payload=parsed_payload,
    )


def _is_uuid(val: str) -> bool:
    try:
        uuid.UUID(val)
        return True
    except ValueError:
        return False
