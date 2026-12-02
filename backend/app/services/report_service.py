from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from cryptography import x509

from app.core.config import Settings
from app.crypto.signing import (
    SignedEnvelopeResult,
    cert_serial_hex,
    cert_sha256_fingerprint,
    sign_report_payload,
)
from app.db.models import Report, User
from app.detection.base import DetectionResult
from app.services.image_validation import ValidatedImage
from app.services.verdict import VerdictOutput


def build_signed_report_data(
    *,
    report_id: uuid.UUID,
    upload_id: uuid.UUID,
    created_at: datetime,
    owner: User,
    validated: ValidatedImage,
    detection: DetectionResult,
    verdict: VerdictOutput,
    settings: Settings,
) -> tuple[dict[str, Any], SignedEnvelopeResult]:
    cert = x509.load_pem_x509_certificate(settings.signing_cert_path.read_bytes())
    detection_payload: dict[str, Any] = {
        "model_name": detection.model_name,
        "model_version": detection.model_version,
        "model_manifest_sha256": detection.model_checksum_sha256,
        "ai_percentage": verdict.ai_percentage_str,
        "verdict_label": verdict.verdict_label,
        "thresholds": verdict.thresholds,
        "advisory_notice": verdict.advisory_notice,
    }
    if detection.signals is not None or detection.provenance is not None or detection.warnings:
        detection_payload["content_domain"] = detection.content_domain
        if detection.provenance is not None:
            detection_payload["provenance"] = detection.provenance
        if detection.signals is not None:
            detection_payload["signals"] = detection.signals
        if detection.warnings:
            detection_payload["warnings"] = list(detection.warnings)

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "report_id": str(report_id),
        "upload_id": str(upload_id),
        "created_at_utc": created_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "uploader": {
            "user_id": str(owner.id),
            "username": owner.username,
        },
        "image": {
            "original_filename": validated.original_filename,
            "detected_mime": validated.detected_mime,
            "byte_size": validated.byte_size,
            "width_px": validated.width_px,
            "height_px": validated.height_px,
            "sha256": validated.sha256_hex,
        },
        "detection": detection_payload,
        "signing_cert": {
            "subject": cert.subject.rfc4514_string(),
            "serial_hex": cert_serial_hex(cert),
            "sha256_fingerprint": cert_sha256_fingerprint(cert),
        },
    }
    signed = sign_report_payload(
        payload=payload,
        signing_key_path=settings.signing_key_path,
        signing_cert_path=settings.signing_cert_path,
        intermediate_cert_path=settings.intermediate_ca_cert_path,
    )
    return payload, signed


def build_downloadable_envelope(report: Report, intermediate_cert_pem: str) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "payload": json.loads(report.canonical_payload),
        "signature": {
            "algorithm": report.signature_alg,
            "value_b64": report.signature_b64,
            "signing_cert_pem": report.signing_cert_pem,
            "intermediate_cert_pem": intermediate_cert_pem,
        },
    }
