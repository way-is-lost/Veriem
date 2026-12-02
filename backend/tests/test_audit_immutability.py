from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.db.models import Report, Upload
from app.services.audit import record_audit_event, verify_audit_chain
from tests.conftest import login_client


def test_audit_hash_chain_and_db_immutability_triggers(client, seeded_users, db_session, migrator_engine):
    admin_csrf = login_client(client, "admin1", "AdminPass!1234")

    # Generate multiple audit events
    record_audit_event(
        db_session,
        event_type="test_event_one",
        outcome="success",
        actor_user_id=seeded_users["admin"].id,
        actor_username="admin1",
        details={"k": 1},
    )
    record_audit_event(
        db_session,
        event_type="test_event_two",
        outcome="success",
        actor_user_id=seeded_users["staff1"].id,
        actor_username="staff1",
        details={"k": 2},
    )
    db_session.commit()

    valid, count, broken = verify_audit_chain(db_session)
    assert valid is True
    assert count >= 3
    assert broken is None

    # Admin API verify-chain also succeeds
    res = client.get("/api/v1/admin/audit-logs/verify-chain")
    assert res.status_code == 200
    assert res.json()["valid"] is True

    # Insert an upload + report directly and verify DB triggers block UPDATE/DELETE on uploads, reports, audit_logs
    upload_id = uuid.uuid4()
    upload = Upload(
        id=upload_id,
        owner_id=seeded_users["staff1"].id,
        original_filename="test.png",
        detected_mime="image/png",
        byte_size=123,
        width_px=10,
        height_px=10,
        sha256_hex="a" * 64,
        storage_object_id=uuid.uuid4(),
        enc_alg="AES-256-GCM",
        enc_nonce_b64="AAAAAAAAAAAAAAAA",
        enc_key_id="storage-v1",
    )
    db_session.add(upload)
    db_session.flush()
    report = Report(
        upload_id=upload_id,
        ai_probability=0.123456,
        ai_percentage=12.35,
        verdict_label="Very Likely Authentic",
        thresholds_json={"very_likely_authentic_max": 15},
        advisory_notice="Advisory",
        model_name="abacusai/Smaug-AI-Image-Detector",
        model_version="v1",
        model_checksum_sha256="b" * 64,
        canonical_payload="{}",
        signature_alg="ECDSA-P256-SHA256",
        signature_b64="c2ln",
        signing_cert_serial="01",
        signing_cert_fingerprint_sha256="c" * 64,
        signing_cert_pem="PEM",
    )
    db_session.add(report)
    db_session.commit()

    # Even migrator role is blocked by BEFORE UPDATE OR DELETE trigger
    with pytest.raises(DBAPIError):
        with migrator_engine.begin() as conn:
            conn.execute(text("UPDATE uploads SET original_filename = 'tampered.png'"))

    with pytest.raises(DBAPIError):
        with migrator_engine.begin() as conn:
            conn.execute(text("DELETE FROM reports"))

    with pytest.raises(DBAPIError):
        with migrator_engine.begin() as conn:
            conn.execute(text("UPDATE audit_logs SET outcome = 'tampered' WHERE seq = 1"))

    with pytest.raises(DBAPIError):
        with migrator_engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_logs WHERE seq = 1"))

    # App runtime role is additionally blocked by missing table UPDATE/DELETE privileges
    with pytest.raises(DBAPIError):
        db_session.execute(text("UPDATE audit_logs SET outcome = 'tampered' WHERE seq = 1"))
    db_session.rollback()

    # Simulate DB-level compromise bypassing trigger to verify hash-chain tamper detection
    with migrator_engine.begin() as conn:
        conn.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_immutable"))
        conn.execute(text("UPDATE audit_logs SET outcome = 'tampered' WHERE seq = 1"))
        conn.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_immutable"))

    valid_after, _, broken_after = verify_audit_chain(db_session)
    assert valid_after is False
    assert broken_after == 1
