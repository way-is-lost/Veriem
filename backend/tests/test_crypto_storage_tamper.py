from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import get_settings
from app.crypto.storage import encrypt_and_store_image
from app.db.models import AuditLog, Upload
from app.detection.base import InferenceQueue
from tests.conftest import login_client
from tests.test_upload_validation import FakeDetector, make_image_bytes


def test_encrypted_storage_tamper_blob_swap_and_rbac_audit(app, seeded_users, db_session, tmp_path: Path, monkeypatch):
    settings = get_settings()
    storage_dir = tmp_path / "enc_storage"
    monkeypatch.setattr(settings, "storage_dir", str(storage_dir))

    app.state.inference_queue = InferenceQueue(FakeDetector(0.77), max_workers=1, max_queue=4)
    try:
        with TestClient(app, base_url="https://localhost:8443") as staff1_c, TestClient(
            app, base_url="https://localhost:8443"
        ) as staff2_c, TestClient(app, base_url="https://localhost:8443") as admin_c:
            csrf1 = login_client(staff1_c, "staff1", "StaffPass!1234")
            login_client(staff2_c, "staff2", "StaffPass!5678")
            login_client(admin_c, "admin1", "AdminPass!1234")

            png_a = make_image_bytes("PNG", size=(64, 64), color=(10, 20, 30))
            png_b = make_image_bytes("PNG", size=(64, 64), color=(200, 120, 40))

            res_a = staff1_c.post(
                "/api/v1/uploads",
                headers={"X-CSRF-Token": csrf1},
                files={"file": ("a.png", png_a, "image/png")},
            )
            res_b = staff1_c.post(
                "/api/v1/uploads",
                headers={"X-CSRF-Token": csrf1},
                files={"file": ("b.png", png_b, "image/png")},
            )
            assert res_a.status_code == 201 and res_b.status_code == 201
            up_a = res_a.json()
            up_b = res_b.json()

            # Verify ciphertext on disk does not leak PNG header
            enc_files = list(storage_dir.glob("*.enc"))
            assert len(enc_files) == 2
            for ef in enc_files:
                assert not ef.read_bytes().startswith(b"\x89PNG")

            # Owner retrieves image cleanly with no-store headers
            img_res = staff1_c.get(f"/api/v1/uploads/{up_a['id']}/image")
            assert img_res.status_code == 200
            assert img_res.content == png_a
            assert "no-store" in img_res.headers.get("cache-control", "")
            assert img_res.headers.get("x-content-type-options") == "nosniff"

            # IDOR: staff2 cannot list, view, download image, JSON, or PDF of staff1
            assert len(staff2_c.get("/api/v1/uploads").json()["items"]) == 0
            assert staff2_c.get(f"/api/v1/uploads/{up_a['id']}").status_code == 403
            assert staff2_c.get(f"/api/v1/uploads/{up_a['id']}/image").status_code == 403
            assert staff2_c.get(f"/api/v1/reports/{up_a['report']['id']}/download/json").status_code == 403
            assert staff2_c.get(f"/api/v1/reports/{up_a['report']['id']}/download/pdf").status_code == 403

            # Admin can view/download cross-user records AND every access is audited
            assert admin_c.get(f"/api/v1/uploads/{up_a['id']}").status_code == 200
            assert admin_c.get(f"/api/v1/uploads/{up_a['id']}/image").status_code == 200
            assert admin_c.get(f"/api/v1/reports/{up_a['report']['id']}/download/json").status_code == 200
            assert admin_c.get(f"/api/v1/reports/{up_a['report']['id']}/download/pdf").status_code == 200

            admin_events = db_session.execute(
                select(AuditLog.event_type).where(
                    AuditLog.event_type.in_(
                        ["admin_view_other_upload", "admin_download_other_image", "admin_download_other_report"]
                    )
                )
            ).scalars().all()
            assert "admin_view_other_upload" in admin_events
            assert "admin_download_other_image" in admin_events
            assert admin_events.count("admin_download_other_report") == 2

            # Blob-swap attack: swap encrypted blobs of A and B on disk -> AAD check catches it!
            row_a = db_session.get(Upload, uuid.UUID(up_a["id"]))
            row_b = db_session.get(Upload, uuid.UUID(up_b["id"]))
            blob_a = storage_dir / f"{row_a.storage_object_id}.enc"
            blob_b = storage_dir / f"{row_b.storage_object_id}.enc"
            bytes_a = blob_a.read_bytes()
            bytes_b = blob_b.read_bytes()
            blob_a.write_bytes(bytes_b)
            blob_b.write_bytes(bytes_a)

            swap_res = staff1_c.get(f"/api/v1/uploads/{up_a['id']}/image")
            assert swap_res.status_code == 409
            assert swap_res.json()["code"] == "integrity_mismatch"

            # Restore blob_a and flip 1 byte in ciphertext -> GCM tag fails
            blob_a.write_bytes(bytes_a)
            tampered = bytearray(bytes_a)
            tampered[-1] ^= 0xFF
            blob_a.write_bytes(bytes(tampered))

            flip_res = staff1_c.get(f"/api/v1/uploads/{up_a['id']}/image")
            assert flip_res.status_code == 409
            assert flip_res.json()["code"] == "integrity_mismatch"

            mismatch_logs = db_session.execute(
                select(AuditLog).where(AuditLog.event_type == "integrity_mismatch")
            ).scalars().all()
            assert len(mismatch_logs) >= 2
    finally:
        app.state.inference_queue.shutdown()


def test_orphan_blob_cleanup_on_db_failure(client, app, seeded_users, tmp_path: Path, monkeypatch):
    settings = get_settings()
    storage_dir = tmp_path / "orphan_storage"
    monkeypatch.setattr(settings, "storage_dir", str(storage_dir))

    app.state.inference_queue = InferenceQueue(FakeDetector(0.3), max_workers=1, max_queue=4)
    try:
        csrf = login_client(client, "staff1", "StaffPass!1234")

        # Force build_signed_report_data to fail after encrypt_and_store_image runs
        import app.api.routes.uploads as uploads_mod

        def boom(**kwargs):
            raise RuntimeError("Simulated DB/signing failure")

        monkeypatch.setattr(uploads_mod, "build_signed_report_data", boom)
        with pytest.raises(RuntimeError):
            client.post(
                "/api/v1/uploads",
                headers={"X-CSRF-Token": csrf},
                files={"file": ("fail.png", make_image_bytes("PNG"), "image/png")},
            )

        assert list(storage_dir.glob("*")) == []
    finally:
        app.state.inference_queue.shutdown()
