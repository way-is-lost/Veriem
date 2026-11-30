from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from sqlalchemy import select, text

from app.core.config import get_settings
from app.db.models import Upload
from app.db.session import reset_db_engine
from app.detection.base import InferenceQueue
from tests.conftest import login_client
from tests.test_upload_validation import FakeDetector, make_image_bytes

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import backup as backup_mod  # noqa: E402
import restore as restore_mod  # noqa: E402


def test_encrypted_backup_and_full_restore_roundtrip(client, app, seeded_users, db_session, migrator_engine, tmp_path: Path, monkeypatch):
    settings = get_settings()
    storage_dir = tmp_path / "storage"
    backup_dir = tmp_path / "backups"
    monkeypatch.setattr(settings, "storage_dir", str(storage_dir))
    monkeypatch.setattr(settings, "backup_dir", str(backup_dir))

    app.state.inference_queue = InferenceQueue(FakeDetector(0.88), max_workers=1, max_queue=4)
    try:
        csrf = login_client(client, "staff1", "StaffPass!1234")
        raw_png = make_image_bytes("PNG", size=(80, 80), color=(90, 40, 110))
        up_res = client.post(
            "/api/v1/uploads",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("backup_sample.png", raw_png, "image/png")},
        )
        assert up_res.status_code == 201
        upload_id = up_res.json()["id"]

        # Create encrypted backup of varmint_test
        archive_path = backup_mod.create_backup(
            settings=settings,
            database=settings.pgdatabase_test,
            output_path=backup_dir / "test.varmintbak",
        )
        assert archive_path.exists()
        raw_archive = archive_path.read_bytes()
        assert raw_archive.startswith(b"VARMINTBAK1\x00")
        # Plaintext filename/SQL/PNG magic bytes must NOT appear unencrypted in archive
        assert b"backup_sample.png" not in raw_archive
        assert b"CREATE TABLE" not in raw_archive
        assert b"\x89PNG" not in raw_archive

        # Tampered backup archive is rejected before touching DB/storage
        tampered_archive = tmp_path / "tampered.varmintbak"
        tampered_bytes = bytearray(raw_archive)
        tampered_bytes[-10] ^= 0xFF
        tampered_archive.write_bytes(bytes(tampered_bytes))
        with pytest.raises(RuntimeError, match="authentication tag failed"):
            restore_mod.restore_backup(
                archive_path=tampered_archive,
                settings=settings,
                database=settings.pgdatabase_test,
                storage_dir_override=storage_dir,
            )

        # Release any pooled app connections before truncating/restoring
        db_session.rollback()
        db_session.close()
        reset_db_engine()

        # Wipe database and encrypted storage completely
        with migrator_engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '10s'"))
            conn.execute(text("TRUNCATE TABLE audit_logs, reports, uploads, sessions, users RESTART IDENTITY CASCADE"))
        for f in storage_dir.glob("*.enc"):
            f.unlink()

        # Restore from encrypted archive and run post-restore verification
        summary = restore_mod.restore_backup(
            archive_path=archive_path,
            settings=settings,
            database=settings.pgdatabase_test,
            storage_dir_override=storage_dir,
        )
        assert summary["verified_uploads"] == 1
        assert summary["audit_chain_valid"] is True

        # Re-authenticate after restore and verify image + signed JSON still validate
        csrf_after = login_client(client, "staff1", "StaffPass!1234")
        img_after = client.get(f"/api/v1/uploads/{upload_id}/image")
        assert img_after.status_code == 200
        assert img_after.content == raw_png

        rep_id = up_res.json()["report"]["id"]
        json_after = client.get(f"/api/v1/reports/{rep_id}/download/json")
        assert json_after.status_code == 200
        v_res = client.post(
            "/api/v1/verify",
            headers={"X-CSRF-Token": csrf_after},
            files={
                "report_json": ("r.json", json_after.content, "application/json"),
                "image": ("backup_sample.png", raw_png, "image/png"),
            },
        )
        assert v_res.status_code == 200
        assert v_res.json()["overall_valid"] is True
    finally:
        app.state.inference_queue.shutdown()
