"""Decrypt, verify, and restore an encrypted Veriem backup archive.

Verifies AES-256-GCM authentication tag (using .local/keys/backup.key) and
SHA-256 checksums for every file in backup_manifest.json BEFORE touching the DB or storage.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select, text

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.core.config import Settings, get_settings  # noqa: E402
from app.crypto.storage import decrypt_and_verify_image, load_aes256_key  # noqa: E402
from app.db.models import Upload  # noqa: E402
from app.db.session import init_engine  # noqa: E402
from app.services.audit import verify_audit_chain  # noqa: E402

BACKUP_MAGIC = b"VERIEMBAK1\x00\x00"
LEGACY_BACKUP_MAGIC = b"VARMINTBAK1\x00"


def _pg_tool(bin_dir: str, name: str) -> str:
    exe = f"{name}.exe" if os.name == "nt" else name
    candidate = Path(bin_dir) / exe
    if candidate.exists():
        return str(candidate)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"PostgreSQL tool {name} not found")


def restore_backup(
    *,
    archive_path: Path,
    settings: Settings,
    database: str | None = None,
    storage_dir_override: Path | None = None,
) -> dict[str, object]:
    if not archive_path.exists():
        raise FileNotFoundError(f"Backup archive not found: {archive_path}")

    raw = archive_path.read_bytes()
    if len(raw) < 24 or raw[:12] not in (BACKUP_MAGIC, LEGACY_BACKUP_MAGIC):
        raise ValueError("Invalid Veriem backup archive header.")
    magic = raw[:12]
    nonce = raw[12:24]
    ciphertext = raw[24:]
    key = load_aes256_key(settings.backup_key_path)
    try:
        tar_gz_bytes = AESGCM(key).decrypt(nonce, ciphertext, magic)
    except InvalidTag as exc:
        raise RuntimeError("Backup archive authentication tag failed (tampered or wrong backup key).") from exc

    extracted_files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tar_gz_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            if member.name.startswith("/") or ".." in Path(member.name).parts:
                raise RuntimeError(f"Unsafe path in backup archive: {member.name}")
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            extracted_files[member.name] = fobj.read()

    if "backup_manifest.json" not in extracted_files or "database.dump" not in extracted_files:
        raise RuntimeError("Backup archive missing required manifest or database.dump.")

    manifest = json.loads(extracted_files["backup_manifest.json"].decode("utf-8"))
    expected_files: dict[str, dict[str, object]] = manifest.get("files") or {}
    for name, meta in expected_files.items():
        if name not in extracted_files:
            raise RuntimeError(f"Backup missing manifested entry: {name}")
        data = extracted_files[name]
        if len(data) != meta["size"]:
            raise RuntimeError(f"Size mismatch for {name}")
        actual_sha = hashlib.sha256(data).hexdigest()
        if not hmac.compare_digest(actual_sha, str(meta["sha256"])):
            raise RuntimeError(f"SHA-256 mismatch for {name}")

    db_name = database or settings.pgdatabase
    storage_dir = storage_dir_override or settings.storage_dir_path

    # Close any open migrator/app connections cleanly, then run full schema+data restore as migrator role
    pg_restore = _pg_tool(settings.postgres_bin_dir, "pg_restore")
    pg_env = os.environ.copy()
    pg_env.update({
        "PGPASSWORD": settings.pg_migrator_password,
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": str(settings.root_ca_cert_path),
    })
    res = subprocess.run(
        [
            pg_restore,
            "-h", settings.pghost,
            "-p", str(settings.pgport),
            "-U", settings.pg_migrator_user,
            "-d", db_name,
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-acl",
            "--single-transaction",
            "--exit-on-error",
        ],
        input=extracted_files["database.dump"],
        env=pg_env,
        capture_output=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"pg_restore failed ({res.returncode}): {res.stderr.decode('utf-8', errors='replace')}")

    # Re-apply least-privilege runtime role grants (since backup uses --no-acl)
    app_user = settings.pg_app_user
    if not app_user.replace("_", "").isalnum():
        raise ValueError(f"Unsafe app role name: {app_user}")
    os.environ["VERIEM_DB_OVERRIDE"] = db_name
    migrator_engine = init_engine(settings, use_migrator=True)
    try:
        with migrator_engine.begin() as conn:
            conn.execute(text(f'GRANT USAGE ON SCHEMA public TO "{app_user}"'))
            conn.execute(text(f'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE users, sessions TO "{app_user}"'))
            conn.execute(text(f'GRANT SELECT, INSERT ON TABLE uploads, reports, audit_logs TO "{app_user}"'))
            conn.execute(text(f'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "{app_user}"'))
    finally:
        migrator_engine.dispose()

    # Restore encrypted storage blobs
    storage_dir.mkdir(parents=True, exist_ok=True)
    for existing in storage_dir.glob("*.enc"):
        existing.unlink()
    restored_blobs = 0
    for name, data in extracted_files.items():
        if name.startswith("storage/") and name.endswith(".enc"):
            fname = Path(name).name
            (storage_dir / fname).write_bytes(data)
            restored_blobs += 1

    # Post-restore integrity verification: audit chain + decrypt/SHA-256 of every upload
    app_engine = init_engine(settings, use_migrator=False)
    try:
        from sqlalchemy.orm import Session as DBSession

        with DBSession(app_engine) as db:
            chain_ok, chain_count, broken_seq = verify_audit_chain(db)
            if not chain_ok:
                raise RuntimeError(f"Post-restore audit hash chain check failed at seq={broken_seq}")
            uploads = db.execute(select(Upload)).scalars().all()
            for up in uploads:
                decrypt_and_verify_image(
                    storage_dir=storage_dir,
                    storage_object_id=up.storage_object_id,
                    upload_id=up.id,
                    nonce_b64=up.enc_nonce_b64,
                    expected_sha256_hex=up.sha256_hex,
                    key_path=settings.storage_key_path,
                )
            upload_count = len(uploads)
    finally:
        app_engine.dispose()

    return {
        "database": db_name,
        "restored_blobs": restored_blobs,
        "verified_uploads": upload_count,
        "audit_chain_valid": chain_ok,
        "audit_chain_count": chain_count,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Restore encrypted Veriem backup archive.")
    parser.add_argument("--archive", required=True, help="Path to .veriembak archive file.")
    parser.add_argument("--database", default=None, help="Target database name override.")
    parser.add_argument("--yes", action="store_true", help="Confirm destructive target restore.")
    args = parser.parse_args()

    if not args.yes:
        print("Refusing restore without --yes confirmation flag.", file=sys.stderr)
        sys.exit(1)

    settings = get_settings()
    summary = restore_backup(
        archive_path=Path(args.archive).resolve(),
        settings=settings,
        database=args.database,
    )
    print(f"Restore and post-restore integrity verification succeeded: {summary}")


if __name__ == "__main__":
    main()
