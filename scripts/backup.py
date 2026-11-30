"""Create an encrypted, integrity-manifested Varmint backup archive.

Uses .local/keys/backup.key (separate from storage.key).
Backs up PostgreSQL (via pg_dump over TLS verify-full) and encrypted .local/storage/*.enc blobs.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.core.config import Settings, get_settings  # noqa: E402
from app.crypto.storage import load_aes256_key  # noqa: E402

BACKUP_MAGIC = b"VARMINTBAK1\x00"  # 12 bytes + 12-byte nonce + ciphertext


def _pg_tool(bin_dir: str, name: str) -> str:
    exe = f"{name}.exe" if os.name == "nt" else name
    candidate = Path(bin_dir) / exe
    if candidate.exists():
        return str(candidate)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"PostgreSQL tool {name} not found")


def create_backup(
    *,
    settings: Settings,
    database: str | None = None,
    output_path: Path | None = None,
) -> Path:
    db_name = database or settings.pgdatabase
    storage_dir = settings.storage_dir_path
    backup_dir = settings.backup_dir_path
    backup_dir.mkdir(parents=True, exist_ok=True)
    key = load_aes256_key(settings.backup_key_path)

    pg_dump = _pg_tool(settings.postgres_bin_dir, "pg_dump")
    pg_env = os.environ.copy()
    pg_env.update({
        "PGPASSWORD": settings.pg_migrator_password,
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": str(settings.root_ca_cert_path),
    })

    # Stream pg_dump custom format directly into RAM (no unencrypted SQL temp file)
    res = subprocess.run(
        [
            pg_dump,
            "-h", settings.pghost,
            "-p", str(settings.pgport),
            "-U", settings.pg_migrator_user,
            "-d", db_name,
            "--format=custom",
            "--no-owner",
            "--no-acl",
        ],
        env=pg_env,
        capture_output=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"pg_dump failed ({res.returncode}): {res.stderr.decode('utf-8', errors='replace')}")
    dump_bytes = res.stdout

    manifest_files: dict[str, dict[str, object]] = {
        "database.dump": {
            "sha256": hashlib.sha256(dump_bytes).hexdigest(),
            "size": len(dump_bytes),
        }
    }

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("database.dump")
        info.size = len(dump_bytes)
        tf.addfile(info, io.BytesIO(dump_bytes))

        if storage_dir.exists():
            for blob_path in sorted(storage_dir.glob("*.enc")):
                blob_bytes = blob_path.read_bytes()
                arcname = f"storage/{blob_path.name}"
                manifest_files[arcname] = {
                    "sha256": hashlib.sha256(blob_bytes).hexdigest(),
                    "size": len(blob_bytes),
                }
                binfo = tarfile.TarInfo(arcname)
                binfo.size = len(blob_bytes)
                tf.addfile(binfo, io.BytesIO(blob_bytes))

        manifest = {
            "schema_version": "1.0",
            "database": db_name,
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "files": manifest_files,
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        minfo = tarfile.TarInfo("backup_manifest.json")
        minfo.size = len(manifest_bytes)
        tf.addfile(minfo, io.BytesIO(manifest_bytes))

    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, tar_buf.getvalue(), BACKUP_MAGIC)
    envelope = BACKUP_MAGIC + nonce + ciphertext

    if output_path is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        output_path = backup_dir / f"varmint-backup-{db_name}-{stamp}.varmintbak"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = output_path.with_suffix(".varmintbak.tmp")
    with tmp_out.open("wb") as fh:
        fh.write(envelope)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_out, output_path)
    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Create encrypted Varmint backup archive.")
    parser.add_argument("--database", default=None, help="Database name override.")
    parser.add_argument("--out", default=None, help="Output archive path.")
    args = parser.parse_args()

    settings = get_settings()
    out = create_backup(
        settings=settings,
        database=args.database,
        output_path=Path(args.out).resolve() if args.out else None,
    )
    print(f"Created encrypted backup: {out}")


if __name__ == "__main__":
    main()
