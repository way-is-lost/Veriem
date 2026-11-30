"""AES-256-GCM encrypted file storage with upload_id AAD binding."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class StorageIntegrityError(RuntimeError):
    """Raised when AES-GCM tag verification or SHA-256 digest check fails."""


@dataclass(frozen=True)
class EncryptedBlobMetadata:
    storage_object_id: uuid.UUID
    enc_alg: str
    enc_nonce_b64: str
    enc_key_id: str
    ciphertext_path: Path


def load_aes256_key(key_path: Path) -> bytes:
    if not key_path.exists():
        raise FileNotFoundError(f"Encryption key file not found: {key_path}")
    raw_hex = key_path.read_text(encoding="utf-8").strip()
    key = bytes.fromhex(raw_hex)
    if len(key) != 32:
        raise ValueError(f"Expected 32-byte AES-256 key in {key_path}, got {len(key)} bytes")
    return key


def encrypt_and_store_image(
    *,
    plaintext: bytes,
    upload_id: uuid.UUID,
    storage_dir: Path,
    key_path: Path,
    key_id: str = "storage-v1",
) -> EncryptedBlobMetadata:
    """Encrypt plaintext in RAM using AES-256-GCM (AAD=upload_id.bytes) and atomically write."""
    storage_dir.mkdir(parents=True, exist_ok=True)
    key = load_aes256_key(key_path)
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, upload_id.bytes)

    object_id = uuid.uuid4()
    final_path = storage_dir / f"{object_id}.enc"
    tmp_path = storage_dir / f".{object_id}.enc.tmp"
    try:
        with tmp_path.open("wb") as fh:
            fh.write(ciphertext)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, final_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        final_path.unlink(missing_ok=True)
        raise

    return EncryptedBlobMetadata(
        storage_object_id=object_id,
        enc_alg="AES-256-GCM",
        enc_nonce_b64=base64.b64encode(nonce).decode("ascii"),
        enc_key_id=key_id,
        ciphertext_path=final_path,
    )


def delete_stored_blob(storage_dir: Path, storage_object_id: uuid.UUID) -> None:
    """Cleanup helper used when DB transaction rolls back after encryption."""
    path = storage_dir / f"{storage_object_id}.enc"
    path.unlink(missing_ok=True)


def decrypt_and_verify_image(
    *,
    storage_dir: Path,
    storage_object_id: uuid.UUID,
    upload_id: uuid.UUID,
    nonce_b64: str,
    expected_sha256_hex: str,
    key_path: Path,
) -> bytes:
    """Decrypt blob in RAM, validating AAD (anti-blob-swap), GCM tag, and plaintext SHA-256."""
    path = storage_dir / f"{storage_object_id}.enc"
    if not path.exists():
        raise StorageIntegrityError(f"Encrypted object missing: {storage_object_id}")

    key = load_aes256_key(key_path)
    nonce = base64.b64decode(nonce_b64)
    ciphertext = path.read_bytes()
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, upload_id.bytes)
    except InvalidTag as exc:
        raise StorageIntegrityError("AES-GCM authentication tag or AAD verification failed.") from exc

    actual_sha = hashlib.sha256(plaintext).hexdigest()
    if not hmac.compare_digest(actual_sha, expected_sha256_hex.lower()):
        raise StorageIntegrityError("Decrypted image SHA-256 mismatch.")
    return plaintext
