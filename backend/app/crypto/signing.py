"""RFC 8785 canonical JSON signing & X.509 verification for Varmint reports."""
from __future__ import annotations

import base64
import hashlib
import hmac
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

REPORT_SIGNING_EKU_OID = x509.ObjectIdentifier("1.3.6.1.4.1.55555.1.1")
SIGNATURE_ALGORITHM = "ECDSA-P256-SHA256"


def _jcs_encode(value: Any) -> str:
    """Serialize Python JSON-compatible value according to RFC 8785 (JCS)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float is invalid in RFC 8785 JSON")
        if value == 0.0:
            return "0"
        if value.is_integer():
            return str(int(value))
        return repr(value)
    if isinstance(value, str):
        import json

        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 orders object member names by UTF-16 code units
        sorted_items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        encoded_pairs = [
            f"{_jcs_encode(str(k))}:{_jcs_encode(v)}" for k, v in sorted_items
        ]
        return "{" + ",".join(encoded_pairs) + "}"
    raise TypeError(f"Unsupported type for JCS canonicalization: {type(value).__name__}")


def canonicalize_json_bytes(payload: dict[str, Any]) -> bytes:
    return _jcs_encode(payload).encode("utf-8")


def cert_sha256_fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def cert_serial_hex(cert: x509.Certificate) -> str:
    return format(cert.serial_number, "x")


@dataclass(frozen=True)
class SignedEnvelopeResult:
    canonical_payload: str
    signature_alg: str
    signature_b64: str
    signing_cert_serial: str
    signing_cert_fingerprint_sha256: str
    signing_cert_pem: str
    intermediate_cert_pem: str


def sign_report_payload(
    *,
    payload: dict[str, Any],
    signing_key_path: Path,
    signing_cert_path: Path,
    intermediate_cert_path: Path,
) -> SignedEnvelopeResult:
    """Canonicalize payload via RFC 8785 and sign with dedicated report-signing ECDSA-P256 key."""
    private_key = serialization.load_pem_private_key(signing_key_path.read_bytes(), password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise TypeError("Report signing key must be an EC private key")

    signing_cert_pem = signing_cert_path.read_text(encoding="utf-8")
    intermediate_cert_pem = intermediate_cert_path.read_text(encoding="utf-8")
    cert = x509.load_pem_x509_certificate(signing_cert_pem.encode("utf-8"))

    canonical_bytes = canonicalize_json_bytes(payload)
    sig_der = private_key.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))
    return SignedEnvelopeResult(
        canonical_payload=canonical_bytes.decode("utf-8"),
        signature_alg=SIGNATURE_ALGORITHM,
        signature_b64=base64.b64encode(sig_der).decode("ascii"),
        signing_cert_serial=cert_serial_hex(cert),
        signing_cert_fingerprint_sha256=cert_sha256_fingerprint(cert),
        signing_cert_pem=signing_cert_pem,
        intermediate_cert_pem=intermediate_cert_pem,
    )


@dataclass(frozen=True)
class VerificationCheckDetail:
    passed: bool
    reason: str


@dataclass(frozen=True)
class ReportVerificationOutcome:
    overall_valid: bool
    ca_chain: VerificationCheckDetail
    signature: VerificationCheckDetail
    image_hash: VerificationCheckDetail | None
    report_id: str | None
    upload_id: str | None
    signer_subject: str | None
    signer_serial_hex: str | None
    signer_fingerprint_sha256: str | None


def _verify_ec_or_rsa_signature(issuer_cert: x509.Certificate, child_cert: x509.Certificate) -> None:
    pub = issuer_cert.public_key()
    sig_alg = child_cert.signature_hash_algorithm
    if sig_alg is None:
        raise ValueError("Certificate missing signature hash algorithm")
    if isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(child_cert.signature, child_cert.tbs_certificate_bytes, ec.ECDSA(sig_alg))
    else:
        raise ValueError(f"Unsupported CA public key type: {type(pub).__name__}")


def _check_validity(cert: x509.Certificate, at_time: datetime, label: str) -> None:
    if at_time < cert.not_valid_before_utc or at_time > cert.not_valid_after_utc:
        raise ValueError(
            f"{label} certificate not valid at {at_time.isoformat()} "
            f"(valid {cert.not_valid_before_utc.isoformat()} .. {cert.not_valid_after_utc.isoformat()})"
        )


def verify_signed_envelope(
    *,
    envelope: dict[str, Any],
    root_ca_cert_path: Path,
    default_intermediate_cert_path: Path | None = None,
    image_sha256_hex: str | None = None,
) -> ReportVerificationOutcome:
    """Verify CA chain + dedicated EKU, ECDSA payload signature, and optional image SHA-256."""
    payload = envelope.get("payload")
    sig_block = envelope.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig_block, dict):
        fail = VerificationCheckDetail(False, "Malformed report envelope: missing payload or signature block.")
        return ReportVerificationOutcome(
            overall_valid=False,
            ca_chain=fail,
            signature=fail,
            image_hash=None,
            report_id=None,
            upload_id=None,
            signer_subject=None,
            signer_serial_hex=None,
            signer_fingerprint_sha256=None,
        )

    report_id = str(payload.get("report_id")) if payload.get("report_id") else None
    upload_id = str(payload.get("upload_id")) if payload.get("upload_id") else None

    # Parse reference timestamp from payload (or current UTC)
    check_time = datetime.now(timezone.utc)
    created_raw = payload.get("created_at_utc")
    if isinstance(created_raw, str):
        try:
            parsed_dt = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
            if parsed_dt.tzinfo is None:
                parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
            check_time = parsed_dt
        except ValueError:
            pass

    leaf_cert: x509.Certificate | None = None
    ca_check: VerificationCheckDetail
    try:
        root_cert = x509.load_pem_x509_certificate(root_ca_cert_path.read_bytes())
        leaf_pem = sig_block.get("signing_cert_pem")
        if not isinstance(leaf_pem, str) or "BEGIN CERTIFICATE" not in leaf_pem:
            raise ValueError("Missing signing_cert_pem in signature block.")
        leaf_cert = x509.load_pem_x509_certificate(leaf_pem.encode("utf-8"))

        inter_pem = sig_block.get("intermediate_cert_pem")
        if isinstance(inter_pem, str) and "BEGIN CERTIFICATE" in inter_pem:
            inter_cert = x509.load_pem_x509_certificate(inter_pem.encode("utf-8"))
        elif default_intermediate_cert_path and default_intermediate_cert_path.exists():
            inter_cert = x509.load_pem_x509_certificate(default_intermediate_cert_path.read_bytes())
        else:
            raise ValueError("Missing intermediate_cert_pem for CA chain verification.")

        # 1. Verify Root self-signature & CA constraint
        root_bc = root_cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        if not root_bc.ca:
            raise ValueError("Pinned Root CA lacks CA:TRUE BasicConstraints.")
        _verify_ec_or_rsa_signature(root_cert, root_cert)
        _check_validity(root_cert, check_time, "Root CA")

        # 2. Verify Intermediate CA constraints, KeyUsage, and signature from Root
        inter_bc = inter_cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        if not inter_bc.ca:
            raise ValueError("Intermediate CA lacks CA:TRUE BasicConstraints.")
        inter_ku = inter_cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if not inter_ku.key_cert_sign:
            raise ValueError("Intermediate CA lacks keyCertSign KeyUsage.")
        if inter_cert.issuer != root_cert.subject:
            raise ValueError("Intermediate CA issuer does not match pinned Root CA.")
        _verify_ec_or_rsa_signature(root_cert, inter_cert)
        _check_validity(inter_cert, check_time, "Intermediate CA")

        # 3. Verify Leaf constraints, KeyUsage, dedicated Report-Signing EKU, and signature from Intermediate
        leaf_bc = leaf_cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        if leaf_bc.ca:
            raise ValueError("Signing leaf certificate must have CA:FALSE.")
        leaf_ku = leaf_cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if not leaf_ku.digital_signature:
            raise ValueError("Signing leaf certificate lacks digitalSignature KeyUsage.")

        eku_ext = leaf_cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        ekus = set(eku_ext)
        if REPORT_SIGNING_EKU_OID not in ekus:
            raise ValueError("Certificate lacks dedicated Varmint Report-Signing EKU (1.3.6.1.4.1.55555.1.1).")
        if ExtendedKeyUsageOID.SERVER_AUTH in ekus or ExtendedKeyUsageOID.CLIENT_AUTH in ekus:
            raise ValueError("TLS authentication certificates are prohibited from signing reports.")

        if leaf_cert.issuer != inter_cert.subject:
            raise ValueError("Signing leaf issuer does not match Intermediate CA.")
        _verify_ec_or_rsa_signature(inter_cert, leaf_cert)
        _check_validity(leaf_cert, check_time, "Report Signing Leaf")

        # 4. Cross-check embedded payload signing_cert claims against verified leaf cert
        claimed = payload.get("signing_cert") or {}
        if claimed.get("serial_hex") != cert_serial_hex(leaf_cert):
            raise ValueError("Payload signing_cert.serial_hex does not match certificate serial.")
        if claimed.get("sha256_fingerprint") != cert_sha256_fingerprint(leaf_cert):
            raise ValueError("Payload signing_cert.sha256_fingerprint does not match certificate fingerprint.")

        ca_check = VerificationCheckDetail(True, "Certificate chains to pinned Root CA with valid Report-Signing EKU.")
    except Exception as exc:
        ca_check = VerificationCheckDetail(False, str(exc))

    # Signature check
    sig_check: VerificationCheckDetail
    try:
        if leaf_cert is None:
            raise ValueError("No valid signing certificate available to verify payload signature.")
        alg = sig_block.get("algorithm")
        if alg != SIGNATURE_ALGORITHM:
            raise ValueError(f"Unsupported signature algorithm: {alg}")
        sig_b64 = sig_block.get("value_b64")
        if not isinstance(sig_b64, str) or not sig_b64:
            raise ValueError("Missing signature value_b64.")
        sig_der = base64.b64decode(sig_b64, validate=True)
        canonical_bytes = canonicalize_json_bytes(payload)
        pub = leaf_cert.public_key()
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            raise ValueError("Signing certificate public key is not EC.")
        pub.verify(sig_der, canonical_bytes, ec.ECDSA(hashes.SHA256()))
        sig_check = VerificationCheckDetail(True, "ECDSA-P256-SHA256 signature matches canonical report payload.")
    except InvalidSignature:
        sig_check = VerificationCheckDetail(False, "Signature verification failed: payload or signature has been modified.")
    except Exception as exc:
        sig_check = VerificationCheckDetail(False, f"Signature verification error: {exc}")

    # Optional image SHA-256 check
    img_check: VerificationCheckDetail | None = None
    if image_sha256_hex is not None:
        reported_sha = (payload.get("image") or {}).get("sha256")
        if not isinstance(reported_sha, str) or len(reported_sha) != 64:
            img_check = VerificationCheckDetail(False, "Report payload missing valid image.sha256 field.")
        elif hmac.compare_digest(reported_sha.lower(), image_sha256_hex.lower()):
            img_check = VerificationCheckDetail(True, "Submitted image SHA-256 matches signed report digest.")
        else:
            img_check = VerificationCheckDetail(
                False,
                f"Image SHA-256 mismatch (submitted {image_sha256_hex[:12]}... != report {reported_sha[:12]}...).",
            )

    overall = ca_check.passed and sig_check.passed and (True if img_check is None else img_check.passed)
    return ReportVerificationOutcome(
        overall_valid=overall,
        ca_chain=ca_check,
        signature=sig_check,
        image_hash=img_check,
        report_id=report_id,
        upload_id=upload_id,
        signer_subject=leaf_cert.subject.rfc4514_string() if leaf_cert else None,
        signer_serial_hex=cert_serial_hex(leaf_cert) if leaf_cert else None,
        signer_fingerprint_sha256=cert_sha256_fingerprint(leaf_cert) if leaf_cert else None,
    )
