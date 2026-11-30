from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.crypto.signing import canonicalize_json_bytes, cert_serial_hex, cert_sha256_fingerprint
from app.detection.base import InferenceQueue
from tests.conftest import login_client
from tests.test_upload_validation import FakeDetector, make_image_bytes


def test_signed_json_pdf_and_cryptographic_verification_matrix(app, seeded_users, tmp_path: Path, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "storage_dir", str(tmp_path / "storage"))
    app.state.inference_queue = InferenceQueue(FakeDetector(0.485), max_workers=1, max_queue=4)

    try:
        with TestClient(app, base_url="https://localhost:8443") as staff1_c, TestClient(
            app, base_url="https://localhost:8443"
        ) as staff2_c:
            csrf1 = login_client(staff1_c, "staff1", "StaffPass!1234")
            csrf2 = login_client(staff2_c, "staff2", "StaffPass!5678")

            raw_png = make_image_bytes("PNG", size=(100, 100), color=(44, 88, 132))
            up_res = staff1_c.post(
                "/api/v1/uploads",
                headers={"X-CSRF-Token": csrf1},
                files={"file": ("evidence.png", raw_png, "image/png")},
            )
            assert up_res.status_code == 201
            report_id = up_res.json()["report"]["id"]

            # Download PDF and confirm metadata/verdict-only content
            pdf_res = staff1_c.get(f"/api/v1/reports/{report_id}/download/pdf")
            assert pdf_res.status_code == 200
            assert pdf_res.headers["content-type"] == "application/pdf"
            assert pdf_res.content.startswith(b"%PDF-")
            assert len(pdf_res.content) < 50_000

            # Download Signed JSON
            json_res = staff1_c.get(f"/api/v1/reports/{report_id}/download/json")
            assert json_res.status_code == 200
            envelope = json.loads(json_res.content.decode("utf-8"))

            # 1. Valid envelope + matching image -> PASS
            v_ok = staff1_c.post(
                "/api/v1/verify",
                headers={"X-CSRF-Token": csrf1},
                files={
                    "report_json": ("report.json", json.dumps(envelope).encode("utf-8"), "application/json"),
                    "image": ("evidence.png", raw_png, "image/png"),
                },
            )
            assert v_ok.status_code == 200, v_ok.text
            vb = v_ok.json()
            assert vb["overall_valid"] is True
            assert vb["ca_chain"]["passed"] is True
            assert vb["signature"]["passed"] is True
            assert vb["image_hash"]["passed"] is True
            assert vb["local_record_match"] is True

            # 2. Reordered keys + extra whitespace still verifies via RFC 8785 JCS
            reordered = {
                "signature": envelope["signature"],
                "schema_version": envelope["schema_version"],
                "payload": dict(reversed(list(envelope["payload"].items()))),
            }
            v_reordered = staff1_c.post(
                "/api/v1/verify",
                headers={"X-CSRF-Token": csrf1},
                files={
                    "report_json": (
                        "reordered.json",
                        json.dumps(reordered, indent=4).encode("utf-8"),
                        "application/json",
                    )
                },
            )
            assert v_reordered.status_code == 200
            assert v_reordered.json()["overall_valid"] is True

            # 3. RBAC-safe local_record_match: staff2 verifying staff1's exported JSON gets None (no IDOR leak)
            v_other = staff2_c.post(
                "/api/v1/verify",
                headers={"X-CSRF-Token": csrf2},
                files={"report_json": ("report.json", json.dumps(envelope).encode("utf-8"), "application/json")},
            )
            assert v_other.status_code == 200
            assert v_other.json()["overall_valid"] is True
            assert v_other.json()["local_record_match"] is None

            # 4. Payload tampering fails signature check
            tampered_env = copy.deepcopy(envelope)
            tampered_env["payload"]["detection"]["ai_percentage"] = "1.00"
            v_tamper = staff1_c.post(
                "/api/v1/verify",
                headers={"X-CSRF-Token": csrf1},
                files={"report_json": ("tamper.json", json.dumps(tampered_env).encode("utf-8"), "application/json")},
            )
            assert v_tamper.json()["overall_valid"] is False
            assert v_tamper.json()["ca_chain"]["passed"] is True
            assert v_tamper.json()["signature"]["passed"] is False

            # 5. Different image fails image_hash check while CA/sig remain True
            other_png = make_image_bytes("PNG", size=(100, 100), color=(45, 88, 132))
            v_img_mismatch = staff1_c.post(
                "/api/v1/verify",
                headers={"X-CSRF-Token": csrf1},
                files={
                    "report_json": ("report.json", json.dumps(envelope).encode("utf-8"), "application/json"),
                    "image": ("altered.png", other_png, "image/png"),
                },
            )
            vb_img = v_img_mismatch.json()
            assert vb_img["overall_valid"] is False
            assert vb_img["ca_chain"]["passed"] is True
            assert vb_img["signature"]["passed"] is True
            assert vb_img["image_hash"]["passed"] is False

            # 6. Cross-protocol attack: signing with valid Nginx TLS leaf cert (serverAuth EKU) MUST FAIL
            pki_leaf = settings.resolve_path(settings.pki_dir) / "leaf"
            nginx_key = serialization.load_pem_private_key((pki_leaf / "nginx.key").read_bytes(), password=None)
            nginx_crt_pem = (pki_leaf / "nginx.crt").read_text(encoding="utf-8")
            nginx_crt = x509.load_pem_x509_certificate(nginx_crt_pem.encode("utf-8"))

            tls_forged = copy.deepcopy(envelope)
            tls_forged["payload"]["signing_cert"] = {
                "subject": nginx_crt.subject.rfc4514_string(),
                "serial_hex": cert_serial_hex(nginx_crt),
                "sha256_fingerprint": cert_sha256_fingerprint(nginx_crt),
            }
            tls_sig = nginx_key.sign(canonicalize_json_bytes(tls_forged["payload"]), ec.ECDSA(hashes.SHA256()))
            tls_forged["signature"]["value_b64"] = base64.b64encode(tls_sig).decode("ascii")
            tls_forged["signature"]["signing_cert_pem"] = nginx_crt_pem

            v_tls_cert = staff1_c.post(
                "/api/v1/verify",
                headers={"X-CSRF-Token": csrf1},
                files={"report_json": ("tls_forged.json", json.dumps(tls_forged).encode("utf-8"), "application/json")},
            )
            assert v_tls_cert.json()["overall_valid"] is False
            assert v_tls_cert.json()["ca_chain"]["passed"] is False
            assert "EKU" in v_tls_cert.json()["ca_chain"]["reason"]
    finally:
        app.state.inference_queue.shutdown()
