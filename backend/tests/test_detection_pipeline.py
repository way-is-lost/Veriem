"""Unit and integration tests for Veriem's Stage 0-3 detection pipeline & ensemble pinning."""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import struct
import tempfile
import zlib
from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, PngImagePlugin

from app.core.config import get_settings
from app.detection.base import DetectionResult, InferenceQueue, ModelIntegrityError
from app.detection.domain import DomainAssessment, classify_content_domain
from app.detection.ensemble import fuse_detection_signals, verify_ensemble_manifest
from app.detection.provenance import ProvenanceResult, inspect_provenance
from tests.conftest import login_client


def _make_png_with_ztxt(key: str, text_val: str) -> bytes:
    im = Image.new("RGB", (64, 64), color=(18, 24, 32))
    info = PngImagePlugin.PngInfo()
    info.add_text("Software", "Custom Render")
    buf = io.BytesIO()
    im.save(buf, format="PNG", pnginfo=info)
    raw = buf.getvalue()

    # Insert a zTXt chunk right before IEND
    iend_pos = raw.rfind(b"IEND") - 4
    payload = key.encode("latin-1") + b"\x00\x00" + zlib.compress(text_val.encode("utf-8"))
    crc = zlib.crc32(b"zTXt" + payload) & 0xFFFFFFFF
    ztxt_chunk = struct.pack(">I", len(payload)) + b"zTXt" + payload + struct.pack(">I", crc)
    return raw[:iend_pos] + ztxt_chunk + raw[iend_pos:]


def test_stage0_domain_classification():
    # 1. Flat UI screenshot with RGBA alpha -> screenshot_or_graphic
    ui = Image.new("RGBA", (800, 500), color=(30, 34, 42, 255))
    draw = ImageDraw.Draw(ui)
    draw.rectangle([40, 40, 760, 120], fill=(240, 242, 246, 255))
    draw.rectangle([40, 140, 360, 440], fill=(48, 56, 68, 255))
    buf = io.BytesIO()
    ui.save(buf, format="PNG")
    raw_ui = buf.getvalue()

    # Pass RGB image alongside raw_bytes (mimics image_validation.py after convert("RGB"))
    res_ui = classify_content_domain(ui.convert("RGB"), raw_bytes=raw_ui)
    assert res_ui.domain == "screenshot_or_graphic"
    assert res_ui.has_alpha is True
    assert res_ui.is_screenshot_or_graphic is True

    # 2. Small cropped image < 256px shortest edge -> low_res
    small = Image.new("RGB", (117, 117), color=(50, 60, 70))
    res_small = classify_content_domain(small)
    assert res_small.domain == "low_res"
    assert res_small.is_low_resolution is True

    # 3. Rich photographic gradient + noise -> photo
    rng = np.random.default_rng(42)
    yy, xx = np.mgrid[0:512, 0:512]
    base = np.stack(
        [
            ((xx * 255) // 512),
            ((yy * 255) // 512),
            (((xx + yy) * 127) // 512),
        ],
        axis=-1,
    )
    noise = rng.integers(-18, 19, size=(512, 512, 3), dtype=np.int16)
    photo_arr = np.clip(base.astype(np.int16) + noise, 0, 255).astype(np.uint8)
    photo = Image.fromarray(photo_arr, mode="RGB")
    res_photo = classify_content_domain(photo)
    assert res_photo.domain == "photo"
    assert res_photo.is_screenshot_or_graphic is False


def test_stage1_provenance_in_memory_no_temp_files_and_neutral_missing_exif():
    raw_ztxt = _make_png_with_ztxt("parameters", "Generated with ComfyUI prompt xyz")

    temp_dir = Path(tempfile.gettempdir())
    before = set(os.listdir(temp_dir))
    prov = inspect_provenance(raw_ztxt, "image/png")
    after = set(os.listdir(temp_dir))

    assert prov.c2pa_present is False
    assert prov.verified_ai_provenance is False
    assert prov.watermark_truth == "unknown"
    assert any("comfyui" in m for m in prov.raw_ai_markers)
    # No temporary files spilled to OS TEMP
    assert [f for f in (after - before) if "tmp" in f.lower() or "c2pa" in f.lower()] == []

    # Plain PNG without EXIF must NOT assert AI origin
    plain_buf = io.BytesIO()
    Image.new("RGB", (128, 128), color=(90, 120, 140)).save(plain_buf, format="PNG")
    plain_prov = inspect_provenance(plain_buf.getvalue(), "image/png")
    assert plain_prov.c2pa_ai_asserted is False
    assert plain_prov.verified_ai_provenance is False
    assert plain_prov.raw_ai_markers == ()


def test_stage3_fusion_agreement_screenshot_damping_and_c2pa_rules():
    photo_dom = DomainAssessment("photo", 1024, 1024, False, False, False, 0.12, 420)
    scr_dom = DomainAssessment("screenshot_or_graphic", 800, 500, True, False, True, 0.80, 48)
    neutral_prov = ProvenanceResult()

    # 1. Both pixel models strongly agree on photo -> high synthetic prob + agreed flag
    p_ai, warn_ai, sig_ai = fuse_detection_signals(
        commfor_prob=0.92,
        raiw_prob=0.88,
        raiw_provider="openai",
        raiw_provider_conf=0.91,
        domain=photo_dom,
        provenance=neutral_prov,
    )
    assert p_ai > 0.90
    assert warn_ai == ()
    assert sig_ai["models_agreed_ai"] is True

    # 2. High single-model false positive on born-digital screenshot gets dampened <= 25%
    p_scr, warn_scr, _ = fuse_detection_signals(
        commfor_prob=0.72,
        raiw_prob=0.02,
        raiw_provider="unknown",
        raiw_provider_conf=0.01,
        domain=scr_dom,
        provenance=neutral_prov,
    )
    assert p_scr <= 0.25
    assert "born_digital_or_low_res_dampened" in warn_scr

    # 3. Verified C2PA AI attestation sets deterministic floor >= 0.96 even under JPEG degradation
    verified_c2pa = ProvenanceResult(
        c2pa_present=True,
        c2pa_signature_valid=True,
        c2pa_hash_valid=True,
        c2pa_tampered=False,
        c2pa_ai_asserted=True,
        digital_source_type="compositesynthetic",
        claim_generator="recraft.ai",
    )
    p_c2pa, warn_c2pa, _ = fuse_detection_signals(
        commfor_prob=0.35,
        raiw_prob=0.25,
        raiw_provider="unknown",
        raiw_provider_conf=0.20,
        domain=photo_dom,
        provenance=verified_c2pa,
    )
    assert p_c2pa >= 0.96
    assert "c2pa_provenance_tampered" not in warn_c2pa

    # 4. Tampered C2PA hash mismatch warns and NEVER applies the verified C2PA floor
    tampered_c2pa = ProvenanceResult(
        c2pa_present=True,
        c2pa_signature_valid=True,
        c2pa_hash_valid=False,
        c2pa_tampered=True,
        c2pa_ai_asserted=True,
        validation_errors=("assertion.dataHash.mismatch",),
    )
    p_tamp, warn_tamp, _ = fuse_detection_signals(
        commfor_prob=0.20,
        raiw_prob=0.10,
        raiw_provider="unknown",
        raiw_provider_conf=0.10,
        domain=photo_dom,
        provenance=tampered_c2pa,
    )
    assert p_tamp < 0.30
    assert "c2pa_provenance_tampered" in warn_tamp


def test_ensemble_manifest_pinning_and_tamper_rejection(tmp_path: Path):
    models_root = tmp_path / "models"
    comp1 = models_root / "commfor-frontier-2026-08"
    comp2 = models_root / "raiw-source-classify"
    comp1.mkdir(parents=True)
    comp2.mkdir(parents=True)

    f1 = b"ONNX_DUMMY_PAYLOAD_1"
    f2 = b'{"final":{"slope":1.0,"intercept":-0.74}}'
    f3 = b"NPZ_DUMMY_WEIGHTS_2"

    (comp1 / "model.onnx").write_bytes(f1)
    (comp1 / "calibrator.json").write_bytes(f2)
    (comp2 / "weights.npz").write_bytes(f3)

    d1 = hashlib.sha256(f1).hexdigest()
    d2 = hashlib.sha256(f2).hexdigest()
    d3 = hashlib.sha256(f3).hexdigest()
    combined = {
        "commfor-frontier-2026-08/model.onnx": d1,
        "commfor-frontier-2026-08/calibrator.json": d2,
        "raiw-source-classify/weights.npz": d3,
    }
    manifest_sha = hashlib.sha256(
        json.dumps(combined, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    manifest_path = tmp_path / "ensemble_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "ensemble_name": "test-ensemble",
                "ensemble_version": "v2-test",
                "manifest_sha256": manifest_sha,
                "models": [
                    {
                        "id": "commfor-frontier-2026-08",
                        "subdir": "commfor-frontier-2026-08",
                        "files": {
                            "model.onnx": {"sha256": d1, "size": len(f1)},
                            "calibrator.json": {"sha256": d2, "size": len(f2)},
                        },
                    },
                    {
                        "id": "raiw-source-classify",
                        "subdir": "raiw-source-classify",
                        "files": {
                            "weights.npz": {"sha256": d3, "size": len(f3)},
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    assert verify_ensemble_manifest(models_root, manifest_path)["ensemble_name"] == "test-ensemble"

    # Flip 1 byte in weights -> raises ModelIntegrityError
    bad_root = tmp_path / "tampered"
    shutil.copytree(models_root, bad_root)
    b = bytearray((bad_root / "commfor-frontier-2026-08" / "model.onnx").read_bytes())
    b[2] ^= 0xFF
    (bad_root / "commfor-frontier-2026-08" / "model.onnx").write_bytes(bytes(b))
    with pytest.raises(ModelIntegrityError):
        verify_ensemble_manifest(bad_root, manifest_path)

    # Extra unpinned file -> raises ModelIntegrityError
    extra_root = tmp_path / "extra"
    shutil.copytree(models_root, extra_root)
    (extra_root / "raiw-source-classify" / "rogue.npz").write_bytes(b"rogue")
    with pytest.raises(ModelIntegrityError):
        verify_ensemble_manifest(extra_root, manifest_path)

    # Verify real pinned ensemble manifest on disk if present
    settings = get_settings()
    if settings.ensemble_manifest_path.exists() and (settings.models_root_path / "commfor-frontier-2026-08").exists():
        real = verify_ensemble_manifest(settings.models_root_path, settings.ensemble_manifest_path)
        assert real["schema_version"] == 2


def test_enriched_ensemble_report_signing_and_pdf_roundtrip(app, seeded_users, tmp_path: Path, monkeypatch):
    class EnrichedStubDetector:
        device = "cpu"
        dtype_name = "float32+fp16-onnx"
        model_name = "veriem/ensemble-commfor2026-raiw10"
        model_version = "v2-test"
        manifest_sha256 = "e" * 64

        def predict(self, image: Image.Image, *, raw_bytes: bytes | None = None, detected_mime: str | None = None):
            assert raw_bytes is not None
            assert detected_mime == "image/png"
            return DetectionResult(
                ai_probability=0.96,
                model_name=self.model_name,
                model_version=self.model_version,
                model_checksum_sha256=self.manifest_sha256,
                device=self.device,
                dtype=self.dtype_name,
                latency_ms=42.5,
                content_domain="photo",
                provenance={
                    "c2pa_present": True,
                    "c2pa_signature_valid": True,
                    "c2pa_hash_valid": True,
                    "c2pa_tampered": False,
                    "c2pa_ai_asserted": True,
                    "verified_ai_provenance": True,
                    "digital_source_type": "compositesynthetic",
                    "claim_generator": "recraft.ai",
                    "validation_errors": [],
                    "raw_ai_markers": [],
                    "exif_camera": None,
                    "watermark_truth": "unknown",
                },
                signals={
                    "commfor_frontier_2026_08_prob": 0.94,
                    "raiw_v10_synthetic_prob": 0.88,
                    "raiw_v10_provider": "openai",
                    "raiw_v10_provider_confidence": 0.64,
                    "pixel_fusion_prob": 0.9612,
                    "models_agreed_ai": True,
                },
                warnings=(),
            )

    settings = get_settings()
    monkeypatch.setattr(settings, "storage_dir", str(tmp_path / "storage"))
    app.state.inference_queue = InferenceQueue(EnrichedStubDetector(), max_workers=1, max_queue=4)

    try:
        with TestClient(app, base_url="https://localhost:8443") as c:
            csrf = login_client(c, "staff1", "StaffPass!1234")
            buf = io.BytesIO()
            Image.new("RGB", (64, 64), color=(10, 20, 30)).save(buf, format="PNG")
            raw_png = buf.getvalue()

            up = c.post(
                "/api/v1/uploads",
                headers={"X-CSRF-Token": csrf},
                files={"file": ("sample.png", raw_png, "image/png")},
            )
            assert up.status_code == 201, up.text
            up_body = up.json()
            up_id = up_body["id"]
            rep_id = up_body["report"]["id"]
            assert up_body["report"]["content_domain"] == "photo"
            assert up_body["report"]["provenance"]["verified_ai_provenance"] is True
            assert up_body["report"]["signals"]["models_agreed_ai"] is True

            thumb_res = c.get(f"/api/v1/uploads/{up_id}/thumbnail")
            assert thumb_res.status_code == 200
            assert thumb_res.headers["content-type"] == "image/jpeg"
            assert thumb_res.content.startswith(b"\xff\xd8\xff")
            assert len(thumb_res.content) < 20_000

            # Other staff cannot fetch staff1's thumbnail (RBAC / IDOR)
            with TestClient(app, base_url="https://localhost:8443") as c2:
                login_client(c2, "staff2", "StaffPass!5678")
                assert c2.get(f"/api/v1/uploads/{up_id}/thumbnail").status_code == 403

            env = json.loads(c.get(f"/api/v1/reports/{rep_id}/download/json").content.decode("utf-8"))
            assert env["payload"]["detection"]["content_domain"] == "photo"
            assert env["payload"]["detection"]["provenance"]["verified_ai_provenance"] is True
            assert env["payload"]["detection"]["signals"]["models_agreed_ai"] is True

            ver = c.post(
                "/api/v1/verify",
                headers={"X-CSRF-Token": csrf},
                files={
                    "report_json": ("report.json", json.dumps(env).encode("utf-8"), "application/json"),
                    "image": ("sample.png", raw_png, "image/png"),
                },
            )
            assert ver.status_code == 200
            assert ver.json()["overall_valid"] is True

            pdf_res = c.get(f"/api/v1/reports/{rep_id}/download/pdf")
            assert pdf_res.status_code == 200
            assert pdf_res.content.startswith(b"%PDF-")
            assert len(pdf_res.content) < 50_000

            # Tampering stored encrypted blob triggers 409 integrity_mismatch on thumbnail endpoint too
            enc_file = next((tmp_path / "storage").glob("*.enc"))
            tampered = bytearray(enc_file.read_bytes())
            tampered[-1] ^= 0x55
            enc_file.write_bytes(bytes(tampered))
            assert c.get(f"/api/v1/uploads/{up_id}/thumbnail").status_code == 409
    finally:
        app.state.inference_queue.shutdown()
