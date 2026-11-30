from __future__ import annotations

import io
import os
import tempfile
from pathlib import Path

from PIL import Image

from app.core.config import get_settings
from app.detection.base import DetectionResult, InferenceQueue
from tests.conftest import login_client


class FakeDetector:
    device = "cpu"
    dtype_name = "float32"
    model_name = "abacusai/Smaug-AI-Image-Detector"
    model_version = "test-pinned"
    manifest_sha256 = "f" * 64

    def __init__(self, prob: float = 0.912345) -> None:
        self._prob = prob

    def predict(self, image: Image.Image) -> DetectionResult:
        return DetectionResult(
            ai_probability=self._prob,
            model_name=self.model_name,
            model_version=self.model_version,
            model_checksum_sha256=self.manifest_sha256,
            device=self.device,
            dtype=self.dtype_name,
            latency_ms=4.2,
        )


def make_image_bytes(fmt: str = "PNG", size: tuple[int, int] = (128, 96), color=(32, 90, 140)) -> bytes:
    img = Image.new("RGB", size, color=color)
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def test_valid_formats_and_magic_byte_rejection(client, app, seeded_users):
    app.state.inference_queue = InferenceQueue(FakeDetector(0.912345), max_workers=1, max_queue=4)
    try:
        csrf = login_client(client, "staff1", "StaffPass!1234")

        for fmt, ext, mime in (
            ("JPEG", "jpg", "image/jpeg"),
            ("PNG", "png", "image/png"),
            ("WEBP", "webp", "image/webp"),
        ):
            raw = make_image_bytes(fmt)
            res = client.post(
                "/api/v1/uploads",
                headers={"X-CSRF-Token": csrf},
                files={"file": (f"sample.{ext}", raw, mime)},
            )
            assert res.status_code == 201, res.text
            body = res.json()
            assert body["detected_mime"] == mime
            assert body["report"]["verdict_label"] == "Very Likely AI-Generated"
            assert body["report"]["ai_percentage"] == 91.23
            assert "not absolute proof" in body["report"]["advisory_notice"].lower()

        # Spoofed extension (.jpg containing HTML/script) rejected by magic bytes
        spoof = client.post(
            "/api/v1/uploads",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("evil.jpg", b"<html><script>alert(1)</script></html>", "image/jpeg")},
        )
        assert spoof.status_code == 415
        assert spoof.json()["code"] == "unsupported_image_type"
    finally:
        app.state.inference_queue.shutdown()


def test_oversized_and_pixel_bomb_rejection(client, app, seeded_users, monkeypatch):
    app.state.inference_queue = InferenceQueue(FakeDetector(0.2), max_workers=1, max_queue=4)
    try:
        csrf = login_client(client, "staff1", "StaffPass!1234")
        settings = get_settings()

        # Enforce max_upload_bytes streaming rejection
        monkeypatch.setattr(settings, "max_upload_bytes", 1024)
        big_png = make_image_bytes("PNG", size=(256, 256))
        # Ensure big_png > 1024 bytes by using noisy bytes
        noisy = Image.frombytes("RGB", (128, 128), os.urandom(128 * 128 * 3))
        buf = io.BytesIO()
        noisy.save(buf, format="PNG")
        raw_noisy = buf.getvalue()
        assert len(raw_noisy) > 2048

        too_big = client.post(
            "/api/v1/uploads",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("big.png", raw_noisy, "image/png")},
        )
        assert too_big.status_code == 413

        # Restore max_upload_bytes and test max_image_pixels bomb guard
        monkeypatch.setattr(settings, "max_upload_bytes", 15_728_640)
        monkeypatch.setattr(settings, "max_image_pixels", 10_000)
        bomb_res = client.post(
            "/api/v1/uploads",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("bomb.png", raw_noisy, "image/png")},
        )
        assert bomb_res.status_code == 422
    finally:
        app.state.inference_queue.shutdown()


def test_zero_plaintext_temp_files_created_for_large_upload(client, app, seeded_users):
    app.state.inference_queue = InferenceQueue(FakeDetector(0.1), max_workers=1, max_queue=4)
    try:
        csrf = login_client(client, "staff1", "StaffPass!1234")
        # Generate > 2 MB PNG so Starlette SpooledTemporaryFile (1 MB threshold) would spill if used
        img = Image.frombytes("RGB", (900, 900), os.urandom(900 * 900 * 3))
        buf = io.BytesIO()
        img.save(buf, format="PNG", compress_level=1)
        large_png = buf.getvalue()
        assert len(large_png) > 2 * 1024 * 1024

        temp_dir = Path(tempfile.gettempdir())
        before = set(os.listdir(temp_dir))

        res = client.post(
            "/api/v1/uploads",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("../../etc/passwd_photo.png", large_png, "image/png")},
        )
        after = set(os.listdir(temp_dir))

        assert res.status_code == 201, res.text
        assert res.json()["original_filename"] == "passwd_photo.png"
        # No new files left or created in system TEMP
        new_temp_files = [name for name in (after - before) if "tmp" in name.lower() or "py" in name.lower()]
        assert new_temp_files == []
    finally:
        app.state.inference_queue.shutdown()
