from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import threading
import time
from pathlib import Path

import pytest
from PIL import Image

from app.core.config import get_settings
from app.detection.base import DetectionResult, InferenceQueue, ModelIntegrityError, QueueFullError
from app.detection.smaug import SmaugDetector, verify_model_manifest


def _copy_model_dir(src: Path, dst: Path) -> None:
    shutil.copytree(src, dst)


def test_model_manifest_verification_and_tamper_detection(tmp_path: Path):
    settings = get_settings()
    model_dir = settings.model_dir_path
    manifest_path = settings.model_manifest_path
    if not model_dir.exists() or not manifest_path.exists():
        pytest.skip("Local model weights/manifest not downloaded yet.")

    # Valid manifest passes
    manifest = verify_model_manifest(model_dir, manifest_path)
    assert manifest["model_name"] == settings.model_name

    # Copy model dir and flip 1 byte in config.json -> refuses boot
    tampered_dir = tmp_path / "tampered_model"
    _copy_model_dir(model_dir, tampered_dir)
    cfg_file = tampered_dir / "config.json"
    raw = bytearray(cfg_file.read_bytes())
    raw[0] ^= 0x01
    cfg_file.write_bytes(bytes(raw))

    with pytest.raises(ModelIntegrityError):
        SmaugDetector(
            model_dir=tampered_dir,
            manifest_path=manifest_path,
            device="cpu",
            dtype="float32",
        )

    # Extra unexpected file in model dir -> refuses boot
    extra_dir = tmp_path / "extra_model"
    _copy_model_dir(model_dir, extra_dir)
    (extra_dir / "rogue.safetensors").write_bytes(b"rogue")
    with pytest.raises(ModelIntegrityError):
        verify_model_manifest(extra_dir, manifest_path)

    # Tampered manifest file itself -> refuses boot
    bad_manifest = tmp_path / "bad_manifest.json"
    m_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    m_data["files"]["config.json"]["sha256"] = "0" * 64
    bad_manifest.write_text(json.dumps(m_data), encoding="utf-8")
    with pytest.raises(ModelIntegrityError):
        verify_model_manifest(model_dir, bad_manifest)


def test_bounded_inference_queue_non_blocking_and_overflow(client):
    gate = threading.Event()

    class SlowFakeDetector:
        device = "cpu"
        dtype_name = "float32"
        model_name = "fake"
        model_version = "v1"
        manifest_sha256 = "a" * 64

        def predict(self, image: Image.Image) -> DetectionResult:
            gate.wait(timeout=2.0)
            return DetectionResult(
                ai_probability=0.5,
                model_name=self.model_name,
                model_version=self.model_version,
                model_checksum_sha256=self.manifest_sha256,
                device=self.device,
                dtype=self.dtype_name,
                latency_ms=10.0,
            )

    queue = InferenceQueue(SlowFakeDetector(), max_workers=1, max_queue=1)

    async def exercise():
        img = Image.new("RGB", (64, 64))
        t1 = asyncio.create_task(queue.submit(img))
        await asyncio.sleep(0.05)  # t1 running on worker
        t2 = asyncio.create_task(queue.submit(img))
        await asyncio.sleep(0.02)  # t2 queued (max_queue=1 -> full)

        with pytest.raises(QueueFullError):
            await queue.submit(img)

        # Event loop remains responsive for health check while worker blocks
        t0 = time.perf_counter()
        res = client.get("/api/v1/health")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert res.status_code == 200
        assert elapsed_ms < 500.0

        gate.set()
        r1, r2 = await asyncio.gather(t1, t2)
        assert r1.ai_probability == 0.5
        assert r2.ai_probability == 0.5

    try:
        asyncio.run(exercise())
    finally:
        gate.set()
        queue.shutdown()
