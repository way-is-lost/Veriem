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


def _make_pinned_temp_model(base_dir: Path) -> tuple[Path, Path]:
    model_dir = base_dir / "model"
    model_dir.mkdir(parents=True, exist_ok=True)
    files_content = {
        "config.json": b'{"architectures":["EmbeddingGemma2Model"],"model_type":"embedding_gemma2"}',
        "modules.json": b'[{"idx":0,"name":"0","path":"","type":"Transformer"}]',
        "model.safetensors": b"SAFETENSORS_TEST_WEIGHTS_BLOB_0001",
    }
    manifest_files: dict[str, dict[str, object]] = {}
    for rel, content in files_content.items():
        p = model_dir / rel
        p.write_bytes(content)
        manifest_files[rel] = {
            "sha256": hashlib.sha256(content).hexdigest(),
            "size": len(content),
        }
    digest_map = {k: v["sha256"] for k, v in sorted(manifest_files.items())}
    manifest_sha = hashlib.sha256(json.dumps(digest_map, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    manifest_path = base_dir / "model_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "model_name": "abacusai/Smaug-AI-Image-Detector",
                "revision": "test-rev",
                "manifest_sha256": manifest_sha,
                "files": manifest_files,
            }
        ),
        encoding="utf-8",
    )
    return model_dir, manifest_path


def test_model_manifest_verification_and_tamper_detection(tmp_path: Path):
    model_dir, manifest_path = _make_pinned_temp_model(tmp_path / "valid")

    # 1. Valid pinned manifest passes
    manifest = verify_model_manifest(model_dir, manifest_path)
    assert manifest["model_name"] == "abacusai/Smaug-AI-Image-Detector"

    # 2. Flip 1 byte in model.safetensors -> SmaugDetector refuses boot before loading weights
    tampered_dir = tmp_path / "tampered_weights"
    shutil.copytree(model_dir, tampered_dir)
    wt = tampered_dir / "model.safetensors"
    raw = bytearray(wt.read_bytes())
    raw[5] ^= 0x01
    wt.write_bytes(bytes(raw))
    with pytest.raises(ModelIntegrityError):
        SmaugDetector(
            model_dir=tampered_dir,
            manifest_path=manifest_path,
            device="cpu",
            dtype="float32",
        )

    # 3. Missing pinned file -> refuses boot
    missing_dir = tmp_path / "missing_file"
    shutil.copytree(model_dir, missing_dir)
    (missing_dir / "config.json").unlink()
    with pytest.raises(ModelIntegrityError):
        verify_model_manifest(missing_dir, manifest_path)

    # 4. Unexpected unpinned file -> refuses boot
    extra_dir = tmp_path / "extra_model"
    shutil.copytree(model_dir, extra_dir)
    (extra_dir / "rogue.safetensors").write_bytes(b"rogue")
    with pytest.raises(ModelIntegrityError):
        verify_model_manifest(extra_dir, manifest_path)

    # 5. Tampered manifest file itself -> refuses boot
    bad_manifest = tmp_path / "bad_manifest.json"
    m_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    m_data["files"]["config.json"]["sha256"] = "0" * 64
    bad_manifest.write_text(json.dumps(m_data), encoding="utf-8")
    with pytest.raises(ModelIntegrityError):
        verify_model_manifest(model_dir, bad_manifest)

    # 6. If real local model manifest is present on disk, verify it too
    settings = get_settings()
    if settings.model_manifest_path.exists() and settings.model_dir_path.exists():
        real_manifest = verify_model_manifest(settings.model_dir_path, settings.model_manifest_path)
        assert real_manifest["model_name"] == settings.model_name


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
