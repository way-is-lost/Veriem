"""Offline smoke test for Varmint's configured local detector (Ensemble or Smaug)."""
from __future__ import annotations

import io
import os
import sys
from pathlib import Path

from PIL import Image, ImageDraw

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"

import torch  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.detection.ensemble import EnsembleDetector  # noqa: E402
from app.detection.smaug import SmaugDetector  # noqa: E402


def _make_sample_images() -> list[tuple[str, Image.Image, bytes]]:
    # 1. Synthetic gradient
    img1 = Image.new("RGB", (640, 640))
    px = img1.load()
    for y in range(640):
        for x in range(640):
            px[x, y] = (x * 255 // 640, y * 255 // 640, ((x + y) * 127) // 640)
    b1 = io.BytesIO()
    img1.save(b1, format="PNG")

    # 2. Born-digital dark UI / grid graphic (RGBA)
    img2 = Image.new("RGBA", (1024, 640), color=(24, 30, 38, 255))
    draw = ImageDraw.Draw(img2)
    for i in range(0, 1024, 32):
        draw.line([(i, 0), (1024 - i, 640)], fill=(120, 190, 220, 255), width=2)
    draw.rectangle([180, 140, 844, 500], outline=(230, 180, 80, 255), width=4)
    b2 = io.BytesIO()
    img2.save(b2, format="PNG")

    return [
        ("synthetic_gradient_640x640", img1, b1.getvalue()),
        ("ui_grid_graphic_1024x640", img2.convert("RGB"), b2.getvalue()),
    ]


def main() -> None:
    settings = get_settings()
    if torch.cuda.is_available():
        torch.cuda.reset_peak_memory_stats()

    if settings.detector_mode == "smaug":
        detector = SmaugDetector(
            model_dir=settings.model_dir_path,
            manifest_path=settings.model_manifest_path,
            device=settings.model_device,
            dtype=settings.model_dtype,
            crops=settings.model_crops,
        )
    else:
        detector = EnsembleDetector(
            models_root=settings.models_root_path,
            manifest_path=settings.ensemble_manifest_path,
            intra_op_threads=settings.onnx_intra_op_threads,
        )

    print(
        f"Loaded {detector.model_name} (rev={detector.model_version}) "
        f"device={detector.device} dtype={detector.dtype_name} "
        f"manifest_sha256={detector.manifest_sha256[:16]}..."
    )

    for label, img, raw in _make_sample_images():
        res = detector.predict(img, raw_bytes=raw, detected_mime="image/png")
        assert 0.0 <= res.ai_probability <= 1.0
        c2pa_flag = (res.provenance or {}).get("c2pa_present")
        print(
            f"  [{label}] ai_prob={res.ai_probability:.6f} ({res.ai_probability * 100:.2f}%) "
            f"domain={res.content_domain} c2pa={c2pa_flag} latency={res.latency_ms:.1f} ms "
            f"warnings={res.warnings}"
        )

    if torch.cuda.is_available():
        peak_mb = torch.cuda.max_memory_allocated() / (1024 * 1024)
        print(f"Peak CUDA allocated VRAM: {peak_mb:.1f} MiB")


if __name__ == "__main__":
    main()
