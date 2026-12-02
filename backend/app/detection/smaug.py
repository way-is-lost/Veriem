"""Offline Smaug-AI-Image-Detector loader with SHA-256 manifest pinning.

Vendors the deterministic 3-crop 528x528 preprocessing and sigmoid logit averaging
directly so downloaded hub scripts are never dynamically imported via sys.path.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import time
from pathlib import Path
from typing import Any

from PIL import Image, ImageOps

from app.detection.base import DetectionResult, ModelIntegrityError

CROP = 528
SIDE = 576
BUDGET = 140


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_model_manifest(model_dir: Path, manifest_path: Path) -> dict[str, Any]:
    """Verify every file in model_dir against pinned SHA-256 checksums."""
    if not manifest_path.exists():
        raise ModelIntegrityError(f"Model manifest not found: {manifest_path}")
    if not model_dir.exists() or not model_dir.is_dir():
        raise ModelIntegrityError(f"Model directory not found: {model_dir}")

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ModelIntegrityError(f"Invalid model manifest JSON: {exc}") from exc

    expected_files: dict[str, dict[str, Any]] = manifest.get("files") or {}
    if not expected_files:
        raise ModelIntegrityError("Model manifest contains no pinned files.")

    # Verify canonical manifest digest itself
    digest_map = {k: v["sha256"] for k, v in sorted(expected_files.items())}
    canonical_map = json.dumps(digest_map, sort_keys=True, separators=(",", ":"))
    actual_manifest_sha = hashlib.sha256(canonical_map.encode("utf-8")).hexdigest()
    if actual_manifest_sha != manifest.get("manifest_sha256"):
        raise ModelIntegrityError("Model manifest internal checksum mismatch.")

    # Check every expected file exists and matches size + sha256
    actual_rel_paths: set[str] = set()
    for p in model_dir.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(model_dir).as_posix()
        actual_rel_paths.add(rel)

    missing = sorted(set(expected_files.keys()) - actual_rel_paths)
    if missing:
        raise ModelIntegrityError(f"Missing pinned model files: {missing[:5]}")

    unexpected = sorted(actual_rel_paths - set(expected_files.keys()))
    if unexpected:
        raise ModelIntegrityError(f"Unexpected unpinned files in model directory: {unexpected[:5]}")

    for rel, meta in expected_files.items():
        target = model_dir / rel
        size = target.stat().st_size
        if size != meta["size"]:
            raise ModelIntegrityError(f"Model file size mismatch for {rel}: expected {meta['size']}, got {size}")
        digest = _sha256_file(target)
        if digest != meta["sha256"]:
            raise ModelIntegrityError(f"Model file SHA-256 mismatch for {rel}")

    return manifest


def build_smaug_views(img: Image.Image, crops: int = 3) -> list[Image.Image]:
    """Resize shorter side to 576 px (upscale to 528 if smaller) and extract 528x528 crops."""
    if crops not in (1, 3):
        raise ValueError("crops must be 1 or 3")
    img = ImageOps.exif_transpose(img).convert("RGB")
    w, h = img.size
    if min(w, h) > SIDE:
        s = SIDE / min(w, h)
        img = img.resize((round(w * s), round(h * s)), Image.Resampling.LANCZOS)
    elif min(w, h) < CROP:
        s = CROP / min(w, h)
        img = img.resize((math.ceil(w * s), math.ceil(h * s)), Image.Resampling.BICUBIC)
    w, h = img.size
    cx, cy = (w - CROP) // 2, (h - CROP) // 2
    if crops == 1:
        return [img.crop((cx, cy, cx + CROP, cy + CROP))]
    if w >= h:
        return [img.crop((x, cy, x + CROP, cy + CROP)) for x in (0, cx, w - CROP)]
    return [img.crop((cx, y, cx + CROP, y + CROP)) for y in (0, cy, h - CROP)]


class SmaugDetector:
    """Offline PyTorch wrapper around abacusai/Smaug-AI-Image-Detector."""

    def __init__(
        self,
        *,
        model_dir: Path,
        manifest_path: Path,
        device: str = "auto",
        dtype: str = "auto",
        crops: int = 3,
    ) -> None:
        # Enforce strict offline mode before importing transformers / sentence_transformers
        os.environ["HF_HUB_OFFLINE"] = "1"
        os.environ["TRANSFORMERS_OFFLINE"] = "1"

        manifest = verify_model_manifest(model_dir, manifest_path)
        self.model_name = str(manifest["model_name"])
        self.model_version = str(manifest.get("revision", "pinned"))[:40]
        self.manifest_sha256 = str(manifest["manifest_sha256"])
        self.crops = crops

        import torch
        from sentence_transformers import SentenceTransformer

        self._torch = torch
        if device == "auto":
            resolved_device = "cuda" if torch.cuda.is_available() else "cpu"
        else:
            resolved_device = device

        if dtype == "auto":
            if resolved_device == "cuda" and torch.cuda.is_bf16_supported():
                resolved_dtype = torch.bfloat16
                self.dtype_name = "bfloat16"
            elif resolved_device == "cuda":
                resolved_dtype = torch.float32
                self.dtype_name = "float32"
            else:
                resolved_dtype = torch.float32
                self.dtype_name = "float32"
        elif dtype == "bfloat16":
            resolved_dtype = torch.bfloat16
            self.dtype_name = "bfloat16"
        elif dtype == "float16":
            resolved_dtype = torch.float16
            self.dtype_name = "float16"
        else:
            resolved_dtype = torch.float32
            self.dtype_name = "float32"

        self.device = resolved_device
        self._st = SentenceTransformer(
            str(model_dir),
            device=resolved_device,
            local_files_only=True,
            config_kwargs={"audio_config": None},
            model_kwargs={"torch_dtype": resolved_dtype},
        )
        ip = self._st[0].processor.image_processor
        ip.max_soft_tokens = ip.image_seq_length = BUDGET

    def predict(
        self,
        image: Image.Image,
        *,
        raw_bytes: bytes | None = None,
        detected_mime: str | None = None,
    ) -> DetectionResult:
        _ = (raw_bytes, detected_mime)
        t0 = time.perf_counter()
        views = build_smaug_views(image, crops=self.crops)
        flat = [{"image": v} for v in views]
        with self._torch.no_grad():
            logits = self._st.encode(
                flat,
                batch_size=len(flat),
                convert_to_tensor=True,
                show_progress_bar=False,
            )
            prob = float(self._torch.sigmoid(logits.float().view(1, self.crops).mean(1)).item())
        prob = max(0.0, min(1.0, prob))
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return DetectionResult(
            ai_probability=prob,
            model_name=self.model_name,
            model_version=self.model_version,
            model_checksum_sha256=self.manifest_sha256,
            device=self.device,
            dtype=self.dtype_name,
            latency_ms=round(latency_ms, 2),
        )
