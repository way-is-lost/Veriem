"""Multi-signal offline local ensemble detector (Stage 0 -> Stage 3).

Combines:
- Stage 0: Content domain & resolution assessment (photo / screenshot_or_graphic / low_res)
- Stage 1: Cryptographic C2PA & raw container provenance inspection (strictly in-memory)
- Stage 2: Two orthogonal open-weight pixel forensic models:
    * Thermostatic/community-forensics-frontier-detector-2026-08 (MIT, ONNX CPU, 4-view TTA)
    * wiltodelta/raiw-source-classify v10 (Apache-2.0, CPU NumPy/ONNX forensics)
- Stage 3: Calibrated log-odds fusion with agreement boost, born-digital/low-res damping,
           and verified C2PA provenance floor.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import time
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from PIL import Image, ImageOps
from remove_ai_watermarks import source_classify as raiw_sc

from app.detection.base import DetectionResult, ModelIntegrityError
from app.detection.domain import DomainAssessment, classify_content_domain
from app.detection.provenance import ProvenanceResult, inspect_provenance

_IMAGENET_MEAN = np.array([0.485, 0.456, 0.406], dtype=np.float32)[:, None, None]
_IMAGENET_STD = np.array([0.229, 0.224, 0.225], dtype=np.float32)[:, None, None]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _sigmoid(x: float) -> float:
    if x >= 0.0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def _logit(p: float, eps: float = 1e-4) -> float:
    pc = min(1.0 - eps, max(eps, float(p)))
    return math.log(pc / (1.0 - pc))


def verify_ensemble_manifest(models_root: Path, manifest_path: Path) -> dict[str, Any]:
    """Verify every file of every component model against pinned SHA-256 digests."""
    if not manifest_path.exists():
        raise ModelIntegrityError(f"Ensemble manifest not found: {manifest_path}")
    if not models_root.exists() or not models_root.is_dir():
        raise ModelIntegrityError(f"Models root directory not found: {models_root}")

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ModelIntegrityError(f"Invalid ensemble manifest JSON: {exc}") from exc

    models = manifest.get("models")
    if not isinstance(models, list) or not models:
        raise ModelIntegrityError("Ensemble manifest contains no component models.")

    combined_digests: dict[str, str] = {}
    for comp in models:
        subdir = str(comp.get("subdir") or "").strip()
        expected_files: dict[str, dict[str, Any]] = comp.get("files") or {}
        if not subdir or not expected_files:
            raise ModelIntegrityError(f"Invalid component entry in ensemble manifest: {comp!r}")

        comp_dir = models_root / subdir
        if not comp_dir.is_dir():
            raise ModelIntegrityError(f"Ensemble component directory not found: {comp_dir}")

        actual_paths = {
            p.relative_to(comp_dir).as_posix()
            for p in comp_dir.rglob("*")
            if p.is_file()
        }
        missing = sorted(set(expected_files.keys()) - actual_paths)
        if missing:
            raise ModelIntegrityError(f"Missing pinned files in {subdir}: {missing[:5]}")

        unexpected = sorted(actual_paths - set(expected_files.keys()))
        if unexpected:
            raise ModelIntegrityError(f"Unexpected unpinned files in {subdir}: {unexpected[:5]}")

        for rel, meta in expected_files.items():
            target = comp_dir / rel
            size = target.stat().st_size
            if size != meta["size"]:
                raise ModelIntegrityError(
                    f"Model file size mismatch for {subdir}/{rel}: expected {meta['size']}, got {size}"
                )
            digest = _sha256_file(target)
            if digest != meta["sha256"]:
                raise ModelIntegrityError(f"Model file SHA-256 mismatch for {subdir}/{rel}")
            combined_digests[f"{subdir}/{rel}"] = digest

    canonical_map = json.dumps(combined_digests, sort_keys=True, separators=(",", ":"))
    actual_manifest_sha = hashlib.sha256(canonical_map.encode("utf-8")).hexdigest()
    if actual_manifest_sha != manifest.get("manifest_sha256"):
        raise ModelIntegrityError("Ensemble manifest internal checksum mismatch.")

    return manifest


def build_commfor_multi_scale_batch(image: Image.Image) -> np.ndarray:
    """Build 440px-short-edge center 384x384 crop + up to 3 native 384x384 crops."""
    rgb = ImageOps.exif_transpose(image)
    if rgb.mode != "RGB":
        rgb = rgb.convert("RGB")
    w, h = rgb.size
    if w <= 0 or h <= 0:
        raise ValueError("Image dimensions must be positive")

    scale = 440.0 / min(w, h)
    nw, nh = max(384, round(w * scale)), max(384, round(h * scale))
    resized = rgb.resize((nw, nh), Image.Resampling.BILINEAR)
    cx, cy = (nw - 384) // 2, (nh - 384) // 2
    crops = [resized.crop((cx, cy, cx + 384, cy + 384))]

    if min(w, h) >= 384:
        ncx, ncy = (w - 384) // 2, (h - 384) // 2
        crops.append(rgb.crop((ncx, ncy, ncx + 384, ncy + 384)))
        crops.append(rgb.crop((0, 0, 384, 384)))
        crops.append(rgb.crop((w - 384, h - 384, w, h)))

    batch = []
    for c in crops:
        arr = np.asarray(c, dtype=np.float32) / 255.0
        chw = np.transpose(arr, (2, 0, 1))
        batch.append((chw - _IMAGENET_MEAN) / _IMAGENET_STD)
    return np.stack(batch, axis=0).astype(np.float32)


def fuse_detection_signals(
    *,
    commfor_prob: float,
    raiw_prob: float,
    raiw_provider: str | None,
    raiw_provider_conf: float | None,
    domain: DomainAssessment,
    provenance: ProvenanceResult,
) -> tuple[float, tuple[str, ...], dict[str, Any]]:
    """Fuse Stage 0, Stage 1, and Stage 2 scores deterministically."""
    l_mix = 0.72 * _logit(commfor_prob) + 0.28 * _logit(raiw_prob)
    agreement = commfor_prob >= 0.55 and raiw_prob >= 0.55
    if agreement:
        l_mix += 0.60

    raw_fused_prob = _sigmoid(l_mix)
    final_prob = raw_fused_prob
    warnings: list[str] = []

    if domain.domain in ("screenshot_or_graphic", "low_res"):
        if not (commfor_prob >= 0.92 and raiw_prob >= 0.75):
            final_prob = min(final_prob * 0.45, 0.25)
            warnings.append("born_digital_or_low_res_dampened")

    if provenance.c2pa_tampered:
        warnings.append("c2pa_provenance_tampered")
    elif provenance.verified_ai_provenance:
        final_prob = max(final_prob, 0.96)
    elif provenance.raw_ai_markers:
        warnings.append("unverified_ai_metadata_present")

    final_prob = max(0.0, min(1.0, float(final_prob)))
    signals = {
        "commfor_frontier_2026_08_prob": round(float(commfor_prob), 6),
        "raiw_v10_synthetic_prob": round(float(raiw_prob), 6),
        "raiw_v10_provider": raiw_provider,
        "raiw_v10_provider_confidence": round(float(raiw_provider_conf), 6) if raiw_provider_conf is not None else None,
        "pixel_fusion_prob": round(float(raw_fused_prob), 6),
        "models_agreed_ai": bool(agreement),
        "domain_metrics": {
            "domain": domain.domain,
            "has_alpha": domain.has_alpha,
            "is_low_resolution": domain.is_low_resolution,
            "flat_pixel_ratio": round(float(domain.flat_pixel_ratio), 4),
            "unique_quantized_colors": int(domain.unique_quantized_colors),
        },
    }
    return final_prob, tuple(warnings), signals


class EnsembleDetector:
    """Offline multi-signal CPU ensemble detector with SHA-256 manifest pinning."""

    def __init__(
        self,
        *,
        models_root: Path,
        manifest_path: Path,
        intra_op_threads: int = 4,
    ) -> None:
        os.environ["HF_HUB_OFFLINE"] = "1"
        os.environ["TRANSFORMERS_OFFLINE"] = "1"

        manifest = verify_ensemble_manifest(models_root, manifest_path)
        self.model_name = str(manifest.get("ensemble_name", "varmint/ensemble-commfor2026-raiw10"))
        self.model_version = str(manifest.get("ensemble_version", "v2-pinned"))[:40]
        self.manifest_sha256 = str(manifest["manifest_sha256"])
        self.device = "cpu"
        self.dtype_name = "float32+fp16-onnx"

        comp_by_id = {str(m["id"]): m for m in manifest["models"]}
        commfor_dir = models_root / comp_by_id["commfor-frontier-2026-08"]["subdir"]
        raiw_dir = models_root / comp_by_id["raiw-source-classify"]["subdir"]

        cal = json.loads((commfor_dir / "calibrator.json").read_text(encoding="utf-8"))["final"]
        self._commfor_slope = float(cal["slope"])
        self._commfor_intercept = float(cal["intercept"])

        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = max(1, int(intra_op_threads))
        sess_opts.inter_op_num_threads = 1
        self._commfor_sess = ort.InferenceSession(
            str(commfor_dir / "community_forensics_frontier_fp16.onnx"),
            sess_options=sess_opts,
            providers=["CPUExecutionProvider"],
        )
        self._commfor_input_name = self._commfor_sess.get_inputs()[0].name
        self._raiw_weights_path = raiw_dir / "multi-provider-source-v10.npz"

    def predict(
        self,
        image: Image.Image,
        *,
        raw_bytes: bytes | None = None,
        detected_mime: str | None = None,
    ) -> DetectionResult:
        t0 = time.perf_counter()

        domain = classify_content_domain(image, raw_bytes=raw_bytes)
        provenance = inspect_provenance(raw_bytes, detected_mime)

        # Stage 2a: Thermostatic Community Forensics 2026-08 (4-view multi-scale TTA)
        batch = build_commfor_multi_scale_batch(image)
        raw_logits = self._commfor_sess.run(None, {self._commfor_input_name: batch})[0][:, 0]
        mean_logit = float(np.mean(raw_logits))
        commfor_prob = _sigmoid(self._commfor_slope * mean_logit + self._commfor_intercept)

        # Stage 2b: RAIW source-classify v10
        rgb = ImageOps.exif_transpose(image)
        if rgb.mode != "RGB":
            rgb = rgb.convert("RGB")
        raiw_res = raiw_sc.classify_source(rgb, weights_path=self._raiw_weights_path)
        raiw_prob = max(0.0, min(1.0, float(raiw_res.synthetic_probability)))

        final_prob, warnings, signals = fuse_detection_signals(
            commfor_prob=commfor_prob,
            raiw_prob=raiw_prob,
            raiw_provider=str(raiw_res.label),
            raiw_provider_conf=float(raiw_res.confidence),
            domain=domain,
            provenance=provenance,
        )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return DetectionResult(
            ai_probability=final_prob,
            model_name=self.model_name,
            model_version=self.model_version,
            model_checksum_sha256=self.manifest_sha256,
            device=self.device,
            dtype=self.dtype_name,
            latency_ms=latency_ms,
            content_domain=domain.domain,
            provenance=provenance.to_dict(),
            signals=signals,
            warnings=warnings,
        )
