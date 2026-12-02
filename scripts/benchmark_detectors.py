"""Comprehensive offline benchmark of Stage 0-3 detection candidates on Varmint's test corpus.

Evaluates:
- Stage 0: Born-digital / screenshot / low-res heuristics
- Stage 1: In-memory C2PA JUMBF + IPTC/XMP/PNG/EXIF provenance inspection
- Stage 2:
    1. Smaug-AI-Image-Detector (baseline, CUDA bf16, 3 crops)
    2. RAIW v10 (wiltodelta/raiw-source-classify, CPU, Apache-2.0)
    3. Detectra OpenFake (s-gehring/detectra-openfake, ONNX CPU, CC-BY-NC-4.0) [+ 3-crop TTA]
    4. Thermostatic CommFor 2026-08 (ONNX CPU, MIT) [+ 3-crop TTA]
    5. Tamarillo Forensics Guard Base (SigLIP2-384, CUDA bf16, Apache-2.0) [+ 3-crop TTA]
    6. OpenFake SwinV2-Base + Text-Graphics LoRA (CUDA bf16, CC-BY-NC-4.0) [+ 3-crop TTA]
- Stage 3: Candidate calibrated log-odds ensembles + Stage 0/1 fusion rules

All image transformations happen strictly in RAM (io.BytesIO) with zero disk temp files.
"""
from __future__ import annotations

import gc
import io
import json
import math
import os
import re
import struct
import sys
import time
import zlib
from pathlib import Path
from typing import Any

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["OMP_NUM_THREADS"] = "4"

import c2pa
import numpy as np
import onnxruntime as ort
import torch
from PIL import Image, ImageOps
from peft import PeftModel
from remove_ai_watermarks import source_classify as raiw_sc
from transformers import AutoImageProcessor, AutoModelForImageClassification

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))
from app.detection.smaug import SmaugDetector  # noqa: E402

MODELS_ROOT = REPO_ROOT / ".local" / "models"
HERE_ROOT = REPO_ROOT / "here"
OUT_JSON = REPO_ROOT / ".local" / "benchmarks" / "latest_benchmark.json"

IMAGENET_MEAN = np.array([0.485, 0.456, 0.406], dtype=np.float32)[:, None, None]
IMAGENET_STD = np.array([0.229, 0.224, 0.225], dtype=np.float32)[:, None, None]


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def _logit(p: float, eps: float = 1e-4) -> float:
    pc = min(1.0 - eps, max(eps, float(p)))
    return math.log(pc / (1.0 - pc))


def _vram_mb() -> float:
    if torch.cuda.is_available():
        return torch.cuda.max_memory_allocated() / (1024.0 * 1024.0)
    return 0.0


# ---------------------------------------------------------------------------
# Stage 0: Content domain (screenshot / graphic / low-resolution / photo)
# ---------------------------------------------------------------------------
def stage0_domain(img: Image.Image) -> dict[str, Any]:
    w, h = img.size
    has_alpha = "A" in img.getbands()
    low_res = min(w, h) < 256

    rgb = ImageOps.exif_transpose(img).convert("RGB")
    thumb = rgb.copy()
    thumb.thumbnail((512, 512), Image.Resampling.BILINEAR)
    arr = np.asarray(thumb, dtype=np.int16)

    # Adjacent zero-gradient flat pixel ratio (screens/UI have large solid regions)
    dx = np.abs(arr[:, 1:, :] - arr[:, :-1, :]).max(axis=2)
    dy = np.abs(arr[1:, :, :] - arr[:-1, :, :]).max(axis=2)
    flat_x = float((dx == 0).mean()) if dx.size else 0.0
    flat_y = float((dy == 0).mean()) if dy.size else 0.0
    flat_ratio = 0.5 * (flat_x + flat_y)

    # Sharp axis-aligned UI boundaries vs soft photographic edges
    sharp_x = float((dx >= 20).mean())
    sharp_y = float((dy >= 20).mean())

    # Quantized unique colors (4-bit per channel = 4096 bins)
    q = (arr // 16).astype(np.int32)
    packed = (q[:, :, 0] << 8) | (q[:, :, 1] << 4) | q[:, :, 2]
    unique_q_colors = int(np.unique(packed).size)
    unique_density = unique_q_colors / 4096.0

    # Heuristic classification tuned for zero false triggers on photos/AI art:
    # Photos/AI art rarely have >55% exact zero-gradient pixels or <120 quantized colors;
    # alpha PNGs at monitor/cropped sizes with flat UI spans are screenshots/graphics.
    is_screenshot_or_graphic = bool(
        (flat_ratio >= 0.55)
        or (has_alpha and flat_ratio >= 0.30)
        or (unique_q_colors <= 160 and flat_ratio >= 0.25)
    )
    if low_res:
        domain = "low_res"
    elif is_screenshot_or_graphic:
        domain = "screenshot_or_graphic"
    else:
        domain = "photo"

    return {
        "domain": domain,
        "width": w,
        "height": h,
        "has_alpha": has_alpha,
        "low_res": low_res,
        "is_screenshot_or_graphic": is_screenshot_or_graphic,
        "flat_ratio": round(flat_ratio, 4),
        "sharp_edge_ratio": round(0.5 * (sharp_x + sharp_y), 4),
        "unique_q_colors": unique_q_colors,
        "unique_density": round(unique_density, 4),
    }


# ---------------------------------------------------------------------------
# Stage 1: Deterministic in-memory provenance (C2PA + container metadata)
# ---------------------------------------------------------------------------
_AI_DST_TOKENS = (
    "trainedalgorithmicmedia",
    "compositewithtrainedalgorithmicmedia",
    "algorithmicallyenhanced",
    "generativeai",
)


def stage1_provenance(raw_bytes: bytes, mime: str) -> dict[str, Any]:
    res: dict[str, Any] = {
        "c2pa_present": False,
        "c2pa_signature_valid": False,
        "c2pa_hash_valid": False,
        "c2pa_tampered": False,
        "c2pa_ai_asserted": False,
        "digital_source_type": None,
        "claim_generator": None,
        "validation_errors": [],
        "raw_ai_markers": [],
        "exif_camera": None,
    }

    # 1. C2PA via BytesIO (zero temp files)
    try:
        with c2pa.Reader(mime, io.BytesIO(raw_bytes)) as reader:
            store = json.loads(reader.json())
        res["c2pa_present"] = True
        active_id = store.get("active_manifest")
        manifest = (store.get("manifests") or {}).get(active_id, {}) if active_id else {}

        # Generator string
        gen_info = manifest.get("claim_generator_info") or []
        if isinstance(gen_info, list) and gen_info:
            res["claim_generator"] = gen_info[0].get("name")
        elif manifest.get("claim_generator"):
            res["claim_generator"] = str(manifest["claim_generator"])

        # Inspect validation status/results
        val_status = store.get("validation_status") or []
        val_results = (store.get("validation_results") or {}).get("activeManifest") or {}
        succ_codes = {str(item.get("code", "")) for item in (val_results.get("success") or [])}
        fail_codes = {str(item.get("code", "")) for item in (val_results.get("failure") or [])}
        status_codes = {str(item.get("code", "")) for item in val_status}

        all_fail = fail_codes | status_codes
        sig_valid = ("claimSignature.validated" in succ_codes) and not any(
            "claimSignature" in c and ("invalid" in c.lower() or "mismatch" in c.lower()) for c in all_fail
        )
        hash_mismatch = any("dataHash.mismatch" in c or "hash.mismatch" in c for c in all_fail)
        hash_valid = (("assertion.dataHash.match" in succ_codes) or sig_valid) and not hash_mismatch

        res["c2pa_signature_valid"] = bool(sig_valid)
        res["c2pa_hash_valid"] = bool(hash_valid)
        res["c2pa_tampered"] = bool(hash_mismatch)
        res["validation_errors"] = sorted(
            c for c in all_fail if c and c != "signingCredential.untrusted"
        )

        # Inspect assertions for digitalSourceType / AI actions
        dst_found: list[str] = []
        for assertion in manifest.get("assertions") or []:
            lbl = str(assertion.get("label", ""))
            blob = json.dumps(assertion.get("data", {})).lower()
            for tok in _AI_DST_TOKENS:
                if tok in blob:
                    dst_found.append(tok)
            if "softwareagent" in blob and ("gpt-image" in blob or "recraft" in blob or "dall-e" in blob or "imagen" in blob or "gemini" in blob):
                res["c2pa_ai_asserted"] = True
        if dst_found:
            res["digital_source_type"] = dst_found[0]
            res["c2pa_ai_asserted"] = True
    except Exception:
        pass

    # 2. Raw byte/chunk container scan (for IPTC/XMP/PNG chunks without C2PA)
    marker_hits = []
    for pat in (b"trainedAlgorithmicMedia", b"compositeWithTrainedAlgorithmicMedia", b"Made with Google AI"):
        if pat in raw_bytes:
            marker_hits.append(pat.decode("ascii", errors="ignore"))
    if raw_bytes[:8] == b"\x89PNG\r\n\x1a\n":
        pos = 8
        while pos + 8 <= len(raw_bytes):
            ln = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
            ct = raw_bytes[pos + 4 : pos + 8]
            data = raw_bytes[pos + 8 : pos + 8 + ln]
            if ct in (b"tEXt", b"iTXt", b"zTXt"):
                txt = data.decode("utf-8", errors="ignore").lower()
                if any(w in txt for w in ("trainedalgorithmicmedia", "stable diffusion", "comfyui", "midjourney", "dall-e", "recraft", "chatgpt")):
                    marker_hits.append(f"png:{ct.decode()}:{txt[:60]}")
            pos += 12 + ln
    res["raw_ai_markers"] = marker_hits

    # 3. Camera EXIF context only (weak supporting metadata; missing EXIF is normal)
    try:
        im = Image.open(io.BytesIO(raw_bytes))
        exif = im.getexif()
        make = exif.get(271)
        model = exif.get(272)
        if make or model:
            res["exif_camera"] = f"{make or ''} {model or ''}".strip()
    except Exception:
        pass

    return res


# ---------------------------------------------------------------------------
# In-memory test variants builder (never touches disk)
# ---------------------------------------------------------------------------
def build_reencoded_bytes(raw_bytes: bytes, fmt: str = "PNG", quality: int = 75) -> tuple[bytes, Image.Image, str]:
    im = Image.open(io.BytesIO(raw_bytes))
    im.load()
    im = ImageOps.exif_transpose(im)
    mode = "RGB" if fmt == "JPEG" else im.mode
    if im.mode != mode:
        im = im.convert(mode)
    clean = Image.new(im.mode, im.size)
    clean.putdata(list(im.get_flattened_data() if hasattr(im, "get_flattened_data") else im.getdata()))
    buf = io.BytesIO()
    if fmt == "JPEG":
        clean.save(buf, format="JPEG", quality=quality)
        mime = "image/jpeg"
    else:
        clean.save(buf, format="PNG")
        mime = "image/png"
    out_bytes = buf.getvalue()
    out_img = Image.open(io.BytesIO(out_bytes))
    out_img.load()
    return out_bytes, out_img, mime


# ---------------------------------------------------------------------------
# ViT-384 / SwinV2 Preprocessing helpers
# ---------------------------------------------------------------------------
def _vit_384_crop_tensor(img: Image.Image, mode: str = "center") -> np.ndarray:
    """Resize short edge to 440 (bilinear) and extract 384x384 crop(s) with ImageNet norm."""
    rgb = ImageOps.exif_transpose(img).convert("RGB")
    w, h = rgb.size
    if w <= 0 or h <= 0:
        raise ValueError("Invalid image size")
    scale = 440.0 / min(w, h)
    nw, nh = max(384, round(w * scale)), max(384, round(h * scale))
    resized = rgb.resize((nw, nh), Image.Resampling.BILINEAR)
    cx, cy = (nw - 384) // 2, (nh - 384) // 2

    if mode == "center":
        crops = [resized.crop((cx, cy, cx + 384, cy + 384))]
    elif mode == "3crop_440":
        if nw >= nh:
            crops = [resized.crop((x, cy, x + 384, cy + 384)) for x in (0, cx, nw - 384)]
        else:
            crops = [resized.crop((cx, y, cx + 384, cy + 384)) for y in (0, cy, nh - 384)]
    elif mode == "native_5crop":
        # Center at 440 + native-resolution 384x384 center & corners (preserves high-res pixel artifacts!)
        crops = [resized.crop((cx, cy, cx + 384, cy + 384))]
        if min(w, h) >= 384:
            ncx, ncy = (w - 384) // 2, (h - 384) // 2
            crops.append(rgb.crop((ncx, ncy, ncx + 384, ncy + 384)))
            crops.append(rgb.crop((0, 0, 384, 384)))
            crops.append(rgb.crop((w - 384, h - 384, w, h)))
    else:
        raise ValueError(mode)

    batch = []
    for c in crops:
        arr = np.asarray(c, dtype=np.float32) / 255.0
        chw = np.transpose(arr, (2, 0, 1))
        chw = (chw - IMAGENET_MEAN) / IMAGENET_STD
        batch.append(chw)
    return np.stack(batch, axis=0).astype(np.float32)


def _siglip_384_crops(img: Image.Image, mode: str = "full") -> list[Image.Image]:
    rgb = ImageOps.exif_transpose(img).convert("RGB")
    if mode == "full":
        return [rgb]
    w, h = rgb.size
    if min(w, h) >= 384:
        ncx, ncy = (w - 384) // 2, (h - 384) // 2
        return [
            rgb,
            rgb.crop((ncx, ncy, ncx + 384, ncy + 384)),
            rgb.crop((0, 0, min(w, 768), min(h, 768))),
        ]
    return [rgb]


def _swinv2_crops(img: Image.Image, mode: str = "full") -> list[Image.Image]:
    rgb = ImageOps.exif_transpose(img).convert("RGB")
    if mode == "full":
        return [rgb]
    w, h = rgb.size
    if min(w, h) >= 512:
        # 512x512 native crop preserves high-res generation noise without 4K->256px downscale loss
        ncx, ncy = (w - 512) // 2, (h - 512) // 2
        return [rgb, rgb.crop((ncx, ncy, ncx + 512, ncy + 512))]
    return [rgb]


# ---------------------------------------------------------------------------
# Benchmark Dataset Builder
# ---------------------------------------------------------------------------
def load_dataset() -> list[dict[str, Any]]:
    samples: list[dict[str, Any]] = []

    def add_sample(slice_name: str, label: int, name: str, raw: bytes, img: Image.Image, mime: str) -> None:
        samples.append(
            {
                "slice": slice_name,
                "y": label,  # 1 = AI, 0 = Real
                "name": name,
                "raw": raw,
                "img": img,
                "mime": mime,
            }
        )

    def mime_for(p: Path) -> str:
        s = p.suffix.lower()
        return "image/jpeg" if s in (".jpg", ".jpeg") else ("image/webp" if s == ".webp" else "image/png")

    ai_root = HERE_ROOT / "for_testing_ai_images"
    real_root = HERE_ROOT / "for_testing_images"

    # 1. Native AI (top-level Recraft, chatgpt/, gemini/)
    native_ai_paths = sorted(
        [
            p
            for p in ai_root.rglob("*")
            if p.is_file()
            and p.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}
            and "Metadata_stripped" not in p.parts
        ]
    )
    for p in native_ai_paths:
        rel = p.relative_to(ai_root).as_posix()
        raw = p.read_bytes()
        mime = mime_for(p)
        im = Image.open(io.BytesIO(raw))
        im.load()
        add_sample("ai_native", 1, rel, raw, im, mime)

        # In-memory stripped lossless PNG variant
        s_raw, s_img, s_mime = build_reencoded_bytes(raw, "PNG")
        add_sample("ai_metadata_stripped", 1, f"{rel} [mem-strip-png]", s_raw, s_img, s_mime)

        # In-memory stripped JPEG Q75 variant
        j_raw, j_img, j_mime = build_reencoded_bytes(raw, "JPEG", quality=75)
        add_sample("ai_jpeg_q75", 1, f"{rel} [mem-jpg-q75]", j_raw, j_img, j_mime)

    # 2. User-provided Metadata_stripped/ AI files
    for p in sorted((ai_root / "Metadata_stripped").glob("*")):
        if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}:
            raw = p.read_bytes()
            im = Image.open(io.BytesIO(raw))
            im.load()
            add_sample("ai_metadata_stripped", 1, f"Metadata_stripped/{p.name}", raw, im, mime_for(p))

    # 3. Real Screenshots (top-level for_testing_images/)
    for p in sorted(real_root.iterdir()):
        if p.is_file() and p.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}:
            raw = p.read_bytes()
            im = Image.open(io.BytesIO(raw))
            im.load()
            add_sample("real_screenshots", 0, p.name, raw, im, mime_for(p))

    # 4. Real Wallpapers / Photos (for_testing_images/other/)
    for p in sorted((real_root / "other").glob("*")):
        if p.is_file() and p.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}:
            raw = p.read_bytes()
            im = Image.open(io.BytesIO(raw))
            im.load()
            add_sample("real_other", 0, f"other/{p.name}", raw, im, mime_for(p))

    return samples


def main() -> None:
    samples = load_dataset()
    print(f"Loaded {len(samples)} benchmark evaluations across slices.")

    records: list[dict[str, Any]] = []
    for s in samples:
        d0 = stage0_domain(s["img"])
        p1 = stage1_provenance(s["raw"], s["mime"])
        records.append(
            {
                "slice": s["slice"],
                "y": s["y"],
                "name": s["name"],
                "mime": s["mime"],
                "kb": round(len(s["raw"]) / 1024.0, 1),
                "stage0": d0,
                "stage1": p1,
                "models": {},
            }
        )

    # Verify C2PA tamper detection cleanly on a Recraft image in RAM
    recraft_sample = next(s for s in samples if s["slice"] == "ai_native" and "morning-sun-beaming-light.png" in s["name"])
    tampered = bytearray(recraft_sample["raw"])
    tampered[len(tampered) // 2] ^= 0x01
    tamper_p1 = stage1_provenance(bytes(tampered), "image/png")
    print(f"[C2PA Tamper Check] c2pa_present={tamper_p1['c2pa_present']} c2pa_tampered={tamper_p1['c2pa_tampered']} errors={tamper_p1['validation_errors']}")

    # ------------------------------------------------------------------
    # Model 1: Smaug (Baseline)
    # ------------------------------------------------------------------
    print("\nRunning Smaug (baseline)...", flush=True)
    if torch.cuda.is_available():
        torch.cuda.reset_peak_memory_stats()
    smaug = SmaugDetector(
        model_dir=MODELS_ROOT / "Smaug-AI-Image-Detector",
        manifest_path=REPO_ROOT / "backend" / "model_manifest.json",
    )
    for rec, s in zip(records, samples):
        r = smaug.predict(s["img"])
        rec["models"]["smaug"] = {"prob": r.ai_probability, "logit": _logit(r.ai_probability), "ms": r.latency_ms}
    print(f"Smaug peak VRAM: {_vram_mb():.1f} MiB", flush=True)
    del smaug
    gc.collect()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()

    # ------------------------------------------------------------------
    # Model 2: RAIW v10 (CPU, Apache-2.0)
    # ------------------------------------------------------------------
    print("Running RAIW v10 (CPU)...", flush=True)
    raiw_weights = MODELS_ROOT / "raiw-source-classify" / "multi-provider-source-v10.npz"
    for rec, s in zip(records, samples):
        t0 = time.perf_counter()
        res = raiw_sc.classify_source(ImageOps.exif_transpose(s["img"]).convert("RGB"), weights_path=raiw_weights)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        rec["models"]["raiw_v10"] = {
            "prob": float(res.synthetic_probability),
            "logit": _logit(float(res.synthetic_probability)),
            "provider": res.label,
            "subfamily": res.version_subfamily,
            "provider_conf": float(res.confidence),
            "ms": ms,
        }

    # ------------------------------------------------------------------
    # Model 3: Detectra OpenFake (ONNX CPU, CC-BY-NC-4.0) + TTA
    # ------------------------------------------------------------------
    print("Running Detectra OpenFake (ONNX CPU)...", flush=True)
    det_sess = ort.InferenceSession(str(MODELS_ROOT / "detectra-openfake" / "model.onnx"), providers=["CPUExecutionProvider"])
    det_in = det_sess.get_inputs()[0].name
    for rec, s in zip(records, samples):
        t0 = time.perf_counter()
        x = _vit_384_crop_tensor(s["img"], "center")
        raw_logit = float(det_sess.run(None, {det_in: x})[0][0, 0])
        prob = _sigmoid(0.4962 * raw_logit + 1.132)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        rec["models"]["detectra_1c"] = {"prob": prob, "raw_logit": raw_logit, "logit": _logit(prob), "ms": ms}

        t1 = time.perf_counter()
        x_tta = _vit_384_crop_tensor(s["img"], "native_5crop")
        logits_tta = det_sess.run(None, {det_in: x_tta})[0][:, 0]
        raw_tta = float(np.mean(logits_tta))
        prob_tta = _sigmoid(0.4962 * raw_tta + 1.132)
        ms_tta = round((time.perf_counter() - t1) * 1000.0, 2)
        rec["models"]["detectra_tta"] = {"prob": prob_tta, "raw_logit": raw_tta, "logit": _logit(prob_tta), "ms": ms_tta}

    # ------------------------------------------------------------------
    # Model 4: Thermostatic CommFor 2026-08 (ONNX CPU, MIT) + TTA
    # ------------------------------------------------------------------
    print("Running Thermostatic CommFor 2026-08 (ONNX CPU)...", flush=True)
    thm_sess = ort.InferenceSession(
        str(MODELS_ROOT / "commfor-frontier-2026-08" / "community_forensics_frontier_fp16.onnx"),
        providers=["CPUExecutionProvider"],
    )
    thm_in = thm_sess.get_inputs()[0].name
    thm_cal = json.loads((MODELS_ROOT / "commfor-frontier-2026-08" / "calibrator.json").read_text(encoding="utf-8"))["final"]
    thm_slope = float(thm_cal["slope"])
    thm_intercept = float(thm_cal["intercept"])

    for rec, s in zip(records, samples):
        t0 = time.perf_counter()
        x = _vit_384_crop_tensor(s["img"], "center")
        raw_logit = float(thm_sess.run(None, {thm_in: x})[0][0, 0])
        prob = _sigmoid(thm_slope * raw_logit + thm_intercept)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        rec["models"]["thermostatic_1c"] = {"prob": prob, "raw_logit": raw_logit, "logit": _logit(prob), "ms": ms}

        t1 = time.perf_counter()
        x_tta = _vit_384_crop_tensor(s["img"], "native_5crop")
        logits_tta = thm_sess.run(None, {thm_in: x_tta})[0][:, 0]
        raw_tta = float(np.mean(logits_tta))
        prob_tta = _sigmoid(thm_slope * raw_tta + thm_intercept)
        ms_tta = round((time.perf_counter() - t1) * 1000.0, 2)
        rec["models"]["thermostatic_tta"] = {"prob": prob_tta, "raw_logit": raw_tta, "logit": _logit(prob_tta), "ms": ms_tta}

    # ------------------------------------------------------------------
    # Model 5: Tamarillo Forensics Guard Base (SigLIP2-384, CUDA bf16, Apache-2.0)
    # CRITICAL: id2label = {0: "artificial", 1: "human"}, temp = 1.246
    # ------------------------------------------------------------------
    print("Running Tamarillo Forensics Guard Base (CUDA bf16)...", flush=True)
    if torch.cuda.is_available():
        torch.cuda.reset_peak_memory_stats()
    tam_dir = MODELS_ROOT / "forensics-guard-base"
    tam_cal = json.loads((tam_dir / "calibration.json").read_text(encoding="utf-8"))
    tam_temp = float(tam_cal["temperature"])
    tam_proc = AutoImageProcessor.from_pretrained(str(tam_dir), local_files_only=True)
    tam_device = "cuda" if torch.cuda.is_available() else "cpu"
    tam_dtype = torch.bfloat16 if (tam_device == "cuda" and torch.cuda.is_bf16_supported()) else torch.float32
    tam_model = AutoModelForImageClassification.from_pretrained(str(tam_dir), local_files_only=True, torch_dtype=tam_dtype).to(tam_device).eval()

    for rec, s in zip(records, samples):
        t0 = time.perf_counter()
        inputs = tam_proc(images=_siglip_384_crops(s["img"], "full"), return_tensors="pt").to(tam_device, dtype=tam_dtype)
        with torch.no_grad():
            logits = tam_model(**inputs).logits.float()
            # label 0 = artificial, label 1 = human
            diff = (logits[:, 0] - logits[:, 1]) / tam_temp
            prob = float(torch.softmax(logits / tam_temp, dim=-1)[0, 0].item())
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        rec["models"]["tamarillo_1c"] = {"prob": prob, "logit": float(diff[0].item()), "ms": ms}

        t1 = time.perf_counter()
        crops = _siglip_384_crops(s["img"], "multi")
        inputs2 = tam_proc(images=crops, return_tensors="pt").to(tam_device, dtype=tam_dtype)
        with torch.no_grad():
            logits2 = tam_model(**inputs2).logits.float()
            diff2 = float(((logits2[:, 0] - logits2[:, 1]) / tam_temp).mean().item())
            prob2 = float(torch.softmax(logits2.mean(dim=0, keepdim=True) / tam_temp, dim=-1)[0, 0].item())
        ms2 = round((time.perf_counter() - t1) * 1000.0, 2)
        rec["models"]["tamarillo_tta"] = {"prob": prob2, "logit": diff2, "ms": ms2}

    print(f"Tamarillo peak VRAM: {_vram_mb():.1f} MiB", flush=True)
    del tam_model, tam_proc
    gc.collect()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()

    # ------------------------------------------------------------------
    # Model 6: OpenFake SwinV2-Base + Text-Graphics LoRA (CUDA bf16, CC-BY-NC-4.0)
    # CRITICAL: id2label = {0: "real", 1: "fake"}, temp = 2.0
    # ------------------------------------------------------------------
    print("Running OpenFake SwinV2 + Text-Graphics LoRA (CUDA bf16)...", flush=True)
    if torch.cuda.is_available():
        torch.cuda.reset_peak_memory_stats()
    swin_dir = MODELS_ROOT / "openfake-swinv2-base"
    lora_dir = MODELS_ROOT / "openfake-swinv2-textgraphics-lora"
    swin_proc = AutoImageProcessor.from_pretrained(str(swin_dir), local_files_only=True)
    swin_device = "cuda" if torch.cuda.is_available() else "cpu"
    swin_dtype = torch.bfloat16 if (swin_device == "cuda" and torch.cuda.is_bf16_supported()) else torch.float32
    swin_base = AutoModelForImageClassification.from_pretrained(str(swin_dir), local_files_only=True, torch_dtype=swin_dtype)
    swin_lora = PeftModel.from_pretrained(swin_base, str(lora_dir)).to(swin_device).eval()

    for rec, s in zip(records, samples):
        t0 = time.perf_counter()
        inputs = swin_proc(images=_swinv2_crops(s["img"], "full"), return_tensors="pt").to(swin_device, dtype=swin_dtype)
        with torch.no_grad():
            logits = swin_lora(**inputs).logits.float()
            prob = float((logits / 2.0).softmax(-1)[0, 1].item())
            diff = float(((logits[:, 1] - logits[:, 0]) / 2.0)[0].item())
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        rec["models"]["swinv2_lora_1c"] = {"prob": prob, "logit": diff, "ms": ms}

        t1 = time.perf_counter()
        crops = _swinv2_crops(s["img"], "multi")
        inputs2 = swin_proc(images=crops, return_tensors="pt").to(swin_device, dtype=swin_dtype)
        with torch.no_grad():
            logits2 = swin_lora(**inputs2).logits.float().mean(dim=0, keepdim=True)
            prob2 = float((logits2 / 2.0).softmax(-1)[0, 1].item())
            diff2 = float(((logits2[0, 1] - logits2[0, 0]) / 2.0).item())
        ms2 = round((time.perf_counter() - t1) * 1000.0, 2)
        rec["models"]["swinv2_lora_tta"] = {"prob": prob2, "logit": diff2, "ms": ms2}

    print(f"SwinV2+LoRA peak VRAM: {_vram_mb():.1f} MiB", flush=True)
    del swin_lora, swin_base, swin_proc
    gc.collect()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()

    # ------------------------------------------------------------------
    # Save Raw Results & Print Detailed Summary Tables
    # ------------------------------------------------------------------
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps({"tamper_check": tamper_p1, "records": records}, indent=2), encoding="utf-8")

    model_keys = [
        "smaug",
        "raiw_v10",
        "detectra_1c",
        "detectra_tta",
        "thermostatic_1c",
        "thermostatic_tta",
        "tamarillo_1c",
        "tamarillo_tta",
        "swinv2_lora_1c",
        "swinv2_lora_tta",
    ]
    slices = ["ai_native", "ai_metadata_stripped", "ai_jpeg_q75", "real_screenshots", "real_other"]

    print("\n" + "=" * 120)
    print("PER-MODEL SUMMARY BY SLICE (AI recall >=50% | mean % | Real FPR >=50% | avg latency ms)")
    print("=" * 120)
    header = f"{'Model':<18} | " + " | ".join(f"{sl:<19}" for sl in slices) + " | Avg ms"
    print(header)
    print("-" * len(header))
    for mk in model_keys:
        cells = []
        lat_vals = []
        for sl in slices:
            sub = [r for r in records if r["slice"] == sl]
            probs = [r["models"][mk]["prob"] for r in sub]
            lat_vals.extend(r["models"][mk]["ms"] for r in sub)
            hits = sum(1 for p in probs if p >= 0.50)
            avg_p = (sum(probs) / len(probs)) * 100.0 if probs else 0.0
            cells.append(f"{hits:>2}/{len(sub):<2} ({avg_p:5.1f}%)   ")
        avg_ms = sum(lat_vals) / len(lat_vals)
        print(f"{mk:<18} | " + " | ".join(cells) + f" | {avg_ms:6.1f}")

    # Stage 0 & Stage 1 summary
    print("\n" + "=" * 120)
    print("STAGE 0 & STAGE 1 SIGNALS BY SLICE")
    print("=" * 120)
    for sl in slices:
        sub = [r for r in records if r["slice"] == sl]
        c2pa_ai = sum(1 for r in sub if r["stage1"]["c2pa_ai_asserted"] and r["stage1"]["c2pa_signature_valid"] and r["stage1"]["c2pa_hash_valid"])
        scr = sum(1 for r in sub if r["stage0"]["is_screenshot_or_graphic"])
        low = sum(1 for r in sub if r["stage0"]["low_res"])
        print(f"{sl:<22}: n={len(sub):>2} | verified_C2PA_AI={c2pa_ai:>2}/{len(sub):<2} | screenshot_graphic={scr:>2}/{len(sub):<2} | low_res={low:>2}/{len(sub):<2}")

    # Print per-image breakdown for raw + Metadata_stripped + screenshots + real_other
    print("\n" + "=" * 135)
    print("DETAILED PER-IMAGE SCORES (ai_native, user Metadata_stripped, real_screenshots, real_other) [%]")
    print("=" * 135)
    cols = ["smaug", "raiw_v10", "detectra_tta", "thermostatic_tta", "tamarillo_tta", "swinv2_lora_tta"]
    print(f"{'Slice':<17} {'Name':<48} {'Dom':<6} {'C2PA':<4} | " + " ".join(f"{c[:9]:>9}" for c in cols))
    print("-" * 135)
    for r in records:
        if "[mem-strip-png]" in r["name"] or "[mem-jpg-q75]" in r["name"]:
            continue
        dom = r["stage0"]["domain"][:6]
        c2 = "AI!" if r["stage1"]["c2pa_ai_asserted"] else ("PRES" if r["stage1"]["c2pa_present"] else "-")
        scores = " ".join(f"{r['models'][c]['prob']*100:8.2f}%" for c in cols)
        print(f"{r['slice']:<17} {r['name'][:48]:<48} {dom:<6} {c2:<4} | {scores}")

    print("\n" + "=" * 135)
    print("IN-MEMORY METADATA-STRIPPED PNG & JPEG Q75 AI IMAGES [%]")
    print("=" * 135)
    for r in records:
        if "[mem-strip-png]" in r["name"] or "[mem-jpg-q75]" in r["name"] or r["name"].startswith("Metadata_stripped/"):
            scores = " ".join(f"{r['models'][c]['prob']*100:8.2f}%" for c in cols)
            print(f"{r['slice']:<21} {r['name'][:54]:<54} | {scores}")


if __name__ == "__main__":
    main()
