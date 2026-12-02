"""Stage 1: Deterministic in-memory C2PA cryptographic & container metadata inspection.

All inspection runs strictly on in-memory bytes / BytesIO streams (zero temp files).
Missing EXIF is treated as neutral context, never as proof of synthetic origin.
SynthID verification is never claimed (watermark_truth remains "unknown").
"""
from __future__ import annotations

import io
import json
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any

import c2pa
from PIL import Image

_AI_DIGITAL_SOURCE_TOKENS = (
    "trainedalgorithmicmedia",
    "compositewithtrainedalgorithmicmedia",
    "compositesynthetic",
    "algorithmicmedia",
    "algorithmicallyenhanced",
    "generativeai",
)

_AI_AGENT_KEYWORDS = (
    "gpt-image",
    "chatgpt",
    "openai",
    "dall-e",
    "recraft",
    "imagen",
    "gemini",
    "midjourney",
    "flux",
    "stable diffusion",
    "comfyui",
    "seedream",
)


@dataclass(frozen=True)
class ProvenanceResult:
    c2pa_present: bool = False
    c2pa_signature_valid: bool = False
    c2pa_hash_valid: bool = False
    c2pa_tampered: bool = False
    c2pa_ai_asserted: bool = False
    digital_source_type: str | None = None
    claim_generator: str | None = None
    validation_errors: tuple[str, ...] = ()
    raw_ai_markers: tuple[str, ...] = ()
    exif_camera: str | None = None
    watermark_truth: str = "unknown"
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def verified_ai_provenance(self) -> bool:
        return (
            self.c2pa_present
            and self.c2pa_ai_asserted
            and self.c2pa_signature_valid
            and self.c2pa_hash_valid
            and not self.c2pa_tampered
            and not self.validation_errors
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "c2pa_present": self.c2pa_present,
            "c2pa_signature_valid": self.c2pa_signature_valid,
            "c2pa_hash_valid": self.c2pa_hash_valid,
            "c2pa_tampered": self.c2pa_tampered,
            "c2pa_ai_asserted": self.c2pa_ai_asserted,
            "verified_ai_provenance": self.verified_ai_provenance,
            "digital_source_type": self.digital_source_type,
            "claim_generator": self.claim_generator,
            "validation_errors": list(self.validation_errors),
            "raw_ai_markers": list(self.raw_ai_markers),
            "exif_camera": self.exif_camera,
            "watermark_truth": self.watermark_truth,
        }


def _scan_raw_container_markers(raw_bytes: bytes) -> list[str]:
    hits: list[str] = []
    for pat in (
        b"trainedAlgorithmicMedia",
        b"compositeWithTrainedAlgorithmicMedia",
        b"compositeSynthetic",
        b"Made with Google AI",
    ):
        if pat in raw_bytes:
            hits.append(f"iptc:{pat.decode('ascii', errors='ignore')}")

    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        total = len(raw_bytes)
        while pos + 8 <= total:
            ln = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
            ct = raw_bytes[pos + 4 : pos + 8]
            end = pos + 8 + ln
            if end + 4 > total:
                break
            data = raw_bytes[pos + 8 : end]
            if ct in (b"tEXt", b"iTXt", b"zTXt"):
                text = ""
                if ct == b"zTXt" and b"\x00" in data:
                    try:
                        k, rest = data.split(b"\x00", 1)
                        # Cap decompressed zTXt payload at 64 KiB to prevent PNG zip bombs
                        decomp = zlib.decompressobj().decompress(rest[1:], 65_536)
                        text = k.decode("utf-8", errors="ignore") + " " + decomp.decode("utf-8", errors="ignore")
                    except Exception:
                        text = data.decode("utf-8", errors="ignore")
                else:
                    text = data.decode("utf-8", errors="ignore")
                low = text.lower()
                for kw in _AI_AGENT_KEYWORDS + ("trainedalgorithmicmedia", "compositesynthetic"):
                    if kw in low:
                        hits.append(f"png:{ct.decode('ascii')}:{kw}")
                        break
            pos = end + 4

    # Deduplicate preserving order
    return list(dict.fromkeys(hits))


def inspect_provenance(raw_bytes: bytes | None, detected_mime: str | None) -> ProvenanceResult:
    """Inspect C2PA JUMBF, raw container chunks/XMP, and weak EXIF camera tags in RAM."""
    if not raw_bytes:
        return ProvenanceResult()

    c2pa_present = False
    sig_valid = False
    hash_valid = False
    tampered = False
    ai_asserted = False
    digital_source_type: str | None = None
    claim_generator: str | None = None
    validation_errors: list[str] = []

    mime = detected_mime or "application/octet-stream"
    try:
        with c2pa.Reader(mime, io.BytesIO(raw_bytes)) as reader:
            store = json.loads(reader.json())
        c2pa_present = True
        active_id = store.get("active_manifest")
        manifest = (store.get("manifests") or {}).get(active_id, {}) if active_id else {}

        gen_info = manifest.get("claim_generator_info") or []
        if isinstance(gen_info, list) and gen_info:
            claim_generator = str(gen_info[0].get("name") or "") or None
        elif manifest.get("claim_generator"):
            claim_generator = str(manifest["claim_generator"])

        val_status = store.get("validation_status") or []
        val_results = (store.get("validation_results") or {}).get("activeManifest") or {}
        succ_codes = {str(item.get("code", "")) for item in (val_results.get("success") or [])}
        fail_codes = {str(item.get("code", "")) for item in (val_results.get("failure") or [])}
        status_codes = {str(item.get("code", "")) for item in val_status}

        all_fail = fail_codes | status_codes
        sig_valid = ("claimSignature.validated" in succ_codes) and not any(
            "claimsignature" in c.lower() and ("invalid" in c.lower() or "mismatch" in c.lower())
            for c in all_fail
        )
        hash_mismatch = any(
            "mismatch" in c.lower() or "claimsignature.invalid" in c.lower()
            for c in all_fail
        )
        hash_valid = (
            ("assertion.dataHash.match" in succ_codes or "assertion.bmffHash.match" in succ_codes)
            and not hash_mismatch
        )
        tampered = bool(hash_mismatch)
        validation_errors = sorted(c for c in all_fail if c and c != "signingCredential.untrusted")

        for assertion in manifest.get("assertions") or []:
            blob = json.dumps(assertion.get("data", {})).lower()
            for tok in _AI_DIGITAL_SOURCE_TOKENS:
                if tok in blob:
                    digital_source_type = digital_source_type or tok
                    ai_asserted = True
                    break
            if "softwareagent" in blob and any(kw in blob for kw in _AI_AGENT_KEYWORDS):
                ai_asserted = True
    except Exception:
        # No valid C2PA manifest found (common for stripped/standard photos)
        pass

    raw_markers = _scan_raw_container_markers(raw_bytes)

    exif_camera: str | None = None
    try:
        with Image.open(io.BytesIO(raw_bytes)) as im:
            exif = im.getexif()
            make = exif.get(271)
            model = exif.get(272)
            if make or model:
                exif_camera = f"{make or ''} {model or ''}".strip() or None
    except Exception:
        pass

    return ProvenanceResult(
        c2pa_present=c2pa_present,
        c2pa_signature_valid=sig_valid,
        c2pa_hash_valid=hash_valid,
        c2pa_tampered=tampered,
        c2pa_ai_asserted=ai_asserted,
        digital_source_type=digital_source_type,
        claim_generator=claim_generator,
        validation_errors=tuple(validation_errors),
        raw_ai_markers=tuple(raw_markers),
        exif_camera=exif_camera,
        watermark_truth="unknown",
    )
