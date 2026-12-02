"""Stage 0: Pure in-memory content domain & resolution classifier.

Separates born-digital UI screenshots/graphics and ultra-low-resolution crops
from natural photographic and synthetic-render inputs before downstream fusion.
"""
from __future__ import annotations

import io
from dataclasses import dataclass

import numpy as np
from PIL import Image, ImageOps


@dataclass(frozen=True)
class DomainAssessment:
    domain: str  # "photo" | "screenshot_or_graphic" | "low_res"
    width_px: int
    height_px: int
    has_alpha: bool
    is_low_resolution: bool
    is_screenshot_or_graphic: bool
    flat_pixel_ratio: float
    unique_quantized_colors: int


def _detect_alpha_channel(image: Image.Image, raw_bytes: bytes | None, has_alpha: bool | None) -> bool:
    if has_alpha is not None:
        return bool(has_alpha)
    if "A" in image.getbands():
        return True
    if raw_bytes is not None:
        try:
            with Image.open(io.BytesIO(raw_bytes)) as raw_im:
                return "A" in raw_im.getbands()
        except Exception:
            return False
    return False


def classify_content_domain(
    image: Image.Image,
    *,
    raw_bytes: bytes | None = None,
    has_alpha: bool | None = None,
) -> DomainAssessment:
    """Classify an in-memory image as photo, screenshot_or_graphic, or low_res."""
    w, h = image.size
    alpha_present = _detect_alpha_channel(image, raw_bytes, has_alpha)
    is_low_res = min(w, h) < 256

    rgb = ImageOps.exif_transpose(image)
    if rgb.mode != "RGB":
        rgb = rgb.convert("RGB")
    thumb = rgb.copy()
    thumb.thumbnail((512, 512), Image.Resampling.BILINEAR)
    arr = np.asarray(thumb, dtype=np.int16)

    if arr.shape[0] < 2 or arr.shape[1] < 2:
        flat_ratio = 1.0
        unique_q = 1
    else:
        dx = np.abs(arr[:, 1:, :] - arr[:, :-1, :]).max(axis=2)
        dy = np.abs(arr[1:, :, :] - arr[:-1, :, :]).max(axis=2)
        flat_x = float((dx == 0).mean())
        flat_y = float((dy == 0).mean())
        flat_ratio = 0.5 * (flat_x + flat_y)

        q = (arr // 16).astype(np.int32)
        packed = (q[:, :, 0] << 8) | (q[:, :, 1] << 4) | q[:, :, 2]
        unique_q = int(np.unique(packed).size)

    is_screenshot = bool(
        (flat_ratio >= 0.55)
        or (alpha_present and flat_ratio >= 0.30)
        or (unique_q <= 160 and flat_ratio >= 0.25)
    )

    if is_low_res:
        domain = "low_res"
    elif is_screenshot:
        domain = "screenshot_or_graphic"
    else:
        domain = "photo"

    return DomainAssessment(
        domain=domain,
        width_px=w,
        height_px=h,
        has_alpha=alpha_present,
        is_low_resolution=is_low_res,
        is_screenshot_or_graphic=is_screenshot,
        flat_pixel_ratio=round(flat_ratio, 4),
        unique_quantized_colors=unique_q,
    )
