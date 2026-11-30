"""Pure-RAM bounded multipart reader and strict image validation.

Never uses Starlette/FastAPI UploadFile (SpooledTemporaryFile) so zero plaintext
image bytes are ever spilled to disk during validation or verification.
"""
from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass
from email.parser import BytesHeaderParser
from email.policy import default as email_policy

from fastapi import Request
from PIL import Image, ImageOps, UnidentifiedImageError

from app.core.config import Settings
from app.core.errors import AppError

ALLOWED_MIME_BY_PIL_FORMAT = {
    "JPEG": "image/jpeg",
    "PNG": "image/png",
    "WEBP": "image/webp",
}

_FILENAME_SAFE_RE = re.compile(r"[^A-Za-z0-9._ -]+")


@dataclass(frozen=True)
class MultipartField:
    name: str
    filename: str | None
    content_type: str | None
    data: bytes


@dataclass(frozen=True)
class ValidatedImage:
    raw_bytes: bytes
    pil_image: Image.Image
    original_filename: str
    detected_mime: str
    byte_size: int
    width_px: int
    height_px: int
    sha256_hex: str


def sanitize_filename(raw: str | None, fallback: str = "upload.bin") -> str:
    if not raw:
        return fallback
    # Strip directory components across Windows and POSIX separators
    base = raw.replace("\\", "/").split("/")[-1].strip()
    cleaned = _FILENAME_SAFE_RE.sub("_", base).strip(". ")
    if not cleaned:
        return fallback
    return cleaned[:255]


async def read_bounded_request_body(request: Request, max_bytes: int) -> bytes:
    """Stream request body into a bounded in-memory bytearray."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                raise AppError(413, "payload_too_large", f"Request exceeds maximum allowed size of {max_bytes} bytes.")
        except ValueError:
            raise AppError(400, "invalid_content_length", "Invalid Content-Length header.")

    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > max_bytes:
            raise AppError(413, "payload_too_large", f"Request exceeds maximum allowed size of {max_bytes} bytes.")
        buf.extend(chunk)
    return bytes(buf)


def parse_multipart_in_memory(content_type_header: str, body: bytes) -> dict[str, MultipartField]:
    """Parse multipart/form-data strictly in memory preserving exact binary payloads."""
    if not content_type_header or "multipart/form-data" not in content_type_header.lower():
        raise AppError(415, "unsupported_media_type", "Expected multipart/form-data request.")

    header_msg = BytesHeaderParser(policy=email_policy).parsebytes(
        b"Content-Type: " + content_type_header.encode("latin-1", errors="ignore") + b"\r\n\r\n"
    )
    boundary = header_msg.get_boundary()
    if not boundary:
        raise AppError(400, "invalid_multipart", "Missing multipart boundary.")

    delim = b"--" + boundary.encode("latin-1")
    raw_parts = body.split(delim)
    fields: dict[str, MultipartField] = {}

    for part in raw_parts[1:]:
        if part.startswith(b"--"):
            break
        if part.startswith(b"\r\n"):
            part = part[2:]
        elif part.startswith(b"\n"):
            part = part[1:]
        else:
            continue

        sep_idx = part.find(b"\r\n\r\n")
        sep_len = 4
        if sep_idx == -1:
            sep_idx = part.find(b"\n\n")
            sep_len = 2
        if sep_idx == -1:
            continue

        raw_headers = part[:sep_idx]
        payload = part[sep_idx + sep_len :]
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        elif payload.endswith(b"\n"):
            payload = payload[:-1]

        parsed_headers = BytesHeaderParser(policy=email_policy).parsebytes(raw_headers + b"\r\n\r\n")
        cd = parsed_headers.get("Content-Disposition")
        if not cd:
            continue
        field_name = parsed_headers.get_param("name", header="content-disposition")
        if not field_name:
            continue
        filename = parsed_headers.get_filename()
        part_ct = parsed_headers.get_content_type() if parsed_headers.get("Content-Type") else None
        fields[str(field_name)] = MultipartField(
            name=str(field_name),
            filename=str(filename) if filename is not None else None,
            content_type=str(part_ct) if part_ct is not None else None,
            data=payload,
        )
    return fields


def _has_allowed_magic_bytes(raw: bytes) -> bool:
    if len(raw) < 12:
        return False
    # JPEG: FF D8 FF
    if raw.startswith(b"\xff\xd8\xff"):
        return True
    # PNG: 89 50 4E 47 0D 0A 1A 0A
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    # WebP: RIFF....WEBP
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return True
    return False


def validate_image_bytes(
    *,
    raw_bytes: bytes,
    filename: str | None,
    settings: Settings,
) -> ValidatedImage:
    """Validate magic bytes, size, pixel/dimension bounds, and decode fully in RAM."""
    if not raw_bytes:
        raise AppError(400, "empty_upload", "Uploaded image file is empty.")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise AppError(
            413,
            "file_too_large",
            f"Image exceeds maximum size of {settings.max_upload_bytes} bytes.",
        )
    if not _has_allowed_magic_bytes(raw_bytes):
        raise AppError(
            415,
            "unsupported_image_type",
            "Only valid JPEG, PNG, and WebP images are accepted.",
        )

    prev_limit = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = settings.max_image_pixels
    try:
        img = Image.open(io.BytesIO(raw_bytes))
        fmt = (img.format or "").upper()
        if fmt not in ALLOWED_MIME_BY_PIL_FORMAT:
            raise AppError(
                415,
                "unsupported_image_type",
                "Only valid JPEG, PNG, and WebP images are accepted.",
            )
        width, height = img.size
        if width <= 0 or height <= 0:
            raise AppError(400, "invalid_image", "Image has invalid dimensions.")
        if width > settings.max_image_dimension or height > settings.max_image_dimension:
            raise AppError(
                422,
                "image_dimensions_too_large",
                f"Image dimensions ({width}x{height}) exceed max side {settings.max_image_dimension} px.",
            )
        if width * height > settings.max_image_pixels:
            raise AppError(
                422,
                "image_pixels_too_large",
                f"Image resolution exceeds {settings.max_image_pixels} pixels.",
            )
        # Force full pixel decode to catch truncated/malformed streams before model inference
        img.load()
        oriented = ImageOps.exif_transpose(img).convert("RGB")
        out_w, out_h = oriented.size
        if out_w > settings.max_image_dimension or out_h > settings.max_image_dimension:
            raise AppError(
                422,
                "image_dimensions_too_large",
                f"Image dimensions exceed max side {settings.max_image_dimension} px.",
            )
    except AppError:
        raise
    except Image.DecompressionBombError as exc:
        raise AppError(422, "decompression_bomb", "Image exceeds safe pixel decompression limits.") from exc
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise AppError(400, "invalid_image", f"Corrupt or unreadable image data: {exc}") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = prev_limit

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    return ValidatedImage(
        raw_bytes=raw_bytes,
        pil_image=oriented,
        original_filename=sanitize_filename(filename, fallback=f"image.{fmt.lower()}"),
        detected_mime=ALLOWED_MIME_BY_PIL_FORMAT[fmt],
        byte_size=len(raw_bytes),
        width_px=width,
        height_px=height,
        sha256_hex=sha256_hex,
    )
