from __future__ import annotations

import asyncio
import hashlib
import inspect
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Protocol

from PIL import Image


class ModelIntegrityError(RuntimeError):
    """Raised when local model files fail pinned SHA-256 verification."""


class QueueFullError(RuntimeError):
    """Raised when the bounded inference queue is saturated."""


@dataclass(frozen=True)
class DetectionResult:
    ai_probability: float
    model_name: str
    model_version: str
    model_checksum_sha256: str
    device: str
    dtype: str
    latency_ms: float
    content_domain: str = "photo"
    provenance: dict[str, Any] | None = None
    signals: dict[str, Any] | None = None
    warnings: tuple[str, ...] = ()


class ImageDetector(Protocol):
    device: str
    dtype_name: str
    model_name: str
    model_version: str
    manifest_sha256: str

    def predict(
        self,
        image: Image.Image,
        *,
        raw_bytes: bytes | None = None,
        detected_mime: str | None = None,
    ) -> DetectionResult:
        ...


class StubDetector:
    """Explicit development-only stub detector (never enabled in production)."""

    device = "stub-dev"
    dtype_name = "none"
    model_name = "abacusai/Smaug-AI-Image-Detector (dev-stub)"
    model_version = "dev-stub-v1"
    manifest_sha256 = "0" * 64

    def predict(
        self,
        image: Image.Image,
        *,
        raw_bytes: bytes | None = None,
        detected_mime: str | None = None,
    ) -> DetectionResult:
        t0 = time.perf_counter()
        thumb = image.convert("RGB").resize((32, 32))
        digest = hashlib.sha256(thumb.tobytes()).digest()
        prob = (int.from_bytes(digest[:2], "big") % 10000) / 10000.0
        return DetectionResult(
            ai_probability=prob,
            model_name=self.model_name,
            model_version=self.model_version,
            model_checksum_sha256=self.manifest_sha256,
            device=self.device,
            dtype=self.dtype_name,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )


class InferenceQueue:
    """Offloads inference onto a dedicated worker pool with bounded queue depth."""

    def __init__(self, detector: ImageDetector, *, max_workers: int = 1, max_queue: int = 8) -> None:
        if max_workers < 1:
            raise ValueError("max_workers must be >= 1")
        if max_queue < 0:
            raise ValueError("max_queue must be >= 0")
        self._detector = detector
        sig = inspect.signature(detector.predict)
        self._accepts_raw = (
            "raw_bytes" in sig.parameters
            or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        )
        self._max_in_flight = max_workers + max_queue
        self._in_flight = 0
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="varmint-infer")

    @property
    def in_flight(self) -> int:
        with self._lock:
            return self._in_flight

    def _invoke(
        self,
        image: Image.Image,
        raw_bytes: bytes | None,
        detected_mime: str | None,
    ) -> DetectionResult:
        if self._accepts_raw:
            return self._detector.predict(
                image,
                raw_bytes=raw_bytes,
                detected_mime=detected_mime,
            )
        return self._detector.predict(image)

    async def submit(
        self,
        image: Image.Image,
        *,
        raw_bytes: bytes | None = None,
        detected_mime: str | None = None,
    ) -> DetectionResult:
        with self._lock:
            if self._in_flight >= self._max_in_flight:
                raise QueueFullError("Inference queue is currently full; retry shortly.")
            self._in_flight += 1

        try:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(
                self._executor,
                self._invoke,
                image,
                raw_bytes,
                detected_mime,
            )
        finally:
            with self._lock:
                self._in_flight -= 1

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True, cancel_futures=False)
