"""Download abacusai/Smaug-AI-Image-Detector locally via resumable multi-stream HTTPS
and pin every file's SHA-256 checksum into backend/model_manifest.json.

Supports:
- Automatic resume of partially downloaded files (.part + .chunks.json)
- LFS SHA-256 verification per file
- --manifest-only to generate backend/model_manifest.json from manually placed weights
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB range chunks for fast throughput and clean resume


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _http_json(url: str) -> object:
    req = urllib.request.Request(url, headers={"User-Agent": "varmint-model-downloader/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _download_file_resumable(
    *,
    url: str,
    dest: Path,
    expected_size: int,
    expected_sha256: str | None,
    workers: int = 4,
) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size == expected_size:
        if expected_sha256 is None or _sha256_file(dest) == expected_sha256:
            print(f"  [skip] {dest.name} (already verified)")
            return

    # Small files (< 2 MB): single direct request
    if expected_size < 2 * 1024 * 1024:
        req = urllib.request.Request(url, headers={"User-Agent": "varmint-model-downloader/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read()
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_bytes(data)
        if expected_sha256 and _sha256_file(tmp) != expected_sha256:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"SHA-256 mismatch for {dest.name}")
        os.replace(tmp, dest)
        print(f"  [done] {dest.name} ({expected_size:,} B)")
        return

    # Resolve redirect once for range requests (re-resolved if signed CDN URL expires/403s)
    def _resolve_url() -> str:
        head_req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "varmint-model-downloader/1.0"})
        with urllib.request.urlopen(head_req, timeout=30) as resp:
            return resp.geturl()

    final_url = _resolve_url()
    url_lock = threading.Lock()

    part_path = dest.with_suffix(dest.suffix + ".part")
    state_path = dest.with_suffix(dest.suffix + ".chunks.json")

    total_chunks = (expected_size + CHUNK_BYTES - 1) // CHUNK_BYTES
    completed: set[int] = set()
    if part_path.exists() and part_path.stat().st_size == expected_size and state_path.exists():
        try:
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            if saved.get("size") == expected_size and saved.get("chunk_bytes") == CHUNK_BYTES:
                completed = set(int(x) for x in saved.get("completed", []))
        except Exception:
            completed = set()
    else:
        with part_path.open("wb") as fh:
            fh.truncate(expected_size)

    pending = [idx for idx in range(total_chunks) if idx not in completed]
    if pending:
        lock = threading.Lock()
        bytes_done = len(completed) * CHUNK_BYTES
        t_start = time.monotonic()
        session_bytes = 0

        def fetch_chunk(idx: int) -> None:
            nonlocal bytes_done, session_bytes, final_url
            start = idx * CHUNK_BYTES
            end = min(expected_size - 1, start + CHUNK_BYTES - 1)
            for attempt in range(5):
                try:
                    with url_lock:
                        target_url = final_url
                    req = urllib.request.Request(
                        target_url,
                        headers={
                            "User-Agent": "varmint-model-downloader/1.0",
                            "Range": f"bytes={start}-{end}",
                        },
                    )
                    with urllib.request.urlopen(req, timeout=60) as r:
                        chunk_data = r.read()
                    if len(chunk_data) != (end - start + 1):
                        raise IOError(f"Short read on chunk {idx}: {len(chunk_data)} != {end - start + 1}")
                    with lock:
                        with part_path.open("r+b") as fh:
                            fh.seek(start)
                            fh.write(chunk_data)
                        completed.add(idx)
                        bytes_done = min(expected_size, bytes_done + len(chunk_data))
                        session_bytes += len(chunk_data)
                        if len(completed) % 2 == 0 or len(completed) == total_chunks:
                            state_path.write_text(
                                json.dumps(
                                    {
                                        "size": expected_size,
                                        "chunk_bytes": CHUNK_BYTES,
                                        "completed": sorted(completed),
                                    }
                                ),
                                encoding="utf-8",
                            )
                            elapsed = max(0.1, time.monotonic() - t_start)
                            pct = (bytes_done / expected_size) * 100.0
                            kbps = (session_bytes / 1024.0) / elapsed
                            print(
                                f"  [{dest.name}] {pct:5.1f}% ({bytes_done / 1e6:.1f}/{expected_size / 1e6:.1f} MB, {kbps:.1f} KB/s)",
                                flush=True,
                            )
                    return
                except Exception as exc:
                    if attempt == 4:
                        raise RuntimeError(f"Chunk {idx} failed for {dest.name}: {exc}") from exc
                    if "401" in str(exc) or "403" in str(exc):
                        with url_lock:
                            final_url = _resolve_url()
                    time.sleep(1.5 * (attempt + 1))

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(fetch_chunk, pending))

    if expected_sha256:
        actual_sha = _sha256_file(part_path)
        if actual_sha != expected_sha256:
            raise RuntimeError(
                f"SHA-256 verification failed for {dest.name}: expected {expected_sha256}, got {actual_sha}"
            )
    os.replace(part_path, dest)
    state_path.unlink(missing_ok=True)
    print(f"  [verified] {dest.name} ({expected_size / 1e6:.1f} MB)")


def build_manifest(model_dir: Path, model_name: str, revision: str) -> dict:
    files: dict[str, dict[str, object]] = {}
    for p in sorted(model_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(model_dir).as_posix()
        if rel.startswith(".cache/") or rel.startswith(".huggingface/") or rel.endswith(".part") or rel.endswith(".chunks.json"):
            continue
        files[rel] = {
            "sha256": _sha256_file(p),
            "size": p.stat().st_size,
        }
    digest_map = {k: v["sha256"] for k, v in sorted(files.items())}
    canonical_map = json.dumps(digest_map, sort_keys=True, separators=(",", ":"))
    manifest_sha256 = hashlib.sha256(canonical_map.encode("utf-8")).hexdigest()
    return {
        "model_name": model_name,
        "revision": revision,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "manifest_sha256": manifest_sha256,
        "files": files,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Download and pin Smaug-AI-Image-Detector locally.")
    parser.add_argument("--model-name", default="abacusai/Smaug-AI-Image-Detector")
    parser.add_argument("--model-dir", default=str(REPO_ROOT / ".local" / "models" / "Smaug-AI-Image-Detector"))
    parser.add_argument("--manifest-out", default=str(REPO_ROOT / "backend" / "model_manifest.json"))
    parser.add_argument("--workers", type=int, default=4, help="Parallel HTTP range streams for large files.")
    parser.add_argument("--manifest-only", action="store_true", help="Skip download; verify & pin existing files.")
    args = parser.parse_args()

    model_dir = Path(args.model_dir).resolve()
    manifest_out = Path(args.manifest_out).resolve()
    model_dir.mkdir(parents=True, exist_ok=True)

    revision = "pinned-local"
    if not args.manifest_only:
        meta = _http_json(f"https://huggingface.co/api/models/{args.model_name}")
        revision = str(meta.get("sha") or "main")  # type: ignore[union-attr]
        tree = _http_json(
            f"https://huggingface.co/api/models/{args.model_name}/tree/{revision}?recursive=true"
        )
        print(f"Syncing {args.model_name} (revision={revision}) -> {model_dir}")
        for entry in tree:  # type: ignore[union-attr]
            if entry.get("type") != "file":
                continue
            rel_path = str(entry["path"])
            size = int(entry["size"])
            lfs_sha = (entry.get("lfs") or {}).get("oid")
            url = f"https://huggingface.co/{args.model_name}/resolve/{revision}/{rel_path}"
            _download_file_resumable(
                url=url,
                dest=model_dir / rel_path,
                expected_size=size,
                expected_sha256=str(lfs_sha) if lfs_sha else None,
                workers=args.workers,
            )

    cache_dir = model_dir / ".cache"
    if cache_dir.exists():
        shutil.rmtree(cache_dir)

    manifest = build_manifest(model_dir, args.model_name, revision)
    manifest_out.parent.mkdir(parents=True, exist_ok=True)
    manifest_out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {manifest_out} ({len(manifest['files'])} files, manifest_sha256={manifest['manifest_sha256']})")


if __name__ == "__main__":
    main()
