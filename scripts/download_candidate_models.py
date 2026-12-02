"""Download candidate local AI-detection models into .local/models/ for offline benchmarking.

Reuses resumable multi-stream HTTPS Range downloads with LFS SHA-256 verification
so downloads stay reliable on throttled networks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from download_model import _download_file_resumable, _http_json

REPO_ROOT = Path(__file__).resolve().parent.parent
MODELS_ROOT = REPO_ROOT / ".local" / "models"

CANDIDATES: dict[str, dict[str, object]] = {
    "raiw-source-classify": {
        "repo": "wiltodelta/raiw-source-classify",
        "license": "Apache-2.0",
        "files": [
            "config.json",
            "multi-provider-source-v10.npz",
        ],
    },
    "detectra-openfake": {
        "repo": "s-gehring/detectra-openfake",
        "license": "CC-BY-NC-4.0",
        "files": [
            "model.onnx",
        ],
    },
    "commfor-frontier-2026-08": {
        "repo": "Thermostatic/community-forensics-frontier-detector-2026-08",
        "license": "MIT",
        "files": [
            "config.json",
            "calibrator.json",
            "community_forensics_frontier_fp16.onnx",
        ],
    },
    "forensics-guard-base": {
        "repo": "Tamarillo/ai-image-forensics-guard-base",
        "license": "Apache-2.0",
        "files": [
            "config.json",
            "preprocessor_config.json",
            "calibration.json",
            "model.safetensors",
        ],
    },
    "openfake-swinv2-base": {
        "repo": "bendavidsteel/openfake-swinv2-base",
        "license": "CC-BY-NC-4.0",
        "files": [
            "config.json",
            "preprocessor_config.json",
            "model.safetensors",
        ],
    },
    "openfake-swinv2-textgraphics-lora": {
        "repo": "bendavidsteel/openfake-swinv2-base-textgraphics-lora",
        "license": "CC-BY-NC-4.0",
        "files": [
            "adapter_config.json",
            "adapter_model.safetensors",
        ],
    },
}


def download_candidate(slug: str, workers: int = 4) -> dict[str, object]:
    spec = CANDIDATES[slug]
    repo = str(spec["repo"])
    wanted = set(spec["files"])  # type: ignore[arg-type]
    dest_dir = MODELS_ROOT / slug
    dest_dir.mkdir(parents=True, exist_ok=True)

    meta = _http_json(f"https://huggingface.co/api/models/{repo}")
    revision = str(meta.get("sha") or "main")  # type: ignore[union-attr]
    tree = _http_json(f"https://huggingface.co/api/models/{repo}/tree/{revision}?recursive=true")
    by_path = {str(e["path"]): e for e in tree if e.get("type") == "file"}  # type: ignore[union-attr]

    missing = sorted(wanted - set(by_path.keys()))
    if missing:
        raise RuntimeError(f"{repo} missing expected files: {missing}")

    print(f"=== {slug} ({repo}, rev={revision[:12]}, license={spec['license']}) ===", flush=True)
    files_meta: dict[str, dict[str, object]] = {}
    for rel_path in sorted(wanted):
        entry = by_path[rel_path]
        size = int(entry["size"])
        lfs_sha = (entry.get("lfs") or {}).get("oid")
        url = f"https://huggingface.co/{repo}/resolve/{revision}/{rel_path}"
        dest = dest_dir / rel_path
        _download_file_resumable(
            url=url,
            dest=dest,
            expected_size=size,
            expected_sha256=str(lfs_sha) if lfs_sha else None,
            workers=workers,
        )
        h = hashlib.sha256()
        with dest.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        files_meta[rel_path] = {"sha256": h.hexdigest(), "size": dest.stat().st_size}

    info = {
        "slug": slug,
        "repo": repo,
        "revision": revision,
        "license": spec["license"],
        "files": files_meta,
    }
    (dest_dir / "source_info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    return info


def main() -> None:
    parser = argparse.ArgumentParser(description="Download candidate local AI image detectors.")
    parser.add_argument("--only", nargs="*", choices=sorted(CANDIDATES.keys()), default=None)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    targets = args.only or list(CANDIDATES.keys())
    for slug in targets:
        download_candidate(slug, workers=args.workers)
    print("All candidate downloads verified.", flush=True)


if __name__ == "__main__":
    main()
