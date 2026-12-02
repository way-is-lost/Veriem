"""Generate and pin SHA-256 checksums for Varmint's multi-model local ensemble into backend/ensemble_manifest.json."""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_COMPONENTS = [
    {
        "id": "commfor-frontier-2026-08",
        "repo": "Thermostatic/community-forensics-frontier-detector-2026-08",
        "license": "MIT",
        "subdir": "commfor-frontier-2026-08",
    },
    {
        "id": "raiw-source-classify",
        "repo": "wiltodelta/raiw-source-classify",
        "license": "Apache-2.0",
        "subdir": "raiw-source-classify",
    },
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_ensemble_manifest(models_root: Path, components: list[dict[str, str]] | None = None) -> dict:
    comps = components or DEFAULT_COMPONENTS
    pinned_models: list[dict] = []
    combined_digests: dict[str, str] = {}

    for comp in comps:
        subdir = comp["subdir"]
        comp_dir = models_root / subdir
        if not comp_dir.is_dir():
            raise FileNotFoundError(f"Ensemble component directory missing: {comp_dir}")

        source_info_path = comp_dir / "source_info.json"
        revision = "pinned-local"
        if source_info_path.exists():
            try:
                revision = str(json.loads(source_info_path.read_text(encoding="utf-8")).get("revision", "pinned-local"))
            except Exception:
                revision = "pinned-local"

        files: dict[str, dict[str, object]] = {}
        for p in sorted(comp_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(comp_dir).as_posix()
            if rel.startswith(".cache/") or rel.endswith(".part") or rel.endswith(".chunks.json"):
                continue
            digest = _sha256_file(p)
            files[rel] = {"sha256": digest, "size": p.stat().st_size}
            combined_digests[f"{subdir}/{rel}"] = digest

        if not files:
            raise RuntimeError(f"No model files found in {comp_dir}")

        pinned_models.append(
            {
                "id": comp["id"],
                "repo": comp["repo"],
                "license": comp["license"],
                "revision": revision,
                "subdir": subdir,
                "files": files,
            }
        )

    canonical_map = json.dumps(combined_digests, sort_keys=True, separators=(",", ":"))
    manifest_sha256 = hashlib.sha256(canonical_map.encode("utf-8")).hexdigest()
    version_tag = "+".join(m["revision"][:8] for m in pinned_models)

    return {
        "schema_version": 2,
        "ensemble_name": "varmint/ensemble-commfor2026-raiw10",
        "ensemble_version": f"v2-{version_tag}",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "manifest_sha256": manifest_sha256,
        "models": pinned_models,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Pin SHA-256 checksums for Varmint detection ensemble.")
    parser.add_argument("--models-root", default=str(REPO_ROOT / ".local" / "models"))
    parser.add_argument("--manifest-out", default=str(REPO_ROOT / "backend" / "ensemble_manifest.json"))
    args = parser.parse_args()

    models_root = Path(args.models_root).resolve()
    manifest_out = Path(args.manifest_out).resolve()
    manifest = build_ensemble_manifest(models_root)
    manifest_out.parent.mkdir(parents=True, exist_ok=True)
    manifest_out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    total_files = sum(len(m["files"]) for m in manifest["models"])
    print(f"Wrote {manifest_out} ({len(manifest['models'])} models, {total_files} files, manifest_sha256={manifest['manifest_sha256']})")


if __name__ == "__main__":
    main()
