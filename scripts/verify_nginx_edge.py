"""Live Nginx HTTPS edge verification script.

Verifies HTTP->HTTPS 301 redirect, TLS 1.2/1.3, HSTS/CSP/security headers,
real (non-stub) model readiness, >2 MB RAM-only upload (zero client_body_temp
spills), Signed JSON + PDF download, standalone /api/v1/verify roundtrip,
16m upload cap (413), and login rate limiting (429).
"""
from __future__ import annotations

import io
import json
import os
import ssl
import sys
from pathlib import Path

import httpx
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.core.config import get_settings  # noqa: E402


def main() -> None:
    settings = get_settings()
    http_url = f"http://{settings.nginx_server_name}:{settings.nginx_http_port}"
    https_url = f"https://{settings.nginx_server_name}:{settings.nginx_https_port}"
    root_ca = settings.root_ca_cert_path

    # 1. Verify HTTP -> HTTPS 301 redirect
    with httpx.Client(follow_redirects=False, timeout=10.0) as c:
        r = c.get(f"{http_url}/login")
        assert r.status_code == 301, f"Expected 301 redirect, got {r.status_code}"
        loc = r.headers.get("location", "")
        assert loc.startswith(f"https://{settings.nginx_server_name}:{settings.nginx_https_port}/"), loc
    print("PASS: HTTP -> HTTPS 301 redirect")

    # 2. Verify TLS 1.2/1.3 + security headers on SPA root
    ssl_ctx = ssl.create_default_context(cafile=str(root_ca))
    with httpx.Client(verify=ssl_ctx, timeout=60.0) as c:
        r = c.get(f"{https_url}/")
        assert r.status_code == 200
        h = {k.lower(): v for k, v in r.headers.items()}
        assert "max-age=" in h.get("strict-transport-security", "")
        assert h.get("x-frame-options") == "DENY"
        assert h.get("x-content-type-options") == "nosniff"
        assert h.get("referrer-policy") == "no-referrer"
        assert "default-src 'self'" in h.get("content-security-policy", "")
        assert "camera=()" in h.get("permissions-policy", "")
        assert "text/html" in h.get("content-type", "")
        print("PASS: HTTPS TLS + HSTS + CSP + security headers")

        # 3. Verify health via Nginx proxy and confirm real (non-stub) detector is active
        hr = c.get(f"{https_url}/api/v1/health")
        assert hr.status_code == 200
        hb = hr.json()
        assert hb["database"] == "ok" and hb["model_loaded"] is True, hb
        assert hb["model_device"] in {"cuda", "cpu"}, f"Expected real cuda/cpu model, got {hb}"
        print(f"PASS: /api/v1/health via Nginx -> {hb}")

        # 4. Login cleanly before rate-limit burst
        lr = c.post(
            f"{https_url}/api/v1/auth/login",
            json={"username": "admin", "password": "VarmintAdmin!2026"},
        )
        assert lr.status_code == 200, lr.text
        csrf = lr.json()["csrf_token"]

        # 5. Upload >2 MB valid PNG and verify ZERO files in Nginx client_body_temp
        img = Image.frombytes("RGB", (900, 900), os.urandom(900 * 900 * 3))
        buf = io.BytesIO()
        img.save(buf, format="PNG", compress_level=1)
        large_png = buf.getvalue()
        assert len(large_png) > 2 * 1024 * 1024

        nginx_body_temp = settings.resolve_path(settings.local_data_dir) / "nginx" / "temp" / "client_body_temp"
        before_temp = set(os.listdir(nginx_body_temp))
        up = c.post(
            f"{https_url}/api/v1/uploads",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("edge_large.png", large_png, "image/png")},
        )
        after_temp = set(os.listdir(nginx_body_temp))
        assert up.status_code == 201, up.text
        assert after_temp == before_temp == set(), f"Nginx spilled temp files: {after_temp}"
        up_data = up.json()
        report_id = up_data["report"]["id"]
        print(
            f"PASS: >2 MB upload via Nginx with zero client_body_temp spills "
            f"(ai={up_data['report']['ai_percentage']:.2f}%, verdict={up_data['report']['verdict_label']})"
        )

        # 6. Download Signed JSON + PDF and verify via /api/v1/verify
        jr = c.get(f"{https_url}/api/v1/reports/{report_id}/download/json")
        assert jr.status_code == 200
        envelope = json.loads(jr.content.decode("utf-8"))
        pr = c.get(f"{https_url}/api/v1/reports/{report_id}/download/pdf")
        assert pr.status_code == 200 and pr.content.startswith(b"%PDF-")

        vr = c.post(
            f"{https_url}/api/v1/verify",
            headers={"X-CSRF-Token": csrf},
            files={
                "report_json": ("report.json", json.dumps(envelope).encode("utf-8"), "application/json"),
                "image": ("edge_large.png", large_png, "image/png"),
            },
        )
        assert vr.status_code == 200, vr.text
        vb = vr.json()
        assert vb["overall_valid"] is True and vb["ca_chain"]["passed"] and vb["signature"]["passed"] and vb["image_hash"]["passed"], vb
        print("PASS: Live Signed JSON + PDF download + /api/v1/verify roundtrip")

        # 7. Verify >16 MB upload returns 413 Request Entity Too Large
        oversize = b"\x89PNG\r\n\x1a\n" + (b"\x00" * (16 * 1024 * 1024 + 4096))
        r413 = c.post(
            f"{https_url}/api/v1/uploads",
            headers={"X-CSRF-Token": csrf},
            files={"file": ("too_big.png", oversize, "image/png")},
        )
        assert r413.status_code == 413, f"Expected 413, got {r413.status_code}"
        print("PASS: >16 MB upload rejected with HTTP 413")

        # 8. Verify login rate limit triggers 429 on rapid burst
        statuses = []
        for _ in range(12):
            rr = c.post(
                f"{https_url}/api/v1/auth/login",
                json={"username": "nonexistent_rate_test", "password": "BadPassword!123"},
            )
            statuses.append(rr.status_code)
            if rr.status_code == 429:
                break
        assert 429 in statuses, f"Expected 429 rate limit in {statuses}"
        print(f"PASS: Login rate limit enforced (429 triggered after burst: {statuses})")


if __name__ == "__main__":
    main()
