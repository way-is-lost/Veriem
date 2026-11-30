"""Render .local/nginx/nginx.conf from infra/nginx/nginx.conf.template and .env."""
from __future__ import annotations

import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _parse_env(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        data[k.strip()] = v.strip()
    return data


def render_nginx_conf() -> Path:
    env = _parse_env(REPO_ROOT / ".env.example")
    env.update(_parse_env(REPO_ROOT / ".env"))

    local_dir = (REPO_ROOT / env.get("LOCAL_DATA_DIR", ".local")).resolve()
    nginx_runtime = local_dir / "nginx"
    logs_dir = nginx_runtime / "logs"
    temp_dir = nginx_runtime / "temp"
    for sub in (
        logs_dir,
        temp_dir,
        temp_dir / "client_body_temp",
        temp_dir / "proxy_temp",
        temp_dir / "fastcgi_temp",
        temp_dir / "uwsgi_temp",
        temp_dir / "scgi_temp",
    ):
        sub.mkdir(parents=True, exist_ok=True)

    nginx_bin = Path(env.get("NGINX_BIN", "C:/nginx/nginx.exe"))
    if not nginx_bin.exists():
        found = shutil.which("nginx")
        if found:
            nginx_bin = Path(found)
    mime_types = nginx_bin.parent / "conf" / "mime.types"
    if not mime_types.exists():
        raise FileNotFoundError(f"Nginx mime.types not found at {mime_types}")

    pki_leaf = (REPO_ROOT / env.get("PKI_DIR", ".local/pki")).resolve() / "leaf"
    frontend_dist = (REPO_ROOT / "frontend" / "dist").resolve()

    replacements = {
        "{{NGINX_PID}}": (nginx_runtime / "nginx.pid").as_posix(),
        "{{NGINX_ERROR_LOG}}": (logs_dir / "error.log").as_posix(),
        "{{NGINX_ACCESS_LOG}}": (logs_dir / "access.log").as_posix(),
        "{{NGINX_MIME_TYPES}}": mime_types.as_posix(),
        "{{NGINX_CLIENT_BODY_TEMP}}": (temp_dir / "client_body_temp").as_posix(),
        "{{NGINX_PROXY_TEMP}}": (temp_dir / "proxy_temp").as_posix(),
        "{{NGINX_FASTCGI_TEMP}}": (temp_dir / "fastcgi_temp").as_posix(),
        "{{NGINX_UWSGI_TEMP}}": (temp_dir / "uwsgi_temp").as_posix(),
        "{{NGINX_SCGI_TEMP}}": (temp_dir / "scgi_temp").as_posix(),
        "{{APP_HOST}}": env.get("APP_HOST", "127.0.0.1"),
        "{{APP_PORT}}": env.get("APP_PORT", "8000"),
        "{{NGINX_HTTP_PORT}}": env.get("NGINX_HTTP_PORT", "8080"),
        "{{NGINX_HTTPS_PORT}}": env.get("NGINX_HTTPS_PORT", "8443"),
        "{{NGINX_SERVER_NAME}}": env.get("NGINX_SERVER_NAME", "localhost"),
        "{{NGINX_FULLCHAIN_CRT}}": (pki_leaf / "nginx.fullchain.crt").as_posix(),
        "{{NGINX_KEY}}": (pki_leaf / "nginx.key").as_posix(),
        "{{FRONTEND_DIST}}": frontend_dist.as_posix(),
    }

    template = (REPO_ROOT / "infra" / "nginx" / "nginx.conf.template").read_text(encoding="utf-8")
    rendered = template
    for key, val in replacements.items():
        rendered = rendered.replace(key, val)

    out_path = nginx_runtime / "nginx.conf"
    out_path.write_text(rendered, encoding="utf-8")
    print(f"Rendered Nginx configuration -> {out_path}")
    return out_path


if __name__ == "__main__":
    render_nginx_conf()
