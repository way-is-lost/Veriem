"""Initialize and start a project-local PostgreSQL 18 cluster with strict TLS.

Creates:
- .env (if missing, populated from .env.example with generated passwords)
- .local/pgdata/ cluster listening on 127.0.0.1:5433 with ssl=on & hostssl only
- Roles: varmint_migrator (schema owner) and varmint_app (least-privilege runtime)
- Databases: varmint and varmint_test
"""
from __future__ import annotations

import argparse
import os
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def _parse_env_file(path: Path) -> dict[str, str]:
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


def _ensure_env_file() -> dict[str, str]:
    env_path = ROOT_DIR / ".env"
    example_path = ROOT_DIR / ".env.example"
    if not env_path.exists():
        lines = example_path.read_text(encoding="utf-8").splitlines()
        out: list[str] = []
        replacements = {
            "PG_APP_PASSWORD": secrets.token_urlsafe(24),
            "PG_MIGRATOR_PASSWORD": secrets.token_urlsafe(24),
            "PG_SUPERUSER_PASSWORD": secrets.token_urlsafe(24),
        }
        for line in lines:
            if "=" in line and not line.strip().startswith("#"):
                k, _ = line.split("=", 1)
                if k in replacements:
                    out.append(f"{k}={replacements[k]}")
                    continue
            out.append(line)
        env_path.write_text("\n".join(out) + "\n", encoding="utf-8")
        print(f"Created {env_path} with generated database credentials.")
    return _parse_env_file(env_path)


def _pg_tool(bin_dir: str, name: str) -> str:
    exe = f"{name}.exe" if os.name == "nt" else name
    candidate = Path(bin_dir) / exe
    if candidate.exists():
        return str(candidate)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"PostgreSQL tool {name} not found in {bin_dir} or PATH")


def _run(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    res = subprocess.run(cmd, cwd=str(ROOT_DIR), env=merged_env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def init_db(force: bool = False) -> None:
    cfg = _ensure_env_file()
    bin_dir = cfg.get("POSTGRES_BIN_DIR", r"C:\Program Files\PostgreSQL\18\bin")
    pg_host = cfg.get("PGHOST", "127.0.0.1")
    pg_port = cfg.get("PGPORT", "5433")
    pg_super = cfg.get("PG_SUPERUSER", "postgres")
    pg_super_pw = cfg["PG_SUPERUSER_PASSWORD"]
    pg_migrator = cfg.get("PG_MIGRATOR_USER", "varmint_migrator")
    pg_migrator_pw = cfg["PG_MIGRATOR_PASSWORD"]
    pg_app = cfg.get("PG_APP_USER", "varmint_app")
    pg_app_pw = cfg["PG_APP_PASSWORD"]
    pg_db = cfg.get("PGDATABASE", "varmint")
    pg_db_test = cfg.get("PGDATABASE_TEST", "varmint_test")

    local_dir = ROOT_DIR / cfg.get("LOCAL_DATA_DIR", ".local")
    pgdata = (local_dir / "pgdata").resolve()
    pki_dir = (ROOT_DIR / cfg.get("PKI_DIR", ".local/pki")).resolve()
    root_ca = (ROOT_DIR / cfg.get("ROOT_CA_CERT", ".local/pki/root/root-ca.crt")).resolve()
    pg_cert = (pki_dir / "leaf" / "postgres.fullchain.crt").resolve()
    pg_key = (pki_dir / "leaf" / "postgres.key").resolve()

    for required in (root_ca, pg_cert, pg_key):
        if not required.exists():
            raise FileNotFoundError(f"Missing PKI artifact {required}. Run scripts/init_pki.py first.")

    initdb = _pg_tool(bin_dir, "initdb")
    pg_ctl = _pg_tool(bin_dir, "pg_ctl")
    psql = _pg_tool(bin_dir, "psql")

    if pgdata.exists() and force:
        subprocess.run([pg_ctl, "-D", str(pgdata), "-m", "immediate", "stop"], capture_output=True)
        shutil.rmtree(pgdata)

    if not (pgdata / "PG_VERSION").exists():
        pgdata.mkdir(parents=True, exist_ok=True)
        fd, pw_path = tempfile.mkstemp(prefix="pgpw_", text=True)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(pg_super_pw)
            _run([
                initdb,
                "-D", str(pgdata),
                "-U", pg_super,
                "--encoding=UTF8",
                "--locale=C",
                "--auth=scram-sha-256",
                f"--pwfile={pw_path}",
            ])
        finally:
            Path(pw_path).unlink(missing_ok=True)

        # Append strict TLS & port configuration
        conf_path = pgdata / "postgresql.conf"
        conf_append = "\n".join([
            "",
            "# --- Varmint Project-Local TLS Config ---",
            f"listen_addresses = '{pg_host}'",
            f"port = {pg_port}",
            "ssl = on",
            "ssl_min_protocol_version = 'TLSv1.2'",
            f"ssl_cert_file = '{pg_cert.as_posix()}'",
            f"ssl_key_file = '{pg_key.as_posix()}'",
            f"ssl_ca_file = '{root_ca.as_posix()}'",
            "password_encryption = scram-sha-256",
            "logging_collector = on",
            "log_directory = 'log'",
            "log_filename = 'postgresql-%Y-%m-%d.log'",
            "",
        ])
        conf_path.write_text(conf_path.read_text(encoding="utf-8") + conf_append, encoding="utf-8")

        # Require TLS for all TCP connections
        hba_path = pgdata / "pg_hba.conf"
        hba_path.write_text(
            "# Varmint strict TLS-only authentication\n"
            "hostssl all all 127.0.0.1/32 scram-sha-256\n"
            "hostssl all all ::1/128 scram-sha-256\n",
            encoding="utf-8",
        )
        print(f"Initialized PostgreSQL 18 cluster in {pgdata}")

    # Start cluster if not running (detach stdio so postgres.exe never holds pipe handles open)
    status = subprocess.run([pg_ctl, "-D", str(pgdata), "status"], capture_output=True, text=True)
    if status.returncode != 0:
        popen_kwargs: dict[str, object] = {
            "cwd": str(ROOT_DIR),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "close_fds": True,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        res = subprocess.run(
            [pg_ctl, "-D", str(pgdata), "-l", str(pgdata / "postgres_start.log"), "-w", "start"],
            **popen_kwargs,
        )
        if res.returncode != 0:
            raise RuntimeError(f"pg_ctl start failed ({res.returncode}); check {pgdata / 'postgres_start.log'}")
        print(f"Started PostgreSQL 18 on {pg_host}:{pg_port} (TLS required).")

    pg_env = {
        "PGPASSWORD": pg_super_pw,
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": str(root_ca),
    }

    def _sql(db: str, sql: str) -> str:
        res = _run([
            psql, "-h", pg_host, "-p", pg_port, "-U", pg_super, "-d", db,
            "-v", "ON_ERROR_STOP=1", "-tAc", sql,
        ], env=pg_env)
        return res.stdout.strip()

    def _quote_lit(val: str) -> str:
        return "'" + val.replace("'", "''") + "'"

    # Provision roles idempotently
    for role_name, role_pw in ((pg_migrator, pg_migrator_pw), (pg_app, pg_app_pw)):
        exists = _sql("postgres", f"SELECT 1 FROM pg_roles WHERE rolname = {_quote_lit(role_name)};")
        if not exists:
            _sql("postgres", f'CREATE ROLE "{role_name}" LOGIN PASSWORD {_quote_lit(role_pw)};')
        else:
            _sql("postgres", f'ALTER ROLE "{role_name}" WITH LOGIN PASSWORD {_quote_lit(role_pw)};')

    # Provision databases owned by varmint_migrator
    for db_name in (pg_db, pg_db_test):
        exists = _sql("postgres", f"SELECT 1 FROM pg_database WHERE datname = {_quote_lit(db_name)};")
        if not exists:
            _sql("postgres", f'CREATE DATABASE "{db_name}" OWNER "{pg_migrator}";')
        _sql(db_name, f'REVOKE ALL ON SCHEMA public FROM PUBLIC;')
        _sql(db_name, f'GRANT ALL ON SCHEMA public TO "{pg_migrator}";')
        _sql(db_name, f'GRANT USAGE ON SCHEMA public TO "{pg_app}";')

    print(f"Provisioned roles ({pg_migrator}, {pg_app}) and databases ({pg_db}, {pg_db_test}).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize project-local PostgreSQL 18 TLS cluster.")
    parser.add_argument("--force", action="store_true", help="Re-initialize .local/pgdata from scratch.")
    args = parser.parse_args()
    init_db(force=args.force)


if __name__ == "__main__":
    main()
