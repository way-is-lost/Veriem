from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote_plus

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    app_host: str = "127.0.0.1"
    app_port: int = 8000

    nginx_http_port: int = 8080
    nginx_https_port: int = 8443
    nginx_server_name: str = "localhost"
    nginx_bin: str = "C:/nginx/nginx.exe"
    openssl_bin: str = "openssl"

    postgres_bin_dir: str = "C:/Program Files/PostgreSQL/18/bin"
    pghost: str = "127.0.0.1"
    pgport: int = 5433
    pgdatabase: str = "veriem"
    pgdatabase_test: str = "veriem_test"
    pg_app_user: str = "veriem_app"
    pg_app_password: str = ""
    pg_migrator_user: str = "veriem_migrator"
    pg_migrator_password: str = ""
    pg_superuser: str = "postgres"
    pg_superuser_password: str = ""

    local_data_dir: str = ".local"
    pki_dir: str = ".local/pki"
    root_ca_cert: str = ".local/pki/root/root-ca.crt"
    intermediate_ca_cert: str = ".local/pki/intermediate/intermediate-ca.crt"
    signing_cert: str = ".local/pki/leaf/report-signing.crt"
    signing_key: str = ".local/pki/leaf/report-signing.key"
    storage_dir: str = ".local/storage"
    storage_key_file: str = ".local/keys/storage.key"
    backup_key_file: str = ".local/keys/backup.key"
    backup_dir: str = ".local/backups"

    detector_mode: str = "ensemble"  # "ensemble" | "smaug"
    models_root_dir: str = ".local/models"
    ensemble_manifest_file: str = "backend/ensemble_manifest.json"
    onnx_intra_op_threads: int = 4

    model_dir: str = ".local/models/Smaug-AI-Image-Detector"
    model_manifest_file: str = "backend/model_manifest.json"
    model_name: str = "abacusai/Smaug-AI-Image-Detector"
    model_device: str = "auto"
    model_dtype: str = "auto"
    model_crops: int = 3
    inference_max_workers: int = 1
    inference_max_queue: int = 8

    max_upload_bytes: int = 15_728_640
    max_image_pixels: int = 40_000_000
    max_image_dimension: int = 12_000

    session_absolute_ttl_seconds: int = 28_800
    session_idle_ttl_seconds: int = 3_600
    login_max_failures: int = 5
    login_lockout_seconds: int = 900
    session_cookie_name: str = "__Host-veriem_session"

    verdict_very_likely_authentic_max: float = 15.0
    verdict_likely_authentic_max: float = 35.0
    verdict_inconclusive_max: float = 65.0
    verdict_likely_ai_max: float = 85.0
    verdict_advisory_notice: str = (
        "Detection scores are supporting forensic evidence, not absolute proof of origin or manipulation."
    )

    testing_skip_model_load: bool = Field(default=False)
    dev_stub_detector: bool = Field(default=False)

    def resolve_path(self, raw: str) -> Path:
        p = Path(raw)
        return p if p.is_absolute() else (REPO_ROOT / p).resolve()

    @property
    def root_ca_cert_path(self) -> Path:
        return self.resolve_path(self.root_ca_cert)

    @property
    def intermediate_ca_cert_path(self) -> Path:
        return self.resolve_path(self.intermediate_ca_cert)

    @property
    def signing_cert_path(self) -> Path:
        return self.resolve_path(self.signing_cert)

    @property
    def signing_key_path(self) -> Path:
        return self.resolve_path(self.signing_key)

    @property
    def storage_dir_path(self) -> Path:
        return self.resolve_path(self.storage_dir)

    @property
    def storage_key_path(self) -> Path:
        return self.resolve_path(self.storage_key_file)

    @property
    def backup_key_path(self) -> Path:
        return self.resolve_path(self.backup_key_file)

    @property
    def backup_dir_path(self) -> Path:
        return self.resolve_path(self.backup_dir)

    @property
    def models_root_path(self) -> Path:
        return self.resolve_path(self.models_root_dir)

    @property
    def ensemble_manifest_path(self) -> Path:
        return self.resolve_path(self.ensemble_manifest_file)

    @property
    def model_dir_path(self) -> Path:
        return self.resolve_path(self.model_dir)

    @property
    def model_manifest_path(self) -> Path:
        return self.resolve_path(self.model_manifest_file)

    def build_db_url(self, user: str, password: str, database: str) -> str:
        return (
            f"postgresql+psycopg://{quote_plus(user)}:{quote_plus(password)}"
            f"@{self.pghost}:{self.pgport}/{database}"
        )

    @property
    def app_db_url(self) -> str:
        db = os.environ.get("VERIEM_DB_OVERRIDE") or os.environ.get("VARMINT_DB_OVERRIDE") or self.pgdatabase
        return self.build_db_url(self.pg_app_user, self.pg_app_password, db)

    @property
    def migrator_db_url(self) -> str:
        db = os.environ.get("VERIEM_DB_OVERRIDE") or os.environ.get("VARMINT_DB_OVERRIDE") or self.pgdatabase
        return self.build_db_url(self.pg_migrator_user, self.pg_migrator_password, db)

    @property
    def db_connect_args(self) -> dict[str, str]:
        return {
            "sslmode": "verify-full",
            "sslrootcert": str(self.root_ca_cert_path),
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
