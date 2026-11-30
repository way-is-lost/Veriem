from __future__ import annotations

import os
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

# Force tests onto the dedicated test database before app imports settings
os.environ.setdefault("TESTING_SKIP_MODEL_LOAD", "true")

from app.core.config import get_settings  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.db.models import User  # noqa: E402
from app.db.session import get_session_factory, init_engine, reset_db_engine  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def configure_test_db() -> Generator[None, None, None]:
    get_settings.cache_clear()
    cfg = get_settings()
    os.environ["VARMINT_DB_OVERRIDE"] = cfg.pgdatabase_test
    get_settings.cache_clear()
    reset_db_engine()
    yield
    reset_db_engine()
    os.environ.pop("VARMINT_DB_OVERRIDE", None)
    get_settings.cache_clear()


@pytest.fixture()
def migrator_engine():
    cfg = get_settings()
    eng = init_engine(cfg, use_migrator=True)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture(autouse=True)
def clean_test_db(migrator_engine) -> Generator[None, None, None]:
    reset_db_engine()
    with migrator_engine.begin() as conn:
        conn.execute(text("SET LOCAL lock_timeout = '10s'"))
        conn.execute(text("TRUNCATE TABLE audit_logs, reports, uploads, sessions, users RESTART IDENTITY CASCADE"))
    yield
    reset_db_engine()


@pytest.fixture()
def db_session():
    factory = get_session_factory()
    with factory() as session:
        yield session


@pytest.fixture()
def app():
    return create_app()


@pytest.fixture()
def client(app) -> Generator[TestClient, None, None]:
    with TestClient(app, base_url="https://localhost:8443") as c:
        yield c


@pytest.fixture()
def seeded_users(db_session):
    admin = User(
        username="admin1",
        display_name="Admin One",
        password_hash=hash_password("AdminPass!1234"),
        role="admin",
        is_active=True,
        must_change_password=False,
    )
    staff1 = User(
        username="staff1",
        display_name="Staff One",
        password_hash=hash_password("StaffPass!1234"),
        role="staff",
        is_active=True,
        must_change_password=False,
    )
    staff2 = User(
        username="staff2",
        display_name="Staff Two",
        password_hash=hash_password("StaffPass!5678"),
        role="staff",
        is_active=True,
        must_change_password=False,
    )
    db_session.add_all([admin, staff1, staff2])
    db_session.commit()
    return {"admin": admin, "staff1": staff1, "staff2": staff2}


def login_client(client: TestClient, username: str, password: str) -> str:
    res = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return res.json()["csrf_token"]
