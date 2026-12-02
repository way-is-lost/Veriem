from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.core.config import get_settings
from app.db.models import AuditLog, Session as UserSession, User
from tests.conftest import login_client


def test_no_public_registration_route(client):
    for path in ("/api/v1/auth/register", "/api/v1/register", "/api/v1/users"):
        res = client.post(path, json={"username": "attacker", "password": "Password123!"})
        assert res.status_code in (401, 403, 404, 405)


def test_login_cookie_flags_and_csrf_enforcement(client, seeded_users):
    res = client.post(
        "/api/v1/auth/login",
        json={"username": "admin1", "password": "AdminPass!1234"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["user"]["username"] == "admin1"
    csrf = body["csrf_token"]
    assert len(csrf) == 64

    set_cookie = res.headers.get("set-cookie", "")
    assert f"{get_settings().session_cookie_name}=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "Secure" in set_cookie
    assert "SameSite=lax" in set_cookie.lower() or "samesite=lax" in set_cookie.lower()
    assert "Path=/" in set_cookie

    # State-changing request without CSRF fails with 403
    no_csrf = client.post(
        "/api/v1/admin/users",
        json={
            "username": "newstaff",
            "display_name": "New Staff",
            "password": "ValidPassword!123",
            "role": "staff",
        },
    )
    assert no_csrf.status_code == 403
    assert no_csrf.json()["code"] == "csrf_invalid"

    # Wrong CSRF fails with 403
    bad_csrf = client.post(
        "/api/v1/admin/users",
        headers={"X-CSRF-Token": "0" * 64},
        json={
            "username": "newstaff",
            "display_name": "New Staff",
            "password": "ValidPassword!123",
            "role": "staff",
        },
    )
    assert bad_csrf.status_code == 403

    # Valid CSRF succeeds
    ok = client.post(
        "/api/v1/admin/users",
        headers={"X-CSRF-Token": csrf},
        json={
            "username": "newstaff",
            "display_name": "New Staff",
            "password": "ValidPassword!123",
            "role": "staff",
        },
    )
    assert ok.status_code == 201
    assert ok.json()["username"] == "newstaff"


def test_staff_cannot_access_admin_routes(client, seeded_users):
    csrf = login_client(client, "staff1", "StaffPass!1234")
    assert client.get("/api/v1/admin/users").status_code == 403
    assert client.get("/api/v1/admin/audit-logs").status_code == 403
    assert (
        client.post(
            "/api/v1/admin/users",
            headers={"X-CSRF-Token": csrf},
            json={
                "username": "rogue",
                "display_name": "Rogue",
                "password": "ValidPassword!123",
                "role": "admin",
            },
        ).status_code
        == 403
    )


def test_immediate_session_revocation_on_logout_disable_and_reset(app, seeded_users, db_session):
    from fastapi.testclient import TestClient

    with TestClient(app, base_url="https://localhost:8443") as admin_client, TestClient(
        app, base_url="https://localhost:8443"
    ) as staff_client:
        admin_csrf = login_client(admin_client, "admin1", "AdminPass!1234")
        staff_csrf = login_client(staff_client, "staff1", "StaffPass!1234")

        assert staff_client.get("/api/v1/auth/me").status_code == 200

        # Admin disables staff1 -> staff1's active session is invalidated immediately
        staff1_id = seeded_users["staff1"].id
        res = admin_client.patch(
            f"/api/v1/admin/users/{staff1_id}",
            headers={"X-CSRF-Token": admin_csrf},
            json={"is_active": False},
        )
        assert res.status_code == 200
        assert staff_client.get("/api/v1/auth/me").status_code == 401

        # Re-enable and login again, then test password reset revokes session
        assert (
            admin_client.patch(
                f"/api/v1/admin/users/{staff1_id}",
                headers={"X-CSRF-Token": admin_csrf},
                json={"is_active": True},
            ).status_code
            == 200
        )
        staff_csrf = login_client(staff_client, "staff1", "StaffPass!1234")
        assert staff_client.get("/api/v1/auth/me").status_code == 200

        assert (
            admin_client.post(
                f"/api/v1/admin/users/{staff1_id}/reset-password",
                headers={"X-CSRF-Token": admin_csrf},
                json={"new_password": "ResetPass!9876", "must_change_password": False},
            ).status_code
            == 204
        )
        assert staff_client.get("/api/v1/auth/me").status_code == 401

        # Login with new password then logout revokes session server-side even if cookie replayed
        staff_csrf = login_client(staff_client, "staff1", "ResetPass!9876")
        cookie_val = staff_client.cookies.get(get_settings().session_cookie_name)
        assert (
            staff_client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": staff_csrf}).status_code == 204
        )
        staff_client.cookies.set(get_settings().session_cookie_name, cookie_val)
        assert staff_client.get("/api/v1/auth/me").status_code == 401


def test_idle_timeout_and_login_lockout(client, seeded_users, db_session):
    settings = get_settings()
    login_client(client, "staff2", "StaffPass!5678")
    # Simulate idle expiry in DB
    sess = db_session.execute(select(UserSession)).scalar_one()
    sess.last_seen_at = datetime.now(timezone.utc) - timedelta(seconds=settings.session_idle_ttl_seconds + 10)
    db_session.commit()

    res = client.get("/api/v1/auth/me")
    assert res.status_code == 401
    assert res.json()["code"] == "session_idle_expired"

    # Trigger lockout after 5 bad logins
    for _ in range(settings.login_max_failures):
        bad = client.post("/api/v1/auth/login", json={"username": "staff2", "password": "WrongPassword!"})
        assert bad.status_code == 401

    locked = client.post("/api/v1/auth/login", json={"username": "staff2", "password": "StaffPass!5678"})
    assert locked.status_code == 423
    assert locked.json()["code"] == "account_locked"

    # Failed logins were recorded in audit_logs
    failed_events = db_session.execute(
        select(AuditLog).where(AuditLog.event_type == "auth_login_failed")
    ).scalars().all()
    assert len(failed_events) >= settings.login_max_failures + 1
