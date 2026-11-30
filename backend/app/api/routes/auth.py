from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session as DBSession

from app.api.schemas import AuthMeResponse, ChangePasswordRequest, LoginRequest, UserSummary
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.security import (
    AuthContext,
    clear_session_cookie,
    generate_session_tokens,
    get_client_ip,
    hash_password,
    needs_password_rehash,
    require_auth,
    require_csrf,
    set_session_cookie,
    verify_dummy_password,
    verify_password,
)
from app.db.models import Session as UserSession, User
from app.db.session import get_db
from app.services.audit import record_audit_event

router = APIRouter(prefix="/auth", tags=["auth"])


def _root_ca_fingerprint(settings: Settings) -> str | None:
    ca_path = settings.root_ca_cert_path
    if not ca_path.exists():
        return None
    cert = x509.load_pem_x509_certificate(ca_path.read_bytes())
    return hashlib.sha256(cert.public_bytes(encoding=__import__("cryptography.hazmat.primitives.serialization").hazmat.primitives.serialization.Encoding.DER)).hexdigest()


@router.post("/login", response_model=AuthMeResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: DBSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthMeResponse:
    username = payload.username.strip()
    ip_addr = get_client_ip(request)
    user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    now = datetime.now(timezone.utc)

    if user is None:
        verify_dummy_password(payload.password)
        record_audit_event(
            db,
            event_type="auth_login_failed",
            outcome="denied",
            actor_username=username,
            ip_address=ip_addr,
            details={"reason": "unknown_user"},
        )
        db.commit()
        raise AppError(401, "invalid_credentials", "Invalid username or password.")

    if user.locked_until is not None and user.locked_until > now:
        verify_dummy_password(payload.password)
        record_audit_event(
            db,
            event_type="auth_login_failed",
            outcome="denied",
            actor_user_id=user.id,
            actor_username=user.username,
            ip_address=ip_addr,
            details={"reason": "account_locked"},
        )
        db.commit()
        raise AppError(423, "account_locked", "Account is temporarily locked due to failed logins.")

    if not user.is_active:
        verify_dummy_password(payload.password)
        record_audit_event(
            db,
            event_type="auth_login_failed",
            outcome="denied",
            actor_user_id=user.id,
            actor_username=user.username,
            ip_address=ip_addr,
            details={"reason": "account_disabled"},
        )
        db.commit()
        raise AppError(403, "account_disabled", "Account is disabled.")

    if not verify_password(user.password_hash, payload.password):
        user.failed_login_count += 1
        locked = False
        if user.failed_login_count >= settings.login_max_failures:
            user.locked_until = now + timedelta(seconds=settings.login_lockout_seconds)
            locked = True
        record_audit_event(
            db,
            event_type="auth_login_failed",
            outcome="denied",
            actor_user_id=user.id,
            actor_username=user.username,
            ip_address=ip_addr,
            details={"reason": "bad_password", "failed_count": user.failed_login_count, "locked": locked},
        )
        db.commit()
        raise AppError(401, "invalid_credentials", "Invalid username or password.")

    # Successful authentication
    user.failed_login_count = 0
    user.locked_until = None
    if needs_password_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    raw_token, token_hash, csrf_token = generate_session_tokens()
    expires_at = now + timedelta(seconds=settings.session_absolute_ttl_seconds)
    user_agent = (request.headers.get("User-Agent") or "")[:512] or None

    sess = UserSession(
        user_id=user.id,
        token_hash=token_hash,
        csrf_token=csrf_token,
        created_at=now,
        last_seen_at=now,
        expires_at=expires_at,
        ip_address=ip_addr,
        user_agent=user_agent,
    )
    db.add(sess)
    record_audit_event(
        db,
        event_type="auth_login_success",
        outcome="success",
        actor_user_id=user.id,
        actor_username=user.username,
        target_type="session",
        target_id=sess.id,
        ip_address=ip_addr,
    )
    db.commit()

    set_session_cookie(response, raw_token, settings)
    return AuthMeResponse(
        user=UserSummary.model_validate(user),
        csrf_token=csrf_token,
        session_expires_at=expires_at,
        session_idle_ttl_seconds=settings.session_idle_ttl_seconds,
        root_ca_fingerprint_sha256=_root_ca_fingerprint(settings),
    )


@router.post("/logout", status_code=204)
def logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_csrf),
    db: DBSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    now = datetime.now(timezone.utc)
    auth.session.revoked_at = now
    record_audit_event(
        db,
        event_type="auth_logout",
        outcome="success",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="session",
        target_id=auth.session.id,
        ip_address=get_client_ip(request),
    )
    db.commit()
    clear_session_cookie(response, settings)
    response.status_code = 204
    return response


@router.get("/me", response_model=AuthMeResponse)
def me(
    auth: AuthContext = Depends(require_auth),
    settings: Settings = Depends(get_settings),
) -> AuthMeResponse:
    return AuthMeResponse(
        user=UserSummary.model_validate(auth.user),
        csrf_token=auth.session.csrf_token,
        session_expires_at=auth.session.expires_at,
        session_idle_ttl_seconds=settings.session_idle_ttl_seconds,
        root_ca_fingerprint_sha256=_root_ca_fingerprint(settings),
    )


@router.post("/change-password", status_code=204)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    auth: AuthContext = Depends(require_csrf),
    db: DBSession = Depends(get_db),
) -> Response:
    if not verify_password(auth.user.password_hash, payload.current_password):
        raise AppError(400, "invalid_current_password", "Current password is incorrect.")

    now = datetime.now(timezone.utc)
    auth.user.password_hash = hash_password(payload.new_password)
    auth.user.must_change_password = False

    # Revoke all OTHER active sessions for this user
    db.execute(
        update(UserSession)
        .where(
            UserSession.user_id == auth.user.id,
            UserSession.id != auth.session.id,
            UserSession.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    record_audit_event(
        db,
        event_type="auth_password_changed",
        outcome="success",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="user",
        target_id=auth.user.id,
        ip_address=get_client_ip(request),
    )
    db.commit()
    return Response(status_code=204)
