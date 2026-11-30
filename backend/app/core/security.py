from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, Header, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session as DBSession

from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.db.models import Session as UserSession, User
from app.db.session import get_db

_password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
_DUMMY_PASSWORD_HASH = _password_hasher.hash("varmint-constant-time-dummy-password")


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: UserSession


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def verify_dummy_password(password: str) -> None:
    try:
        _password_hasher.verify(_DUMMY_PASSWORD_HASH, password)
    except (VerifyMismatchError, InvalidHashError):
        pass


def needs_password_rehash(password_hash: str) -> bool:
    return _password_hasher.check_needs_rehash(password_hash)


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_session_tokens() -> tuple[str, str, str]:
    """Return (raw_cookie_token, token_hash, csrf_token)."""
    raw = secrets.token_urlsafe(32)
    return raw, hash_session_token(raw), secrets.token_hex(32)


def get_client_ip(request: Request) -> str | None:
    peer = request.client.host if request.client else None
    forwarded_ip = request.headers.get("X-Real-IP")
    candidate = forwarded_ip.strip() if (peer in {"127.0.0.1", "::1"} and forwarded_ip) else peer
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def set_session_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        max_age=settings.session_absolute_ttl_seconds,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )


def clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        secure=True,
        httponly=True,
        samesite="lax",
    )


def revoke_user_sessions(db: DBSession, user_id, *, now: datetime | None = None) -> int:
    ts = now or datetime.now(timezone.utc)
    res = db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    return int(res.rowcount or 0)


def require_auth(
    request: Request,
    db: DBSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise AppError(401, "unauthenticated", "Authentication required.")

    token_hash = hash_session_token(raw_token)
    stmt = (
        select(UserSession, User)
        .join(User, UserSession.user_id == User.id)
        .where(UserSession.token_hash == token_hash)
    )
    row = db.execute(stmt).first()
    if row is None:
        raise AppError(401, "session_invalid", "Session is invalid or expired.")

    sess, user = row
    now = datetime.now(timezone.utc)

    if sess.revoked_at is not None or not user.is_active:
        raise AppError(401, "session_revoked", "Session has been revoked.")

    if sess.expires_at <= now:
        raise AppError(401, "session_expired", "Session has expired.")

    idle_deadline = sess.last_seen_at + timedelta(seconds=settings.session_idle_ttl_seconds)
    if idle_deadline <= now:
        sess.revoked_at = now
        db.commit()
        raise AppError(401, "session_idle_expired", "Session expired due to inactivity.")

    if (now - sess.last_seen_at).total_seconds() >= 30:
        sess.last_seen_at = now
        db.commit()

    return AuthContext(user=user, session=sess)


def require_csrf(
    auth: AuthContext = Depends(require_auth),
    x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
) -> AuthContext:
    if not x_csrf_token or not hmac.compare_digest(x_csrf_token, auth.session.csrf_token):
        raise AppError(403, "csrf_invalid", "Invalid or missing CSRF token.")
    return auth


def require_admin(auth: AuthContext = Depends(require_auth)) -> AuthContext:
    if auth.user.role != "admin":
        raise AppError(403, "forbidden", "Administrator privileges required.")
    return auth


def require_admin_csrf(auth: AuthContext = Depends(require_csrf)) -> AuthContext:
    if auth.user.role != "admin":
        raise AppError(403, "forbidden", "Administrator privileges required.")
    return auth
