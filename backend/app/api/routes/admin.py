from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DBSession

from app.api.schemas import (
    AdminCreateUserRequest,
    AdminResetPasswordRequest,
    AdminUpdateUserRequest,
    AdminUserListItem,
    AuditChainVerifyResponse,
    AuditLogItem,
    AuditLogListResponse,
    UserSummary,
)
from app.core.errors import AppError
from app.core.security import (
    AuthContext,
    get_client_ip,
    hash_password,
    require_admin,
    require_admin_csrf,
    revoke_user_sessions,
)
from app.db.models import AuditLog, Session as UserSession, Upload, User
from app.db.session import get_db
from app.services.audit import record_audit_event, verify_audit_chain

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/users", response_model=list[AdminUserListItem])
def list_users(
    _auth: AuthContext = Depends(require_admin),
    db: DBSession = Depends(get_db),
) -> list[AdminUserListItem]:
    now = datetime.now(timezone.utc)
    users = db.execute(select(User).order_by(User.created_at.asc())).scalars().all()
    upload_counts = dict(
        db.execute(select(Upload.owner_id, func.count(Upload.id)).group_by(Upload.owner_id)).all()
    )
    session_counts = dict(
        db.execute(
            select(UserSession.user_id, func.count(UserSession.id))
            .where(UserSession.revoked_at.is_(None), UserSession.expires_at > now)
            .group_by(UserSession.user_id)
        ).all()
    )
    return [
        AdminUserListItem(
            id=u.id,
            username=u.username,
            display_name=u.display_name,
            role=u.role,
            is_active=u.is_active,
            must_change_password=u.must_change_password,
            created_at=u.created_at,
            failed_login_count=u.failed_login_count,
            locked_until=u.locked_until,
            upload_count=int(upload_counts.get(u.id, 0)),
            active_session_count=int(session_counts.get(u.id, 0)),
        )
        for u in users
    ]


@router.post("/users", response_model=UserSummary, status_code=201)
def create_user(
    payload: AdminCreateUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin_csrf),
    db: DBSession = Depends(get_db),
) -> UserSummary:
    user = User(
        username=payload.username.strip(),
        display_name=payload.display_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
        must_change_password=payload.must_change_password,
        created_by=auth.user.id,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(409, "username_exists", "A user with this username already exists.") from exc

    record_audit_event(
        db,
        event_type="admin_user_created",
        outcome="success",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="user",
        target_id=user.id,
        ip_address=get_client_ip(request),
        details={"username": user.username, "role": user.role},
    )
    db.commit()
    db.refresh(user)
    return UserSummary.model_validate(user)


@router.patch("/users/{user_id}", response_model=UserSummary)
def update_user(
    user_id: uuid.UUID,
    payload: AdminUpdateUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin_csrf),
    db: DBSession = Depends(get_db),
) -> UserSummary:
    target = db.get(User, user_id)
    if target is None:
        raise AppError(404, "user_not_found", "User not found.")

    if target.id == auth.user.id and payload.is_active is False:
        raise AppError(400, "cannot_disable_self", "Administrators cannot disable their own active account.")
    if target.id == auth.user.id and payload.role is not None and payload.role != "admin":
        raise AppError(400, "cannot_demote_self", "Administrators cannot demote themselves.")

    changes: dict[str, object] = {}
    revoked_sessions = 0
    if payload.display_name is not None:
        target.display_name = payload.display_name.strip()
        changes["display_name"] = target.display_name
    if payload.role is not None and payload.role != target.role:
        changes["role_from"] = target.role
        changes["role_to"] = payload.role
        target.role = payload.role
        revoked_sessions += revoke_user_sessions(db, target.id)
    if payload.is_active is not None and payload.is_active != target.is_active:
        changes["is_active"] = payload.is_active
        target.is_active = payload.is_active
        if not payload.is_active:
            revoked_sessions += revoke_user_sessions(db, target.id)
        else:
            target.failed_login_count = 0
            target.locked_until = None

    if revoked_sessions:
        changes["revoked_sessions"] = revoked_sessions

    record_audit_event(
        db,
        event_type="admin_user_updated",
        outcome="success",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="user",
        target_id=target.id,
        ip_address=get_client_ip(request),
        details={"target_username": target.username, "changes": changes},
    )
    db.commit()
    db.refresh(target)
    return UserSummary.model_validate(target)


@router.post("/users/{user_id}/reset-password", status_code=204)
def reset_password(
    user_id: uuid.UUID,
    payload: AdminResetPasswordRequest,
    request: Request,
    auth: AuthContext = Depends(require_admin_csrf),
    db: DBSession = Depends(get_db),
) -> None:
    target = db.get(User, user_id)
    if target is None:
        raise AppError(404, "user_not_found", "User not found.")

    target.password_hash = hash_password(payload.new_password)
    target.must_change_password = payload.must_change_password
    target.failed_login_count = 0
    target.locked_until = None
    revoked = revoke_user_sessions(db, target.id)

    record_audit_event(
        db,
        event_type="admin_password_reset",
        outcome="success",
        actor_user_id=auth.user.id,
        actor_username=auth.user.username,
        target_type="user",
        target_id=target.id,
        ip_address=get_client_ip(request),
        details={"target_username": target.username, "revoked_sessions": revoked},
    )
    db.commit()


@router.get("/audit-logs", response_model=AuditLogListResponse)
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    event_type: str | None = Query(default=None, max_length=64),
    outcome: str | None = Query(default=None, max_length=32),
    actor: str | None = Query(default=None, max_length=64),
    _auth: AuthContext = Depends(require_admin),
    db: DBSession = Depends(get_db),
) -> AuditLogListResponse:
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.seq))
    if event_type:
        stmt = stmt.where(AuditLog.event_type == event_type)
        count_stmt = count_stmt.where(AuditLog.event_type == event_type)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
        count_stmt = count_stmt.where(AuditLog.outcome == outcome)
    if actor:
        stmt = stmt.where(AuditLog.actor_username == actor)
        count_stmt = count_stmt.where(AuditLog.actor_username == actor)

    total = int(db.execute(count_stmt).scalar_one())
    rows = db.execute(stmt.order_by(AuditLog.seq.desc()).limit(limit).offset(offset)).scalars().all()
    items = [
        AuditLogItem(
            seq=r.seq,
            event_id=r.event_id,
            occurred_at=r.occurred_at,
            event_type=r.event_type,
            actor_user_id=r.actor_user_id,
            actor_username=r.actor_username,
            target_type=r.target_type,
            target_id=r.target_id,
            ip_address=str(r.ip_address) if r.ip_address is not None else None,
            outcome=r.outcome,
            details_json=r.details_json or {},
            prev_hash=r.prev_hash,
            entry_hash=r.entry_hash,
        )
        for r in rows
    ]
    return AuditLogListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/audit-logs/verify-chain", response_model=AuditChainVerifyResponse)
def check_audit_chain(
    _auth: AuthContext = Depends(require_admin),
    db: DBSession = Depends(get_db),
) -> AuditChainVerifyResponse:
    valid, count, broken_seq = verify_audit_chain(db)
    return AuditChainVerifyResponse(valid=valid, checked_count=count, broken_seq=broken_seq)
