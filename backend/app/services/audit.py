from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session as DBSession

from app.db.models import AuditLog

GENESIS_HASH = "0" * 64
_AUDIT_ADVISORY_LOCK_ID = 728194


def _normalize_ip(ip_val: str | None) -> str | None:
    if not ip_val:
        return None
    try:
        return str(ipaddress.ip_address(str(ip_val)))
    except ValueError:
        return str(ip_val)


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    event_id: uuid.UUID,
    occurred_at: datetime,
    event_type: str,
    actor_user_id: uuid.UUID | None,
    actor_username: str | None,
    target_type: str | None,
    target_id: uuid.UUID | None,
    ip_address: str | None,
    outcome: str,
    details: dict[str, Any],
) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "event_id": str(event_id),
            "occurred_at": occurred_at.astimezone(timezone.utc).isoformat(timespec="microseconds"),
            "event_type": event_type,
            "actor_user_id": str(actor_user_id) if actor_user_id else None,
            "actor_username": actor_username,
            "target_type": target_type,
            "target_id": str(target_id) if target_id else None,
            "ip_address": _normalize_ip(ip_address),
            "outcome": outcome,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_event(
    db: DBSession,
    *,
    event_type: str,
    outcome: str,
    actor_user_id: uuid.UUID | None = None,
    actor_username: str | None = None,
    target_type: str | None = None,
    target_id: uuid.UUID | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a hash-chained audit event inside the caller's transaction."""
    db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _AUDIT_ADVISORY_LOCK_ID})
    last_hash = db.execute(select(AuditLog.entry_hash).order_by(AuditLog.seq.desc()).limit(1)).scalar_one_or_none()
    prev_hash = last_hash or GENESIS_HASH

    event_id = uuid.uuid4()
    occurred_at = datetime.now(timezone.utc)
    clean_details = details if details is not None else {}
    norm_ip = _normalize_ip(ip_address)
    entry_hash = compute_audit_entry_hash(
        prev_hash=prev_hash,
        event_id=event_id,
        occurred_at=occurred_at,
        event_type=event_type,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        target_type=target_type,
        target_id=target_id,
        ip_address=norm_ip,
        outcome=outcome,
        details=clean_details,
    )

    row = AuditLog(
        event_id=event_id,
        occurred_at=occurred_at,
        event_type=event_type,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        target_type=target_type,
        target_id=target_id,
        ip_address=norm_ip,
        outcome=outcome,
        details_json=clean_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(row)
    db.flush()
    return row


def verify_audit_chain(db: DBSession) -> tuple[bool, int, int | None]:
    """Verify hash continuity across all audit_logs rows.

    Returns (valid, total_checked, broken_seq).
    """
    rows = db.execute(select(AuditLog).order_by(AuditLog.seq.asc())).scalars().all()
    expected_prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != expected_prev:
            return False, len(rows), row.seq
        recomputed = compute_audit_entry_hash(
            prev_hash=row.prev_hash,
            event_id=row.event_id,
            occurred_at=row.occurred_at,
            event_type=row.event_type,
            actor_user_id=row.actor_user_id,
            actor_username=row.actor_username,
            target_type=row.target_type,
            target_id=row.target_id,
            ip_address=str(row.ip_address) if row.ip_address is not None else None,
            outcome=row.outcome,
            details=row.details_json or {},
        )
        if recomputed != row.entry_hash:
            return False, len(rows), row.seq
        expected_prev = row.entry_hash
    return True, len(rows), None
