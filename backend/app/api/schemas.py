from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    database: Literal["ok", "error"]
    model_loaded: bool
    model_device: str | None = None


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str
    display_name: str
    role: Literal["staff", "admin"]
    is_active: bool
    must_change_password: bool
    created_at: datetime


class AuthMeResponse(BaseModel):
    user: UserSummary
    csrf_token: str
    session_expires_at: datetime
    session_idle_ttl_seconds: int
    root_ca_fingerprint_sha256: str | None = None


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


class AdminCreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    display_name: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=12, max_length=256)
    role: Literal["staff", "admin"] = "staff"
    must_change_password: bool = True


class AdminUpdateUserRequest(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=128)
    role: Literal["staff", "admin"] | None = None
    is_active: bool | None = None


class AdminResetPasswordRequest(BaseModel):
    new_password: str = Field(min_length=12, max_length=256)
    must_change_password: bool = True


class AdminUserListItem(UserSummary):
    failed_login_count: int
    locked_until: datetime | None
    upload_count: int
    active_session_count: int


class AuditLogItem(BaseModel):
    seq: int
    event_id: uuid.UUID
    occurred_at: datetime
    event_type: str
    actor_user_id: uuid.UUID | None
    actor_username: str | None
    target_type: str | None
    target_id: uuid.UUID | None
    ip_address: str | None
    outcome: str
    details_json: dict[str, Any]
    prev_hash: str
    entry_hash: str


class AuditLogListResponse(BaseModel):
    items: list[AuditLogItem]
    total: int
    limit: int
    offset: int


class AuditChainVerifyResponse(BaseModel):
    valid: bool
    checked_count: int
    broken_seq: int | None = None
