from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


class SignupRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    full_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    created_at: datetime


class DocumentShareRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    permission: Literal["view", "download"]


class ShareOut(BaseModel):
    id: str
    document_id: str
    shared_with_user_id: str
    shared_with_email: str
    shared_with_name: str
    permission: Literal["view", "download"]
    created_at: datetime
    updated_at: datetime


class ShareCreatedOut(ShareOut):
    share_token: str


class OwnedDocumentOut(BaseModel):
    id: str
    title: str
    original_filename: str
    content_type: str
    size_bytes: int
    sha256: str
    created_at: datetime
    active_share_count: int


class SharedDocumentOut(BaseModel):
    id: str
    title: str
    original_filename: str
    content_type: str
    size_bytes: int
    sha256: str
    created_at: datetime
    owner_email: str
    owner_name: str
    permission: Literal["view", "download"]
    shared_at: datetime


class AuditLogOut(BaseModel):
    seq: int
    id: str
    actor_id: str | None
    actor_email: str
    action: str
    document_id: str | None
    document_title: str | None
    target_user_id: str | None
    target_email: str | None
    permission: str | None
    details: str | None
    created_at: datetime
    created_at_iso: str
    prev_hash: str
    entry_hash: str


class AuditVerifyOut(BaseModel):
    valid: bool
    total_entries: int
    checked_entries: int
    broken_at_seq: int | None = None
    reason: str | None = None
