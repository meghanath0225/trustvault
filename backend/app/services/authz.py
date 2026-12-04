from typing import Literal

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Document, DocumentShare, User
from app.services.auth import hash_token

PermissionLevel = Literal["view", "download"]


def get_active_document_or_404(db: Session, document_id: str) -> Document:
    doc = db.execute(
        select(Document).where(
            Document.id == document_id,
            Document.deleted_at.is_(None),
        )
    ).scalar_one_or_none()
    if doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found",
        )
    return doc


def require_owner_or_admin(user: User, document: Document) -> None:
    if document.owner_id == user.id or user.role == "admin":
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Only the document owner or an admin can perform this action",
    )


def get_active_share(db: Session, document_id: str, user_id: str) -> DocumentShare | None:
    return db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == document_id,
            DocumentShare.shared_with_user_id == user_id,
            DocumentShare.revoked_at.is_(None),
        )
    ).scalar_one_or_none()


def require_document_access(
    db: Session,
    user: User,
    document: Document,
    required: PermissionLevel,
) -> str:
    """Enforce server-side document access and return the effective role/permission."""
    if document.deleted_at is not None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found",
        )

    if document.owner_id == user.id:
        return "owner"

    share = get_active_share(db, document.id, user.id)
    if share is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this document",
        )

    if required == "download" and share.permission != "download":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="View-only access does not permit downloading this document",
        )

    return share.permission


def resolve_share_token_access(
    db: Session,
    user: User,
    raw_share_token: str,
    required: PermissionLevel,
) -> tuple[Document, DocumentShare]:
    """Validate a share link token against live DB state, user identity, and revocation."""
    token_digest = hash_token(raw_share_token)
    share = db.execute(
        select(DocumentShare).where(DocumentShare.share_token_hash == token_digest)
    ).scalar_one_or_none()

    if share is None or share.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Share access has been revoked or is invalid",
        )

    if share.shared_with_user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This share link is not granted to your account",
        )

    document = get_active_document_or_404(db, share.document_id)

    if required == "download" and share.permission != "download":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="View-only access does not permit downloading this document",
        )

    return document, share
