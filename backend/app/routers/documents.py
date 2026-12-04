import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import Document, DocumentBlob, DocumentShare, User
from app.schemas import (
    DocumentShareRequest,
    OwnedDocumentOut,
    ShareCreatedOut,
    SharedDocumentOut,
    ShareOut,
)
from app.services.audit import append_audit_log
from app.services.auth import get_current_user, hash_token, normalize_email, verify_same_origin
from app.services.authz import (
    get_active_document_or_404,
    get_active_share,
    require_document_access,
    require_owner_or_admin,
    resolve_share_token_access,
)
from app.services.documents import (
    build_content_disposition,
    normalize_content_type,
    safe_inline_media_type,
    sanitize_filename,
    validate_upload_bytes,
)

router = APIRouter(tags=["documents"])


def _security_file_headers(disposition: str, filename: str) -> dict[str, str]:
    return {
        "Content-Disposition": build_content_disposition(disposition, filename),
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
    }


def _log_denied(db: Session, user: User, doc: Document, attempted_action: str) -> None:
    append_audit_log(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="access_denied",
        document_id=doc.id,
        document_title=doc.title,
        details={"attempted_action": attempted_action},
    )
    db.commit()


@router.post("/api/documents", response_model=OwnedDocumentOut, status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    file: UploadFile = File(...),
    title: str | None = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    verify_same_origin(request)
    raw_bytes = await file.read(settings.max_upload_bytes + 1)
    sha256 = validate_upload_bytes(raw_bytes, settings.max_upload_bytes)

    clean_filename = sanitize_filename(file.filename)
    clean_title = (title or "").strip()[:255] or clean_filename
    media_type = normalize_content_type(file.content_type, clean_filename)

    doc = Document(
        owner_id=current_user.id,
        title=clean_title,
        original_filename=clean_filename,
        content_type=media_type,
        size_bytes=len(raw_bytes),
        sha256=sha256,
    )
    db.add(doc)
    db.flush()

    blob = DocumentBlob(document_id=doc.id, data=raw_bytes)
    db.add(blob)

    append_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="upload",
        document_id=doc.id,
        document_title=doc.title,
        details={"size_bytes": doc.size_bytes, "sha256": doc.sha256},
    )
    db.commit()

    return OwnedDocumentOut(
        id=doc.id,
        title=doc.title,
        original_filename=doc.original_filename,
        content_type=doc.content_type,
        size_bytes=doc.size_bytes,
        sha256=doc.sha256,
        created_at=doc.created_at,
        active_share_count=0,
    )


@router.get("/api/documents/owned", response_model=list[OwnedDocumentOut])
def list_owned_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    share_counts = (
        select(
            DocumentShare.document_id,
            func.count(DocumentShare.id).label("cnt"),
        )
        .where(DocumentShare.revoked_at.is_(None))
        .group_by(DocumentShare.document_id)
        .subquery()
    )

    rows = db.execute(
        select(Document, func.coalesce(share_counts.c.cnt, 0))
        .outerjoin(share_counts, Document.id == share_counts.c.document_id)
        .where(
            Document.owner_id == current_user.id,
            Document.deleted_at.is_(None),
        )
        .order_by(Document.created_at.desc())
    ).all()

    return [
        OwnedDocumentOut(
            id=doc.id,
            title=doc.title,
            original_filename=doc.original_filename,
            content_type=doc.content_type,
            size_bytes=doc.size_bytes,
            sha256=doc.sha256,
            created_at=doc.created_at,
            active_share_count=int(cnt),
        )
        for doc, cnt in rows
    ]


@router.get("/api/documents/shared", response_model=list[SharedDocumentOut])
def list_shared_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(Document, DocumentShare, User)
        .join(DocumentShare, Document.id == DocumentShare.document_id)
        .join(User, Document.owner_id == User.id)
        .where(
            DocumentShare.shared_with_user_id == current_user.id,
            DocumentShare.revoked_at.is_(None),
            Document.deleted_at.is_(None),
        )
        .order_by(DocumentShare.updated_at.desc())
    ).all()

    return [
        SharedDocumentOut(
            id=doc.id,
            title=doc.title,
            original_filename=doc.original_filename,
            content_type=doc.content_type,
            size_bytes=doc.size_bytes,
            sha256=doc.sha256,
            created_at=doc.created_at,
            owner_email=owner.email,
            owner_name=owner.full_name,
            permission=share.permission,  # type: ignore[arg-type]
            shared_at=share.updated_at,
        )
        for doc, share, owner in rows
    ]


@router.get("/api/documents/{document_id}")
def get_document_metadata(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = get_active_document_or_404(db, document_id)
    try:
        effective = require_document_access(db, current_user, doc, "view")
    except HTTPException:
        _log_denied(db, current_user, doc, "metadata")
        raise

    owner = db.get(User, doc.owner_id)
    return {
        "id": doc.id,
        "title": doc.title,
        "original_filename": doc.original_filename,
        "content_type": doc.content_type,
        "size_bytes": doc.size_bytes,
        "sha256": doc.sha256,
        "created_at": doc.created_at,
        "owner_email": owner.email if owner else None,
        "effective_permission": effective,
    }


@router.get("/api/documents/{document_id}/view")
def view_document(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = get_active_document_or_404(db, document_id)
    try:
        effective = require_document_access(db, current_user, doc, "view")
    except HTTPException:
        _log_denied(db, current_user, doc, "view")
        raise

    blob = db.get(DocumentBlob, doc.id)
    if blob is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document content missing")

    append_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="view",
        document_id=doc.id,
        document_title=doc.title,
        permission=effective,
    )
    db.commit()

    return Response(
        content=blob.data,
        media_type=safe_inline_media_type(doc.content_type),
        headers=_security_file_headers("inline", doc.original_filename),
    )


@router.get("/api/documents/{document_id}/download")
def download_document(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = get_active_document_or_404(db, document_id)
    try:
        effective = require_document_access(db, current_user, doc, "download")
    except HTTPException:
        _log_denied(db, current_user, doc, "download")
        raise

    blob = db.get(DocumentBlob, doc.id)
    if blob is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document content missing")

    append_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="download",
        document_id=doc.id,
        document_title=doc.title,
        permission=effective,
    )
    db.commit()

    return Response(
        content=blob.data,
        media_type=doc.content_type,
        headers=_security_file_headers("attachment", doc.original_filename),
    )


@router.get("/api/documents/{document_id}/shares", response_model=list[ShareOut])
def list_document_shares(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = get_active_document_or_404(db, document_id)
    try:
        require_owner_or_admin(current_user, doc)
    except HTTPException:
        _log_denied(db, current_user, doc, "list_shares")
        raise

    rows = db.execute(
        select(DocumentShare, User)
        .join(User, DocumentShare.shared_with_user_id == User.id)
        .where(
            DocumentShare.document_id == doc.id,
            DocumentShare.revoked_at.is_(None),
        )
        .order_by(DocumentShare.updated_at.desc())
    ).all()

    return [
        ShareOut(
            id=share.id,
            document_id=share.document_id,
            shared_with_user_id=target.id,
            shared_with_email=target.email,
            shared_with_name=target.full_name,
            permission=share.permission,  # type: ignore[arg-type]
            created_at=share.created_at,
            updated_at=share.updated_at,
        )
        for share, target in rows
    ]


@router.post("/api/documents/{document_id}/shares", response_model=ShareCreatedOut)
def share_document(
    document_id: str,
    payload: DocumentShareRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    verify_same_origin(request)
    doc = get_active_document_or_404(db, document_id)
    try:
        require_owner_or_admin(current_user, doc)
    except HTTPException:
        _log_denied(db, current_user, doc, "share")
        raise

    target_email = normalize_email(payload.email)
    target_user = db.execute(select(User).where(User.email == target_email)).scalar_one_or_none()
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No registered user found with that email",
        )
    if target_user.id == doc.owner_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Document owner already has full access",
        )

    raw_share_token = secrets.token_urlsafe(32)
    token_digest = hash_token(raw_share_token)
    now = datetime.now(timezone.utc)

    existing_share = get_active_share(db, doc.id, target_user.id)
    if existing_share is not None:
        existing_share.permission = payload.permission
        existing_share.share_token_hash = token_digest
        existing_share.updated_at = now
        share = existing_share
    else:
        share = DocumentShare(
            document_id=doc.id,
            shared_with_user_id=target_user.id,
            granted_by_user_id=current_user.id,
            permission=payload.permission,
            share_token_hash=token_digest,
            created_at=now,
            updated_at=now,
        )
        db.add(share)
        db.flush()

    append_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="share",
        document_id=doc.id,
        document_title=doc.title,
        target_user_id=target_user.id,
        target_email=target_user.email,
        permission=payload.permission,
    )
    db.commit()

    return ShareCreatedOut(
        id=share.id,
        document_id=share.document_id,
        shared_with_user_id=target_user.id,
        shared_with_email=target_user.email,
        shared_with_name=target_user.full_name,
        permission=share.permission,  # type: ignore[arg-type]
        created_at=share.created_at,
        updated_at=share.updated_at,
        share_token=raw_share_token,
    )


@router.delete("/api/documents/{document_id}/shares/{target_user_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_document_share(
    document_id: str,
    target_user_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    verify_same_origin(request)
    doc = get_active_document_or_404(db, document_id)
    try:
        require_owner_or_admin(current_user, doc)
    except HTTPException:
        _log_denied(db, current_user, doc, "revoke")
        raise

    share = get_active_share(db, doc.id, target_user_id)
    if share is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active share not found for this user",
        )

    target_user = db.get(User, target_user_id)
    share.revoked_at = datetime.now(timezone.utc)
    share.revoked_by_user_id = current_user.id

    append_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="revoke",
        document_id=doc.id,
        document_title=doc.title,
        target_user_id=target_user_id,
        target_email=target_user.email if target_user else None,
        permission=share.permission,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete("/api/documents/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_document(
    document_id: str,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    verify_same_origin(request)
    doc = get_active_document_or_404(db, document_id)
    try:
        require_owner_or_admin(current_user, doc)
    except HTTPException:
        _log_denied(db, current_user, doc, "delete")
        raise

    now = datetime.now(timezone.utc)
    doc.deleted_at = now

    active_shares = db.execute(
        select(DocumentShare).where(
            DocumentShare.document_id == doc.id,
            DocumentShare.revoked_at.is_(None),
        )
    ).scalars().all()
    for share in active_shares:
        share.revoked_at = now
        share.revoked_by_user_id = current_user.id

    blob = db.get(DocumentBlob, doc.id)
    if blob is not None:
        db.delete(blob)

    append_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="delete",
        document_id=doc.id,
        document_title=doc.title,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/api/shares/{share_token}/view")
def view_via_share_token(
    share_token: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc, share = resolve_share_token_access(db, current_user, share_token, "view")
    blob = db.get(DocumentBlob, doc.id)
    if blob is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document content missing")

    append_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="view",
        document_id=doc.id,
        document_title=doc.title,
        permission=share.permission,
        details={"via": "share_token"},
    )
    db.commit()

    return Response(
        content=blob.data,
        media_type=safe_inline_media_type(doc.content_type),
        headers=_security_file_headers("inline", doc.original_filename),
    )


@router.get("/api/shares/{share_token}/download")
def download_via_share_token(
    share_token: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc, share = resolve_share_token_access(db, current_user, share_token, "download")
    blob = db.get(DocumentBlob, doc.id)
    if blob is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document content missing")

    append_audit_log(
        db,
        actor_id=current_user.id,
        actor_email=current_user.email,
        action="download",
        document_id=doc.id,
        document_title=doc.title,
        permission=share.permission,
        details={"via": "share_token"},
    )
    db.commit()

    return Response(
        content=blob.data,
        media_type=doc.content_type,
        headers=_security_file_headers("attachment", doc.original_filename),
    )
