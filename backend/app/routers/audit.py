from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, Document, User
from app.schemas import AuditLogOut, AuditVerifyOut
from app.services.audit import append_audit_log, verify_audit_chain
from app.services.auth import get_current_user
from app.services.authz import require_owner_or_admin

router = APIRouter(tags=["audit"])


def _to_audit_out(entry: AuditLog) -> AuditLogOut:
    return AuditLogOut(
        seq=entry.seq,
        id=entry.id,
        actor_id=entry.actor_id,
        actor_email=entry.actor_email,
        action=entry.action,
        document_id=entry.document_id,
        document_title=entry.document_title,
        target_user_id=entry.target_user_id,
        target_email=entry.target_email,
        permission=entry.permission,
        details=entry.details,
        created_at=entry.created_at,
        created_at_iso=entry.created_at_iso,
        prev_hash=entry.prev_hash,
        entry_hash=entry.entry_hash,
    )


@router.get("/api/audit-logs", response_model=list[AuditLogOut])
def list_audit_logs(
    action: str | None = Query(default=None),
    document_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = select(AuditLog)

    if current_user.role != "admin":
        owned_doc_ids = select(Document.id).where(Document.owner_id == current_user.id)
        stmt = stmt.where(
            or_(
                AuditLog.document_id.in_(owned_doc_ids),
                and_(
                    AuditLog.actor_id == current_user.id,
                    AuditLog.document_id.is_(None),
                ),
            )
        )

    if action:
        stmt = stmt.where(AuditLog.action == action)
    if document_id:
        if current_user.role != "admin":
            doc = db.get(Document, document_id)
            if doc is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
            require_owner_or_admin(current_user, doc)
        stmt = stmt.where(AuditLog.document_id == document_id)

    rows = db.execute(stmt.order_by(AuditLog.seq.desc()).limit(limit)).scalars().all()
    return [_to_audit_out(row) for row in rows]


@router.get("/api/documents/{document_id}/audit", response_model=list[AuditLogOut])
def get_document_audit_log(
    document_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    doc = db.get(Document, document_id)
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

    try:
        require_owner_or_admin(current_user, doc)
    except HTTPException:
        append_audit_log(
            db,
            actor_id=current_user.id,
            actor_email=current_user.email,
            action="access_denied",
            document_id=doc.id,
            document_title=doc.title,
            details={"attempted_action": "audit_read"},
        )
        db.commit()
        raise

    rows = db.execute(
        select(AuditLog)
        .where(AuditLog.document_id == doc.id)
        .order_by(AuditLog.seq.desc())
    ).scalars().all()
    return [_to_audit_out(row) for row in rows]


@router.get("/api/audit-logs/verify", response_model=AuditVerifyOut)
def verify_audit_integrity(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return verify_audit_chain(db)
