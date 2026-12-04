import hashlib
import hmac
import json
import threading
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AuditLog, new_uuid
from app.schemas import AuditVerifyOut

GENESIS_HASH = "0" * 64
_sqlite_audit_lock = threading.Lock()


def compute_entry_hash(
    *,
    prev_hash: str,
    entry_id: str,
    actor_id: str | None,
    actor_email: str,
    action: str,
    document_id: str | None,
    document_title: str | None,
    target_user_id: str | None,
    target_email: str | None,
    permission: str | None,
    details: str | None,
    created_at_iso: str,
) -> str:
    payload = json.dumps(
        {
            "prev_hash": prev_hash,
            "id": entry_id,
            "actor_id": actor_id,
            "actor_email": actor_email,
            "action": action,
            "document_id": document_id,
            "document_title": document_title,
            "target_user_id": target_user_id,
            "target_email": target_email,
            "permission": permission,
            "details": details,
            "created_at_iso": created_at_iso,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hmac.new(
        settings.audit_signing_secret.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _acquire_chain_lock(db: Session) -> bool:
    dialect = db.bind.dialect.name if db.bind is not None else "sqlite"
    if dialect == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(84729104)"))
        return False
    _sqlite_audit_lock.acquire()
    return True


def append_audit_log(
    db: Session,
    *,
    actor_id: str | None,
    actor_email: str,
    action: str,
    document_id: str | None = None,
    document_title: str | None = None,
    target_user_id: str | None = None,
    target_email: str | None = None,
    permission: str | None = None,
    details: dict | None = None,
) -> AuditLog:
    """Append one tamper-evident audit entry inside the caller's DB transaction."""
    acquired_sqlite_lock = _acquire_chain_lock(db)
    try:
        prev_hash = (
            db.execute(
                select(AuditLog.entry_hash).order_by(AuditLog.seq.desc()).limit(1)
            ).scalar_one_or_none()
            or GENESIS_HASH
        )

        now = datetime.now(timezone.utc)
        created_at_iso = now.isoformat()
        entry_id = new_uuid()
        details_str = json.dumps(details, sort_keys=True, separators=(",", ":")) if details else None

        entry_hash = compute_entry_hash(
            prev_hash=prev_hash,
            entry_id=entry_id,
            actor_id=actor_id,
            actor_email=actor_email,
            action=action,
            document_id=document_id,
            document_title=document_title,
            target_user_id=target_user_id,
            target_email=target_email,
            permission=permission,
            details=details_str,
            created_at_iso=created_at_iso,
        )

        entry = AuditLog(
            id=entry_id,
            actor_id=actor_id,
            actor_email=actor_email,
            action=action,
            document_id=document_id,
            document_title=document_title,
            target_user_id=target_user_id,
            target_email=target_email,
            permission=permission,
            details=details_str,
            created_at_iso=created_at_iso,
            created_at=now,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        db.add(entry)
        db.flush()
        return entry
    finally:
        if acquired_sqlite_lock:
            _sqlite_audit_lock.release()


def verify_audit_chain(db: Session) -> AuditVerifyOut:
    """Verify the entire audit log hash chain from genesis to the latest entry."""
    entries = db.execute(select(AuditLog).order_by(AuditLog.seq.asc())).scalars().all()
    expected_prev = GENESIS_HASH
    checked = 0

    for entry in entries:
        checked += 1
        if entry.prev_hash != expected_prev:
            return AuditVerifyOut(
                valid=False,
                total_entries=len(entries),
                checked_entries=checked,
                broken_at_seq=entry.seq,
                reason="prev_hash mismatch (possible gap or reordering)",
            )

        recomputed = compute_entry_hash(
            prev_hash=entry.prev_hash,
            entry_id=entry.id,
            actor_id=entry.actor_id,
            actor_email=entry.actor_email,
            action=entry.action,
            document_id=entry.document_id,
            document_title=entry.document_title,
            target_user_id=entry.target_user_id,
            target_email=entry.target_email,
            permission=entry.permission,
            details=entry.details,
            created_at_iso=entry.created_at_iso,
        )
        if not hmac.compare_digest(entry.entry_hash, recomputed):
            return AuditVerifyOut(
                valid=False,
                total_entries=len(entries),
                checked_entries=checked,
                broken_at_seq=entry.seq,
                reason="entry_hash mismatch (record contents tampered)",
            )

        expected_prev = entry.entry_hash

    return AuditVerifyOut(
        valid=True,
        total_entries=len(entries),
        checked_entries=checked,
    )
