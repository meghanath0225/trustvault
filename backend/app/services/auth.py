import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User, UserSession

_ph = PasswordHasher()
# Pre-computed dummy hash so unknown-email login takes constant Argon2 work
_DUMMY_HASH = _ph.hash("trustvault-dummy-timing-constant-password")


def normalize_email(email: str) -> str:
    return email.strip().lower()


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def verify_dummy_password() -> None:
    verify_password("not-the-password", _DUMMY_HASH)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def create_session(db: Session, user: User) -> tuple[UserSession, str]:
    raw_token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=settings.session_ttl_hours)

    session_row = UserSession(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        created_at=now,
        expires_at=expires_at,
    )
    db.add(session_row)
    db.flush()
    return session_row, raw_token


def set_session_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key=settings.session_cookie_name,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )


def get_session_from_request(request: Request, db: Session) -> UserSession | None:
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        return None
    token_digest = hash_token(raw_token)
    session_row = db.execute(
        select(UserSession).where(
            UserSession.token_hash == token_digest,
            UserSession.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    if session_row is None:
        return None
    if _ensure_utc(session_row.expires_at) <= datetime.now(timezone.utc):
        return None
    return session_row


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    session_row = get_session_from_request(request, db)
    if session_row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    user = db.get(User, session_row.user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return user


def verify_same_origin(request: Request) -> None:
    """Defense-in-depth CSRF check when browser sends an Origin header."""
    origin = request.headers.get("origin")
    if not origin:
        return
    parsed_origin = urlparse(origin)
    origin_base = f"{parsed_origin.scheme}://{parsed_origin.netloc}"

    host = request.headers.get("x-forwarded-host") or request.headers.get("host")
    proto = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip()
    allowed = set()
    if host:
        host = host.split(",")[0].strip()
        allowed.add(f"{proto}://{host}")
        allowed.add(f"{request.url.scheme}://{host}")
    for item in settings.cors_origins.split(","):
        cleaned = item.strip().rstrip("/")
        if cleaned:
            allowed.add(cleaned)

    if origin_base not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-origin state-changing request rejected",
        )
