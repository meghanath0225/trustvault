from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.schemas import LoginRequest, SignupRequest, UserResponse
from app.services.audit import append_audit_log
from app.services.auth import (
    clear_session_cookie,
    create_session,
    get_current_user,
    get_session_from_request,
    hash_password,
    normalize_email,
    set_session_cookie,
    verify_dummy_password,
    verify_password,
    verify_same_origin,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _to_user_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        created_at=user.created_at,
    )


@router.post("/signup", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def signup(
    payload: SignupRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    verify_same_origin(request)
    email = normalize_email(payload.email)
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Please provide a valid email address",
        )

    existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="user",  # Never trust client-supplied role
    )
    db.add(user)
    db.flush()

    _, raw_token = create_session(db, user)
    append_audit_log(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="signup",
    )
    db.commit()

    set_session_cookie(response, raw_token)
    return _to_user_response(user)


@router.post("/login", response_model=UserResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    verify_same_origin(request)
    email = normalize_email(payload.email)
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()

    if user is None:
        verify_dummy_password()
        append_audit_log(
            db,
            actor_id=None,
            actor_email=email,
            action="login_failed",
            details={"reason": "unknown_email"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not verify_password(payload.password, user.password_hash):
        append_audit_log(
            db,
            actor_id=user.id,
            actor_email=user.email,
            action="login_failed",
            details={"reason": "bad_password"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    _, raw_token = create_session(db, user)
    append_audit_log(
        db,
        actor_id=user.id,
        actor_email=user.email,
        action="login",
    )
    db.commit()

    set_session_cookie(response, raw_token)
    return _to_user_response(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    verify_same_origin(request)
    session_row = get_session_from_request(request, db)
    if session_row is not None:
        user = db.get(User, session_row.user_id)
        session_row.revoked_at = datetime.now(timezone.utc)
        if user is not None:
            append_audit_log(
                db,
                actor_id=user.id,
                actor_email=user.email,
                action="logout",
            )
        db.commit()
    clear_session_cookie(response)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)):
    return _to_user_response(current_user)
