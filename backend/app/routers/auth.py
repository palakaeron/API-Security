from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User
from app.routers.schemas import AccessTokenRead, UserLogin, UserRead, UserRegister
from app.security.login_throttle import LoginAttemptLimiter
from app.security.passwords import create_access_token, hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])
DbSession = Annotated[Session, Depends(get_db)]
login_attempt_limiter = LoginAttemptLimiter()
_DUMMY_PASSWORD_HASH = hash_password("not-a-real-user-password")


def _rate_limited(retry_after: int) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="too many failed login attempts; try again later",
        headers={"Retry-After": str(retry_after)},
    )


@router.post("/register", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def register_user(payload: UserRegister, db: DbSession) -> User:
    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password.get_secret_value()),
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if "users.email" in str(exc).lower() or "uq_users_email" in str(exc).lower():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="an account with this email already exists",
            ) from None
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="registration could not be completed",
        ) from None
    db.refresh(user)
    return user


@router.post("/login", response_model=AccessTokenRead)
def login(payload: UserLogin, request: Request, db: DbSession) -> AccessTokenRead:
    client = request.client
    if client is None or not client.host:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="client address is unavailable",
        )
    client_address = client.host
    retry_after = login_attempt_limiter.retry_after(client_address)
    if retry_after:
        raise _rate_limited(retry_after)

    user = db.query(User).filter(User.email == payload.email).one_or_none()
    password = payload.password.get_secret_value()
    password_hash = user.password_hash if user is not None else _DUMMY_PASSWORD_HASH
    password_matches = verify_password(password, password_hash)
    if user is None or not password_matches:
        retry_after = login_attempt_limiter.record_failure(client_address)
        if retry_after:
            raise _rate_limited(retry_after)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    login_attempt_limiter.record_success(client_address)
    settings = get_settings()
    if settings.jwt_secret is None or len(settings.jwt_secret.encode("utf-8")) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="authentication is not configured",
        )
    try:
        token = create_access_token(
            user.id, settings.jwt_secret, settings.jwt_access_token_minutes
        )
    except ValueError:
        raise HTTPException(status_code=503, detail="authentication is not configured") from None
    return AccessTokenRead(
        access_token=token,
        expires_in=settings.jwt_access_token_minutes * 60,
    )
