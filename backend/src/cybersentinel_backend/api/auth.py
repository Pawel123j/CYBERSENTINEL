"""Dashboard login, logout and role-based access control.

Sessions are opaque random bearer tokens. Only their SHA-256 digest is
stored, they expire after ``CYBERSENTINEL_SESSION_TTL_MINUTES`` and logout
revokes them immediately. Roles are ordered: viewer < analyst < admin.
"""

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from cybersentinel_backend.api.common import STORE_ERRORS, store_unavailable
from cybersentinel_backend.config import Settings
from cybersentinel_backend.database import get_database_engine
from cybersentinel_backend.models import User, UserSession
from cybersentinel_backend.security import (
    DUMMY_PASSWORD_HASH,
    MAX_PASSWORD_LENGTH,
    new_session_token,
    token_digest,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])

Role = Literal["admin", "analyst", "viewer"]
ROLE_RANK: dict[str, int] = {"viewer": 0, "analyst": 1, "admin": 2}
USERNAME_PATTERN = r"^[a-z0-9][a-z0-9._-]{2,63}$"
INVALID_LOGIN = "Invalid username or password"


@dataclass(frozen=True)
class CurrentUser:
    id: uuid.UUID
    username: str
    role: str
    session_id: uuid.UUID


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class UserOut(BaseModel):
    username: str
    role: Role


class LoginResponse(BaseModel):
    token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - scheme name
    expires_at: datetime
    user: UserOut


def _locked(user: User, now: datetime) -> bool:
    return user.locked_until is not None and user.locked_until > now


def _unauthorized(detail: str = "Authentication required") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _bearer_token(authorization: str | None) -> str:
    if authorization is None:
        raise _unauthorized()
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token or len(token) > 256:
        raise _unauthorized()
    return token.strip()


async def current_user(
    response: Response,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
    authorization: Annotated[str | None, Header()] = None,
) -> CurrentUser:
    """Resolve the bearer token to an active user with a live session."""

    digest = token_digest(_bearer_token(authorization))
    now = datetime.now(UTC)
    try:
        async with AsyncSession(engine) as session:
            row = (
                await session.execute(
                    select(UserSession.id, User.id, User.username, User.role)
                    .join(User, User.id == UserSession.user_id)
                    .where(UserSession.token_hash == digest)
                    .where(UserSession.revoked_at.is_(None))
                    .where(UserSession.expires_at > now)
                    .where(User.is_active.is_(True))
                )
            ).one_or_none()
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None
    if row is None:
        raise _unauthorized("Session is invalid or has expired")
    # Responses behind authentication are user-specific and must not be cached.
    response.headers["Cache-Control"] = "no-store"
    return CurrentUser(id=row[1], username=row[2], role=row[3], session_id=row[0])


def require_role(minimum: Role) -> Callable[..., Awaitable[CurrentUser]]:
    """Build a dependency that admits users with at least the given role."""

    async def dependency(
        user: Annotated[CurrentUser, Depends(current_user)],
    ) -> CurrentUser:
        if ROLE_RANK[user.role] < ROLE_RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires the {minimum} role")
        return user

    return dependency


Viewer = Annotated[CurrentUser, Depends(require_role("viewer"))]
Analyst = Annotated[CurrentUser, Depends(require_role("analyst"))]


@router.post(
    "/login",
    response_model=LoginResponse,
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Wrong credentials or locked account"},
        status.HTTP_503_SERVICE_UNAVAILABLE: {"description": "Store unavailable"},
    },
    summary="Exchange a username and password for a session token",
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> LoginResponse:
    """Log in. Every failure returns the same 401 so accounts cannot be enumerated.

    After ``CYBERSENTINEL_LOGIN_MAX_FAILURES`` consecutive wrong passwords the
    account is locked for ``CYBERSENTINEL_LOGIN_LOCKOUT_SECONDS``; during the
    lockout even the correct password is refused.
    """

    settings: Settings = request.app.state.settings
    response.headers["Cache-Control"] = "no-store"
    now = datetime.now(UTC)
    token = new_session_token()
    expires_at = now + timedelta(minutes=settings.session_ttl_minutes)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            user = await session.scalar(
                select(User).where(User.username == payload.username).with_for_update()
            )
            stored_hash = user.password_hash if user is not None else DUMMY_PASSWORD_HASH
            # scrypt is CPU and memory bound; keep it off the event loop.
            matches = await asyncio.to_thread(verify_password, payload.password, stored_hash)
            accepted = user is not None and matches and user.is_active and not _locked(user, now)
            if user is not None and not matches and not _locked(user, now):
                user.failed_login_count += 1
                if user.failed_login_count >= settings.login_max_failures:
                    user.locked_until = now + timedelta(seconds=settings.login_lockout_seconds)
                    user.failed_login_count = 0
            if user is not None and accepted:
                user.failed_login_count = 0
                user.locked_until = None
                session.add(
                    UserSession(
                        id=uuid.uuid4(),
                        user_id=user.id,
                        token_hash=token_digest(token),
                        expires_at=expires_at,
                    )
                )
            # The failure counter is committed even when the login is refused.
            await session.commit()
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None

    if user is None or not accepted:
        raise _unauthorized(INVALID_LOGIN)
    return LoginResponse(
        token=token,
        expires_at=expires_at,
        user=UserOut(username=user.username, role=user.role),
    )


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke the current session",
)
async def logout(
    user: Annotated[CurrentUser, Depends(current_user)],
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> None:
    try:
        async with AsyncSession(engine) as session:
            async with session.begin():
                await session.execute(
                    update(UserSession)
                    .where(UserSession.id == user.session_id)
                    .values(revoked_at=datetime.now(UTC))
                )
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None


@router.get("/me", response_model=UserOut, summary="Describe the logged-in user")
async def me(user: Viewer) -> UserOut:
    return UserOut(username=user.username, role=user.role)
