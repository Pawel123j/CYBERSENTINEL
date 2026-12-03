"""Liveness and readiness probes."""

import asyncio
import logging
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from cybersentinel_backend import __version__
from cybersentinel_backend.database import get_database_engine

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/health", tags=["health"])
READINESS_TIMEOUT_SECONDS = 3.0


# Checks that outlived the deadline keep a strong reference until their
# cleanup finishes; asyncio itself only holds weak references to tasks.
_abandoned_checks: set[asyncio.Future[None]] = set()


async def _select_one(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        await connection.execute(text("SELECT 1"))


def _abandon(check: asyncio.Future[None]) -> None:
    """Cancel a late check without waiting for it.

    Cancelling a pooled asyncpg connection makes the pool close it, and that
    close waits for the server. A frozen server never answers, so awaiting it
    would hold the response past the readiness bound.
    """

    check.cancel()
    _abandoned_checks.add(check)
    check.add_done_callback(_forget)


def _forget(check: asyncio.Future[None]) -> None:
    _abandoned_checks.discard(check)
    if not check.cancelled():
        check.exception()  # retrieve it so asyncio does not log it as unhandled


class HealthResponse(BaseModel):
    """Stable response schema shared by health endpoints."""

    status: Literal["ok", "ready"]
    version: str


@router.get("/live", response_model=HealthResponse, summary="Check process liveness")
async def liveness() -> HealthResponse:
    """Confirm that the API process can serve requests."""

    return HealthResponse(status="ok", version=__version__)


@router.get(
    "/ready",
    response_model=HealthResponse,
    responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"description": "Database unavailable"}},
    summary="Check service readiness",
)
async def readiness(
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> HealthResponse:
    """Confirm that the API can execute a query against PostgreSQL."""

    check = asyncio.ensure_future(_select_one(engine))
    try:
        done, _ = await asyncio.wait({check}, timeout=READINESS_TIMEOUT_SECONDS)
        if not done:
            _abandon(check)
            raise TimeoutError
        check.result()
    except Exception as error:
        # The class tells operators refused/timeout/auth/missing-database apart;
        # the message is never logged because it can carry host, user or database.
        logger.warning("Database readiness check failed: %s", type(error).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service is not ready",
            headers={"Retry-After": "5"},
        ) from None

    return HealthResponse(status="ready", version=__version__)
