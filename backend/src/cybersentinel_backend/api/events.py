"""Device event ingestion and the recent-events read model."""

import hmac
import logging
import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from cybersentinel_backend.config import Settings
from cybersentinel_backend.database import get_database_engine
from cybersentinel_backend.models import Device, Event

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/events", tags=["events"])

INGEST_TOKEN_HEADER = "X-CyberSentinel-Ingest-Token"  # noqa: S105 - header name, not a secret
READ_TOKEN_HEADER = "X-CyberSentinel-Read-Token"  # noqa: S105 - header name
DEFAULT_EVENT_LIMIT = 20
MAX_EVENT_LIMIT = 100

Platform = Literal["linux", "windows", "macos"]
Severity = Literal["info", "low", "medium", "high", "critical"]


class DeviceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str = Field(
        min_length=1,
        max_length=253,
        pattern=r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$",
    )
    platform: Platform


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    event_type: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_]+(?:\.[a-z0-9_]+)*$")
    severity: Severity
    occurred_at: AwareDatetime
    message: str = Field(min_length=1, max_length=1024)
    synthetic: bool


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device: DeviceIn
    event: EventIn


class EventOut(BaseModel):
    id: uuid.UUID
    hostname: str
    platform: Platform
    event_id: str
    event_type: str
    severity: Severity
    message: str
    occurred_at: datetime
    received_at: datetime
    synthetic: bool


class EventList(BaseModel):
    events: list[EventOut]


def _unavailable(error: Exception) -> HTTPException:
    # Only the class is logged: driver messages can carry host, user or database.
    logger.warning("Event store operation failed: %s", type(error).__name__)
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Event store is unavailable",
        headers={"Retry-After": "5"},
    )


def require_ingest_token(
    request: Request,
    token: Annotated[str | None, Header(alias=INGEST_TOKEN_HEADER)] = None,
) -> None:
    """Accept the request only when it carries the configured ingest token."""

    settings: Settings = request.app.state.settings
    if settings.ingest_token is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Event ingestion is disabled",
        )
    expected = settings.ingest_token.get_secret_value().encode()
    if token is None or not hmac.compare_digest(token.encode(), expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid ingest token",
        )


def require_read_token(
    request: Request,
    response: Response,
    token: Annotated[str | None, Header(alias=READ_TOKEN_HEADER)] = None,
) -> None:
    """Authorize the reader before opening a database session."""
    settings: Settings = request.app.state.settings
    if settings.read_token is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Event reading is disabled")
    expected = settings.read_token.get_secret_value().encode()
    if token is None or not hmac.compare_digest(token.encode(), expected):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid read token")
    response.headers["Cache-Control"] = "no-store"


def _to_output(event: Event, device: Device) -> EventOut:
    return EventOut(
        id=event.id,
        hostname=device.hostname,
        platform=device.platform,
        event_id=event.source_event_id,
        event_type=event.event_type,
        severity=event.severity,
        message=event.message,
        occurred_at=event.occurred_at,
        received_at=event.received_at,
        synthetic=event.is_synthetic,
    )


def _same_content(event: Event, device: Device, payload: IngestRequest) -> bool:
    incoming = payload.event
    return (
        device.platform == payload.device.platform
        and event.event_type == incoming.event_type
        and event.severity == incoming.severity
        and event.message == incoming.message
        and event.occurred_at == incoming.occurred_at
        and event.is_synthetic == incoming.synthetic
    )


async def _store(session: AsyncSession, payload: IngestRequest) -> tuple[Event, Device, bool]:
    device_id = await session.scalar(
        insert(Device)
        .values(
            id=uuid.uuid4(),
            hostname=payload.device.hostname,
            platform=payload.device.platform,
        )
        .on_conflict_do_update(
            index_elements=[Device.hostname],
            set_={"last_seen_at": func.now()},
        )
        .returning(Device.id)
    )
    created_id = await session.scalar(
        insert(Event)
        .values(
            id=uuid.uuid4(),
            device_id=device_id,
            source_event_id=payload.event.event_id,
            event_type=payload.event.event_type,
            severity=payload.event.severity,
            message=payload.event.message,
            occurred_at=payload.event.occurred_at,
            is_synthetic=payload.event.synthetic,
        )
        .on_conflict_do_nothing(index_elements=[Event.device_id, Event.source_event_id])
        .returning(Event.id)
    )
    row = (
        await session.execute(
            select(Event, Device)
            .join(Device, Event.device_id == Device.id)
            .where(Event.device_id == device_id)
            .where(Event.source_event_id == payload.event.event_id)
        )
    ).one()
    return row[0], row[1], created_id is not None


@router.post(
    "",
    response_model=EventOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_ingest_token)],
    responses={
        status.HTTP_200_OK: {"description": "Replay of an event that is already stored"},
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid ingest token"},
        status.HTTP_409_CONFLICT: {"description": "Event id reused with different content"},
        status.HTTP_503_SERVICE_UNAVAILABLE: {"description": "Ingestion disabled or store down"},
    },
    summary="Ingest one device event",
)
async def ingest_event(
    payload: IngestRequest,
    response: Response,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> EventOut:
    """Store one event, creating its device on first contact.

    Resending the same ``event_id`` for the same device returns the stored event
    with HTTP 200 instead of creating a duplicate.
    """

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            async with session.begin():
                event, device, created = await _store(session, payload)
    except (SQLAlchemyError, OSError, TimeoutError) as error:
        raise _unavailable(error) from None

    if not created:
        if not _same_content(event, device, payload):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Event id was already used with different content",
            )
        response.status_code = status.HTTP_200_OK

    return _to_output(event, device)


@router.get(
    "",
    response_model=EventList,
    dependencies=[Depends(require_read_token)],
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Missing or invalid read token"},
        status.HTTP_503_SERVICE_UNAVAILABLE: {"description": "Reading disabled or store down"},
    },
    summary="List the most recently received events",
)
async def list_events(
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
    limit: Annotated[int, Query(ge=1, le=MAX_EVENT_LIMIT)] = DEFAULT_EVENT_LIMIT,
) -> EventList:
    """Return stored events, newest received first."""

    try:
        async with AsyncSession(engine) as session:
            rows = (
                await session.execute(
                    select(Event, Device)
                    .join(Device, Event.device_id == Device.id)
                    .order_by(Event.received_at.desc(), Event.id)
                    .limit(limit)
                )
            ).all()
    except (SQLAlchemyError, OSError, TimeoutError) as error:
        raise _unavailable(error) from None

    return EventList(events=[_to_output(event, device) for event, device in rows])
