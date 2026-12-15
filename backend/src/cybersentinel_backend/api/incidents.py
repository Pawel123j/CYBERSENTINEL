"""Incident handling: open an investigation from alerts, record notes, close it.

Status moves forward only: open -> investigating -> contained -> closed
(steps may be skipped). Closing needs a resolution note and resolves every
linked alert that is still active. Every change is written to the timeline.
"""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from cybersentinel_backend.api.alerts import AlertOut, to_alert_output
from cybersentinel_backend.api.auth import Analyst, CurrentUser, Viewer
from cybersentinel_backend.api.common import STORE_ERRORS, store_unavailable
from cybersentinel_backend.api.events import Severity
from cybersentinel_backend.database import get_database_engine
from cybersentinel_backend.detection import ACTIVE_ALERT_STATUSES
from cybersentinel_backend.models import (
    SEVERITIES,
    Alert,
    Device,
    Incident,
    IncidentTimelineEntry,
    User,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])

IncidentStatus = Literal["open", "investigating", "contained", "closed"]
TimelineKind = Literal["created", "note", "status_change", "alert_linked"]
STATUS_ORDER = ("open", "investigating", "contained", "closed")
MAX_ALERTS_PER_INCIDENT = 50


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=200)
    alert_ids: list[uuid.UUID] = Field(min_length=1, max_length=MAX_ALERTS_PER_INCIDENT)
    note: str | None = Field(default=None, min_length=1, max_length=2000)


class NoteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: str = Field(min_length=1, max_length=2000)


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: IncidentStatus
    note: str | None = Field(default=None, min_length=1, max_length=2000)


class IncidentOut(BaseModel):
    id: uuid.UUID
    title: str
    severity: Severity
    status: IncidentStatus
    created_by: str
    created_at: datetime
    updated_at: datetime
    alert_count: int


class IncidentList(BaseModel):
    incidents: list[IncidentOut]


class TimelineEntryOut(BaseModel):
    id: uuid.UUID
    kind: TimelineKind
    body: str
    author: str
    created_at: datetime


class IncidentDetail(IncidentOut):
    alerts: list[AlertOut]
    timeline: list[TimelineEntryOut]


def _not_found() -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found")


def _entry(
    incident_id: uuid.UUID, user: CurrentUser, kind: str, body: str
) -> IncidentTimelineEntry:
    return IncidentTimelineEntry(
        id=uuid.uuid4(), incident_id=incident_id, author_id=user.id, kind=kind, body=body[:2000]
    )


async def _detail(session: AsyncSession, incident_id: uuid.UUID) -> IncidentDetail:
    row = (
        await session.execute(
            select(Incident, User.username)
            .join(User, User.id == Incident.created_by_id)
            .where(Incident.id == incident_id)
        )
    ).one_or_none()
    if row is None:
        raise _not_found()
    incident, creator = row
    alerts = (
        await session.execute(
            select(Alert, Device.hostname)
            .join(Device, Device.id == Alert.device_id)
            .where(Alert.incident_id == incident_id)
            .order_by(Alert.first_seen_at, Alert.id)
        )
    ).all()
    entries = (
        await session.execute(
            select(IncidentTimelineEntry, User.username)
            .join(User, User.id == IncidentTimelineEntry.author_id)
            .where(IncidentTimelineEntry.incident_id == incident_id)
            .order_by(IncidentTimelineEntry.created_at, IncidentTimelineEntry.id)
        )
    ).all()
    return IncidentDetail(
        id=incident.id,
        title=incident.title,
        severity=incident.severity,
        status=incident.status,
        created_by=creator,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        alert_count=len(alerts),
        alerts=[to_alert_output(alert, hostname) for alert, hostname in alerts],
        timeline=[
            TimelineEntryOut(
                id=entry.id,
                kind=entry.kind,
                body=entry.body,
                author=author,
                created_at=entry.created_at,
            )
            for entry, author in entries
        ],
    )


@router.post(
    "",
    response_model=IncidentDetail,
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_404_NOT_FOUND: {"description": "An alert does not exist"},
        status.HTTP_409_CONFLICT: {"description": "An alert already belongs to an incident"},
    },
    summary="Open an incident from one or more alerts",
)
async def create_incident(
    payload: IncidentCreate,
    user: Analyst,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> IncidentDetail:
    alert_ids = list(dict.fromkeys(payload.alert_ids))
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            async with session.begin():
                alerts = (
                    await session.scalars(
                        select(Alert)
                        .where(Alert.id.in_(alert_ids))
                        .order_by(Alert.id)
                        .with_for_update()
                    )
                ).all()
                if len(alerts) != len(alert_ids):
                    raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
                if any(alert.incident_id is not None for alert in alerts):
                    raise HTTPException(
                        status.HTTP_409_CONFLICT, "An alert already belongs to an incident"
                    )
                severity = max((alert.severity for alert in alerts), key=SEVERITIES.index)
                incident = Incident(
                    id=uuid.uuid4(),
                    title=payload.title,
                    severity=severity,
                    status="open",
                    created_by_id=user.id,
                )
                session.add(incident)
                await session.flush()
                session.add(
                    _entry(incident.id, user, "created", f"Incident opened by {user.username}")
                )
                for alert in alerts:
                    alert.incident_id = incident.id
                    if alert.status == "open":
                        alert.status = "acknowledged"
                    session.add(
                        _entry(
                            incident.id,
                            user,
                            "alert_linked",
                            f"{alert.rule_id} {alert.title} ({alert.group_key})",
                        )
                    )
                if payload.note:
                    session.add(_entry(incident.id, user, "note", payload.note))
                await session.flush()
                return await _detail(session, incident.id)
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None


@router.get("", response_model=IncidentList, summary="List incidents, newest first")
async def list_incidents(
    _user: Viewer,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> IncidentList:
    alert_count = (
        select(func.count())
        .select_from(Alert)
        .where(Alert.incident_id == Incident.id)
        .correlate(Incident)
        .scalar_subquery()
    )
    try:
        async with AsyncSession(engine) as session:
            rows = (
                await session.execute(
                    select(Incident, User.username, alert_count)
                    .join(User, User.id == Incident.created_by_id)
                    .order_by(Incident.created_at.desc(), Incident.id)
                    .limit(limit)
                )
            ).all()
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None
    return IncidentList(
        incidents=[
            IncidentOut(
                id=incident.id,
                title=incident.title,
                severity=incident.severity,
                status=incident.status,
                created_by=creator,
                created_at=incident.created_at,
                updated_at=incident.updated_at,
                alert_count=count,
            )
            for incident, creator, count in rows
        ]
    )


@router.get("/{incident_id}", response_model=IncidentDetail, summary="Incident with timeline")
async def get_incident(
    incident_id: uuid.UUID,
    _user: Viewer,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> IncidentDetail:
    try:
        async with AsyncSession(engine) as session:
            return await _detail(session, incident_id)
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None


async def _locked_incident(session: AsyncSession, incident_id: uuid.UUID) -> Incident:
    incident = await session.scalar(
        select(Incident).where(Incident.id == incident_id).with_for_update()
    )
    if incident is None:
        raise _not_found()
    return incident


@router.post(
    "/{incident_id}/notes",
    response_model=IncidentDetail,
    status_code=status.HTTP_201_CREATED,
    responses={status.HTTP_409_CONFLICT: {"description": "Incident is closed"}},
    summary="Add an analyst note to the timeline",
)
async def add_note(
    incident_id: uuid.UUID,
    payload: NoteCreate,
    user: Analyst,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> IncidentDetail:
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            async with session.begin():
                incident = await _locked_incident(session, incident_id)
                if incident.status == "closed":
                    raise HTTPException(status.HTTP_409_CONFLICT, "Incident is closed")
                session.add(_entry(incident.id, user, "note", payload.body))
                incident.updated_at = func.now()
                await session.flush()
                return await _detail(session, incident.id)
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None


@router.patch(
    "/{incident_id}",
    response_model=IncidentDetail,
    responses={
        status.HTTP_409_CONFLICT: {"description": "Status can only move forward"},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "Closing needs a note"},
    },
    summary="Advance the incident status",
)
async def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdate,
    user: Analyst,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> IncidentDetail:
    if payload.status == "closed" and not payload.note:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Closing an incident requires a resolution note"
        )
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            async with session.begin():
                incident = await _locked_incident(session, incident_id)
                previous = incident.status
                if STATUS_ORDER.index(payload.status) <= STATUS_ORDER.index(previous):
                    raise HTTPException(
                        status.HTTP_409_CONFLICT,
                        f"Cannot move an incident from {previous} to {payload.status}",
                    )
                incident.status = payload.status
                incident.updated_at = func.now()
                body = f"{previous} -> {payload.status}"
                if payload.note:
                    body = f"{body}: {payload.note}"
                session.add(_entry(incident.id, user, "status_change", body))
                if payload.status == "closed":
                    for alert in (
                        await session.scalars(
                            select(Alert)
                            .where(Alert.incident_id == incident.id)
                            .where(Alert.status.in_(ACTIVE_ALERT_STATUSES))
                            .with_for_update()
                        )
                    ).all():
                        alert.status = "resolved"
                        alert.updated_at = func.now()
                await session.flush()
                return await _detail(session, incident.id)
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None
