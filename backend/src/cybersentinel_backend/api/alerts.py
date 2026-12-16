"""Alert queue: list, inspect evidence and move alerts through triage."""

import uuid
from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from cybersentinel_backend.api.auth import Analyst, Viewer
from cybersentinel_backend.api.common import STORE_ERRORS, store_unavailable
from cybersentinel_backend.api.events import EventOut, Severity, to_event_output
from cybersentinel_backend.database import get_database_engine
from cybersentinel_backend.detection import mitre_name
from cybersentinel_backend.models import Alert, AlertEvent, Device, Event

router = APIRouter(prefix="/alerts", tags=["alerts"])

AlertStatus = Literal["open", "acknowledged", "resolved", "false_positive"]
# Triage moves: active alerts can be acknowledged or closed; closed ones reopened.
ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "open": {"acknowledged", "resolved", "false_positive"},
    "acknowledged": {"resolved", "false_positive"},
    "resolved": {"open"},
    "false_positive": {"open"},
}


class AlertOut(BaseModel):
    id: uuid.UUID
    rule_id: str
    title: str
    description: str
    severity: Severity
    risk_score: int
    mitre_technique: str
    mitre_name: str
    hostname: str
    group_key: str
    status: AlertStatus
    event_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    incident_id: uuid.UUID | None
    synthetic: bool


class AlertList(BaseModel):
    alerts: list[AlertOut]


class AlertDetail(AlertOut):
    events: list[EventOut]


class AlertUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AlertStatus


def to_alert_output(alert: Alert, hostname: str) -> AlertOut:
    return AlertOut(
        id=alert.id,
        rule_id=alert.rule_id,
        title=alert.title,
        description=alert.description,
        severity=alert.severity,
        risk_score=alert.risk_score,
        mitre_technique=alert.mitre_technique,
        mitre_name=mitre_name(alert.mitre_technique),
        hostname=hostname,
        group_key=alert.group_key,
        status=alert.status,
        event_count=alert.event_count,
        first_seen_at=alert.first_seen_at,
        last_seen_at=alert.last_seen_at,
        incident_id=alert.incident_id,
        synthetic=alert.is_synthetic,
    )


def _not_found() -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")


@router.get("", response_model=AlertList, summary="List alerts, highest risk first")
async def list_alerts(
    _user: Viewer,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
    alert_status: Annotated[AlertStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> AlertList:
    query = (
        select(Alert, Device.hostname)
        .join(Device, Device.id == Alert.device_id)
        .order_by(Alert.risk_score.desc(), Alert.last_seen_at.desc(), Alert.id)
        .limit(limit)
    )
    if alert_status is not None:
        query = query.where(Alert.status == alert_status)
    try:
        async with AsyncSession(engine) as session:
            rows = (await session.execute(query)).all()
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None
    return AlertList(alerts=[to_alert_output(alert, hostname) for alert, hostname in rows])


@router.get("/{alert_id}", response_model=AlertDetail, summary="Alert with its evidence")
async def get_alert(
    alert_id: uuid.UUID,
    _user: Viewer,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> AlertDetail:
    try:
        async with AsyncSession(engine) as session:
            row = (
                await session.execute(
                    select(Alert, Device.hostname)
                    .join(Device, Device.id == Alert.device_id)
                    .where(Alert.id == alert_id)
                )
            ).one_or_none()
            if row is None:
                raise _not_found()
            evidence = (
                await session.execute(
                    select(Event, Device)
                    .join(AlertEvent, AlertEvent.event_id == Event.id)
                    .join(Device, Device.id == Event.device_id)
                    .where(AlertEvent.alert_id == alert_id)
                    .order_by(Event.occurred_at, Event.id)
                )
            ).all()
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None
    summary = to_alert_output(row[0], row[1])
    return AlertDetail(
        **summary.model_dump(),
        events=[to_event_output(event, device) for event, device in evidence],
    )


@router.patch(
    "/{alert_id}",
    response_model=AlertOut,
    responses={status.HTTP_409_CONFLICT: {"description": "Transition not allowed"}},
    summary="Change the triage status of an alert",
)
async def update_alert(
    alert_id: uuid.UUID,
    payload: AlertUpdate,
    _user: Analyst,
    engine: Annotated[AsyncEngine, Depends(get_database_engine)],
) -> AlertOut:
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            async with session.begin():
                row = (
                    await session.execute(
                        select(Alert, Device.hostname)
                        .join(Device, Device.id == Alert.device_id)
                        .where(Alert.id == alert_id)
                        .with_for_update(of=Alert)
                    )
                ).one_or_none()
                if row is None:
                    raise _not_found()
                alert, hostname = row
                if payload.status not in ALLOWED_TRANSITIONS[alert.status]:
                    raise HTTPException(
                        status.HTTP_409_CONFLICT,
                        f"Cannot move an alert from {alert.status} to {payload.status}",
                    )
                alert.status = payload.status
                alert.updated_at = func.now()
    except STORE_ERRORS as error:
        raise store_unavailable(error) from None
    return to_alert_output(alert, hostname)
