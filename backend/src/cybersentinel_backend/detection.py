"""Detection engine: turns newly stored events into deduplicated alerts.

Rules run inside the ingestion transaction, only for events that were not
stored before, so a replayed event can never raise or grow an alert twice.
Every rule groups by device plus a rule-specific key. Concurrent ingestion
for one device is already serialized by the device-row upsert; each rule also
holds a PostgreSQL advisory lock on its group, so the one-open-alert-per-group
guarantee does not depend on that side effect. Event time (``occurred_at``) drives every window,
so events that arrive out of order are evaluated by when they happened.
"""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from cybersentinel_backend.config import Settings
from cybersentinel_backend.models import Alert, AlertEvent, Device, Event

LOGIN_FAILED = "auth.login_failed"
LOGIN_SUCCESS = "auth.login_success"
ACCOUNT_CREATED = "account.created"
PRIVILEGED_GROUP_ADDED = "account.privileged_group_added"
ACTIVE_ALERT_STATUSES = ("open", "acknowledged")
SEVERITY_BASE_RISK = {"info": 10, "low": 25, "medium": 50, "high": 70, "critical": 90}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    mitre_technique: str
    mitre_name: str


BRUTE_FORCE = Rule(
    "CS-001",
    "Password guessing against one host",
    "high",
    "T1110.001",
    "Brute Force: Password Guessing",
)
SUCCESS_AFTER_BRUTE_FORCE = Rule(
    "CS-002",
    "Successful login after repeated failures",
    "critical",
    "T1078",
    "Valid Accounts",
)
PRIVILEGED_GROUP = Rule(
    "CS-003",
    "Account added to a privileged group",
    "high",
    "T1098.007",
    "Account Manipulation: Additional Local or Domain Groups",
)
LOCAL_ACCOUNT_CREATED = Rule(
    "CS-004",
    "New local account created",
    "medium",
    "T1136.001",
    "Create Account: Local Account",
)
RULES = (BRUTE_FORCE, SUCCESS_AFTER_BRUTE_FORCE, PRIVILEGED_GROUP, LOCAL_ACCOUNT_CREATED)


@dataclass(frozen=True)
class Occurrence:
    event_id: uuid.UUID
    occurred_at: datetime


def risk_score(rule: Rule, event_count: int) -> int:
    """Base risk of the rule severity plus 2 per extra event, capped at 100."""

    base = SEVERITY_BASE_RISK[rule.severity]
    return max(0, min(100, base + 2 * max(0, event_count - 1)))


def densest_window(
    occurrences: Sequence[Occurrence],
    pivot: datetime,
    window: timedelta,
    threshold: int,
) -> list[Occurrence]:
    """Return the largest burst of at least ``threshold`` occurrences within
    ``window`` that contains ``pivot``, or an empty list.

    ``occurrences`` may be in any order. The window is closed on both ends:
    events exactly ``window`` apart belong to the same burst.
    """

    ordered = sorted(occurrences, key=lambda item: (item.occurred_at, str(item.event_id)))
    best: list[Occurrence] = []
    end = 0
    for start, first in enumerate(ordered):
        end = max(end, start)
        while end + 1 < len(ordered) and ordered[end + 1].occurred_at - first.occurred_at <= window:
            end += 1
        burst = ordered[start : end + 1]
        if (
            len(burst) >= threshold
            and burst[0].occurred_at <= pivot <= burst[-1].occurred_at
            and len(burst) > len(best)
        ):
            best = burst
    return best


async def _lock_group(session: AsyncSession, rule: Rule, device_id: uuid.UUID, key: str) -> None:
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"{rule.rule_id}|{device_id}|{key}"},
    )


async def _raise_or_extend(
    session: AsyncSession,
    rule: Rule,
    device: Device,
    group_key: str,
    description: str,
    evidence: Sequence[Occurrence],
    *,
    synthetic: bool,
    merge_after: datetime,
) -> uuid.UUID:
    """Attach evidence to the group's active alert, or create one.

    An active alert whose last evidence is at or after ``merge_after`` is the
    same incident still unfolding; an older or closed one starts a new alert.
    """

    description = description[:1024]
    first = min(item.occurred_at for item in evidence)
    last = max(item.occurred_at for item in evidence)
    alert = await session.scalar(
        select(Alert)
        .where(Alert.rule_id == rule.rule_id)
        .where(Alert.device_id == device.id)
        .where(Alert.group_key == group_key)
        .where(Alert.status.in_(ACTIVE_ALERT_STATUSES))
        .where(Alert.last_seen_at >= merge_after)
        .order_by(Alert.last_seen_at.desc())
        .limit(1)
    )
    if alert is None:
        alert = Alert(
            id=uuid.uuid4(),
            rule_id=rule.rule_id,
            title=rule.title,
            description=description,
            severity=rule.severity,
            risk_score=risk_score(rule, len(evidence)),
            mitre_technique=rule.mitre_technique,
            device_id=device.id,
            group_key=group_key,
            status="open",
            event_count=0,
            first_seen_at=first,
            last_seen_at=last,
            is_synthetic=synthetic,
        )
        session.add(alert)
        await session.flush()

    await session.execute(
        insert(AlertEvent)
        .values([{"alert_id": alert.id, "event_id": item.event_id} for item in evidence])
        .on_conflict_do_nothing()
    )
    count = await session.scalar(
        select(func.count()).select_from(AlertEvent).where(AlertEvent.alert_id == alert.id)
    )
    alert.event_count = int(count or 0)
    alert.first_seen_at = min(alert.first_seen_at, first)
    alert.last_seen_at = max(alert.last_seen_at, last)
    alert.risk_score = risk_score(rule, alert.event_count)
    alert.description = description
    alert.is_synthetic = alert.is_synthetic and synthetic
    alert.updated_at = func.now()
    await session.flush()
    return alert.id


async def _failures(
    session: AsyncSession, device_id: uuid.UUID, source_ip: str, start: datetime, end: datetime
) -> list[tuple[Occurrence, bool]]:
    rows = await session.execute(
        select(Event.id, Event.occurred_at, Event.is_synthetic)
        .where(Event.device_id == device_id)
        .where(Event.event_type == LOGIN_FAILED)
        .where(Event.source_ip == source_ip)
        .where(Event.occurred_at.between(start, end))
    )
    return [(Occurrence(row[0], row[1]), row[2]) for row in rows]


async def _brute_force(
    session: AsyncSession, settings: Settings, event: Event, device: Device, source_ip: str
) -> list[uuid.UUID]:
    window = timedelta(seconds=settings.brute_force_window_seconds)
    await _lock_group(session, BRUTE_FORCE, device.id, source_ip)
    rows = await _failures(
        session, device.id, source_ip, event.occurred_at - window, event.occurred_at + window
    )
    burst = densest_window(
        [occurrence for occurrence, _ in rows],
        event.occurred_at,
        window,
        settings.brute_force_threshold,
    )
    if not burst:
        return []
    in_burst = {item.event_id for item in burst}
    synthetic = all(flag for occurrence, flag in rows if occurrence.event_id in in_burst)
    description = (
        f"At least {settings.brute_force_threshold} failed logins from {source_ip} "
        f"against {device.hostname} within {settings.brute_force_window_seconds} seconds."
    )
    alert_id = await _raise_or_extend(
        session,
        BRUTE_FORCE,
        device,
        source_ip,
        description,
        burst,
        synthetic=synthetic,
        merge_after=burst[0].occurred_at - window,
    )
    return [alert_id]


async def _success_after_failures(
    session: AsyncSession,
    settings: Settings,
    success: Event,
    device: Device,
    source_ip: str,
) -> list[uuid.UUID]:
    window = timedelta(seconds=settings.brute_force_window_seconds)
    rows = await _failures(
        session, device.id, source_ip, success.occurred_at - window, success.occurred_at
    )
    if len(rows) < settings.brute_force_threshold:
        return []
    group_key = f"{source_ip}|{success.username or '-'}"
    await _lock_group(session, SUCCESS_AFTER_BRUTE_FORCE, device.id, group_key)
    evidence = [occurrence for occurrence, _ in rows]
    evidence.append(Occurrence(success.id, success.occurred_at))
    synthetic = success.is_synthetic and all(flag for _, flag in rows)
    description = (
        f"Login as {success.username or 'an unknown user'} from {source_ip} on "
        f"{device.hostname} succeeded after {len(rows)} failed attempts within "
        f"{settings.brute_force_window_seconds} seconds."
    )
    alert_id = await _raise_or_extend(
        session,
        SUCCESS_AFTER_BRUTE_FORCE,
        device,
        group_key,
        description,
        evidence,
        synthetic=synthetic,
        merge_after=success.occurred_at - window,
    )
    return [alert_id]


async def _later_successes(
    session: AsyncSession, settings: Settings, failure: Event, device: Device, source_ip: str
) -> list[uuid.UUID]:
    """A failure that arrives late can complete a CS-002 pattern after the fact."""

    window = timedelta(seconds=settings.brute_force_window_seconds)
    successes = (
        await session.scalars(
            select(Event)
            .where(Event.device_id == device.id)
            .where(Event.event_type == LOGIN_SUCCESS)
            .where(Event.source_ip == source_ip)
            .where(Event.occurred_at > failure.occurred_at)
            .where(Event.occurred_at <= failure.occurred_at + window)
        )
    ).all()
    alert_ids: list[uuid.UUID] = []
    for success in successes:
        alert_ids += await _success_after_failures(session, settings, success, device, source_ip)
    return alert_ids


async def _account_rule(
    session: AsyncSession, rule: Rule, event: Event, device: Device, description: str
) -> list[uuid.UUID]:
    group_key = event.username or "-"
    await _lock_group(session, rule, device.id, group_key)
    alert_id = await _raise_or_extend(
        session,
        rule,
        device,
        group_key,
        description,
        [Occurrence(event.id, event.occurred_at)],
        synthetic=event.is_synthetic,
        merge_after=event.occurred_at - timedelta(days=1),
    )
    return [alert_id]


async def evaluate(
    session: AsyncSession, settings: Settings, event: Event, device: Device
) -> list[uuid.UUID]:
    """Run every rule that applies to a newly stored event; return alert ids."""

    source_ip = event.source_ip
    if event.event_type == LOGIN_FAILED and source_ip:
        return await _brute_force(
            session, settings, event, device, source_ip
        ) + await _later_successes(session, settings, event, device, source_ip)
    if event.event_type == LOGIN_SUCCESS and source_ip:
        return await _success_after_failures(session, settings, event, device, source_ip)
    if event.event_type == PRIVILEGED_GROUP_ADDED:
        return await _account_rule(
            session,
            PRIVILEGED_GROUP,
            event,
            device,
            f"{event.username or 'An account'} was added to a privileged group on "
            f"{device.hostname}: {event.message}",
        )
    if event.event_type == ACCOUNT_CREATED:
        return await _account_rule(
            session,
            LOCAL_ACCOUNT_CREATED,
            event,
            device,
            f"Local account {event.username or '(unknown)'} was created on {device.hostname}.",
        )
    return []


def mitre_name(technique: str) -> str:
    """Human-readable ATT&CK name for a technique used by a rule."""

    for rule in RULES:
        if rule.mitre_technique == technique:
            return rule.mitre_name
    return technique
