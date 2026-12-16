"""Windows Security Event Log collector.

Input is JSON Lines exported from the Security log, one event per line, as
written by ``agent/export-windows-security.ps1``::

    {"EventID": 4625, "EventRecordID": 81234, "TimeCreated": "2026-03-01T08:00:00Z",
     "Computer": "LAB-WIN-01", "EventData": {"TargetUserName": "demo",
     "IpAddress": "203.0.113.50", "LogonType": "3"}}

The collector parses files only: it never queries the live event log, so it
runs and is tested on any platform. Supported Event IDs:

======  =================================================  ================================
ID      Meaning                                            Normalized ``event_type``
======  =================================================  ================================
4624    An account was successfully logged on              ``auth.login_success``
        (logon types 2, 3, 7, 10, 11 only)
4625    An account failed to log on                        ``auth.login_failed``
4720    A user account was created                         ``account.created``
4726    A user account was deleted                         ``account.deleted``
4728,   A member was added to a security-enabled           ``account.privileged_group_added``
4732,   global / local / universal group                   for privileged groups, otherwise
4756                                                       ``account.group_member_added``
1102    The audit log was cleared                          ``log.cleared``
======  =================================================  ================================
"""

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from cybersentinel_agent.schema import (
    HOSTNAME_PATTERN,
    NormalizedEvent,
    Severity,
    clean_ip,
    clean_username,
    stable_id,
)

# Interactive, network, unlock, remote interactive and cached interactive.
# Service and batch logons (types 4 and 5) are routine noise for this demo.
HUMAN_LOGON_TYPES = frozenset({"2", "3", "7", "10", "11"})
PRIVILEGED_GROUP_NAMES = frozenset(
    {
        "administrators",
        "domain admins",
        "enterprise admins",
        "schema admins",
        "account operators",
        "backup operators",
        "server operators",
    }
)
# Well-known SIDs of built-in privileged local groups, independent of language.
PRIVILEGED_GROUP_SIDS = frozenset({"S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-551"})
_CN = re.compile(r"^CN=(?P<name>(?:[^,\\]|\\.)+)", re.IGNORECASE)


@dataclass
class ParseStats:
    events: int = 0
    skipped: int = 0
    malformed: list[int] = field(default_factory=list)


def _text(data: dict[str, Any], key: str) -> str | None:
    value = data.get(key)
    return value if isinstance(value, str) else None


def _member(data: dict[str, Any]) -> str | None:
    name = _text(data, "MemberName")
    if name and (found := _CN.match(name)):
        cleaned = clean_username(found["name"].replace(" ", "."))
        if cleaned:
            return cleaned
    return clean_username(_text(data, "MemberSid"))


def _normalize(
    record: dict[str, Any],
) -> tuple[str, Severity, str, str | None, str | None] | None:
    event_id = record.get("EventID")
    data = record.get("EventData") or {}
    if not isinstance(data, dict):
        raise ValueError("EventData must be an object")
    user = clean_username(_text(data, "TargetUserName"))
    ip = clean_ip(_text(data, "IpAddress"))
    if event_id == 4625:
        return "auth.login_failed", "low", f"Windows logon failed for {user or '-'}", user, ip
    if event_id == 4624:
        if _text(data, "LogonType") not in HUMAN_LOGON_TYPES:
            return None
        return (
            "auth.login_success",
            "info",
            f"Windows logon type {data.get('LogonType')} for {user or '-'}",
            user,
            ip,
        )
    if event_id == 4720:
        return "account.created", "medium", f"Local account {user or '-'} created", user, None
    if event_id == 4726:
        return "account.deleted", "low", f"Local account {user or '-'} deleted", user, None
    if event_id in {4728, 4732, 4756}:
        group = _text(data, "TargetUserName") or "-"
        member = _member(data)
        privileged = (
            group.lower() in PRIVILEGED_GROUP_NAMES
            or _text(data, "TargetSid") in PRIVILEGED_GROUP_SIDS
        )
        return (
            "account.privileged_group_added" if privileged else "account.group_member_added",
            "high" if privileged else "info",
            f"{member or 'An account'} added to group {group}",
            member,
            None,
        )
    if event_id == 1102:
        actor = clean_username(_text(data, "SubjectUserName"))
        return "log.cleared", "high", f"Security audit log cleared by {actor or '-'}", actor, None
    return None


def parse_lines(
    lines: Iterable[str],
    *,
    hostname: str | None = None,
    stats: ParseStats | None = None,
) -> Iterator[NormalizedEvent]:
    """Yield normalized events from exported JSON Lines."""

    stats = stats if stats is not None else ParseStats()
    for number, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
            if not isinstance(record, dict):
                raise ValueError("each line must be a JSON object")
            normalized = _normalize(record)
            if normalized is None:
                stats.skipped += 1
                continue
            occurred_at = datetime.fromisoformat(str(record["TimeCreated"]))
            if occurred_at.tzinfo is None:
                raise ValueError("TimeCreated needs a time zone")
            host = hostname or str(record["Computer"]).split(".")[0].lower()
            if not HOSTNAME_PATTERN.fullmatch(host):
                raise ValueError("invalid computer name")
            record_id = str(record["EventRecordID"])
        except (ValueError, KeyError, TypeError):
            stats.malformed.append(number)
            continue
        event_type, severity, message, user, ip = normalized
        stats.events += 1
        yield NormalizedEvent(
            event_id=stable_id("win", host, record_id, str(record["EventID"])),
            hostname=host,
            platform="windows",
            event_type=event_type,
            severity=severity,
            occurred_at=occurred_at,
            message=message,
            username=user,
            source_ip=ip,
        )
