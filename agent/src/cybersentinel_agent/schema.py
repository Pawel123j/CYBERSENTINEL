"""The normalized event that every collector produces and the API accepts."""

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

Platform = Literal["linux", "windows"]
Severity = Literal["info", "low", "medium", "high", "critical"]

HOSTNAME_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._$@-]{1,64}$")
MAX_MESSAGE_LENGTH = 1024


@dataclass(frozen=True)
class NormalizedEvent:
    event_id: str
    hostname: str
    platform: Platform
    event_type: str
    severity: Severity
    occurred_at: datetime
    message: str
    username: str | None = None
    source_ip: str | None = None

    def to_payload(self, *, synthetic: bool) -> dict[str, object]:
        """Body of ``POST /api/events``."""

        event: dict[str, object] = {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "severity": self.severity,
            "occurred_at": self.occurred_at.isoformat(),
            "message": self.message[:MAX_MESSAGE_LENGTH],
            "synthetic": synthetic,
        }
        if self.username is not None:
            event["username"] = self.username
        if self.source_ip is not None:
            event["source_ip"] = self.source_ip
        return {"device": {"hostname": self.hostname, "platform": self.platform}, "event": event}


def clean_username(value: str | None) -> str | None:
    """Return a username the API accepts, or None for empty or unusual values."""

    if value is None:
        return None
    value = value.strip()
    if value in {"", "-"} or not USERNAME_PATTERN.fullmatch(value):
        return None
    return value


def clean_ip(value: str | None) -> str | None:
    """Return a canonical IP address, or None for '-', empty or invalid values."""

    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def stable_id(prefix: str, *parts: str) -> str:
    """Deterministic event id: re-reading the same log never duplicates events."""

    digest = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]
    return f"{prefix}-{digest}"
