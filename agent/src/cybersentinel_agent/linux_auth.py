"""Linux authentication log collector (``/var/log/auth.log``, ``/var/log/secure``
or ``journalctl -o short-iso`` output).

The collector only reads text that it is given. It never runs commands, opens
sockets or needs root; reading the system log may require membership in the
``adm`` group. Lines that do not describe a supported event are counted and
skipped. Supported events:

==============================================  ===============================
Log line (program)                              Normalized ``event_type``
==============================================  ===============================
``Failed password for [invalid user] U from IP`` ``auth.login_failed``
``Accepted password|publickey for U from IP``   ``auth.login_success``
``Invalid user U from IP`` (sshd)               ``auth.invalid_user``
``U : ... COMMAND=...`` (sudo)                  ``auth.sudo``
``... incorrect password attempts`` (sudo)      ``auth.sudo_failed``
``new user: name=U`` (useradd)                  ``account.created``
``add 'U' to group 'G'`` (usermod) /
``user U added by A to group G`` (gpasswd)      ``account.privileged_group_added``
                                                or ``account.group_member_added``
``delete user 'U'`` (userdel)                   ``account.deleted``
==============================================  ===============================
"""

import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, tzinfo

from cybersentinel_agent.schema import (
    HOSTNAME_PATTERN,
    NormalizedEvent,
    Severity,
    clean_ip,
    clean_username,
    stable_id,
)

PRIVILEGED_GROUPS = frozenset({"sudo", "wheel", "admin", "root", "adm", "docker", "lxd"})

_SYSLOG = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<program>[A-Za-z0-9_.-]+)(?:\[\d+\])?:\s+(?P<message>.*)$"
)
_ISO = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<program>[A-Za-z0-9_.-]+)(?:\[\d+\])?:\s+(?P<message>.*)$"
)

_FAILED = re.compile(r"^Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")
_ACCEPTED = re.compile(r"^Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port \d+")
_INVALID = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)")
_SUDO_FAILED = re.compile(r"^\s*(?P<user>\S+) : (?:\d+ )?incorrect password attempts?")
_SUDO = re.compile(r"^\s*(?P<user>\S+) : .*USER=(?P<target>\S+) ; COMMAND=(?P<command>\S+)")
_USERADD = re.compile(r"^new user: name=(?P<user>[^,\s]+),")
_USERMOD = re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
_GPASSWD = re.compile(r"^user (?P<user>\S+) added by \S+ to group (?P<group>\S+)")
_USERDEL = re.compile(r"^delete user '(?P<user>[^']+)'")

_MONTHS = {
    name: index
    for index, name in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}


@dataclass
class ParseStats:
    events: int = 0
    skipped: int = 0
    malformed: list[int] = field(default_factory=list)


@dataclass(frozen=True)
class _Match:
    event_type: str
    severity: Severity
    message: str
    username: str | None = None
    source_ip: str | None = None


def _classify(program: str, message: str) -> _Match | None:
    if program == "sshd":
        if found := _FAILED.match(message):
            return _Match(
                "auth.login_failed",
                "low",
                f"SSH login failed for {found['user']} from {found['ip']}",
                clean_username(found["user"]),
                clean_ip(found["ip"]),
            )
        if found := _ACCEPTED.match(message):
            return _Match(
                "auth.login_success",
                "info",
                f"SSH login accepted for {found['user']} from {found['ip']}",
                clean_username(found["user"]),
                clean_ip(found["ip"]),
            )
        if found := _INVALID.match(message):
            return _Match(
                "auth.invalid_user",
                "info",
                f"SSH attempt for unknown user {found['user'] or '(empty)'} from {found['ip']}",
                clean_username(found["user"]),
                clean_ip(found["ip"]),
            )
    if program == "sudo":
        if found := _SUDO_FAILED.match(message):
            return _Match(
                "auth.sudo_failed",
                "low",
                f"sudo authentication failed for {found['user']}",
                clean_username(found["user"]),
            )
        if found := _SUDO.match(message):
            # Only the program path is kept: arguments can contain secrets.
            return _Match(
                "auth.sudo",
                "info",
                f"sudo by {found['user']} as {found['target']}: {found['command']}",
                clean_username(found["user"]),
            )
    if program == "useradd" and (found := _USERADD.match(message)):
        return _Match(
            "account.created",
            "medium",
            f"Local account {found['user']} created",
            clean_username(found["user"]),
        )
    if program in {"usermod", "gpasswd"} and (
        found := _USERMOD.match(message) or _GPASSWD.match(message)
    ):
        group = found["group"]
        privileged = group in PRIVILEGED_GROUPS
        return _Match(
            "account.privileged_group_added" if privileged else "account.group_member_added",
            "high" if privileged else "info",
            f"{found['user']} added to group {group}",
            clean_username(found["user"]),
        )
    if program == "userdel" and (found := _USERDEL.match(message)):
        return _Match(
            "account.deleted",
            "low",
            f"Local account {found['user']} deleted",
            clean_username(found["user"]),
        )
    return None


def _timestamp(line_match: re.Match[str], year: int, zone: tzinfo) -> datetime:
    groups = line_match.groupdict()
    if "timestamp" in groups:
        value = groups["timestamp"].replace("Z", "+00:00")
        if re.search(r"[+-]\d{4}$", value):
            value = f"{value[:-2]}:{value[-2:]}"
        return datetime.fromisoformat(value)
    hour, minute, second = (int(part) for part in groups["time"].split(":"))
    return datetime(
        year, _MONTHS[groups["month"]], int(groups["day"]), hour, minute, second, tzinfo=zone
    )


def parse_lines(
    lines: Iterable[str],
    *,
    year: int,
    zone: tzinfo,
    hostname: str | None = None,
    stats: ParseStats | None = None,
) -> Iterator[NormalizedEvent]:
    """Yield normalized events from auth log lines.

    Classic syslog lines carry no year or time zone, so both are parameters.
    ``hostname`` overrides the host written in each line.
    """

    stats = stats if stats is not None else ParseStats()
    seen: Counter[str] = Counter()
    for number, raw in enumerate(lines, start=1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        line_match = _ISO.match(line) or _SYSLOG.match(line)
        if line_match is None:
            stats.skipped += 1
            continue
        classified = _classify(line_match["program"], line_match["message"])
        if classified is None:
            stats.skipped += 1
            continue
        host = hostname or line_match["host"]
        try:
            occurred_at = _timestamp(line_match, year, zone)
        except (ValueError, KeyError):
            stats.malformed.append(number)
            continue
        if not HOSTNAME_PATTERN.fullmatch(host) or len(host) > 253:
            stats.malformed.append(number)
            continue
        # Identical lines (same second, same text) are distinct attempts.
        seen[line] += 1
        stats.events += 1
        yield NormalizedEvent(
            event_id=stable_id("lx", host, line, str(seen[line])),
            hostname=host,
            platform="linux",
            event_type=classified.event_type,
            severity=classified.severity,
            occurred_at=occurred_at,
            message=classified.message,
            username=classified.username,
            source_ip=classified.source_ip,
        )
