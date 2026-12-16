"""Read exported logs, normalize them and send them to CyberSentinel.

Examples::

    # Inspect what would be sent, no API or token needed:
    python -m cybersentinel_agent --linux-auth agent/fixtures/linux-auth-bruteforce.log \\
        --year 2026 --dry-run

    # Send the synthetic fixtures to a local stack:
    CYBERSENTINEL_INGEST_TOKEN=... python -m cybersentinel_agent --synthetic \\
        --linux-auth agent/fixtures/linux-auth-bruteforce.log --year 2026 \\
        --windows-security agent/fixtures/windows-security.jsonl

Only use it on logs of systems that you own or are authorized to monitor.
The ingest token is read from CYBERSENTINEL_INGEST_TOKEN, never from the
command line. Each input file is collected on its own: an unreadable file is
reported and the others are still sent.
"""

import argparse
import json
import os
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cybersentinel_agent import linux_auth, windows_security
from cybersentinel_agent.client import ApiUrlError, parse_api_url, send_event
from cybersentinel_agent.schema import HOSTNAME_PATTERN, NormalizedEvent

MAX_FILE_BYTES = 50 * 1024 * 1024


@dataclass
class Totals:
    stored: int = 0
    replayed: int = 0
    rejected: int = 0
    skipped: int = 0
    malformed: int = 0
    failed_sources: int = 0


def _read_lines(path: Path) -> list[str]:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise OSError(f"file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB")
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def _collect(
    arguments: argparse.Namespace,
) -> Iterator[tuple[str, Callable[[], tuple[list[NormalizedEvent], int, list[int]]]]]:
    zone = ZoneInfo(arguments.timezone)
    for path in arguments.linux_auth:

        def linux(path: Path = path) -> tuple[list[NormalizedEvent], int, list[int]]:
            stats = linux_auth.ParseStats()
            events = list(
                linux_auth.parse_lines(
                    _read_lines(path),
                    year=arguments.year,
                    zone=zone,
                    hostname=arguments.hostname,
                    stats=stats,
                )
            )
            return events, stats.skipped, stats.malformed

        yield f"linux-auth {path}", linux
    for path in arguments.windows_security:

        def windows(path: Path = path) -> tuple[list[NormalizedEvent], int, list[int]]:
            stats = windows_security.ParseStats()
            events = list(
                windows_security.parse_lines(
                    _read_lines(path), hostname=arguments.hostname, stats=stats
                )
            )
            return events, stats.skipped, stats.malformed

        yield f"windows-security {path}", windows


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m cybersentinel_agent",
        description="Send normalized events from exported logs to CyberSentinel.",
    )
    parser.add_argument("--linux-auth", type=Path, action="append", default=[], metavar="FILE")
    parser.add_argument(
        "--windows-security", type=Path, action="append", default=[], metavar="FILE"
    )
    parser.add_argument("--api", default="http://127.0.0.1:8000", help="API base URL")
    parser.add_argument("--hostname", help="override the host name found in the logs")
    parser.add_argument(
        "--year",
        type=int,
        default=datetime.now(UTC).year,
        help="year for classic syslog lines, which omit it (default: current year)",
    )
    parser.add_argument(
        "--timezone", default="UTC", help="IANA zone of classic syslog lines (default: UTC)"
    )
    parser.add_argument(
        "--synthetic", action="store_true", help="label every event as synthetic test data"
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="print normalized events instead of sending"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    arguments = parser.parse_args(argv)
    if not arguments.linux_auth and not arguments.windows_security:
        parser.error("give at least one --linux-auth or --windows-security file")
    if arguments.hostname and not HOSTNAME_PATTERN.fullmatch(arguments.hostname):
        parser.error("--hostname is not a valid host name")
    try:
        ZoneInfo(arguments.timezone)
    except (ZoneInfoNotFoundError, ValueError):
        parser.error(f"unknown time zone {arguments.timezone!r}")

    token = os.getenv("CYBERSENTINEL_INGEST_TOKEN", "")
    target = None
    if not arguments.dry_run:
        try:
            target = parse_api_url(arguments.api)
        except ApiUrlError as error:
            parser.error(str(error))
        if not token:
            parser.error("set CYBERSENTINEL_INGEST_TOKEN or use --dry-run")

    totals = Totals()
    for label, collect in _collect(arguments):
        try:
            events, skipped, malformed = collect()
        except OSError as error:
            # One unreadable source must not stop the other collectors.
            print(f"{label}: cannot read ({type(error).__name__}: {error})", file=sys.stderr)
            totals.failed_sources += 1
            continue
        totals.skipped += skipped
        totals.malformed += len(malformed)
        if malformed:
            shown = ", ".join(str(number) for number in malformed[:10])
            print(f"{label}: malformed lines {shown}", file=sys.stderr)
        for event in events:
            payload = event.to_payload(synthetic=arguments.synthetic)
            if target is None:
                print(json.dumps(payload, sort_keys=True))
                continue
            result = send_event(target, token, payload)
            if result.status == 201:
                totals.stored += 1
            elif result.status == 200:
                totals.replayed += 1
            else:
                totals.rejected += 1
                print(f"{label}: {event.event_id} rejected (HTTP {result.status})", file=sys.stderr)
        print(f"{label}: {len(events)} events, {skipped} unrelated lines", file=sys.stderr)

    if target is not None:
        print(
            f"stored {totals.stored}, already stored {totals.replayed}, "
            f"rejected {totals.rejected}, malformed {totals.malformed}, "
            f"unreadable sources {totals.failed_sources}"
        )
    if totals.failed_sources:
        return 2
    return 1 if totals.rejected else 0


if __name__ == "__main__":
    sys.exit(main())
