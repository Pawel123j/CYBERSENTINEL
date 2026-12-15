"""Collector parsing tests on stored, synthetic log fixtures."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from cybersentinel_agent import linux_auth, windows_security
from cybersentinel_agent.__main__ import main
from cybersentinel_agent.client import ApiUrlError, parse_api_url

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
LINUX = FIXTURES / "linux-auth-bruteforce.log"
WINDOWS = FIXTURES / "windows-security.jsonl"


def linux_events(lines: list[str], **kwargs: object) -> list[linux_auth.NormalizedEvent]:
    options: dict[str, object] = {"year": 2026, "zone": UTC} | kwargs
    return list(linux_auth.parse_lines(lines, **options))  # type: ignore[arg-type]


# --- Linux -------------------------------------------------------------------


def test_linux_fixture_normalizes_deterministically() -> None:
    lines = LINUX.read_text().splitlines()
    first = linux_events(lines)
    assert first == linux_events(lines)
    assert len({event.event_id for event in first}) == len(first)

    types = [event.event_type for event in first]
    assert types.count("auth.login_failed") == 7
    assert types.count("auth.login_success") == 3
    assert types.count("auth.invalid_user") == 1
    assert types.count("auth.sudo") == 2
    assert types.count("account.created") == 1
    assert types.count("account.privileged_group_added") == 1
    assert {event.hostname for event in first} == {"lab-linux-01"}
    assert {event.platform for event in first} == {"linux"}


@pytest.mark.parametrize(
    ("line", "event_type", "user", "ip"),
    [
        (
            "Mar  1 08:00:03 h sshd[1]: Failed password for invalid user admin "
            "from 203.0.113.50 port 41022 ssh2",
            "auth.login_failed",
            "admin",
            "203.0.113.50",
        ),
        (
            "Mar  1 08:00:03 h sshd[1]: Failed publickey for root from 2001:db8::5 port 22 ssh2",
            "auth.login_failed",
            "root",
            "2001:db8::5",
        ),
        (
            "Mar  1 08:00:03 h sshd[1]: Accepted publickey for bob from 198.51.100.1 port 5 ssh2",
            "auth.login_success",
            "bob",
            "198.51.100.1",
        ),
        (
            "Mar  1 08:00:03 h sshd[1]: Invalid user  from 203.0.113.9 port 4",
            "auth.invalid_user",
            None,
            "203.0.113.9",
        ),
        (
            "Mar  1 08:00:03 h sudo:   bob : 3 incorrect password attempts ; TTY=pts/0 ; "
            "PWD=/ ; USER=root ; COMMAND=/bin/sh",
            "auth.sudo_failed",
            "bob",
            None,
        ),
        (
            "Mar  1 08:00:03 h gpasswd[9]: user bob added by root to group wheel",
            "account.privileged_group_added",
            "bob",
            None,
        ),
        (
            "Mar  1 08:00:03 h usermod[9]: add 'bob' to group 'video'",
            "account.group_member_added",
            "bob",
            None,
        ),
        (
            "Mar  1 08:00:03 h userdel[9]: delete user 'bob'",
            "account.deleted",
            "bob",
            None,
        ),
    ],
)
def test_linux_line_formats(line: str, event_type: str, user: str | None, ip: str | None) -> None:
    [event] = linux_events([line])
    assert (event.event_type, event.username, event.source_ip) == (event_type, user, ip)


def test_sudo_keeps_only_the_program_path() -> None:
    [event] = linux_events(
        [
            "Mar  1 08:00:03 h sudo:  bob : TTY=pts/0 ; PWD=/ ; USER=root ; "
            "COMMAND=/usr/bin/mysql --password=hunter2"
        ]
    )
    assert event.message == "sudo by bob as root: /usr/bin/mysql"
    assert "hunter2" not in event.to_payload(synthetic=True).__repr__()


def test_iso_timestamps_keep_their_offset() -> None:
    [event] = linux_events(
        [
            "2026-03-01T09:00:03.123456+01:00 h sshd[1]: Failed password for x "
            "from 203.0.113.5 port 1 ssh2"
        ]
    )
    assert event.occurred_at == datetime(2026, 3, 1, 8, 0, 3, 123456, tzinfo=UTC)
    [compact] = linux_events(
        ["2026-03-01T09:00:04+0100 h sshd[1]: Failed password for x from 203.0.113.5 port 1 ssh2"]
    )
    assert compact.occurred_at.utcoffset() == timedelta(hours=1)


def test_classic_syslog_uses_given_year_and_zone() -> None:
    [event] = linux_events(
        ["Jul  4 12:00:00 h sshd[1]: Failed password for x from 203.0.113.5 port 1 ssh2"],
        year=2025,
        zone=ZoneInfo("Europe/Warsaw"),
    )
    assert event.occurred_at.astimezone(UTC) == datetime(2025, 7, 4, 10, 0, tzinfo=UTC)


def test_identical_lines_are_separate_attempts_but_replays_are_stable() -> None:
    line = "Mar  1 08:00:03 h sshd[1]: Failed password for x from 203.0.113.5 port 1 ssh2"
    first, second = linux_events([line, line])
    assert first.event_id != second.event_id
    assert [first, second] == linux_events([line, line])


def test_unrelated_and_malformed_lines_are_counted_not_sent() -> None:
    stats = linux_auth.ParseStats()
    events = linux_events(
        [
            "",
            "garbage",
            "Mar  1 08:00:03 h CRON[1]: pam_unix(cron:session): session opened",
            "Feb 30 08:00:03 h sshd[1]: Failed password for x from 203.0.113.5 port 1 ssh2",
            "Mar  1 08:00:03 -bad- sshd[1]: Failed password for x from 203.0.113.5 port 1 ssh2",
            "Mar  1 08:00:03 h sshd[1]: Failed password for x from not-an-ip port 1 ssh2",
        ],
        stats=stats,
    )
    assert stats.skipped == 2
    assert stats.malformed == [4, 5]
    assert len(events) == 1 and events[0].source_ip is None


def test_hostname_override() -> None:
    [event] = linux_events(
        ["Mar  1 08:00:03 h sshd[1]: Failed password for x from 203.0.113.5 port 1 ssh2"],
        hostname="lab-override",
    )
    assert event.hostname == "lab-override"


# --- Windows -----------------------------------------------------------------


def record(event_id: int, **data: str) -> str:
    return json.dumps(
        {
            "EventID": event_id,
            "EventRecordID": 7,
            "TimeCreated": "2026-03-01T09:00:00.5+00:00",
            "Computer": "WIN-LAB.example.test",
            "EventData": data,
        }
    )


def test_windows_fixture_normalizes_supported_ids() -> None:
    stats = windows_security.ParseStats()
    events = list(windows_security.parse_lines(WINDOWS.read_text().splitlines(), stats=stats))
    types = [event.event_type for event in events]

    assert stats.skipped == 2  # service logon and an unsupported event id
    assert stats.malformed == []
    assert types.count("auth.login_failed") == 6
    assert {event.hostname for event in events} == {"lab-win-01"}
    privileged = [e for e in events if e.event_type == "account.privileged_group_added"]
    assert [e.username for e in privileged] == ["S-1-5-21-1111111111-2222222222-3333333333-1105"]
    assert "account.group_member_added" in types  # Remote Desktop Users is not privileged


def test_windows_failed_logon_carries_user_and_address() -> None:
    [event] = windows_security.parse_lines(
        [record(4625, TargetUserName="administrator", IpAddress="203.0.113.77")]
    )
    assert event.event_type == "auth.login_failed"
    assert (event.username, event.source_ip) == ("administrator", "203.0.113.77")
    assert event.occurred_at == datetime(2026, 3, 1, 9, 0, 0, 500000, tzinfo=UTC)
    assert event.hostname == "win-lab"


def test_windows_group_membership_by_sid_and_member_name() -> None:
    [event] = windows_security.parse_lines(
        [
            record(
                4728,
                TargetUserName="Administratorzy",
                TargetSid="S-1-5-32-544",
                MemberName="CN=Jan Kowalski,OU=Lab,DC=lab,DC=test",
            )
        ]
    )
    assert event.event_type == "account.privileged_group_added"
    assert event.username == "Jan.Kowalski"


@pytest.mark.parametrize(
    "line",
    [
        "{not json",
        "[1, 2]",
        json.dumps({"EventID": 4625, "EventRecordID": 1, "Computer": "w"}),
        json.dumps(
            {
                "EventID": 4625,
                "EventRecordID": 1,
                "TimeCreated": "2026-03-01T09:00:00",
                "Computer": "w",
            }
        ),
        json.dumps(
            {
                "EventID": 4625,
                "EventRecordID": 1,
                "TimeCreated": "2026-03-01T09:00:00Z",
                "Computer": "-",
            }
        ),
        json.dumps({"EventID": 4625, "EventData": "x"}),
    ],
)
def test_windows_malformed_records_are_reported(line: str) -> None:
    stats = windows_security.ParseStats()
    assert list(windows_security.parse_lines([line], stats=stats)) == []
    assert stats.malformed == [1]


def test_windows_ids_are_stable_per_record() -> None:
    lines = WINDOWS.read_text().splitlines()
    first = [event.event_id for event in windows_security.parse_lines(lines)]
    assert first == [event.event_id for event in windows_security.parse_lines(lines)]
    assert len(set(first)) == len(first)


# --- Command line --------------------------------------------------------------


def test_dry_run_prints_api_payloads(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--linux-auth", str(LINUX), "--year", "2026", "--dry-run", "--synthetic"]) == 0
    payloads = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(payloads) == 15
    assert all(payload["event"]["synthetic"] is True for payload in payloads)
    assert set(payloads[0]) == {"device", "event"}


def test_unreadable_source_does_not_stop_others(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    missing = tmp_path / "missing.log"
    code = main(["--linux-auth", str(missing), "--windows-security", str(WINDOWS), "--dry-run"])
    captured = capsys.readouterr()
    assert code == 2
    assert "cannot read" in captured.err
    assert len(captured.out.splitlines()) == 10


def test_sending_requires_a_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CYBERSENTINEL_INGEST_TOKEN", raising=False)
    with pytest.raises(SystemExit):
        main(["--linux-auth", str(LINUX)])


@pytest.mark.parametrize(
    "url",
    [
        "http://192.0.2.1:8000",
        "ftp://127.0.0.1",
        "http://user:secret@127.0.0.1:8000",
        "http://127.0.0.1:8000/?x=1",
        "https://",
    ],
)
def test_unsafe_api_urls_are_refused(url: str) -> None:
    with pytest.raises(ApiUrlError):
        parse_api_url(url)


def test_loopback_http_and_remote_https_are_allowed() -> None:
    assert parse_api_url("http://127.0.0.1:8000").port == 8000
    assert parse_api_url("https://siem.lab.example/base/").base_path == "/base"


def test_windows_powershell_round_trip_timestamps_are_accepted() -> None:
    line = record(4625, TargetUserName="x", IpAddress="203.0.113.5").replace(
        "2026-03-01T09:00:00.5+00:00", "2026-03-01T09:00:00.1234567Z"
    )
    [event] = windows_security.parse_lines([line])
    assert event.occurred_at == datetime(2026, 3, 1, 9, 0, 0, 123456, tzinfo=UTC)
