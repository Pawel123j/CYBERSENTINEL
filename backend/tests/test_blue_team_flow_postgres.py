"""Authentication, detection, alerting and incident handling against PostgreSQL.

Enabled with CYBERSENTINEL_TEST_DATABASE=1 and POSTGRES_* of a disposable
database: every test drops and recreates the public schema. All events are
synthetic, with documentation addresses (RFC 5737) and lab hostnames.
"""

import asyncio
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from httpx2 import Response
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from cybersentinel_backend import migrate
from cybersentinel_backend.config import Settings
from cybersentinel_backend.main import create_app
from cybersentinel_backend.manage import create_user, deactivate, main, set_password
from cybersentinel_backend.models import UserSession

pytestmark = pytest.mark.skipif(
    os.getenv("CYBERSENTINEL_TEST_DATABASE") != "1",
    reason="set CYBERSENTINEL_TEST_DATABASE=1 and POSTGRES_* for a disposable database",
)

INGEST = "integration-test-ingest-token-0123456789"  # noqa: S105 - synthetic
PASSWORD = "synthetic-password-for-tests"  # noqa: S105 - synthetic
T0 = datetime(2026, 3, 1, 8, 0, tzinfo=UTC)
ATTACKER = "203.0.113.50"
OTHER = "198.51.100.7"


@pytest.fixture
def settings() -> Settings:
    return Settings(
        CYBERSENTINEL_INGEST_TOKEN=INGEST,
        CYBERSENTINEL_LOGIN_MAX_FAILURES=3,
        CYBERSENTINEL_LOGIN_LOCKOUT_SECONDS=60,
    )


async def _reset(settings: Settings) -> None:
    engine = create_async_engine(settings.database_url)
    try:
        async with engine.begin() as connection:
            await connection.execute(text("DROP SCHEMA public CASCADE"))
            await connection.execute(text("CREATE SCHEMA public"))
    finally:
        await engine.dispose()


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    asyncio.run(_reset(settings))
    migrate.upgrade(settings)
    for name, role in (("admin1", "admin"), ("analyst1", "analyst"), ("viewer1", "viewer")):
        asyncio.run(create_user(settings, name, role, PASSWORD))
    with TestClient(create_app(settings=settings)) as test_client:
        yield test_client


def login(client: TestClient, username: str, password: str = PASSWORD) -> Response:
    return client.post("/api/auth/login", json={"username": username, "password": password})


def auth(client: TestClient, username: str) -> dict[str, str]:
    response = login(client, username)
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def send(
    client: TestClient,
    event_id: str,
    event_type: str = "auth.login_failed",
    seconds: float = 0,
    *,
    ip: str | None = ATTACKER,
    user: str | None = "demo",
    host: str = "lab-linux-01",
    message: str = "Synthetic authentication event",
) -> Response:
    event: dict[str, Any] = {
        "event_id": event_id,
        "event_type": event_type,
        "severity": "low",
        "occurred_at": (T0 + timedelta(seconds=seconds)).isoformat(),
        "message": message,
        "synthetic": True,
    }
    if ip is not None:
        event["source_ip"] = ip
    if user is not None:
        event["username"] = user
    response = client.post(
        "/api/events",
        json={"device": {"hostname": host, "platform": "linux"}, "event": event},
        headers={"X-CyberSentinel-Ingest-Token": INGEST},
    )
    assert response.status_code in (200, 201), response.text
    return response


def alerts(client: TestClient, headers: dict[str, str], **params: str) -> list[dict[str, Any]]:
    response = client.get("/api/alerts", headers=headers, params=params)
    assert response.status_code == 200, response.text
    result: list[dict[str, Any]] = response.json()["alerts"]
    return result


# --- Authentication -----------------------------------------------------------


def test_login_returns_an_opaque_expiring_session(client: TestClient) -> None:
    response = login(client, "analyst1")
    body = response.json()

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert body["user"] == {"username": "analyst1", "role": "analyst"}
    assert body["token_type"] == "bearer"  # noqa: S105 - scheme name
    expires = datetime.fromisoformat(body["expires_at"])
    assert timedelta(hours=7) < expires - datetime.now(UTC) <= timedelta(hours=8)

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {body['token']}"})
    assert me.json() == {"username": "analyst1", "role": "analyst"}


@pytest.mark.parametrize(
    ("username", "password"), [("analyst1", "wrong-password!"), ("nobody", PASSWORD)]
)
def test_wrong_credentials_get_one_generic_answer(
    client: TestClient, username: str, password: str
) -> None:
    response = login(client, username, password)
    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid username or password"}


def test_repeated_failures_lock_the_account(client: TestClient, settings: Settings) -> None:
    for _ in range(3):
        assert login(client, "analyst1", "wrong-password!").status_code == 401
    # Locked: even the right password is refused, with the same message.
    assert login(client, "analyst1").status_code == 401

    async def expire_lock() -> None:
        engine = create_async_engine(settings.database_url)
        async with engine.begin() as connection:
            await connection.execute(text("UPDATE users SET locked_until = now() - interval '1s'"))
        await engine.dispose()

    asyncio.run(expire_lock())
    assert login(client, "analyst1").status_code == 200


def test_success_resets_the_failure_counter(client: TestClient) -> None:
    for _ in range(2):
        login(client, "analyst1", "wrong-password!")
    assert login(client, "analyst1").status_code == 200
    for _ in range(2):
        login(client, "analyst1", "wrong-password!")
    assert login(client, "analyst1").status_code == 200


def test_logout_revokes_the_session(client: TestClient) -> None:
    headers = auth(client, "viewer1")
    assert client.post("/api/auth/logout", headers=headers).status_code == 204
    response = client.get("/api/events", headers=headers)
    assert response.status_code == 401
    assert response.json() == {"detail": "Session is invalid or has expired"}


def test_expired_session_is_rejected(client: TestClient, settings: Settings) -> None:
    headers = auth(client, "viewer1")

    async def expire() -> None:
        engine = create_async_engine(settings.database_url)
        async with AsyncSession(engine) as session, session.begin():
            await session.execute(
                update(UserSession).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
            )
        await engine.dispose()

    asyncio.run(expire())
    assert client.get("/api/events", headers=headers).status_code == 401


def test_deactivation_and_password_change_end_sessions(
    client: TestClient, settings: Settings
) -> None:
    viewer = auth(client, "viewer1")
    analyst = auth(client, "analyst1")

    asyncio.run(deactivate(settings, "viewer1"))
    asyncio.run(set_password(settings, "analyst1", "another-synthetic-password"))

    assert client.get("/api/events", headers=viewer).status_code == 401
    assert login(client, "viewer1").status_code == 401
    assert client.get("/api/events", headers=analyst).status_code == 401
    assert login(client, "analyst1").status_code == 401
    assert login(client, "analyst1", "another-synthetic-password").status_code == 200


def test_manage_command_reads_the_password_from_stdin(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    settings: Settings,
) -> None:
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO("a-new-synthetic-password\n"))
    monkeypatch.setattr("cybersentinel_backend.manage.get_settings", lambda: settings)
    assert main(["create-user", "analyst2", "--role", "analyst"]) == 0
    assert "a-new-synthetic-password" not in capsys.readouterr().out
    assert login(client, "analyst2", "a-new-synthetic-password").status_code == 200

    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert main(["create-user", "analyst3", "--role", "analyst"]) == 1
    monkeypatch.setattr("sys.stdin", io.StringIO("a-new-synthetic-password\n"))
    assert main(["create-user", "analyst2", "--role", "viewer"]) == 1
    assert main(["create-user", "Bad Name", "--role", "viewer"]) == 1


def test_roles_limit_what_users_can_change(client: TestClient) -> None:
    for index in range(5):
        send(client, f"bf-{index}", seconds=index * 10)
    viewer = auth(client, "viewer1")
    analyst = auth(client, "analyst1")
    alert_id = alerts(client, viewer)[0]["id"]

    denied = client.patch(f"/api/alerts/{alert_id}", json={"status": "resolved"}, headers=viewer)
    assert denied.status_code == 403
    assert denied.json() == {"detail": "Requires the analyst role"}
    denied = client.post(
        "/api/incidents", json={"title": "Viewer case", "alert_ids": [alert_id]}, headers=viewer
    )
    assert denied.status_code == 403

    allowed = client.patch(
        f"/api/alerts/{alert_id}", json={"status": "acknowledged"}, headers=analyst
    )
    assert allowed.status_code == 200
    admin = auth(client, "admin1")
    assert (
        client.patch(f"/api/alerts/{alert_id}", json={"status": "resolved"}, headers=admin).json()[
            "status"
        ]
        == "resolved"
    )


# --- Detection ----------------------------------------------------------------


def test_four_failures_stay_quiet_and_the_fifth_alerts(client: TestClient) -> None:
    headers = auth(client, "viewer1")
    for index in range(4):
        send(client, f"bf-{index}", seconds=index * 30)
    assert alerts(client, headers) == []

    send(client, "bf-4", seconds=120)
    [alert] = alerts(client, headers)
    assert alert["rule_id"] == "CS-001"
    assert alert["mitre_technique"] == "T1110.001"
    assert alert["mitre_name"] == "Brute Force: Password Guessing"
    assert alert["severity"] == "high"
    assert alert["event_count"] == 5
    assert alert["risk_score"] == 78
    assert alert["group_key"] == ATTACKER
    assert alert["hostname"] == "lab-linux-01"
    assert alert["status"] == "open"
    assert alert["synthetic"] is True

    detail = client.get(f"/api/alerts/{alert['id']}", headers=headers).json()
    assert [event["event_id"] for event in detail["events"]] == [f"bf-{i}" for i in range(5)]
    assert {event["source_ip"] for event in detail["events"]} == {ATTACKER}


def test_failures_spread_beyond_the_window_do_not_alert(client: TestClient) -> None:
    for index in range(6):
        send(client, f"slow-{index}", seconds=index * 76)  # 5 failures span 304 s > 300 s
    assert alerts(client, auth(client, "viewer1")) == []


def test_sources_and_devices_are_grouped_separately(client: TestClient) -> None:
    for index in range(3):
        send(client, f"a-{index}", seconds=index)
        send(client, f"b-{index}", seconds=index, ip=OTHER)
        send(client, f"c-{index}", seconds=index, host="lab-linux-02")
    assert alerts(client, auth(client, "viewer1")) == []


def test_replayed_events_do_not_create_or_grow_alerts(client: TestClient) -> None:
    for index in range(5):
        assert send(client, f"bf-{index}", seconds=index).status_code == 201
    for index in range(5):
        assert send(client, f"bf-{index}", seconds=index).status_code == 200
    [alert] = alerts(client, auth(client, "viewer1"))
    assert alert["event_count"] == 5


def test_out_of_order_arrival_is_judged_by_event_time(client: TestClient) -> None:
    for seconds in (240, 60, 0, 180, 120):
        send(client, f"ooo-{seconds}", seconds=seconds)
    [alert] = alerts(client, auth(client, "viewer1"))
    assert alert["event_count"] == 5
    assert alert["first_seen_at"] == T0.isoformat().replace("+00:00", "Z")
    assert alert["last_seen_at"] == (T0 + timedelta(seconds=240)).isoformat().replace("+00:00", "Z")


def test_an_ongoing_attack_extends_one_alert(client: TestClient) -> None:
    for index in range(12):
        send(client, f"bf-{index}", seconds=index * 60)
    [alert] = alerts(client, auth(client, "viewer1"))
    assert alert["event_count"] == 12
    assert alert["risk_score"] == 92


def test_a_new_attack_after_resolution_raises_a_new_alert(client: TestClient) -> None:
    analyst = auth(client, "analyst1")
    for index in range(5):
        send(client, f"first-{index}", seconds=index)
    [first] = alerts(client, analyst)
    client.patch(f"/api/alerts/{first['id']}", json={"status": "resolved"}, headers=analyst)

    for index in range(5):
        send(client, f"second-{index}", seconds=3600 + index)
    statuses = sorted(alert["status"] for alert in alerts(client, analyst))
    assert statuses == ["open", "resolved"]


def test_success_after_failures_is_critical(client: TestClient) -> None:
    for index in range(5):
        send(client, f"bf-{index}", seconds=index * 10)
    send(client, "ok-1", "auth.login_success", seconds=60)
    found = {alert["rule_id"]: alert for alert in alerts(client, auth(client, "viewer1"))}

    assert set(found) == {"CS-001", "CS-002"}
    success = found["CS-002"]
    assert success["severity"] == "critical"
    assert success["mitre_technique"] == "T1078"
    assert success["event_count"] == 6
    assert success["group_key"] == f"{ATTACKER}|demo"
    # Highest risk first.
    assert alerts(client, auth(client, "viewer1"))[0]["rule_id"] == "CS-002"


def test_success_reported_before_the_failures_still_alerts(client: TestClient) -> None:
    send(client, "ok-1", "auth.login_success", seconds=60)
    for index in range(5):
        send(client, f"bf-{index}", seconds=index * 10)
    rules = sorted(alert["rule_id"] for alert in alerts(client, auth(client, "viewer1")))
    assert rules == ["CS-001", "CS-002"]


def test_normal_logins_do_not_alert(client: TestClient) -> None:
    send(client, "ok-1", "auth.login_success", ip=OTHER)
    send(client, "f-1", ip=OTHER, seconds=5)
    send(client, "ok-2", "auth.login_success", ip=OTHER, seconds=10)
    send(client, "sudo-1", "auth.sudo", ip=None, seconds=20)
    assert alerts(client, auth(client, "viewer1")) == []


def test_account_changes_raise_alerts(client: TestClient) -> None:
    send(client, "acct-1", "account.created", ip=None, user="svc-backup")
    send(
        client,
        "grp-1",
        "account.privileged_group_added",
        ip=None,
        user="svc-backup",
        seconds=30,
        message="Synthetic: svc-backup added to group sudo",
    )
    send(
        client,
        "grp-2",
        "account.privileged_group_added",
        ip=None,
        user="svc-backup",
        seconds=60,
        message="Synthetic: svc-backup added to group adm",
    )
    found = {alert["rule_id"]: alert for alert in alerts(client, auth(client, "viewer1"))}

    assert found["CS-003"]["mitre_technique"] == "T1098.007"
    assert found["CS-003"]["event_count"] == 2  # one open alert per account
    assert found["CS-004"]["mitre_technique"] == "T1136.001"
    assert found["CS-004"]["severity"] == "medium"


def test_conflicting_resend_does_not_touch_alerts(client: TestClient) -> None:
    for index in range(5):
        send(client, f"bf-{index}", seconds=index)
    response = client.post(
        "/api/events",
        json={
            "device": {"hostname": "lab-linux-01", "platform": "linux"},
            "event": {
                "event_id": "bf-0",
                "event_type": "auth.login_failed",
                "severity": "low",
                "occurred_at": T0.isoformat(),
                "message": "Synthetic authentication event",
                "synthetic": True,
                "username": "demo",
                "source_ip": OTHER,
            },
        },
        headers={"X-CyberSentinel-Ingest-Token": INGEST},
    )
    assert response.status_code == 409
    [alert] = alerts(client, auth(client, "viewer1"))
    assert alert["event_count"] == 5


# --- Alerts and incidents -----------------------------------------------------


def test_alert_transitions_are_validated(client: TestClient) -> None:
    analyst = auth(client, "analyst1")
    for index in range(5):
        send(client, f"bf-{index}", seconds=index)
    alert_id = alerts(client, analyst)[0]["id"]

    def move(target: str) -> int:
        return client.patch(
            f"/api/alerts/{alert_id}", json={"status": target}, headers=analyst
        ).status_code

    assert move("acknowledged") == 200
    assert move("open") == 409
    assert move("false_positive") == 200
    assert move("resolved") == 409
    assert move("open") == 200
    assert alerts(client, analyst, status="open")[0]["id"] == alert_id
    assert (
        client.get("/api/alerts/00000000-0000-0000-0000-000000000000", headers=analyst).status_code
        == 404
    )


def test_full_incident_workflow(client: TestClient) -> None:
    analyst = auth(client, "analyst1")
    viewer = auth(client, "viewer1")
    for index in range(5):
        send(client, f"bf-{index}", seconds=index * 10)
    send(client, "ok-1", "auth.login_success", seconds=60)
    alert_ids = [alert["id"] for alert in alerts(client, analyst)]

    created = client.post(
        "/api/incidents",
        json={
            "title": "SSH password guessing on lab-linux-01",
            "alert_ids": alert_ids,
            "note": "Source is a documentation address; synthetic exercise.",
        },
        headers=analyst,
    )
    assert created.status_code == 201, created.text
    incident = created.json()
    assert incident["severity"] == "critical"
    assert incident["status"] == "open"
    assert incident["created_by"] == "analyst1"
    assert incident["alert_count"] == 2
    assert {alert["status"] for alert in incident["alerts"]} == {"acknowledged"}
    assert [entry["kind"] for entry in incident["timeline"]] == [
        "created",
        "alert_linked",
        "alert_linked",
        "note",
    ]

    duplicate = client.post(
        "/api/incidents", json={"title": "Second case", "alert_ids": alert_ids[:1]}, headers=analyst
    )
    assert duplicate.status_code == 409

    path = f"/api/incidents/{incident['id']}"
    assert client.patch(path, json={"status": "investigating"}, headers=analyst).status_code == 200
    noted = client.post(
        f"{path}/notes", json={"body": "Account demo password reset."}, headers=analyst
    )
    assert noted.status_code == 201
    assert client.patch(path, json={"status": "open"}, headers=analyst).status_code == 409
    assert client.patch(path, json={"status": "contained"}, headers=analyst).status_code == 200
    assert client.patch(path, json={"status": "closed"}, headers=analyst).status_code == 422

    closed = client.patch(
        path,
        json={"status": "closed", "note": "Source blocked in the lab firewall."},
        headers=analyst,
    )
    assert closed.status_code == 200
    final = closed.json()
    assert final["status"] == "closed"
    assert {alert["status"] for alert in final["alerts"]} == {"resolved"}
    assert [entry["body"] for entry in final["timeline"] if entry["kind"] == "status_change"] == [
        "open -> investigating",
        "investigating -> contained",
        "contained -> closed: Source blocked in the lab firewall.",
    ]
    assert client.post(f"{path}/notes", json={"body": "late"}, headers=analyst).status_code == 409

    listed = client.get("/api/incidents", headers=viewer).json()["incidents"]
    assert [(item["id"], item["alert_count"], item["status"]) for item in listed] == [
        (incident["id"], 2, "closed")
    ]
    assert client.get(path, headers=viewer).json()["timeline"] == final["timeline"]


def test_incident_needs_existing_alerts(client: TestClient) -> None:
    response = client.post(
        "/api/incidents",
        json={"title": "Ghost", "alert_ids": ["00000000-0000-0000-0000-000000000000"]},
        headers=auth(client, "analyst1"),
    )
    assert response.status_code == 404


@pytest.mark.parametrize("limit", [0, 101])
def test_event_list_bounds_the_limit(client: TestClient, limit: int) -> None:
    response = client.get("/api/events", headers=auth(client, "viewer1"), params={"limit": limit})
    assert response.status_code == 422


def test_concurrent_ingestion_creates_a_single_alert(
    client: TestClient, settings: Settings
) -> None:
    import httpx2

    # Four stored failures put every concurrent request at the threshold; the
    # twelve requests still have to end up in one alert with all evidence.
    for index in range(4):
        send(client, f"seq-{index}", seconds=index)

    def payload(index: int) -> dict[str, Any]:
        return {
            "device": {"hostname": "lab-linux-01", "platform": "linux"},
            "event": {
                "event_id": f"par-{index}",
                "event_type": "auth.login_failed",
                "severity": "low",
                "occurred_at": (T0 + timedelta(seconds=index)).isoformat(),
                "message": "Synthetic authentication event",
                "synthetic": True,
                "username": "demo",
                "source_ip": ATTACKER,
            },
        }

    async def burst() -> list[int]:
        app = create_app(settings=settings)
        async with app.router.lifespan_context(app):
            transport = httpx2.ASGITransport(app=app)
            async with httpx2.AsyncClient(transport=transport, base_url="http://test") as http:
                responses = await asyncio.gather(
                    *(
                        http.post(
                            "/api/events",
                            json=payload(index),
                            headers={"X-CyberSentinel-Ingest-Token": INGEST},
                        )
                        for index in range(4, 16)
                    )
                )
        return [response.status_code for response in responses]

    assert asyncio.run(burst()) == [201] * 12
    [alert] = alerts(client, auth(client, "viewer1"))
    assert alert["event_count"] == 16
