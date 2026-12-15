"""The documented demo scenario, in-process: collector fixtures -> API ->
detection -> alerts -> incident. Same data and expectations as
``scripts/run_demo.py`` runs against the Compose stack.
"""

import asyncio
import os
from collections import Counter
from collections.abc import Iterator
from datetime import UTC
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from cybersentinel_backend import migrate
from cybersentinel_backend.config import Settings
from cybersentinel_backend.main import create_app
from cybersentinel_backend.manage import create_user

agent_linux = pytest.importorskip("cybersentinel_agent.linux_auth")
agent_windows = pytest.importorskip("cybersentinel_agent.windows_security")

pytestmark = pytest.mark.skipif(
    os.getenv("CYBERSENTINEL_TEST_DATABASE") != "1",
    reason="set CYBERSENTINEL_TEST_DATABASE=1 and POSTGRES_* for a disposable database",
)

FIXTURES = Path(__file__).resolve().parents[2] / "agent" / "fixtures"
INGEST = "scenario-test-ingest-token-0123456789abc"  # noqa: S105 - synthetic
PASSWORD = "synthetic-password-for-tests"  # noqa: S105 - synthetic
EXPECTED_ALERTS = Counter(
    {
        ("lab-linux-01", "CS-001", 6),
        ("lab-linux-01", "CS-002", 7),
        ("lab-linux-01", "CS-003", 1),
        ("lab-linux-01", "CS-004", 1),
        ("lab-win-01", "CS-001", 6),
        ("lab-win-01", "CS-003", 1),
        ("lab-win-01", "CS-004", 1),
    }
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
def client() -> Iterator[TestClient]:
    settings = Settings(CYBERSENTINEL_INGEST_TOKEN=INGEST)
    asyncio.run(_reset(settings))
    migrate.upgrade(settings)
    asyncio.run(create_user(settings, "analyst1", "analyst", PASSWORD))
    with TestClient(create_app(settings=settings)) as test_client:
        yield test_client


def fixture_payloads() -> list[dict[str, object]]:
    linux = agent_linux.parse_lines(
        (FIXTURES / "linux-auth-bruteforce.log").read_text().splitlines(), year=2026, zone=UTC
    )
    windows = agent_windows.parse_lines(
        (FIXTURES / "windows-security.jsonl").read_text().splitlines()
    )
    return [event.to_payload(synthetic=True) for event in [*linux, *windows]]


def ingest_all(client: TestClient) -> Counter[int]:
    statuses: Counter[int] = Counter()
    for payload in fixture_payloads():
        response = client.post(
            "/api/events", json=payload, headers={"X-CyberSentinel-Ingest-Token": INGEST}
        )
        statuses[response.status_code] += 1
    return statuses


def test_fixture_scenario_from_logs_to_closed_incident(client: TestClient) -> None:
    assert ingest_all(client) == Counter({201: 25})
    # Collecting the same files again is idempotent end to end.
    assert ingest_all(client) == Counter({200: 25})

    login = client.post("/api/auth/login", json={"username": "analyst1", "password": PASSWORD})
    headers = {"Authorization": f"Bearer {login.json()['token']}"}
    alerts = client.get("/api/alerts", headers=headers).json()["alerts"]

    found = Counter((a["hostname"], a["rule_id"], a["event_count"]) for a in alerts)
    assert found == EXPECTED_ALERTS
    assert all(alert["synthetic"] for alert in alerts)
    assert alerts[0]["rule_id"] == "CS-002"  # highest risk first

    linux_ids = [a["id"] for a in alerts if a["hostname"] == "lab-linux-01"]
    incident = client.post(
        "/api/incidents",
        json={"title": "Compromise of demo on lab-linux-01", "alert_ids": linux_ids},
        headers=headers,
    ).json()
    assert incident["severity"] == "critical"
    path = f"/api/incidents/{incident['id']}"
    for step in ("investigating", "contained"):
        assert client.patch(path, json={"status": step}, headers=headers).status_code == 200
    closed = client.patch(
        path, json={"status": "closed", "note": "svc-backup removed, demo reset."}, headers=headers
    ).json()

    assert closed["status"] == "closed"
    assert {a["status"] for a in closed["alerts"]} == {"resolved"}
    still_open = client.get("/api/alerts", headers=headers, params={"status": "open"}).json()
    assert sorted(a["hostname"] for a in still_open["alerts"]) == ["lab-win-01"] * 3
