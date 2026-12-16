"""Migration and event-flow tests against a real, disposable PostgreSQL database.

Enabled with CYBERSENTINEL_TEST_DATABASE=1 and the usual POSTGRES_* variables.
The tests drop and recreate the public schema, so never point them at a
database whose data matters.
"""

import asyncio
import os
from collections.abc import Iterator

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from httpx2 import Response
from sqlalchemy import Connection, inspect, text
from sqlalchemy.ext.asyncio import create_async_engine

from cybersentinel_backend import migrate
from cybersentinel_backend.config import Settings
from cybersentinel_backend.main import create_app
from cybersentinel_backend.manage import create_user
from cybersentinel_backend.models import Base

pytestmark = pytest.mark.skipif(
    os.getenv("CYBERSENTINEL_TEST_DATABASE") != "1",
    reason="set CYBERSENTINEL_TEST_DATABASE=1 and POSTGRES_* for a disposable database",
)

TOKEN = "integration-test-ingest-token-0123456789"  # noqa: S105 - synthetic
PASSWORD = "synthetic-password-for-tests"  # noqa: S105 - synthetic


def login(client: TestClient, username: str) -> dict[str, str]:
    response = client.post("/api/auth/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


@pytest.fixture
def settings() -> Settings:
    return Settings(CYBERSENTINEL_INGEST_TOKEN=TOKEN)


async def _with_connection(settings: Settings, statements: list[str]) -> None:
    engine = create_async_engine(settings.database_url)
    try:
        async with engine.begin() as connection:
            for statement in statements:
                await connection.execute(text(statement))
    finally:
        await engine.dispose()


async def _inspect(settings: Settings) -> tuple[set[str], list[object], list[str]]:
    def read(connection: Connection) -> tuple[set[str], list[object], list[str]]:
        tables = set(inspect(connection).get_table_names())
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        differences = list(compare_metadata(context, Base.metadata))
        versions = [
            row[0] for row in connection.execute(text("SELECT version_num FROM alembic_version"))
        ]
        return tables, differences, versions

    engine = create_async_engine(settings.database_url)
    try:
        async with engine.connect() as connection:
            return await connection.run_sync(read)
    finally:
        await engine.dispose()


@pytest.fixture
def empty_database(settings: Settings) -> Iterator[Settings]:
    asyncio.run(_with_connection(settings, ["DROP SCHEMA public CASCADE", "CREATE SCHEMA public"]))
    yield settings


def ingest(client: TestClient, **event_overrides: object) -> Response:
    event: dict[str, object] = {
        "event_id": "synthetic-0001",
        "event_type": "auth.login_failed",
        "severity": "low",
        "occurred_at": "2026-01-01T00:00:00Z",
        "message": "Synthetic failed login for user demo from 192.0.2.10",
        "synthetic": True,
    }
    event.update(event_overrides)
    return client.post(
        "/api/events",
        json={
            "device": {"hostname": "lab-synthetic-01", "platform": "linux"},
            "event": event,
        },
        headers={"X-CyberSentinel-Ingest-Token": TOKEN},
    )


def test_migrations_upgrade_from_empty_database_and_match_models(
    empty_database: Settings,
) -> None:
    migrate.upgrade(empty_database)
    tables, differences, versions = asyncio.run(_inspect(empty_database))

    assert {
        "devices",
        "events",
        "users",
        "user_sessions",
        "alerts",
        "alert_events",
        "incidents",
        "incident_timeline",
        "alembic_version",
    } <= tables
    assert differences == []
    assert versions == ["0002"]

    migrate.downgrade(empty_database, "base")
    tables, _, versions = asyncio.run(_inspect(empty_database))
    assert tables == {"alembic_version"}
    assert versions == []

    migrate.upgrade(empty_database)
    _, _, versions = asyncio.run(_inspect(empty_database))
    assert versions == ["0002"]

    # The Stage 1 schema upgrades in place, keeping stored events.
    migrate.downgrade(empty_database, "0001")
    _, _, versions = asyncio.run(_inspect(empty_database))
    assert versions == ["0001"]
    migrate.upgrade(empty_database)


def test_ingested_event_is_read_back_by_a_fresh_application(
    empty_database: Settings,
) -> None:
    migrate.upgrade(empty_database)
    asyncio.run(create_user(empty_database, "viewer1", "viewer", PASSWORD))

    with TestClient(create_app(settings=empty_database)) as client:
        read_headers = login(client, "viewer1")
        response = client.get("/api/events", headers=read_headers)
        assert response.headers["Cache-Control"] == "no-store"
        assert response.json() == {"events": []}
        created = ingest(client)
        replayed = ingest(client)
        conflicting = ingest(client, message="Different content for the same id")

    assert created.status_code == 201
    assert replayed.status_code == 200
    assert replayed.json() == created.json()
    assert conflicting.status_code == 409

    # A new application instance has its own engine and pool: what it reads
    # comes from PostgreSQL, as after a browser refresh or an API restart.
    with TestClient(create_app(settings=empty_database)) as client:
        listed = client.get("/api/events", headers=read_headers).json()["events"]

    assert len(listed) == 1
    event = listed[0]
    assert event == created.json()
    assert event["hostname"] == "lab-synthetic-01"
    assert event["platform"] == "linux"
    assert event["event_id"] == "synthetic-0001"
    assert event["event_type"] == "auth.login_failed"
    assert event["synthetic"] is True
    assert event["occurred_at"] == "2026-01-01T00:00:00Z"
