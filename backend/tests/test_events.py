"""Event API contract tests that need no database."""

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from cybersentinel_backend.config import Settings
from cybersentinel_backend.main import create_app

TOKEN = "t" * 40


def make_settings(ingest_token: str | None, port: int = 1) -> Settings:
    # Port 1 on loopback refuses connections, standing in for a database outage.
    values: dict[str, Any] = {
        "postgres_host": "127.0.0.1",
        "postgres_port": port,
        "postgres_db": "cybersentinel_test",
        "postgres_user": "cybersentinel_test",
        "postgres_password": "test-password",
    }
    if ingest_token is not None:
        values["CYBERSENTINEL_INGEST_TOKEN"] = ingest_token
    return Settings(**values)


def synthetic_event(**event_overrides: object) -> dict[str, object]:
    event: dict[str, object] = {
        "event_id": "synthetic-0001",
        "event_type": "auth.login_failed",
        "severity": "low",
        "occurred_at": "2026-01-01T00:00:00Z",
        "message": "Synthetic failed login for user demo from 192.0.2.10",
        "synthetic": True,
    }
    event.update(event_overrides)
    return {
        "device": {"hostname": "lab-synthetic-01", "platform": "linux"},
        "event": event,
    }


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(create_app(settings=make_settings(TOKEN))) as test_client:
        yield test_client


def test_empty_token_setting_disables_ingestion() -> None:
    assert make_settings("").ingest_token is None


def test_short_ingest_token_is_rejected_without_echoing_it() -> None:
    with pytest.raises(ValidationError) as error:
        make_settings("short-token-value")

    assert "short-token-value" not in str(error.value)


def test_ingestion_is_disabled_without_a_configured_token() -> None:
    with TestClient(create_app(settings=make_settings(None))) as client:
        response = client.post(
            "/api/events",
            json=synthetic_event(),
            headers={"X-CyberSentinel-Ingest-Token": TOKEN},
        )

    assert response.status_code == 503
    assert response.json() == {"detail": "Event ingestion is disabled"}


@pytest.mark.parametrize("headers", [{}, {"X-CyberSentinel-Ingest-Token": "x" * 40}])
def test_ingestion_rejects_missing_or_wrong_token(
    client: TestClient, headers: dict[str, str]
) -> None:
    response = client.post("/api/events", json=synthetic_event(), headers=headers)

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid ingest token"}


@pytest.mark.parametrize(
    "payload",
    [
        synthetic_event(occurred_at="2026-01-01T00:00:00"),  # no time zone
        synthetic_event(severity="urgent"),
        synthetic_event(event_type="Auth Login"),
        synthetic_event(message=""),
        synthetic_event(unexpected="field"),
        {"device": {"hostname": "-bad-", "platform": "linux"}, "event": {}},
    ],
)
def test_ingestion_rejects_malformed_events(client: TestClient, payload: dict[str, object]) -> None:
    response = client.post(
        "/api/events", json=payload, headers={"X-CyberSentinel-Ingest-Token": TOKEN}
    )

    assert response.status_code == 422


def test_store_outage_is_reported_without_connection_details(
    client: TestClient,
) -> None:
    responses = [
        client.get("/api/events", headers={"Authorization": "Bearer " + "s" * 43}),
        client.post(
            "/api/events",
            json=synthetic_event(),
            headers={"X-CyberSentinel-Ingest-Token": TOKEN},
        ),
    ]

    for response in responses:
        assert response.status_code == 503
        assert response.headers["retry-after"] == "5"
        assert response.json() == {"detail": "Event store is unavailable"}
        assert b"127.0.0.1" not in response.content
        assert b"password" not in response.content


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-CyberSentinel-Ingest-Token": TOKEN},
        {"Authorization": TOKEN},
        {"Authorization": "Basic " + TOKEN},
        {"Authorization": "Bearer "},
    ],
)
@pytest.mark.parametrize("path", ["/api/events", "/api/alerts", "/api/incidents", "/api/auth/me"])
def test_reading_requires_a_bearer_session(
    client: TestClient, headers: dict[str, str], path: str, caplog: pytest.LogCaptureFixture
) -> None:
    # Rejected before any database access: the store is unreachable in this app.
    response = client.get(path, headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {"detail": "Authentication required"}
    assert TOKEN not in caplog.text


def test_ingest_token_is_not_a_user_session(client: TestClient) -> None:
    response = client.get("/api/events", headers={"Authorization": f"Bearer {TOKEN}"})
    # The session lookup needs the store; this app has none, so it fails closed.
    assert response.status_code == 503
