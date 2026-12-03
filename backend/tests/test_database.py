"""Database adapter tests against local, synthetic PostgreSQL stand-ins."""

import asyncio
import socket
import time
from collections.abc import Iterator

import pytest
from sqlalchemy import text

from cybersentinel_backend import database
from cybersentinel_backend.config import Settings

ADAPTER_TIMEOUT_SECONDS = 0.2
OUTER_GUARD_SECONDS = 5.0


def settings_for_port(port: int) -> Settings:
    return Settings(
        postgres_host="127.0.0.1",
        postgres_port=port,
        postgres_db="cybersentinel_test",
        postgres_user="cybersentinel_test",
        postgres_password="test-password",
    )


async def run_probe_query(port: int) -> None:
    engine = database.create_database_engine(settings_for_port(port))
    try:
        async with asyncio.timeout(OUTER_GUARD_SECONDS):
            async with engine.connect() as connection:
                await connection.execute(text("SELECT 1"))
    finally:
        await engine.dispose()


@pytest.fixture
def unresponsive_server_port() -> Iterator[int]:
    """Accept TCP connections on loopback but never speak the PostgreSQL protocol."""

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


@pytest.fixture
def closed_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port: int = probe.getsockname()[1]
    probe.close()
    return port


def test_engine_bounds_wait_for_unresponsive_server(
    unresponsive_server_port: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(database, "DATABASE_OPERATION_TIMEOUT_SECONDS", ADAPTER_TIMEOUT_SECONDS)

    started = time.monotonic()
    with pytest.raises(TimeoutError):
        asyncio.run(run_probe_query(unresponsive_server_port))
    elapsed = time.monotonic() - started

    # The adapter's own connect timeout must fire, not the outer guard.
    assert ADAPTER_TIMEOUT_SECONDS <= elapsed < OUTER_GUARD_SECONDS / 2


def test_engine_reports_refused_connection(
    closed_port: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(database, "DATABASE_OPERATION_TIMEOUT_SECONDS", ADAPTER_TIMEOUT_SECONDS)

    # A refusal is reported as itself, not hidden behind a timeout.
    with pytest.raises(ConnectionRefusedError):
        asyncio.run(run_probe_query(closed_port))
