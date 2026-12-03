"""Settings validation tests with synthetic environment values."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersentinel_backend.config import get_settings

SYNTHETIC_PASSWORD = "synthetic-password-sentinel"  # noqa: S105
COMPLETE_ENVIRONMENT = {
    "POSTGRES_HOST": "database",
    "POSTGRES_PORT": "5432",
    "POSTGRES_DB": "cybersentinel_test",
    "POSTGRES_USER": "cybersentinel_test",
    "POSTGRES_PASSWORD": SYNTHETIC_PASSWORD,
}


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Start every test without inherited settings or a developer .env file."""

    monkeypatch.chdir(tmp_path)
    for name in COMPLETE_ENVIRONMENT:
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()


def use_environment(monkeypatch: pytest.MonkeyPatch, *, without: str | None = None) -> None:
    for name, value in COMPLETE_ENVIRONMENT.items():
        if name != without:
            monkeypatch.setenv(name, value)


def test_complete_environment_builds_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    use_environment(monkeypatch)

    settings = get_settings()

    assert settings.database_url.host == "database"
    assert settings.database_url.port == 5432
    assert settings.database_url.password == SYNTHETIC_PASSWORD
    assert SYNTHETIC_PASSWORD not in repr(settings)


@pytest.mark.parametrize("missing", sorted(COMPLETE_ENVIRONMENT))
def test_missing_setting_error_names_variable_without_echoing_values(
    monkeypatch: pytest.MonkeyPatch,
    missing: str,
) -> None:
    use_environment(monkeypatch, without=missing)

    with pytest.raises(ValidationError) as caught:
        get_settings()

    message = str(caught.value)
    assert caught.value.error_count() == 1
    assert missing in message
    assert "Field required" in message
    assert SYNTHETIC_PASSWORD not in message
    assert "input_value" not in message


def test_invalid_setting_error_does_not_echo_values(monkeypatch: pytest.MonkeyPatch) -> None:
    use_environment(monkeypatch)
    monkeypatch.setenv("POSTGRES_PORT", "70000")

    with pytest.raises(ValidationError) as caught:
        get_settings()

    message = str(caught.value)
    assert "POSTGRES_PORT" in message
    assert "less than or equal to 65535" in message
    assert "70000" not in message
