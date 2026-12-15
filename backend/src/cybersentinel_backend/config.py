"""Environment-backed application configuration."""

from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL


class Settings(BaseSettings):
    """Runtime settings loaded from PostgreSQL environment variables."""

    model_config = SettingsConfigDict(
        case_sensitive=False,
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        # Validation errors reach startup logs; never echo raw values such as the password.
        hide_input_in_errors=True,
        populate_by_name=True,
    )

    postgres_host: str = Field(min_length=1, validation_alias="POSTGRES_HOST")
    postgres_port: int = Field(ge=1, le=65535, validation_alias="POSTGRES_PORT")
    postgres_db: str = Field(min_length=1, validation_alias="POSTGRES_DB")
    postgres_user: str = Field(min_length=1, validation_alias="POSTGRES_USER")
    postgres_password: SecretStr = Field(min_length=1, validation_alias="POSTGRES_PASSWORD")
    # Shared secret that event producers send in the X-CyberSentinel-Ingest-Token
    # header. Unset or empty disables ingestion; it is replaced by per-agent
    # credentials in Stage 4.
    ingest_token: SecretStr | None = Field(
        default=None,
        min_length=32,
        validation_alias="CYBERSENTINEL_INGEST_TOKEN",
    )

    # Lifetime of a dashboard login session. Sessions are stored server-side
    # and can be revoked with POST /api/auth/logout.
    session_ttl_minutes: int = Field(
        default=480, ge=5, le=1440, validation_alias="CYBERSENTINEL_SESSION_TTL_MINUTES"
    )
    # Consecutive wrong passwords before an account is locked, and for how long.
    login_max_failures: int = Field(
        default=5, ge=1, le=100, validation_alias="CYBERSENTINEL_LOGIN_MAX_FAILURES"
    )
    login_lockout_seconds: int = Field(
        default=300, ge=1, le=86400, validation_alias="CYBERSENTINEL_LOGIN_LOCKOUT_SECONDS"
    )
    # Brute-force rule CS-001: this many failed logins from one source address
    # against one device within the window raise an alert.
    brute_force_threshold: int = Field(
        default=5, ge=2, le=1000, validation_alias="CYBERSENTINEL_BRUTE_FORCE_THRESHOLD"
    )
    brute_force_window_seconds: int = Field(
        default=300, ge=10, le=86400, validation_alias="CYBERSENTINEL_BRUTE_FORCE_WINDOW_SECONDS"
    )

    @field_validator("ingest_token", mode="before")
    @classmethod
    def _validate_token(cls, value: object) -> object:
        # Compose supplies an empty string for unconfigured credentials.
        if isinstance(value, str) and value == "":
            return None
        if isinstance(value, str) and (
            not value.isascii() or not value.isprintable() or value != value.strip()
        ):
            raise ValueError("Use printable ASCII tokens without surrounding whitespace")
        return value

    @property
    def database_url(self) -> URL:
        """Build a PostgreSQL URL without interpolating credentials into a string."""

        return URL.create(
            drivername="postgresql+asyncpg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide validated settings instance."""

    return Settings()
