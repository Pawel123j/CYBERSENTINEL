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

    @field_validator("ingest_token", mode="before")
    @classmethod
    def _empty_token_disables_ingestion(cls, value: object) -> object:
        # Compose passes ${CYBERSENTINEL_INGEST_TOKEN:-} as an empty string when unset.
        if isinstance(value, str) and value == "":
            return None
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
