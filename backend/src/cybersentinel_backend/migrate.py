"""Apply Alembic migrations with the validated runtime settings.

Run ``python -m cybersentinel_backend.migrate`` before starting the API. The
database URL is passed to Alembic as an object, so the password is never
written to an ini file, a command line or a log line.
"""

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config

from cybersentinel_backend.config import Settings, get_settings

MIGRATIONS_DIRECTORY = Path(__file__).resolve().parent / "migrations"


def alembic_config(settings: Settings) -> Config:
    """Build an Alembic configuration bound to the given database settings."""

    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIRECTORY))
    config.attributes["database_url"] = settings.database_url
    return config


def upgrade(settings: Settings, revision: str = "head") -> None:
    """Upgrade the schema to ``revision``."""

    command.upgrade(alembic_config(settings), revision)


def downgrade(settings: Settings, revision: str) -> None:
    """Downgrade the schema to ``revision``."""

    command.downgrade(alembic_config(settings), revision)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    upgrade(get_settings())


if __name__ == "__main__":
    main()
