"""Administrative commands for dashboard accounts.

    python -m cybersentinel_backend.manage create-user NAME --role analyst
    python -m cybersentinel_backend.manage set-password NAME
    python -m cybersentinel_backend.manage deactivate NAME

The password is read from standard input (one line), never from the command
line, so it does not appear in shell history or the process list. In a
terminal the prompt hides the typed characters. Deactivating a user also
ends all of their sessions.
"""

import argparse
import asyncio
import getpass
import re
import sys
import uuid
from datetime import UTC, datetime

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from cybersentinel_backend.api.auth import ROLE_RANK, USERNAME_PATTERN
from cybersentinel_backend.config import Settings, get_settings
from cybersentinel_backend.database import create_database_engine
from cybersentinel_backend.models import User, UserSession
from cybersentinel_backend.security import hash_password, validate_new_password


class CommandError(Exception):
    """A user-facing failure; the message is printed without a traceback."""


def read_password() -> str:
    if sys.stdin.isatty():
        first = getpass.getpass("Password: ")
        if getpass.getpass("Repeat password: ") != first:
            raise CommandError("Passwords do not match")
        password = first
    else:
        password = sys.stdin.readline().rstrip("\r\n")
    try:
        validate_new_password(password)
    except ValueError as error:
        raise CommandError(str(error)) from None
    return password


def validate_username(username: str) -> None:
    if not re.fullmatch(USERNAME_PATTERN, username):
        raise CommandError(
            "Username must be 3-64 characters: lowercase letters, digits, '.', '_' or '-'"
        )


async def create_user(settings: Settings, username: str, role: str, password: str) -> None:
    engine = create_database_engine(settings)
    try:
        async with AsyncSession(engine) as session:
            async with session.begin():
                session.add(
                    User(
                        id=uuid.uuid4(),
                        username=username,
                        role=role,
                        password_hash=hash_password(password),
                        is_active=True,
                        failed_login_count=0,
                    )
                )
    except IntegrityError:
        raise CommandError(f"User {username} already exists") from None
    finally:
        await engine.dispose()


async def _update_user(settings: Settings, username: str, **values: object) -> None:
    engine = create_database_engine(settings)
    try:
        async with AsyncSession(engine) as session:
            async with session.begin():
                user_id = await session.scalar(
                    update(User)
                    .where(User.username == username)
                    .values(**values)
                    .returning(User.id)
                )
                if user_id is None:
                    raise CommandError(f"User {username} does not exist")
                # Any credential change ends existing sessions.
                await session.execute(
                    update(UserSession)
                    .where(UserSession.user_id == user_id)
                    .where(UserSession.revoked_at.is_(None))
                    .values(revoked_at=datetime.now(UTC))
                )
    finally:
        await engine.dispose()


async def set_password(settings: Settings, username: str, password: str) -> None:
    await _update_user(
        settings,
        username,
        password_hash=hash_password(password),
        failed_login_count=0,
        locked_until=None,
    )


async def deactivate(settings: Settings, username: str) -> None:
    await _update_user(settings, username, is_active=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m cybersentinel_backend.manage")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-user", help="create a dashboard account")
    create.add_argument("username")
    create.add_argument("--role", choices=sorted(ROLE_RANK), required=True)
    commands.add_parser("set-password", help="replace a password").add_argument("username")
    commands.add_parser("deactivate", help="disable an account").add_argument("username")
    arguments = parser.parse_args(argv)

    try:
        validate_username(arguments.username)
        settings = get_settings()
        if arguments.command == "create-user":
            asyncio.run(create_user(settings, arguments.username, arguments.role, read_password()))
            print(f"Created {arguments.role} {arguments.username}")
        elif arguments.command == "set-password":
            asyncio.run(set_password(settings, arguments.username, read_password()))
            print(f"Password changed for {arguments.username}; sessions revoked")
        else:
            asyncio.run(deactivate(settings, arguments.username))
            print(f"Deactivated {arguments.username}; sessions revoked")
    except CommandError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
