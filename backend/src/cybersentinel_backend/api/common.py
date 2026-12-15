"""Helpers shared by the database-backed API routers."""

import logging

from fastapi import HTTPException, status
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger(__name__)

# Failures that mean "the store cannot answer", reported as 503 without details.
STORE_ERRORS = (SQLAlchemyError, OSError, TimeoutError)


def store_unavailable(error: Exception) -> HTTPException:
    """Log only the error class and return a sanitized 503."""

    # Driver messages can carry host, user or database names.
    logger.warning("Event store operation failed: %s", type(error).__name__)
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Event store is unavailable",
        headers={"Retry-After": "5"},
    )
