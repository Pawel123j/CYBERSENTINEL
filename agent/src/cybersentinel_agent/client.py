"""Minimal HTTP client for ``POST /api/events``."""

import json
import ssl
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from urllib.parse import urlsplit

LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
INGEST_HEADER = "X-CyberSentinel-Ingest-Token"


class ApiUrlError(ValueError):
    """The API URL would send events somewhere this agent does not allow."""


@dataclass(frozen=True)
class ApiTarget:
    scheme: str
    host: str
    port: int
    base_path: str


def parse_api_url(url: str) -> ApiTarget:
    """Accept plain HTTP only on loopback; anything remote must use HTTPS."""

    parts = urlsplit(url)
    host = parts.hostname
    if not host or parts.username or parts.password or parts.query or parts.fragment:
        raise ApiUrlError("Use a plain API base URL such as http://127.0.0.1:8000")
    if parts.scheme == "http" and host not in LOCAL_HOSTS:
        raise ApiUrlError("Plain http:// is only allowed for a loopback API; use https://")
    if parts.scheme not in {"http", "https"}:
        raise ApiUrlError("The API URL must start with http:// or https://")
    default_port = 443 if parts.scheme == "https" else 80
    return ApiTarget(parts.scheme, host, parts.port or default_port, parts.path.rstrip("/"))


@dataclass(frozen=True)
class SendResult:
    status: int
    body: str


def send_event(
    target: ApiTarget, token: str, payload: dict[str, object], timeout: float = 10.0
) -> SendResult:
    """Send one event; network failures are reported as status 0."""

    connection: HTTPConnection
    if target.scheme == "https":
        connection = HTTPSConnection(
            target.host, target.port, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        connection = HTTPConnection(target.host, target.port, timeout=timeout)
    try:
        connection.request(
            "POST",
            f"{target.base_path}/api/events",
            body=json.dumps(payload),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                INGEST_HEADER: token,
            },
        )
        response = connection.getresponse()
        return SendResult(response.status, response.read(4096).decode("utf-8", "replace"))
    except (OSError, HTTPException) as error:
        return SendResult(0, type(error).__name__)
    finally:
        connection.close()
