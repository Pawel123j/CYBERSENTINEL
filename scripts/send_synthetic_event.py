"""Send one clearly labeled synthetic device event to a local CyberSentinel API.

Usage (the token is read from the environment, never from the command line):

    CYBERSENTINEL_INGEST_TOKEN=... python scripts/send_synthetic_event.py

The event describes a failed login from 192.0.2.10, an address reserved for
documentation (RFC 5737). Nothing is collected from this machine and no
traffic leaves it: only loopback API URLs are accepted.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from http.client import HTTPConnection
from urllib.parse import urlsplit

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def synthetic_event(event_id: str) -> dict[str, object]:
    return {
        "device": {"hostname": "lab-synthetic-01", "platform": "linux"},
        "event": {
            "event_id": event_id,
            "event_type": "auth.login_failed",
            "severity": "low",
            "occurred_at": "2026-01-01T08:00:00Z",
            "message": "Synthetic: failed SSH login for user demo from 192.0.2.10",
            "synthetic": True,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--api", default="http://127.0.0.1:8000", help="local API base URL")
    parser.add_argument("--event-id", default="synthetic-0001", help="idempotency key")
    arguments = parser.parse_args()

    token = os.getenv("CYBERSENTINEL_INGEST_TOKEN", "")
    if not token:
        print("Set CYBERSENTINEL_INGEST_TOKEN to the value configured for the API.", file=sys.stderr)
        return 2

    api = urlsplit(arguments.api)
    if api.scheme != "http" or api.hostname not in LOCAL_HOSTS:
        print("Only a local http:// API URL is accepted.", file=sys.stderr)
        return 2

    connection = HTTPConnection(api.hostname, api.port or 80, timeout=10)
    try:
        connection.request(
            "POST",
            f"{api.path.rstrip('/')}/api/events",
            body=json.dumps(synthetic_event(arguments.event_id)),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-CyberSentinel-Ingest-Token": token,
            },
        )
        response = connection.getresponse()
        body = response.read().decode("utf-8", errors="replace")
    finally:
        connection.close()

    outcome = {201: "stored", 200: "already stored (replay)"}.get(response.status, "rejected")
    print(f"HTTP {response.status} {outcome}")
    print(body)
    return 0 if response.status in (200, 201) else 1


if __name__ == "__main__":
    sys.exit(main())
