"""Run the synthetic Blue Team scenario against a local CyberSentinel stack.

1. The agent collectors read the committed fixtures (agent/fixtures) and send
   the normalized events, labeled synthetic, to POST /api/events.
2. The detection engine raises alerts; this script logs in as an analyst and
   checks that the expected seven alerts exist.
3. It opens an incident from the lab-linux-01 alerts, records a note and
   walks the incident to closed, which resolves those alerts.

    export CYBERSENTINEL_INGEST_TOKEN=...      # value from .env
    export CYBERSENTINEL_DEMO_USER=analyst     # an analyst or admin account
    export CYBERSENTINEL_DEMO_PASSWORD=...     # its password
    python scripts/run_demo.py

Standard library only. Only loopback API URLs are accepted, all addresses in
the fixtures are documentation ranges (RFC 5737) and nothing is executed on
this machine. Running it again is safe: events are deduplicated and an
existing demo incident is reported instead of duplicated.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from http.client import HTTPConnection
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "agent" / "src"))

from cybersentinel_agent.__main__ import main as agent_main

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
EXPECTED = {
    ("lab-linux-01", "CS-001"),
    ("lab-linux-01", "CS-002"),
    ("lab-linux-01", "CS-003"),
    ("lab-linux-01", "CS-004"),
    ("lab-win-01", "CS-001"),
    ("lab-win-01", "CS-003"),
    ("lab-win-01", "CS-004"),
}
INCIDENT_TITLE = "Demo: SSH password guessing and persistence on lab-linux-01"


class Api:
    def __init__(self, base: str) -> None:
        parts = urlsplit(base)
        if parts.scheme != "http" or parts.hostname not in LOCAL_HOSTS:
            raise SystemExit("Only a local http:// API URL is accepted.")
        self.host = parts.hostname
        self.port = parts.port or 80
        self.token = ""

    def call(
        self, method: str, path: str, body: object | None = None
    ) -> tuple[int, Any]:
        connection = HTTPConnection(self.host, self.port, timeout=15)
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            connection.request(
                method,
                path,
                body=None if body is None else json.dumps(body),
                headers=headers,
            )
            response = connection.getresponse()
            raw = response.read()
        finally:
            connection.close()
        return response.status, json.loads(raw) if raw else None


def expect(condition: bool, message: str) -> None:
    if not condition:
        print(f"FAILED: {message}", file=sys.stderr)
        raise SystemExit(1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    arguments = parser.parse_args()
    user = os.getenv("CYBERSENTINEL_DEMO_USER", "analyst")
    password = os.getenv("CYBERSENTINEL_DEMO_PASSWORD", "")
    expect(bool(password), "set CYBERSENTINEL_DEMO_PASSWORD for an analyst account")

    print("1/3 Sending synthetic fixtures through the collectors")
    code = agent_main(
        [
            "--api",
            arguments.api,
            "--synthetic",
            "--year",
            "2026",
            "--linux-auth",
            str(ROOT / "agent" / "fixtures" / "linux-auth-bruteforce.log"),
            "--windows-security",
            str(ROOT / "agent" / "fixtures" / "windows-security.jsonl"),
        ]
    )
    expect(code == 0, "the agent could not deliver every event")

    api = Api(arguments.api)
    status, body = api.call(
        "POST", "/api/auth/login", {"username": user, "password": password}
    )
    expect(status == 200, f"login as {user} failed with HTTP {status}")
    api.token = body["token"]
    expect(
        body["user"]["role"] in {"analyst", "admin"},
        "the demo user needs the analyst role",
    )

    print("2/3 Alerts raised by the detection engine")
    status, body = api.call("GET", "/api/alerts?limit=200")
    expect(status == 200, f"listing alerts failed with HTTP {status}")
    demo = [
        alert
        for alert in body["alerts"]
        if alert["synthetic"] and alert["hostname"] in {"lab-linux-01", "lab-win-01"}
    ]
    for alert in demo:
        print(
            f"    {alert['risk_score']:>3}  {alert['severity']:<8} {alert['rule_id']}  "
            f"{alert['mitre_technique']:<10} {alert['hostname']:<13} {alert['group_key']:<20} "
            f"{alert['event_count']:>2} events  {alert['status']}"
        )
    found = {(alert["hostname"], alert["rule_id"]) for alert in demo}
    expect(EXPECTED <= found, f"missing alerts: {sorted(EXPECTED - found)}")

    print("3/3 Incident handling")
    linux = [alert for alert in demo if alert["hostname"] == "lab-linux-01"]
    if any(alert["incident_id"] for alert in linux):
        incident_id = next(
            alert["incident_id"] for alert in linux if alert["incident_id"]
        )
        print(f"    The demo incident already exists: {incident_id}")
        return 0

    status, incident = api.call(
        "POST",
        "/api/incidents",
        {
            "title": INCIDENT_TITLE,
            "alert_ids": [alert["id"] for alert in linux],
            "note": "Synthetic exercise. Source 203.0.113.50 is a documentation address.",
        },
    )
    expect(status == 201, f"creating the incident failed with HTTP {status}")
    path = f"/api/incidents/{incident['id']}"
    steps: list[tuple[str, str | None]] = [
        ("investigating", None),
        ("contained", "demo password reset, svc-backup disabled"),
        ("closed", "svc-backup deleted, SSH password login disabled on lab-linux-01"),
    ]
    for target, note in steps:
        payload: dict[str, str] = {"status": target}
        if note:
            payload["note"] = note
        status, incident = api.call("PATCH", path, payload)
        expect(
            status == 200, f"moving the incident to {target} failed with HTTP {status}"
        )

    for entry in incident["timeline"]:
        print(
            f"    {entry['created_at'][:19]}  {entry['author']:<10} {entry['kind']:<13} {entry['body']}"
        )
    resolved = {alert["status"] for alert in incident["alerts"]}
    expect(
        incident["status"] == "closed" and resolved == {"resolved"},
        "incident did not close",
    )
    print(
        f"Incident {incident['id']} closed; {len(incident['alerts'])} alerts resolved."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
