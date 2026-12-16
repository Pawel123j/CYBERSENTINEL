# CyberSentinel

CyberSentinel is a defensive, cross-platform threat detection and security
monitoring project for systems that you own or are authorized to monitor. It
is being built as a staged Blue Team and SOC portfolio project.

> **Current status:** v0.2.0, a working Blue Team demonstrator. One flow runs
> end to end: log collectors → authenticated ingestion → detection rules
> mapped to MITRE ATT&CK → deduplicated alerts → incident handling with a
> timeline, behind user login with roles. Everything is exercised by tests on
> synthetic events. See [What is not included](#what-is-not-included) for the
> honest limits.

![SOC dashboard after the demo scenario](docs/images/soc-dashboard.png)

## What it does

| Part | What is implemented |
| --- | --- |
| Authentication | Username and password login (`POST /api/auth/login`), scrypt password hashes, opaque bearer sessions stored only as SHA-256 digests, 8 h expiry, logout revocation, lockout after 5 wrong passwords (5 min), roles `viewer` < `analyst` < `admin`. Accounts are managed with a CLI, never via a default password. |
| Collectors | `agent/` (standard library only) reads Linux `auth.log`/`secure`/`journalctl -o short-iso` output and Windows Security events exported as JSON Lines (`agent/export-windows-security.ps1`). It normalizes them and sends them with the ingest token. It reads files only: no commands, no network scanning, no live changes. |
| Ingestion | `POST /api/events` with the `X-CyberSentinel-Ingest-Token` header; idempotent per device and event id, so collecting the same file twice stores nothing new. |
| Detection | Four rules run on every newly stored event, using event time, so late or out-of-order events are judged correctly ([docs/detection-rules.md](docs/detection-rules.md)). |
| Alerts | One open alert per rule, device and group (for example the source IP); new evidence extends it. Risk score 0-100, ATT&CK technique, evidence events, triage states `open`, `acknowledged`, `resolved`, `false_positive`. |
| Incidents | Analysts open an incident from alerts, add notes and move it `open → investigating → contained → closed`. Closing needs a resolution note and resolves the linked alerts. Every step lands on the timeline with its author. |
| Dashboard | Sign-in, alert queue with triage buttons and multi-select "open incident", incident list with timeline, notes and status changes, recent events. Viewers get the same views read-only. |

| Rule | Detects | ATT&CK | Severity |
| --- | --- | --- | --- |
| CS-001 | ≥ 5 failed logins from one source against one host within 300 s | T1110.001 Password Guessing | high |
| CS-002 | A successful login from a source that failed ≥ 5 times in the previous 300 s | T1078 Valid Accounts | critical |
| CS-003 | An account added to a privileged group (sudo, wheel, adm, docker, Administrators, Domain Admins, …) | T1098.007 Additional Local or Domain Groups | high |
| CS-004 | A new local account | T1136.001 Local Account | medium |

## Architecture

```mermaid
flowchart LR
    Logs[(Exported logs\nauth.log / Security JSONL)] --> Agent[agent/ collectors]
    Agent -->|POST /api/events + ingest token| Backend[FastAPI backend]
    Backend --> Detection[Detection rules]
    Detection --> Alerts[(alerts)]
    Browser[Browser] -->|HTTP on localhost:3000| Frontend[React frontend]
    Frontend -->|/api + bearer session| Backend
    Backend -->|SQLAlchemy and asyncpg| Database[(PostgreSQL)]
```

The frontend and API bind to loopback. PostgreSQL is not published to the
host and is reachable only from the backend container. See
[docs/architecture.md](docs/architecture.md) for trust boundaries.

## Requirements

- Docker Engine with Docker Compose 2 or newer, or Docker Desktop with Compose.
- Python 3.12+ on the host for the agent and the demo script (standard library only).
- Free local ports 3000 and 8000, unless changed in `.env`.

## Reproduce the demo from a clean checkout

All commands run from the repository root. On Windows PowerShell use
`Copy-Item .env.example .env` and set variables with `$env:NAME = "value"`.

1. Create `.env` and fill in two random values:

   ```bash
   cp .env.example .env
   # POSTGRES_PASSWORD=<output of: openssl rand -hex 32>
   # CYBERSENTINEL_INGEST_TOKEN=<another output of: openssl rand -hex 32>
   ```

   The stack refuses to start without `POSTGRES_PASSWORD`. Without the ingest
   token, `POST /api/events` answers 503 and stores nothing.

2. Build and start. The backend applies the Alembic migrations before serving:

   ```bash
   docker compose up --build --wait
   ```

3. Create an analyst account. The password is read from standard input
   (at least 12 characters) and is never put on the command line:

   ```bash
   docker compose exec backend python -m cybersentinel_backend.manage create-user analyst --role analyst
   ```

   Roles: `viewer` reads, `analyst` also triages alerts and handles incidents,
   `admin` has every analyst right. `set-password NAME` and `deactivate NAME`
   end all sessions of that user.

4. Run the synthetic scenario:

   ```bash
   export CYBERSENTINEL_INGEST_TOKEN=...      # the value from .env
   export CYBERSENTINEL_DEMO_USER=analyst
   export CYBERSENTINEL_DEMO_PASSWORD=...     # the password from step 3
   python scripts/run_demo.py
   ```

5. Open <http://127.0.0.1:3000> and sign in as `analyst`.

### Expected results

`scripts/run_demo.py` exits with 0 and prints (risk scores and counts are
deterministic; timestamps differ):

```text
1/3 Sending synthetic fixtures through the collectors
stored 25, already stored 0, rejected 0, malformed 0, unreadable sources 0
2/3 Alerts raised by the detection engine
    100  critical CS-002  T1078      lab-linux-01  203.0.113.50|demo     7 events  open
     80  high     CS-001  T1110.001  lab-win-01    203.0.113.77          6 events  open
     80  high     CS-001  T1110.001  lab-linux-01  203.0.113.50          6 events  open
     70  high     CS-003  T1098.007  lab-win-01    S-1-5-21-…-1105       1 events  open
     70  high     CS-003  T1098.007  lab-linux-01  svc-backup            1 events  open
     50  medium   CS-004  T1136.001  lab-win-01    helpdesk2             1 events  open
     50  medium   CS-004  T1136.001  lab-linux-01  svc-backup            1 events  open
3/3 Incident handling
    … created, 4 × alert_linked, note, open -> investigating, … -> closed
Incident <id> closed; 4 alerts resolved.
```

In the dashboard the four `lab-linux-01` alerts are resolved inside the closed
incident "Demo: SSH password guessing and persistence on lab-linux-01"; the
three `lab-win-01` alerts stay open for you to triage or put into an incident
yourself. The single failed login of `alice` from 198.51.100.20 followed by a
success does **not** alert, because it is below the threshold.

Running the script again stores nothing new (`already stored 25`), raises no
new alert and reports the existing incident. To start over, run
`docker compose down --volumes` (this deletes all stored data).

The scenario is described line by line in
[docs/demo-scenario.md](docs/demo-scenario.md).

### Collecting your own logs

Only use the agent on systems that you own or are explicitly authorized to
monitor. It reads exported files and sends events; it never executes
commands on the host, scans networks or changes anything.

```bash
# Preview the normalized events without sending anything:
PYTHONPATH=agent/src python -m cybersentinel_agent --linux-auth /var/log/auth.log --dry-run
# Send them (plain HTTP only to a loopback API; anything remote needs https://):
PYTHONPATH=agent/src CYBERSENTINEL_INGEST_TOKEN=... \
  python -m cybersentinel_agent --linux-auth /var/log/auth.log --timezone Europe/Warsaw
```

Run it from the repository root with `PYTHONPATH=agent/src`, or install it
with `pip install ./agent`. Classic syslog lines have no year or time zone, so
`--year` (default: current year) and `--timezone` (default: UTC) supply them.
On Windows, export the Security log first with
`agent/export-windows-security.ps1` (elevated PowerShell), then pass the file
with `--windows-security`. That export script has not been run on a Windows
host by this project yet; the parser is tested with the committed fixture.

## API contract

- `POST /api/auth/login` `{"username", "password"}` → `{"token", "token_type":
  "bearer", "expires_at", "user": {"username", "role"}}`. Every failure,
  including an unknown user or a locked account, returns the same 401.
- `POST /api/auth/logout`, `GET /api/auth/me` with `Authorization: Bearer`.
- `POST /api/events` needs `X-CyberSentinel-Ingest-Token`. The body is
  `{"device": {"hostname", "platform"}, "event": {"event_id", "event_type",
  "severity", "occurred_at", "message", "synthetic", "username"?,
  "source_ip"?}}`; unknown fields, timestamps without a time zone and invalid
  IP addresses are rejected with 422. A resend of the same hostname and
  `event_id` returns the stored event with 200; reuse with different content
  returns 409 and changes nothing.
- `GET /api/events?limit=1..100`, `GET /api/alerts?status=&limit=1..200`,
  `GET /api/alerts/{id}` (with evidence events), `GET /api/incidents`,
  `GET /api/incidents/{id}` (alerts and timeline): any signed-in role.
- `PATCH /api/alerts/{id}` `{"status"}`, `POST /api/incidents`
  `{"title", "alert_ids", "note"?}`, `POST /api/incidents/{id}/notes`
  `{"body"}`, `PATCH /api/incidents/{id}` `{"status", "note"?}`: analyst or
  admin; a viewer gets 403. Disallowed transitions return 409.
- Responses behind a session carry `Cache-Control: no-store`. When PostgreSQL
  is down, data endpoints return 503 `Event store is unavailable` without
  connection details.

Interactive documentation: <http://127.0.0.1:8000/docs>.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | required | Database password |
| `CYBERSENTINEL_INGEST_TOKEN` | empty (ingestion off) | Shared agent secret, ≥ 32 printable ASCII characters |
| `CYBERSENTINEL_SESSION_TTL_MINUTES` | 480 | Login session lifetime (5-1440) |
| `CYBERSENTINEL_LOGIN_MAX_FAILURES` | 5 | Wrong passwords before a lockout |
| `CYBERSENTINEL_LOGIN_LOCKOUT_SECONDS` | 300 | Lockout duration |
| `CYBERSENTINEL_BRUTE_FORCE_THRESHOLD` | 5 | Failures that trigger CS-001/CS-002 |
| `CYBERSENTINEL_BRUTE_FORCE_WINDOW_SECONDS` | 300 | Their time window |

## What is not included

- **One shared agent secret.** All agents use the same ingest token; there is
  no per-agent enrollment, heartbeat or device identity yet. Any holder of the
  token can submit events for any hostname.
- **Batch collection, not live tailing.** The agent reads a file once per run
  (re-running is idempotent); schedule it yourself (cron, Task Scheduler) or
  extend it.
- **Detection is rule-based** with four rules. There is no anomaly detection,
  no machine learning, no IOC matching and no process, network or file
  integrity telemetry.
- **No notifications** (e-mail, webhook, WebSocket); the dashboard refreshes
  every 15 seconds.
- **Sessions are not refreshed**: after 8 hours the user signs in again. No
  self-service password change, MFA or SSO; accounts are managed with the CLI.
- **No login rate limit per IP**, only the per-account lockout. Keep the API
  on loopback or behind a reverse proxy with TLS and rate limiting.
- **Windows export script** is untested on a real Windows host (see above).

## Validation

After creating `.env`, validate the rendered Compose configuration before
starting containers:

```bash
docker compose config --quiet
docker compose up --build --detach
docker compose ps
```

Expected behavior:

- `live` returns HTTP 200 while the API process is running.
- `ready` returns HTTP 200 only when PostgreSQL answers a real connectivity
  check; it returns HTTP 503 without exposing connection details when the
  database is unavailable.
- The frontend reports the real API status and shows alerts, incidents and
  events only after sign-in; nothing is simulated in the browser.
  A check is shown as available only when its endpoint answers HTTP 2xx with
  the documented state (`"status": "ok"` for `live`, `"status": "ready"` for
  `ready`); any other body is shown as unavailable.
  A request that gets no answer within 5 seconds, or a proxy 502/504, is shown
  as unavailable too, so a hung backend is never reported as healthy.

Run backend tests and static checks from an isolated Python 3.12 environment.
The PostgreSQL tests (`backend/tests/*_postgres.py`: migrations, login,
lockout, sessions, roles, every detection rule with threshold, window,
grouping, replay, out-of-order and concurrency cases, alert triage, the full
incident workflow and the fixture scenario) run only with
`CYBERSENTINEL_TEST_DATABASE=1` and the `POSTGRES_*` variables of a disposable
database, because they drop and recreate its `public` schema. Install the
agent too (`-e ./agent`): the scenario test feeds its fixtures through the API.

```bash
docker run -d --rm --name cs-test-db -p 127.0.0.1:5433:5432 \
  -e POSTGRES_DB=cs_test -e POSTGRES_USER=cs_test -e POSTGRES_PASSWORD=cs-test-only \
  postgres:16.15-alpine3.24
export CYBERSENTINEL_TEST_DATABASE=1 POSTGRES_HOST=127.0.0.1 POSTGRES_PORT=5433 \
  POSTGRES_DB=cs_test POSTGRES_USER=cs_test POSTGRES_PASSWORD=cs-test-only
```

Without these variables the PostgreSQL tests are reported as skipped.

```powershell
py -3.12 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -c backend\constraints.txt -e ".\backend[dev]" -e .\agent
Push-Location backend
& ..\.venv\Scripts\python.exe -m pytest
& ..\.venv\Scripts\python.exe -m ruff check .
& ..\.venv\Scripts\python.exe -m mypy
Pop-Location
```

Run the frontend frozen install and quality gates:

```powershell
Push-Location frontend
pnpm install --frozen-lockfile
pnpm lint
pnpm typecheck
pnpm test
pnpm build
Pop-Location
```

`pnpm dev` (port 5173) and `pnpm preview` of a production build (port 4173)
both proxy `/api` to `VITE_API_PROXY_TARGET`, falling back to
`http://localhost:8000` when the variable is unset or empty. Point it at a
backend on another port, for example
`VITE_API_PROXY_TARGET=http://127.0.0.1:8001 pnpm dev`.

Run the repository-level security and configuration checks:

```powershell
& .\.venv\Scripts\python.exe -m pytest tests\test_foundation_configuration.py
& .\.venv\Scripts\python.exe -m ruff check tests
```

The same local checks on Linux or macOS (Python 3.12, Node.js 22 and pnpm 11;
`corepack enable` provides the pnpm version pinned in `frontend/package.json`):

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -c backend/constraints.txt -e "./backend[dev]" -e ./agent
(cd agent && ../.venv/bin/python -m pytest && ../.venv/bin/python -m ruff check . && ../.venv/bin/python -m mypy)
(cd backend && ../.venv/bin/python -m pytest && ../.venv/bin/python -m ruff check . && ../.venv/bin/python -m mypy)
.venv/bin/python -m pytest tests/test_foundation_configuration.py
.venv/bin/python -m ruff check tests
(cd frontend && pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm test && pnpm build)
```

The shortest first check of the health contract needs neither Docker nor
PostgreSQL. Start the API against a database port where nothing listens:

```bash
cd backend
POSTGRES_HOST=127.0.0.1 POSTGRES_PORT=1 POSTGRES_DB=local POSTGRES_USER=local \
  POSTGRES_PASSWORD=local-only-placeholder \
  ../.venv/bin/uvicorn cybersentinel_backend.main:create_app --factory --port 8000
```

In a second terminal, liveness answers while readiness reports the missing
database:

```bash
curl -i http://127.0.0.1:8000/api/health/live   # HTTP 200 {"status":"ok","version":"0.2.0"}
curl -i http://127.0.0.1:8000/api/health/ready  # HTTP 503 {"detail":"Service is not ready"}, Retry-After: 5
```

Run the black-box suite in healthy and database-outage phases. Export
`CYBERSENTINEL_INGEST_TOKEN`, `CYBERSENTINEL_DEMO_USER` and
`CYBERSENTINEL_DEMO_PASSWORD` of an analyst created as in the quick start, so
that the event round trip and the full demo scenario also run through the
stack; without them those two tests are skipped. Every phase has
its own exit code, and the `finally` block restores PostgreSQL even when a test
fails:

```powershell
$healthyExitCode = -1
$stopExitCode = -1
$outageExitCode = -1
$startExitCode = -1
$waitExitCode = -1
$env:CYBERSENTINEL_RUN_STACK_TESTS = "1"

try {
    & .\.venv\Scripts\python.exe -m pytest tests\integration
    $healthyExitCode = $LASTEXITCODE

    if ($healthyExitCode -eq 0) {
        docker compose stop postgres
        $stopExitCode = $LASTEXITCODE
    }

    if ($stopExitCode -eq 0) {
        $env:CYBERSENTINEL_EXPECT_DATABASE_UNAVAILABLE = "1"
        & .\.venv\Scripts\python.exe -m pytest tests\integration
        $outageExitCode = $LASTEXITCODE
    }
}
finally {
    Remove-Item Env:CYBERSENTINEL_EXPECT_DATABASE_UNAVAILABLE -ErrorAction SilentlyContinue
    docker compose start postgres
    $startExitCode = $LASTEXITCODE

    if ($startExitCode -eq 0) {
        docker compose up --detach --wait --wait-timeout 120
        $waitExitCode = $LASTEXITCODE
    }

    Remove-Item Env:CYBERSENTINEL_RUN_STACK_TESTS -ErrorAction SilentlyContinue
}

if (
    $healthyExitCode -ne 0 -or
    $stopExitCode -ne 0 -or
    $outageExitCode -ne 0 -or
    $startExitCode -ne 0 -or
    $waitExitCode -ne 0
) {
    throw "Black-box validation failed: healthy=$healthyExitCode stop=$stopExitCode outage=$outageExitCode start=$startExitCode wait=$waitExitCode"
}
```

On Linux, use `.venv/bin/python -m pytest tests/integration` after exporting
the same variables and restore PostgreSQL with Compose in a shell cleanup
trap. The suite checks the built frontend, health contracts through the direct
backend port and Nginx, failure sanitization, HTTP error contracts, Nginx
security headers, the runtime absence of a PostgreSQL host-port binding, login
through Nginx and the whole demo scenario. CI runs exactly this on every push.
It is skipped unless explicitly enabled for a running stack.

## Project layout

```text
backend/             FastAPI service
frontend/            React and Vite application
agent/               Log collectors (Linux auth log, Windows Security JSONL) and fixtures
backend/src/cybersentinel_backend/migrations/  Alembic migrations
docker/              Shared container assets when they become necessary
docs/                 Architecture and implementation documentation
scripts/              Synthetic event sender and the end-to-end demo scenario
tests/                Repository configuration and cross-service tests
.github/workflows/    CI: lint, types, unit, PostgreSQL and full-stack tests
docker-compose.yml    Local three-service stack
```

Reserved directories contain no placeholder implementation and do not imply
that their future features are available.

## Security posture

- Passwords are hashed with scrypt (n=2^15, r=8, p=1, 16-byte salt); session
  tokens are 256-bit random values stored as SHA-256 digests and revocable.
- The browser keeps the session token in memory only; a reload signs out.
- Login answers identically for unknown users, wrong passwords, locked and
  inactive accounts, and an unknown user costs the same scrypt verification.
- The agent keeps only the program path of sudo commands (arguments can hold
  secrets) and refuses plain HTTP to non-loopback APIs.
- `.env` and common private-key formats are ignored by Git.
- Runtime credentials are injected through environment variables.
- PostgreSQL has no host port mapping.
- Host-facing development ports bind to loopback by default.
- Health responses expose state only, never credentials, DSNs, or raw database
  exceptions.
- A missing or invalid backend setting stops startup with an error that names
  the variable (for example `POSTGRES_HOST  Field required`) but never echoes
  any configured value.
- Frontend build-time variables are treated as public and must never contain
  secrets.

This project is defensive software. It must only be used on systems and data
that you own or are explicitly authorized to monitor.

## Implementation roadmap

The staged plan and the status of each stage are in
[docs/implementation-plan.md](docs/implementation-plan.md).
