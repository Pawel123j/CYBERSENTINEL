# CyberSentinel

CyberSentinel is a defensive, cross-platform threat detection and security
monitoring project for systems that you own or are authorized to monitor. It
is being built as a staged Blue Team and SOC portfolio project.

> **Current status:** v0.1.0, Stage 1 — Project Foundation, plus the first
> end-to-end event flow: Alembic migrations for devices and events, one
> token-protected ingestion endpoint, and a dashboard panel that reads stored
> events from the API. Collectors, detection, alerting, user authentication,
> and incident workflows are not implemented yet.

## Stage 1 capabilities

- FastAPI service with separate liveness and database-readiness checks.
- PostgreSQL connected through the private Compose network.
- React, TypeScript, and Vite frontend built from a committed `pnpm-lock.yaml`.
- Container health checks and dependency-aware startup.
- Localhost-only host bindings for the frontend and API.
- Persistent PostgreSQL data in a named Docker volume.
- Environment-based configuration with no committed runtime secrets.

## Architecture

```mermaid
flowchart LR
    Browser[Browser] -->|HTTP on localhost:3000| Frontend[React frontend]
    Frontend -->|/api| Backend[FastAPI backend]
    Backend -->|SQLAlchemy and asyncpg| Database[(PostgreSQL)]
```

The frontend and API are reachable from the host. PostgreSQL is intentionally
not published to the host and is reachable only from the backend container.
See [docs/architecture.md](docs/architecture.md) for trust boundaries and
runtime details.

## Requirements

- Docker Engine with Docker Compose 2 or newer, or Docker Desktop with Compose.
- Free local ports 3000 and 8000, unless changed in `.env`.

Local Python, Node.js, pnpm, and PostgreSQL installations are not required for
the containerized workflow.

## Quick start

1. Create the local environment file:

   PowerShell:

   ```powershell
   Copy-Item .env.example .env
   ```

   Linux or macOS:

   ```bash
   cp .env.example .env
   ```

2. Set `POSTGRES_PASSWORD` in `.env` to a long, randomly generated value. The
   stack deliberately refuses to start when this value is missing.

3. Build and start the system:

   ```bash
   docker compose up --build
   ```

When all services are healthy, open:

- Frontend: <http://127.0.0.1:3000>
- API documentation: <http://127.0.0.1:8000/docs>
- API liveness: <http://127.0.0.1:8000/api/health/live>
- API readiness: <http://127.0.0.1:8000/api/health/ready>

Stop the stack without deleting database data:

```bash
docker compose down
```

Running `docker compose down --volumes` also deletes the local PostgreSQL
volume and all data stored in it.

## First event flow

This path proves the smallest complete loop: an empty database is migrated, a
synthetic device event is ingested through the real API, and the dashboard
reads it back from PostgreSQL after a browser refresh.

1. Put an ingest token in `.env` (at least 32 characters), for example the
   output of `openssl rand -hex 32`, as `CYBERSENTINEL_INGEST_TOKEN=...`.
   Generate an independent second value with the same command for
   `CYBERSENTINEL_READ_TOKEN`. An empty read token disables listing (503).
   Without the ingestion token, `POST /api/events` answers 503 and stores nothing.
2. Start the stack with `docker compose up --build --wait`. The backend
   container runs `python -m cybersentinel_backend.migrate` (Alembic
   `upgrade head`) before the API starts, so a fresh volume gets the
   `devices` and `events` tables automatically.
3. Send the synthetic event (Python 3.12+, standard library only):

   ```bash
   export CYBERSENTINEL_INGEST_TOKEN=...   # the same value as in .env
   python scripts/send_synthetic_event.py  # HTTP 201 stored
   python scripts/send_synthetic_event.py  # HTTP 200 already stored (replay)
   ```

4. Open <http://127.0.0.1:3000> and enter the read token. "Recent device events"
   lists `lab-synthetic-01` with a **Synthetic** label. The panel reads
   `GET /api/events`; the token stays in memory until you lock the panel or reload.

API contract:

- `POST /api/events` needs the `X-CyberSentinel-Ingest-Token` header. The body
  is `{"device": {"hostname", "platform"}, "event": {"event_id", "event_type",
  "severity", "occurred_at", "message", "synthetic"}}`; unknown fields,
  timestamps without a time zone, and unknown severities are rejected with
  422. The pair of hostname and `event_id` is an idempotency key: a resend
  returns the stored event with 200, and reusing the id with different
  content returns 409.
- `GET /api/events?limit=1..100` requires `X-CyberSentinel-Read-Token`
  and returns the newest received events first.
  When PostgreSQL is down, both endpoints return 503 `Event store is
  unavailable` without connection details.

Limits of this step: the ingest token is one shared secret until per-agent
enrollment (Stage 4). The read token covers all events in this single lab.
Per-user access is planned for Stage 3, so the API port stays bound to loopback. The `users` and `alerts`
tables of Stage 2 are not created yet.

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
- The frontend reports the real API status rather than simulated SOC data.
  A check is shown as available only when its endpoint answers HTTP 2xx with
  the documented state (`"status": "ok"` for `live`, `"status": "ready"` for
  `ready`); any other body is shown as unavailable.
  A request that gets no answer within 5 seconds, or a proxy 502/504, is shown
  as unavailable too, so a hung backend is never reported as healthy.

Run backend tests and static checks from an isolated Python 3.12 environment.
The migration and event-flow tests in `backend/tests/test_event_store_postgres.py`
run only with `CYBERSENTINEL_TEST_DATABASE=1` and the `POSTGRES_*` variables
of a disposable database, because they drop and recreate its `public` schema:

```powershell
py -3.12 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -c backend\constraints.txt -e ".\backend[dev]"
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
.venv/bin/python -m pip install -c backend/constraints.txt -e "./backend[dev]"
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
curl -i http://127.0.0.1:8000/api/health/live   # HTTP 200 {"status":"ok","version":"0.1.0"}
curl -i http://127.0.0.1:8000/api/health/ready  # HTTP 503 {"detail":"Service is not ready"}, Retry-After: 5
```

Run the black-box suite in healthy and database-outage phases. Every phase has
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
security headers, and the runtime absence of a PostgreSQL host-port binding.
It is skipped unless explicitly enabled for a running stack.

## Project layout

```text
backend/             FastAPI service
frontend/            React and Vite application
agent/               Reserved for the Stage 4 endpoint agent
backend/src/cybersentinel_backend/migrations/  Alembic migrations
docker/              Shared container assets when they become necessary
docs/                 Architecture and implementation documentation
scripts/              Operational scripts (synthetic event sender)
tests/                Repository configuration and cross-service tests
.github/workflows/    CI workflows introduced in Stage 24
docker-compose.yml    Local three-service stack
```

Reserved directories contain no placeholder implementation and do not imply
that their future features are available.

## Security posture for this stage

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

Development follows strict stage gates: build, run, test, inspect errors,
review structure and security, and only then proceed. The ordered plan is in
[docs/implementation-plan.md](docs/implementation-plan.md).
