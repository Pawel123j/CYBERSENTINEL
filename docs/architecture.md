# CyberSentinel Architecture

## Scope

This document describes the v0.2.0 demonstrator: the Stage 1 foundation plus
dashboard authentication with roles, file-based log collectors, the detection
engine, alerts and incident handling. Agent enrollment, notifications and
non-authentication telemetry are not implemented; see the README section
"What is not included".

## Data flow

```mermaid
sequenceDiagram
    participant A as Agent (collectors)
    participant B as Backend
    participant D as Detection
    participant P as PostgreSQL
    participant U as Analyst (browser)

    A->>B: POST /api/events + ingest token
    B->>P: upsert device, insert event (idempotent)
    B->>D: evaluate rules (new events only)
    D->>P: advisory lock, create or extend alert, link evidence
    U->>B: POST /api/auth/login
    B->>P: verify scrypt hash, store session digest
    U->>B: GET /api/alerts, POST /api/incidents (bearer)
    B->>P: role check, incident + timeline in one transaction
```

Collectors never create alerts: they only send normalized events, and the
detection boundary is the only writer of `alerts` and `alert_events`.
Ingestion, detection and the event row commit in one transaction, so an alert
never points at an event that was rolled back.

## Data model

| Table | Purpose |
| --- | --- |
| `devices`, `events` | Hosts and their normalized events (`username`, `source_ip` added in 0002) |
| `users`, `user_sessions` | Accounts with scrypt hashes and lockout state; sessions as SHA-256 token digests with expiry and revocation |
| `alerts`, `alert_events` | Detection results with rule, ATT&CK technique, risk, status, and their evidence |
| `incidents`, `incident_timeline` | Investigations and their append-only history (`clock_timestamp()` keeps entries ordered inside one transaction) |

## Design goals

- Establish one runnable vertical path from browser to API to PostgreSQL.
- Keep service boundaries suitable for later agent and detection components.
- Make service health observable without exposing sensitive configuration.
- Provide secure local defaults and reviewed application dependency locks.
- Avoid speculative abstractions before domain behavior exists.

## Runtime view

```mermaid
flowchart LR
    subgraph Host[Developer workstation]
        Browser[Browser]
    end

    subgraph Edge[Compose edge network]
        Frontend[Frontend container\nstatic React application]
        Backend[Backend container\nFastAPI]
    end

    subgraph Data[Compose private data network]
        Postgres[(PostgreSQL)]
    end

    Browser -->|127.0.0.1:3000| Frontend
    Browser -->|127.0.0.1:8000| Backend
    Frontend -->|HTTP /api| Backend
    Backend -->|async SQL connection| Postgres
```

The backend joins both networks. PostgreSQL joins only the private data
network. The database has no host port mapping. The frontend has no direct
database access.

## Components

### Backend

The backend is a typed FastAPI application. Configuration is read from
environment variables and validated at startup. Its Stage 1 database adapter
uses SQLAlchemy 2 with the asynchronous PostgreSQL driver and performs only a
non-mutating readiness query.

The application itself never creates tables. Schema changes are Alembic
revisions under `cybersentinel_backend/migrations`, applied by
`python -m cybersentinel_backend.migrate`, which the backend container runs
before starting Uvicorn. The database URL is handed to Alembic as an object,
so the password never appears in an ini file, a command line, or a log.

### Frontend

The frontend is a React and TypeScript application built by Vite. pnpm is the
package manager, and `pnpm-lock.yaml` is the authoritative dependency lock.
Container builds must use the frozen lockfile.

The interface shows health, and after sign-in the alert queue, incidents and
recent events, all read from the API. It never displays invented alerts,
incidents, devices, risk scores, or threat metrics. The session token is kept
in memory only and every cached query is dropped on sign-out.

The browser uses relative `/api` URLs. The local Vite server and the container
web server proxy that path to FastAPI, avoiding a permissive cross-origin
policy.

### PostgreSQL

PostgreSQL is the only persistent service. Its named volume survives a
normal `docker compose down`. Credentials are supplied at runtime and the
Compose configuration refuses to start when the password is unset.

## Health contract

### `GET /api/health/live`

Liveness answers whether the FastAPI process can serve requests. It performs
no network or database operation. A healthy response returns HTTP 200 with a
small stable payload.

### `GET /api/health/ready`

Readiness executes a bounded, non-mutating database connectivity check such as
`SELECT 1`. The answer arrives within 3 seconds even when the database freezes
while holding a pooled connection; closing that connection finishes in the
background instead of delaying the response.

- HTTP 200 means the API and PostgreSQL are ready.
- HTTP 503 means a dependency is unavailable.
- The response contains only normalized check states.
- A failed check logs one warning with the exception class only, for example
  `ConnectionRefusedError`, `TimeoutError`, `InvalidPasswordError`, or
  `InvalidCatalogNameError`. Exception messages and tracebacks are not logged:
  they can contain the host, port, user, or database name. Credentials, tokens,
  passwords, and connection strings must never be logged.

The backend container health check uses readiness so dependent containers are
not reported healthy before the database path works. Liveness remains
available to distinguish an API process failure from a database outage.

## Startup and shutdown

```mermaid
sequenceDiagram
    participant P as PostgreSQL
    participant B as Backend
    participant F as Frontend

    P->>P: pg_isready succeeds
    B->>P: readiness query succeeds
    F->>B: API health is reachable
    Note over P,F: Compose reports the stack healthy
```

Compose health conditions prevent the usual startup race. Each application
must still handle dependency loss after startup: readiness changes to 503 and
the process remains alive. On shutdown, the backend disposes its database pool
and containers receive a normal termination signal.

## Configuration and secrets

`.env.example` documents required variable names but contains no operational
secret. Developers create an ignored `.env` and provide a unique local
password. The backend receives separate database fields rather than a
shell-composed URL, allowing the application to encode special characters
correctly.

No value exposed through a `VITE_` prefix is secret; Vite embeds those values
in browser assets. Frontend-to-backend routing therefore uses a relative path
and requires no credential in the frontend build.

The backend container resolves its production graph through
`backend/constraints.txt`. This pins package versions for the supported
CPython 3.12 Debian image while `pyproject.toml` remains the authoritative list
of direct dependencies. Base images use explicit patch and distribution tags;
immutable image digests and artifact attestations belong to the
release-hardening work.

## Trust boundaries

1. **Host to frontend/API:** local development ports bind to `127.0.0.1` by
   default. Deliberate remote exposure requires an explicit configuration
   change and appropriate TLS, authentication, and reverse-proxy controls.
2. **Frontend to backend:** only HTTP API traffic crosses this boundary. The
   frontend never receives database credentials.
3. **Backend to database:** only the backend joins the data network. SQL is
   issued through the database library; later domain access uses SQLAlchemy
   models and migrations.
4. **Build boundary:** service-scoped build contexts, ignore rules, and
   explicit Dockerfile copy lists keep the root environment file, Git
   metadata, local caches, and generated dependencies out of image layers.

## Evolution constraints

- Schema changes are Alembic revisions; `0002` upgrades a Stage 1 database in
  place and keeps stored events.
- Agent identity (per-agent credentials, heartbeat) replaces the shared
  ingest token before agents leave the lab.
- Collectors normalize events but never create alerts directly.
- Detection rules stay separated from collection and persist alerts only
  through the backend.
- Redis, queues, task workers, Kafka, and search clusters are intentionally
  deferred until a measured need exists.
