# THAP — Threat Hunting & Analytics Platform

An end-to-end threat hunting platform: real-time telemetry ingestion, privacy-preserving sanitization, rule + ML-based detection, entity risk graphing, explainable threat scoring, attack-story generation, and an AI hunting copilot — with a React dashboard on top.

> **Status:** actively developed. Backend test suite: 94/94 passing. See [`PROGRESS.md`](./PROGRESS.md) for the full build log and session-by-session verification notes.

---

## Table of Contents

- [What this platform does](#what-this-platform-does)
- [Architecture](#architecture)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [Getting started](#getting-started)
  - [Option A — Docker Compose (recommended)](#option-a--docker-compose-recommended)
  - [Option B — Run locally without Docker](#option-b--run-locally-without-docker)
- [Environment variables](#environment-variables)
- [Feeding it real data](#feeding-it-real-data)
- [API overview](#api-overview)
- [Authentication & RBAC](#authentication--rbac)
- [Frontend routes](#frontend-routes)
- [Testing & quality](#testing--quality)
- [Security notes](#security-notes)
- [Roadmap / known gaps](#roadmap--known-gaps)

---

## What this platform does

1. **Ingests telemetry** (process activity, network connections, auth events, Sysmon events) from live collector agents or manual API calls.
2. **Sanitizes it** — redacts secrets (API keys, passwords, tokens, connection strings) and pseudonymizes users/hosts/IPs/domains with deterministic keyed HMAC, so the same real entity always maps to the same token without ever storing the raw value.
3. **Detects threats** two ways:
   - A **rule engine** (Sigma-inspired, structured JSON conditions — never raw `exec`'d code) covering auth-failure bursts, encoded PowerShell, suspicious parent-child processes, persistence mechanisms, and unusual outbound ports.
   - An **ML anomaly engine** (scikit-learn `IsolationForest` over behavioral features) that explicitly reports `INSUFFICIENT_DATA` instead of faking a score when the population is too small.
4. **Matches indicators of compromise (IOCs)** against stored threat intel, with real connector stubs for VirusTotal / OTX / MISP / abuse.ch that honestly report `NOT_CONFIGURED` when no API key is set.
5. **Builds an entity risk graph** (USER / HOST / PROCESS / IP / DOMAIN / FILE nodes with relationships like `LOGGED_INTO`, `EXECUTED`, `CONNECTED_TO`).
6. **Correlates behavior** across time windows (e.g. failed logins → success → rare process → suspicious relationship → unusual network → persistence) and turns a real correlation into a chronological **attack story** + an investigation lead — deduplicated so the same host doesn't spawn repeat leads.
7. **Scores threats explainably** — every score (0–100, classified LOW → CRITICAL) ships with a `reasons[]` list, not a black-box number.
8. **Surfaces it all live** via WebSocket + Redis pub/sub to a React dashboard: overview, live stream, hunting workspace, investigations, attack stories, entity graph, threat intel, ATT&CK coverage gaps, analytics, and system health.
9. **Helps you hunt** with a Hunt Hypothesis Engine, an AI Threat Hunt Copilot (Claude or OpenAI, whichever key is configured), Hunt Memory, and a Detection Gap Analyzer mapped to MITRE ATT&CK.

---

## Architecture

```
                    ┌─────────────────┐
  Telemetry agents  │  psutil_agent    │
  (collectors/)     │  sysmon_agent    │──── X-Ingest-Key ────┐
                     └─────────────────┘                       │
                                                                 ▼
┌──────────────┐   HTTP    ┌──────────────────┐   Redis Stream   ┌───────────────┐
│   Frontend    │◄────────►│  FastAPI backend  │─────────────────►│  Async worker  │
│ React + Vite  │  WS/pub-  │  (app/main.py)    │                  │ (app/worker.py)│
└──────────────┘   sub     └──────────────────┘                  └───────┬───────┘
                                     ▲                                    │
                                     │  Redis pub/sub (live updates)      │ sanitize → normalize →
                                     └────────────────────────────────────┤ IOC match → detect →
                                                                          │ analytics → correlate →
                                                                          │ score → attack story
                                                                          ▼
                                                                    ┌───────────┐
                                                                    │ PostgreSQL │
                                                                    └───────────┘
```

The **backend** (FastAPI) serves the REST API, auth, and WebSocket endpoints. The **worker** is a separate process consuming the Redis Stream and running the full detection pipeline, so ingestion never blocks on heavy analysis. The two processes only talk through Redis (stream + pub/sub) and shared Postgres state — never in-process — which is why they're deployed as separate containers.

---

## Tech stack

**Backend:** FastAPI · SQLAlchemy 2.0 · PostgreSQL · Alembic migrations · Redis Streams (event bus) + Redis pub/sub (live updates) · Argon2id (passwords) · JWT (HS256) · TOTP (`pyotp`) + email OTP for MFA · scikit-learn (anomaly detection) · pandas/numpy (analytics) · Anthropic/OpenAI SDKs (AI copilot)

**Frontend:** React 19 · TypeScript · Vite · Tailwind CSS 4 · React Router 7 · Recharts (charts) · Cytoscape.js (entity graph) · lucide-react (icons)

**Infra:** Docker Compose (Postgres, Redis, backend, worker, frontend, optional OpenSearch, Caddy reverse proxy for TLS)

---

## Project structure

```
threat-hunting-platform/
├── backend/
│   ├── app/
│   │   ├── api/            # Route modules: auth, dashboard, ingestion, hunting-ai, websocket
│   │   ├── auth/            # get_current_user / require_permission / require_collector_or_user
│   │   ├── security/        # passwords, JWT tokens, OTP, rate limiting, audit log
│   │   ├── sanitization/    # secret redaction + pseudonymization engine
│   │   ├── normalization/    # raw event -> canonical schema
│   │   ├── detection/       # rule engine + ATT&CK gap analyzer
│   │   ├── analytics/       # statistical baseline, ML anomaly, baseline drift
│   │   ├── correlation/     # multi-signal behavior correlation
│   │   ├── scoring/         # explainable threat scoring
│   │   ├── entity_graph/    # entity + relationship graph engine
│   │   ├── attack_story/    # correlation -> narrative + investigation lead
│   │   ├── threat_intel/    # IOC matcher + VT/OTX/MISP connectors
│   │   ├── hunting/         # hypothesis engine + hunt memory
│   │   ├── ai/               # AI copilot (Claude/OpenAI)
│   │   ├── ingestion/       # Redis Streams event bus
│   │   ├── websocket/       # connection manager + pubsub bridge
│   │   ├── models/          # SQLAlchemy models (users, orgs, events, security)
│   │   ├── database/        # session + multi-tenant query scoping
│   │   ├── config.py        # all settings, env-var driven
│   │   ├── main.py          # FastAPI app, CORS, router mounting
│   │   └── worker.py        # standalone pipeline consumer process
│   ├── migrations/          # Alembic
│   ├── tests/               # pytest suite (unit + integration + load)
│   └── requirements.txt
├── frontend/
│   └── src/
│       ├── pages/           # Overview, LiveStream, Hunting, Investigations, Entities, ...
│       ├── components/      # ThreatScore, CytoscapeGraph, Layout
│       ├── context/         # AuthContext
│       └── lib/             # api client, types, classification helpers
├── collectors/live_agent/   # psutil_agent.py, sysmon_agent.py — real telemetry collectors
├── docker-compose.yml
├── Caddyfile                # TLS reverse proxy config
├── .env.example             # copy to .env and fill in
└── PROGRESS.md              # full build/verification log
```

---

## Getting started

### Option A — Docker Compose (recommended)

```bash
cp .env.example .env
# then fill in .env — see "Environment variables" below.
# JWT_SECRET_KEY and PSEUDONYMIZATION_HMAC_KEY are REQUIRED, compose will refuse to start without them.

docker compose up --build
```

- Frontend: [http://localhost:5173](http://localhost:5173)
- Backend API: [http://localhost:8000](http://localhost:8000) (docs at `/docs`)
- Postgres: `localhost:5432`, Redis: `localhost:6379`

Optional OpenSearch profile (advanced search):
```bash
docker compose --profile search up
```

Optional TLS via the bundled Caddy reverse proxy (serves on `443`/`8443` using `Caddyfile`):
```bash
docker compose up caddy
```

### Option B — Run locally without Docker

Requires a running PostgreSQL and Redis instance (locally or remote).

```bash
# Backend
cd backend
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
export $(grep -v '^#' ../.env | xargs)   # or set the vars manually / use direnv
alembic upgrade head
uvicorn app.main:app --reload --port 8000

# Worker (separate terminal, same venv/env)
python -m app.worker

# Frontend (separate terminal)
cd ../frontend
npm install
npm run dev
```

---

## Environment variables

Copy [`.env.example`](./.env.example) to `.env` and fill it in. **Never commit the real `.env`.**

| Variable | Required? | Notes |
|---|---|---|
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | No | Defaults to `thap`/`thap`/`thap` if blank |
| `JWT_SECRET_KEY` | **Yes** | `openssl rand -hex 32` — compose fails to start without it |
| `PSEUDONYMIZATION_HMAC_KEY` | **Yes** | `openssl rand -hex 32` — used to deterministically tokenize PII |
| `SANITIZATION_MODE` | No | `STRICT` \| `BALANCED` (default) \| `LAB` |
| `DATA_MODE` | No | `LIVE` (default) |
| `COLLECTOR_INGEST_KEY` | No | `openssl rand -hex 24` — machine-to-machine auth for telemetry agents. Blank = key-based ingestion disabled (agents must use a user JWT instead) |
| `COLLECTOR_STALE_THRESHOLD_SECONDS` | No | Default `120` — a collector is marked `DEGRADED` if silent this long |
| `ALLOWED_ORIGINS` | No | Comma-separated CORS origins, e.g. `http://localhost:5173,https://yourdomain.com` |
| `VITE_API_BASE_URL` / `VITE_WS_BASE_URL` | No | Frontend build-time API/WS base URLs |
| `VIRUSTOTAL_API_KEY` / `OTX_API_KEY` / `MISP_URL` / `MISP_API_KEY` | No | Blank = connector reports `NOT_CONFIGURED` honestly, never fakes a result |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASSWORD` / `SMTP_FROM` / `SMTP_USE_TLS` | No | Blank `SMTP_HOST` = dev mode, OTP codes are logged to console instead of emailed. If using Gmail with 2FA, use an [App Password](https://myaccount.google.com/apppasswords), not your normal password |
| `ANTHROPIC_API_KEY` / `AI_COPILOT_MODEL` | No | Powers the AI Hunt Copilot via Claude |
| `OPENAI_API_KEY` / `OPENAI_MODEL` | No | Used automatically as a fallback if `ANTHROPIC_API_KEY` is blank |

---

## Feeding it real data

Two ways to get real (non-synthetic) telemetry flowing:

1. **`collectors/live_agent/psutil_agent.py`** — cross-platform (Windows/Mac/Linux), no drivers. `pip install -r collectors/live_agent/requirements.txt`, set the backend URL + `COLLECTOR_INGEST_KEY`, run it. Polls real processes + established network connections and only reports new activity.
2. **`collectors/live_agent/sysmon_agent.py`** — Windows-only, requires Sysmon already installed. Reads the real `Microsoft-Windows-Sysmon/Operational` event log for full command lines and parent-child chains.

See `collectors/live_agent/README.md` for exact setup steps. Both agents authenticate via the `X-Ingest-Key` header — never a human password.

---

## API overview

All routes are prefixed `/api`. Interactive docs at `http://localhost:8000/docs` once running.

| Prefix | Covers |
|---|---|
| `/api/auth/*` | login, signup, MFA (TOTP) + email-OTP verification, password reset, user management |
| `/api/events/*` | single + batch telemetry ingestion (collector-key or user-JWT auth) |
| `/api/dashboard/*` | summary stats, events, leads, entities, entity graph, attack stories |
| `/api/*` (hunting-ai) | hunt hypotheses, AI copilot, hunt memory, detection gap analysis |
| `/ws/*` | WebSocket channels: `events`, `detections`, `leads`, `system-health` |

---

## Authentication & RBAC

- **Password auth** (Argon2id) → then either **TOTP MFA** (if enabled on the account) or **email OTP** (default) before a full access token is issued.
- Four roles: `ADMIN`, `THREAT_HUNTER`, `SOC_ANALYST`, `VIEWER`, enforced via a permission-matrix FastAPI dependency (`require_permission`).
- Telemetry ingestion accepts **either** a shared `X-Ingest-Key` (machine-to-machine) **or** a user JWT with the right permission — the key path is disabled entirely if `COLLECTOR_INGEST_KEY` is unset.
- Every tenant-owned row is scoped by `organization_id` at the query layer (`app/database/scoping.py`) — a missing org ID returns an empty result set rather than falling back to showing everyone's data.

---

## Frontend routes

| Route | Page |
|---|---|
| `/` | Overview dashboard |
| `/live` | Live event stream |
| `/hunting` | Hunt hypothesis workspace + AI copilot |
| `/investigations`, `/investigations/:id` | Investigation leads list + detail |
| `/attack-stories` | Generated attack narratives |
| `/entities` | Entity risk list + graph |
| `/threat-intel` | IOC matches, connector status |
| `/attack-coverage` | MITRE ATT&CK detection gap map |
| `/analytics` | Statistical & ML anomaly views |
| `/system-health` | Pipeline/collector health |
| `/settings` | Account, MFA, organization settings |
| `/login`, `/signup`, `/forgot-password` | Auth flows |

---

## Testing & quality

```bash
# Backend
cd backend
pytest -q                        # 94/94 passing
ruff check app                   # lint
vulture app --min-confidence 70  # dead-code check

# Frontend
cd frontend
npx tsc -b --noEmit               # type-check
npx oxlint                        # lint
npm run build                     # production build
```

A Locust load test lives at `backend/tests/load/locustfile.py`; a saved run report is at `locust-report.html`.

---

## Security notes

- Passwords: **Argon2id** (`passlib`), never plaintext or reversible.
- OTP codes: hashed with a **keyed HMAC-SHA256** (not bare SHA-256 — a 6-digit code space is trivially rainbow-tableable otherwise), rate-limited, and attempt-capped.
- Collector ingest key comparison uses `hmac.compare_digest` (timing-safe).
- MFA-pending / email-OTP-pending JWTs are single-purpose: `get_current_user` explicitly rejects them for general API access — they're only valid against their own verify endpoint.
- CORS origins, JWT secret, and pseudonymization key all come from environment variables only — nothing sensitive is hardcoded.
- Sanitization runs **before** any event reaches analytics/AI/storage — secrets (API keys, passwords, tokens, private key blocks, connection strings) are redacted and PII is pseudonymized first.

If you find a security issue, please don't open a public issue — report it privately first.

---

## Roadmap / known gaps

See [`PROGRESS.md`](./PROGRESS.md) for the complete, session-by-session log. Highlights of what's still open:
- Sysmon agent's Windows Event Log parsing has not been live-tested against a real Sysmon install (the psutil agent path is fully live-verified).
- No agent-side retry/backoff on network failure yet — a dropped poll cycle's events aren't queued locally and retried.
- OpenSearch integration is scaffolded (compose profile) but not wired into the search UI yet.
