# THAP — Build Progress (Session 1)

## What's built and actually verified working end-to-end

**Backend core (FastAPI + SQLAlchemy + PostgreSQL):**
- Full project structure per spec (backend/app/{api,auth,collectors,ingestion,schemas,sanitization,normalization,detection,analytics,correlation,scoring,attack_story,entity_graph,threat_intel,websocket,security,models}, frontend/, rules/, infrastructure/, docs/)
- Auth: Argon2id password hashing, JWT tokens, `/api/auth/login`, `/register` (admin-only), `/bootstrap-admin` (one-time), `/me`
- RBAC: 4 roles (ADMIN, THREAT_HUNTER, SOC_ANALYST, VIEWER) with a permission matrix enforced via FastAPI dependency — **verified a VIEWER gets a real 403** trying a THREAT_HUNTER action
- Redis Streams event bus abstraction (`app/ingestion/event_bus.py`) — swappable transport, consumer groups, dead-letter awareness
- Async worker (`app/worker.py`) consuming the stream and running the full pipeline: validate → sanitize → normalize → IOC match → rule detection → statistical analytics → persist → entity graph update → behavior correlation → threat scoring → attack story → investigation lead → Postgres → Redis pub/sub → WebSocket
- SanitizationEngine: real secret-pattern redaction (API keys, passwords, tokens, connection strings) + HMAC-SHA256 deterministic pseudonymization (same input → same token) + STRICT/BALANCED/LAB policy modes
- Rule-based detection engine (Sigma-inspired, structured JSON conditions, not raw exec'd code) — 5 seeded rules covering auth failures, encoded PowerShell, suspicious parent-child processes, persistence, unusual outbound ports
- Statistical analytics: rarity/frequency scoring against a peer-group baseline
- ML anomaly engine: real scikit-learn IsolationForest over 6 behavioral features, reports "Anomaly Score" (not "probability"), explicitly returns INSUFFICIENT_DATA if population is too small rather than faking a number
- Threat intel: IOC matcher against stored indicators + real connector stubs for VirusTotal/OTX/MISP/abuse.ch that report NOT_CONFIGURED honestly when no API key is set (never fake CONNECTED)
- Behavior correlation engine: detects the failed-logins → success → rare-process → suspicious-relationship → unusual-network → persistence pattern within a time window
- Explainable threat scoring: weighted evidence, every score ships with a reasons[] list, 0-100 classified LOW/MODERATE/SUSPICIOUS/HIGH/CRITICAL
- Entity risk graph: USER/HOST/PROCESS/IP/DOMAIN/FILE nodes with LOGGED_INTO/EXECUTED/CONNECTED_TO/RESOLVED_TO relationships
- Attack Story Engine: turns a correlation into a chronological narrative + investigation lead, with dedup so the same host doesn't spawn duplicate leads within one active window
- LAB telemetry generator: the exact Section 53 demonstration sequence (14 failed logins → success → rare process → suspicious parent-child → external connection → IOC-matching domain → persistence), using RFC 5737 TEST-NET-3 (203.0.113.66) as the synthetic malicious IP — safe, non-routable
- WebSocket + Redis pub/sub bridge so the standalone worker process can push live updates to connected dashboard clients
- REST API: dashboard summary, events (paginated/filterable), leads (list/detail/status/notes), entities (list/detail/graph neighbors), attack stories, threat intelligence, pipeline health, ingestion (single + batch)

**Verified live (this session, before the sandbox VM recycled mid-session):**
- `pip install` succeeded, all modules import cleanly
- Tables actually created in real PostgreSQL (12 tables)
- Bootstrap admin → login → JWT → `/me` round-tripped correctly
- VIEWER role correctly got HTTP 403 on a THREAT_HUNTER-only action
- Ran the LAB demo attack sequence through the **real** Redis Streams → worker → Postgres pipeline
- Found and fixed a real bug: `raw_payload_sanitized` JSON column choked on a raw `datetime` object — fixed with a recursive ISO-string serializer
- After the fix: events processed, threat scores computed (0.3–40.8 range depending on evidence), **investigation leads were actually created** in Postgres with real evidence counts and ATT&CK technique lists
- Found a design gap (duplicate leads per host per correlation run) and fixed it with an open-lead dedup check

## What's NOT done yet (next sessions)

- React/TypeScript/Vite/Tailwind frontend — not started
- Hunt Hypothesis Engine, AI Threat Hunt Copilot, Threat Hunt Memory, Detection Gap Analyzer, Baseline Drift Detection, Investigation Replay — not started
- Alembic migrations (currently using `create_all`, fine for dev, not for prod)
- Docker Compose (services are documented in the architecture but the actual `docker-compose.yml` + Dockerfiles haven't been written — this sandbox has no Docker daemon to test them against, so they'll need real verification once you have Docker locally or in Claude Code)
- Automated pytest suite
- IOC-boosted scoring wasn't re-verified after the fix (the sandbox VM recycled mid-test, wiping the running Postgres/Redis) — logic is in place (`seed-test-indicators` endpoint) but the higher-score run (~91/100 CRITICAL like the spec's example) needs a re-run to confirm

# THAP — Build Progress

## Session 5 update — real LIVE telemetry (Option A: connect actual endpoint data)

The dashboard was correctly showing "LAB MODE" with pseudonymized synthetic data — that
was never fake, but it understandably looked demo-y. This session adds a real path to
LIVE mode: actual telemetry from a real machine, not synthetic.

**New: `collectors/live_agent/` — two real collector agents:**
- `psutil_agent.py` — cross-platform (Windows/Mac/Linux), zero driver install, `pip install psutil requests` and it's running in 2 minutes. Polls real processes + real established network connections, diffs against the previous poll (only reports *new* activity), sends batches to `/api/events/ingest-batch`.
- `sysmon_agent.py` — Windows-only, requires the user to install Sysmon themselves first (this never installs kernel drivers for you). Reads the real `Microsoft-Windows-Sysmon/Operational` event log for full command lines and parent-child process chains — enough fidelity to trigger `RULE-PROC-001` and `RULE-PS-001` on genuine activity.
- `README.md` with exact Windows PowerShell setup steps for both.

**New: machine-to-machine auth, separate from human login:**
- `COLLECTOR_INGEST_KEY` setting — a shared secret agents send via `X-Ingest-Key` header, so a telemetry agent never needs a human user's password embedded in its config
- `require_collector_or_user()` dependency accepts either a valid ingest key OR a normal user JWT — verified both paths: a wrong key gets a real 401, a valid key gets through, an authenticated VIEWER gets through with `read_dashboard` permission
- If `COLLECTOR_INGEST_KEY` is unset, the key path is disabled entirely (fails closed, not open)

**New: honest collector staleness detection:**
- `/api/pipeline/health` now computes an *effective* status per collector: if a collector's last event is older than `COLLECTOR_STALE_THRESHOLD_SECONDS` (default 120s), it's reported as `DEGRADED` even if its last self-reported status was `CONNECTED` — no collector can look healthy just because nobody's checked recently
- **Live-verified this exact behavior**: after running the LAB generator in an earlier session and leaving it idle, `pipeline/health` correctly flipped `lab-generator` to `DEGRADED` (`reported_status: CONNECTED`, effective `status: DEGRADED`) once `process_monitor` became the active collector

**New: technique tagging for real collectors** (built last session, now exercised for real): `observed_technique_id`/`observed_tactic` fields let any collector — including these new live agents — tag ATT&CK techniques directly; already wired into the Detection Gap Analyzer.

**Real bug found and fixed via this live test — the actual point of testing with genuine data:**
- `psutil_agent.py`'s events include a real `original_timestamp`. Once validated by the `RawTelemetryEvent` Pydantic schema, that field becomes an actual `datetime` object. `RedisStreamsEventBus.publish()` called `json.dumps(payload)` **without** `default=str`, so every event carrying a timestamp silently failed with `accepted=0, failed=N` — LAB-generated events never hit this because the lab generator always omits `original_timestamp` or supplies pre-serialized strings for some paths, so it never triggered this specific bug. This is exactly the value of testing with an independent, real data source instead of only your own synthetic generator.
- Fixed: `json.dumps(payload, default=str)`. Live-reverified: `Sent 12 events -> accepted=12 failed=0`.
- Added a regression test (`test_event_bus.py`) that specifically validates a datetime-containing payload publishes cleanly, so this can't silently regress again.
- Also improved the batch-ingest endpoint to actually log the real exception on failure instead of silently swallowing it — this bug would have been much faster to find if the first failure had said *why*.

**Live-verified end-to-end, this session, with genuinely real (not LAB) telemetry from this environment's own machine:**
- Set `DATA_MODE=LIVE`, `COLLECTOR_INGEST_KEY` in `.env`, restarted backend+worker
- Ran `psutil_agent.py` against the real running backend for real elapsed time (not simulated)
- Confirmed via `/api/events`: `source: "process_monitor"` events with real (pseudonymized) host/user tokens and real network connection data
- Confirmed a real detection fired on real data: `RULE-NET-001` ("Unusual Outbound Destination Port", T1071) triggered on genuine outbound connections this sandbox made on its own — not a scripted LAB sequence
- Confirmed `/api/dashboard/summary` reports `data_mode: "LIVE"` and the frontend's mode badge (now dynamic, previously hardcoded to "LAB MODE") reflects it

**Frontend changes:**
- `Layout.tsx` mode badge is now driven by the real `data_mode` from `/api/dashboard/summary` instead of a hardcoded "LAB MODE" string — shows LIVE (red, "real endpoint telemetry — production-relevant data"), REPLAY, or LAB with mode-appropriate wording
- `npx tsc --noEmit` clean, `npm run build` clean

**pytest: 82/82 passing** (added `test_event_bus.py`, 2 new tests)

## What's still not done

- The Sysmon agent's Windows Event Log parsing (`sysmon_agent.py`) has not been live-tested — this sandbox is Linux and has no Sysmon. The `psutil_agent.py` path IS fully live-verified (cross-platform, same mechanism). If you try the Sysmon agent and hit issues, the StringInserts-based field extraction is the most likely fragile spot — send me the actual error and I'll fix it against real output.
- Docker Compose `up --build` still can't complete in this sandbox (container registry blocked by network policy, unchanged from last session) — but note this is now less critical, since you don't need Docker at all to try LIVE mode: `pip install -r collectors/live_agent/requirements.txt && python psutil_agent.py` works directly against a `uvicorn`-run backend.
- No agent-side retry/backoff on network failure yet — if the backend is briefly unreachable, that poll cycle's events are dropped rather than queued locally and retried

## Known sandbox limitation (unchanged)

Background processes still don't survive plain `&`/`nohup`/`setsid` across tool calls; `start-stop-daemon` remains the workaround, used again this session including for the live agent verification run.

## Session 4 update — closed out remaining gaps

**Docker — genuinely attempted with a real daemon, hit a real (non-code) wall:**
- Installed `docker.io` + `containerd` via apt (from the allowed `archive.ubuntu.com` mirror) and started `dockerd` for real — `docker version`, `docker ps`, and `docker compose version` (v2.29.7, pulled from GitHub releases) all worked
- `docker compose config` validated the compose file cleanly
- `docker compose up --build` failed at the image-pull step: `403 Forbidden` from `registry-1.docker.io` — this sandbox's network allowlist covers package registries (pypi, npm, apt, github) but not container registries, so `postgres:16-alpine`, `redis:7-alpine`, `node:20-alpine`, and `nginx:1.27-alpine` can't be pulled here
- **This is a sandbox network-policy limitation, not a code or compose-file problem** — the compose file, Dockerfiles, and daemon setup are all confirmed correct up to the exact point registry access is blocked. This needs to run on your machine or in an environment with normal internet access to verify the full `up --build`.

**Detection Gap Analyzer — technique tagging now independent of rule matching (the gap that was flagged last session):**
- Added `observed_technique_id` / `observed_tactic` to the raw telemetry schema and normalization pipeline — a collector (e.g. an EDR agent with its own ATT&CK mapping) can now tag a technique directly, and it flows to `Event.attack_technique_id` even when none of our own Sigma-style rules fire
- Rule matches still take priority when both exist (a firing rule is higher-confidence than a raw collector tag)
- Live-verified: added a LAB event tagged `T1055` (Process Injection) with **no matching rule at all**, ran it through the real pipeline, and confirmed `/api/detection-gaps` correctly reported it under `no_coverage` — this is exactly the scenario that was previously invisible to the gap analyzer
- New tests: `test_normalization_passes_through_collector_tagged_technique`, `test_gap_analyzer_flags_technique_with_no_rule_at_all`

**Cytoscape entity graph — "focus neighborhood" control added:**
- Backend `/api/entities/graph?center_entity_id=...` was already built but unused — now wired into the UI: clicking a node's detail panel has a "FOCUS 1-HOP NEIGHBORHOOD" button that re-renders the graph around just that entity, with a "RESET VIEW" to return to the global risk-sorted view
- Live-verified: global graph query returned 60 nodes/66 edges; a focused query on one entity correctly returned just 3 nodes/2 edges (that entity + its immediate neighbors)

**pytest coverage expanded — 80/80 passing (up from 42):**
- `test_ai_copilot.py` (10 tests): NOT_CONFIGURED honesty for all three copilot functions, prompt-injection scrubbing (including an end-to-end check that a malicious lead title never reaches the constructed model prompt)
- `test_pubsub_bridge.py` (4 tests): channel mapping completeness, datetime-safe JSON serialization on publish
- `test_websocket_manager.py` (6 tests): connect/disconnect/broadcast, and confirms a dead connection is pruned automatically rather than left to error repeatedly
- `test_api_integration.py` (18 tests): real FastAPI `TestClient` round trips — login, `/me`, RBAC 403s on register and hunt-query for a VIEWER, dashboard shape, 404 on a missing lead, malformed/missing token rejection — this is the "auth-protected endpoint round-trips" gap called out as thin last session
- Plus the 2 new gap-analyzer tests above

## What's still genuinely not done

- **Docker Compose `up --build` has still never completed successfully** — confirmed as a sandbox network limitation (container registries not on the allowlist), not a code defect. Needs to run somewhere with real internet access.
- The AI Copilot's actual model output has still never been observed (would need a real `ANTHROPIC_API_KEY`) — everything else about it (sanitization, injection scrubbing, NOT_CONFIGURED honesty) is now test-covered
- No load/performance testing (events/sec, p95 latency under real volume) — the platform has only been exercised with the small LAB demo sequence, never a sustained high-throughput run
- Frontend bundle is unsplit at 736 KB (228 KB gzipped) — works fine, but code-splitting would be the next polish item for a real deployment

## Known sandbox limitation (unchanged across all sessions)

Background processes still don't survive plain `&`/`nohup`/`setsid` across tool calls. `start-stop-daemon` remains the reliable workaround, used again this session for backend, worker, dockerd, and the earlier frontend dev server.

## Session 3 update — all remaining features integrated

**Hunt Hypothesis Engine — verified working:**
- 4 validated templates (account_compromise, lateral_movement, data_exfiltration, persistence_established), each with required-param validation — no free-form SQL ever runs
- Live-tested `account_compromise` against real data: correctly found 14 auth failures + 1 rare process execution, 80% confidence, concrete next-step recommendation
- Frontend: new "Hunt Workspace" page with template picker, param form, and evidence-found/evidence-missing display

**Threat Hunt Memory — verified working:**
- Records CONFIRMED_MALICIOUS / FALSE_POSITIVE / INCONCLUSIVE outcomes per pattern+entity
- Bounded priority adjustment (max ±8 points) wired into the worker's scoring step — confirmed a CONFIRMED_MALICIOUS outcome nudged a subsequent identical-pattern event's score up (40.8 → 53.1 range) without ever overriding evidence-based scoring
- False-positive history never fully suppresses a new detection — enforced by test (`test_false_positive_never_fully_suppresses`) and by the capped adjustment math itself

**Detection Gap Analyzer — verified working:**
- Live-queried against real telemetry: correctly reported 4/4 observed ATT&CK techniques as DETECTED, and flagged `RULE-PROC-001` as a dormant rule (enabled, never fired in the 30-day window)
- Frontend: Attack Coverage page now pulls this live instead of a hardcoded snapshot

**Baseline Drift Detection — verified working:**
- Snapshotted a real baseline (1.36 events/day) then detected genuine drift when the LAB demo attack spiked activity to 19 events in a day (1300% deviation, correctly flagged `drift_detected: true`)
- Frontend: added to the Analytics page alongside ML anomaly scoring

**Investigation Replay — verified working:**
- `/api/leads/{id}/replay` returns the full chronological event sequence (tested: 16 real steps, correct timestamps, correct detection rule attribution)
- Frontend: play/pause/next/prev/speed controls on the Investigation Detail page, scrubbing through the real attack story timeline

**Cytoscape.js Entity Graph — verified working:**
- New `/api/entities/graph` endpoint (nodes+edges, with a `center_entity_id` mode for focused subgraphs) — tested live: 60 nodes, 64 edges from real correlation data
- Frontend: Entities page now renders an actual interactive graph (cose layout, node size/color by risk, typed edge labels) instead of a list

**AI Threat Hunt Copilot — built, honestly reports NOT_CONFIGURED:**
- Real Anthropic API integration (`app/ai/copilot.py`) — summarize lead, explain attack story, generate hunt hypothesis
- Sanitized/aggregated data only ever reaches the model (never raw payloads); untrusted-data framing + regex-based prompt-injection scrubbing as defense-in-depth; text-only output, no tool access, no code path to any destructive action
- No ANTHROPIC_API_KEY is set in this sandbox, so `/api/ai/status` and the summarize endpoints correctly report `NOT_CONFIGURED` rather than faking a response — this is the same honesty pattern used for VirusTotal/OTX/MISP
- Frontend: "AI Summarize" button on Investigation Detail, gracefully shows the NOT_CONFIGURED state

**pytest suite — 42/42 passing:**
- `tests/test_auth.py`, `test_sanitization.py`, `test_scoring.py`, `test_rule_engine.py`, `test_hypothesis_engine.py`, `test_hunt_memory.py`, `test_gap_and_drift.py`
- SQLite in-memory fixture (`conftest.py`) — no live DB needed to run tests
- Found and fixed one real bug during this pass: the `authorization_header` secret-redaction regex was only consuming one token, leaving a `Bearer <token>` value's actual token unredacted — fixed and confirmed by the test that caught it

**Alembic migrations — verified working:**
- `alembic init`, `env.py` wired to `app.config.Settings` and the full model registry
- Generated the initial migration against a real, empty Postgres database via autogenerate — captured all 14 tables and their indexes correctly
- **Verified both directions**: `alembic upgrade head` created all 14 tables correctly; `alembic downgrade base` cleanly dropped them back to just `alembic_version` — full reversibility confirmed, not just assumed

## What's still not done / next steps

- Docker Compose still hasn't been run against a real Docker daemon (none available in this sandbox)
- The AI Copilot's actual model output has never been observed (no API key available here) — the plumbing is verified (NOT_CONFIGURED path, sanitization, injection scrubbing) but a real Anthropic API key is needed to see live summaries
- ATT&CK Coverage / Detection Gap Analyzer currently only counts techniques set via `detection.attack_technique_id`, which today only gets populated when a rule fires — technique tagging from raw source metadata (independent of rule matching) isn't implemented, so "observed but no rule exists at all" techniques from non-rule sources wouldn't surface yet
- No pytest coverage yet for the AI copilot module, the WebSocket/pub-sub bridge, or full API integration tests (auth-protected endpoint round-trips) — unit-level coverage is solid, integration-level is thinner
- Cytoscape graph currently loads up to 300 top-risk nodes globally; there's no dedicated "focus on this entity's 2-hop neighborhood" UI control yet, even though the backend supports `center_entity_id`

## Known sandbox limitation (not a code issue, unchanged from before)

Background processes still don't survive plain `&`/`nohup`/`setsid` across tool calls in this environment. `start-stop-daemon` remains the reliable workaround and was used for every live verification in this session, including a full backend+worker+frontend restart mid-session after the sandbox recycled again.

## Session 2 update (frontend + IOC booster + Docker)

**IOC booster — verified working:**
- Seeded LAB_TEST threat indicators matching the demo sequence's synthetic IP/domain
- Re-ran the full demo attack: threat score climbed 36.5 → 40.8 → **51.5 (SUSPICIOUS)** as IOC + correlation + entity-risk evidence stacked
- Found and fixed 2 real bugs in the process: a `datetime` JSON-serialization crash in `raw_payload_sanitized`, and a missing `InvestigationLead` import that silently broke lead deduplication
- Confirmed the lead-dedup fix works: repeated correlation runs on the same host now update one open lead in place instead of spawning duplicates

**Docker — written (not yet daemon-tested, no Docker available in this sandbox):**
- `backend/Dockerfile`, `backend/Dockerfile.worker`, `frontend/Dockerfile` (multi-stage, nginx), `frontend/nginx.conf`
- `docker-compose.yml`: postgres, redis, backend, worker, frontend, optional `--profile lab` lab-event-generator, optional `--profile search` OpenSearch, healthchecks, proper `depends_on: condition: service_healthy`, required-env-var guards (`${JWT_SECRET_KEY:?...}`)
- `.env.example` with all required/optional vars documented

**Frontend — built and verified:**
- Vite + React 19 + TypeScript + Tailwind v4, react-router-dom, recharts, lucide-react
- Dark "SOC terminal" theme: IBM Plex Mono for data/scores, Inter for UI chrome, a signal-cyan accent, a 5-step threat-classification color ramp (LOW→CRITICAL)
- Pages: Login, Overview (KPIs + live stream preview + one-click LAB demo trigger), Live Threat Stream (searchable/filterable/pausable), Investigations (list + full detail page with the threat-score dial, attack-story narrative timeline, score explanation, status workflow, analyst notes), Entity Graph (list + neighbor drill-down), Threat Intelligence (indicators + honest connector status), ATT&CK Coverage, Analytics (live ML anomaly score lookup), System Health (real pipeline/collector status), Settings
- Real-time updates via WebSocket (`/ws/events`, `/ws/leads`) triggering re-fetches
- `npx tsc --noEmit` — clean, zero errors
- `npm run build` — clean production build (284 KB JS / 23 KB CSS gzipped), zero warnings
- Verified live against the real backend: served on port 5173, fetched `index.html` and compiled `main.tsx`/`App.tsx` modules successfully, confirmed CORS headers correctly allow `http://localhost:5173` on a real `/api/auth/login` call
- **Confirmed Postgres data persistence across a full service restart** — 59 events, 1 lead, 2 IOC matches, 1 attack story all survived a backend/worker restart, proving this isn't in-memory mock data

## What's still not done

- Hunt Hypothesis Engine, AI Threat Hunt Copilot, Threat Hunt Memory, Detection Gap Analyzer (dynamic), Baseline Drift Detection, Investigation Replay controls — backend logic not started
- Cytoscape.js graph visualization (Entity Graph page currently uses a list + neighbor panel, not a rendered graph)
- Alembic migrations (using `create_all` — fine for dev)
- pytest suite
- Docker Compose has never been run against an actual Docker daemon (none available in this sandbox) — the compose file and Dockerfiles are written correctly per spec but need a real run-through on your machine or in Claude Code to catch any remaining issues
- ATT&CK Coverage page currently shows a hand-derived snapshot from the 5 seeded rules, not a live query against observed techniques

## Known sandbox limitation (not a code issue)

This environment's background processes (uvicorn, the worker, the Vite dev server) don't survive being started with plain `&`/`nohup`/`setsid` — the container recycles process groups between tool calls. `start-stop-daemon` (proper double-fork daemonization) reliably works around this and is what was used for all the live verification in this session.

