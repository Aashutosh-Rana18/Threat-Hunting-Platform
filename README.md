# SentinelHunt · Threat Hunting Platform

## Overview

SentinelHunt helps analysts investigate security events across endpoints. It connects related activity, explains why a rule fired and preserves the evidence in a downloadable investigation report.

The local demo takes you from three synthetic log records to a single High priority investigation. It runs on one computer with Docker Desktop and requires no external email account or threat intelligence subscription.

## Problem and solution

A remote sign-in, a privileged process and a new scheduled task can each have a routine explanation. When they occur close together on the same host, an analyst needs to see the sequence and the evidence behind it.

SentinelHunt normalizes events from different sources, applies detection rules and groups related alerts. An analyst can open the investigation, inspect the contributing events, record a decision and export a PDF for handoff.

## Key features

- **Live investigations.** Filter alerts by host, priority, status, time range or MITRE ATT&CK technique. New alerts appear without a page refresh.
- **Explainable detections.** Inspect the supporting events, mapped techniques and score breakdown for each investigation.
- **Case management.** Assign an investigation, add notes, update its status and record a verdict.
- **Collector recovery.** The process collector buffers events in an encrypted local queue during an API outage and retries delivery after reconnection.
- **Access controls.** Role permissions govern analyst actions. Organization boundaries limit access to events and reports.

## Architecture

```mermaid
flowchart TD
    C[Endpoint collectors] -->|Authenticated events| A[FastAPI]
    S[Synthetic demo] -->|Batch of three records| A
    A -->|Sanitized events| Q[Redis Streams]
    Q --> W[Detection and correlation worker]
    W -->|Events and investigations| P[(PostgreSQL)]
    W -->|Committed updates| R[Redis Pub/Sub]
    R --> A
    A <-->|Queries and case changes| P
    A -->|WebSocket updates| U[React dashboard]
    U -->|Analyst actions| A
    A -->|Sign-in codes| M[Mailpit]
    A -->|Investigation report| D[PDF]
```

## Detection flow from log to report

1. **Collect.** A collector sends a record to `/api/events/ingest` or a batch to `/api/events/ingest-batch`.
2. **Protect.** The API checks the sender, validates the payload and applies redaction and pseudonymization before queueing the event.
3. **Detect.** The worker normalizes fields and evaluates rules against recent activity in the same organization.
4. **Correlate.** Related alerts become an investigation with a priority, affected entities and links to the supporting records.
5. **Notify.** After the database commit, Redis Pub/Sub carries the update to the API. The dashboard receives a WebSocket notification and retrieves the latest results.
6. **Report.** The analyst reviews the evidence and downloads a PDF with the investigation ID, status, score and technique mappings.

## Tech stack

| Layer | Technologies |
| --- | --- |
| Collectors | Python, psutil, Windows Event Log |
| API and processing | FastAPI, Pydantic, SQLAlchemy, Alembic, Python worker |
| Storage and messaging | PostgreSQL, Redis Streams, Redis Pub/Sub |
| Dashboard | React, TypeScript, Vite, Tailwind CSS, Nginx |
| Local environment and tests | Docker Compose, PowerShell, Mailpit, pytest, unittest |

## Project structure

```text
backend/
  app/             API, authentication, ingestion, detection and reporting
  migrations/      Alembic database migrations
  scripts/         Synthetic event generator and flow replay
  tests/           Backend unit and integration tests
collectors/        Endpoint collectors, delivery queue and parser tests
frontend/src/      Dashboard pages, components and API client
ops/               Container recipes for the local stack
tests/real_world/  Integration scenarios and optional lab checks
docker-compose.yml Base service definitions
compose.test.yml   Loopback-only demo configuration
Test-Platform.ps1  Local setup, account creation, demo and test commands
```

## Setup and run

Use Windows PowerShell with Python on your PATH and Docker Desktop running Linux containers. The commands below were verified with Python 3.14 and Docker Compose 5.8. Run them from the repository root in a PowerShell session that permits local scripts.

### 1. Prepare the Python environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r .\collectors\live_agent\requirements.txt
```

### 2. Start the local stack

```powershell
.\Test-Platform.ps1 -Action Start
```

On first use, the script generates credentials in `.qa/test.env`, builds the services and applies database migrations. Keep this private file with your local setup so the credentials continue to match the database volume.

| Service | Address |
| --- | --- |
| Dashboard | [http://localhost:35173](http://localhost:35173) |
| API health | [http://127.0.0.1:38000/api/health](http://127.0.0.1:38000/api/health) |
| Mailpit inbox | [http://127.0.0.1:38025](http://127.0.0.1:38025) |

### 3. Create a local account

```powershell
.\Test-Platform.ps1 -Action Account
```

Choose a unique lab username and a password of at least eight characters. Sign in on the dashboard, open the sign-in message in Mailpit and enter its six-digit code. Keep the same PowerShell session open for the demo.

On subsequent visits, activate the virtual environment, start the stack and sign in with your existing account.

## How to test with a sample alert

Open **Investigations** and leave the page visible. In PowerShell, run the sample.

```powershell
.\Test-Platform.ps1 -Action Demo
```

The demo submits three synthetic records for one host. It makes no remote connection, runs no privileged command and creates no scheduled task on your PC.

| Record | MITRE ATT&CK technique |
| --- | --- |
| Successful Remote Desktop sign-in | T1021.001 |
| Privilege escalation through sudo | T1548.003 |
| Scheduled task creation | T1053.005 |

Look for `Story PASS` in PowerShell. A **High** investigation titled **Correlated suspicious activity on HOST_…** appears in the dashboard. Open it, confirm that **Evidence** shows **3 events**, then select **Download PDF report**. Match the investigation ID in the PDF to the one on screen.

### Run the automated checks

With the stack running, run the collector tests, the backend tests in an isolated container and the synthetic API checks.

```powershell
python -m unittest discover -s collectors -q
docker run --rm --network none --entrypoint python sentinelhunt-demo-backend -m pytest -p no:cacheprovider tests -q
.\Test-Platform.ps1 -Action Test
```

The last command submits additional test records and checks detection thresholds, case status changes and PDF generation. Run it while other event producers are idle.

### Stop the stack

```powershell
.\Test-Platform.ps1 -Action Stop
```

This stops the demo services and preserves local volumes for the next run.

## Security notes

- Use the provided PowerShell launcher for the local demo. It binds the dashboard, API and Mailpit to loopback. PostgreSQL and Redis stay on the internal Docker network.
- The Account action creates a lab administrator. Mailpit displays sign-in codes to anyone with access to its local interface. Use dedicated test credentials and keep the inbox private.
- Keep environment files, collector credentials, private keys, local queues and exported reports out of Git. Review redacted fields before sharing a report.
- Collect telemetry only from systems you are authorized to monitor. The sample demonstrates the analysis pipeline using synthetic inputs.

## Future scope

Potential extensions include saved investigation filters, analyst-defined report templates and side-by-side comparisons of related incidents.
