"""
THAP Process Monitor Agent — a lightweight, cross-platform live telemetry collector.

Unlike Sysmon (Windows-only, requires a kernel driver install), this agent uses
`psutil` to observe REAL running processes, network connections, and login sessions
on the machine it runs on, and forwards them to THAP as genuine LIVE telemetry
(source_type="process_monitor"). This is not synthetic/LAB data — it reflects
whatever is actually running on your machine right now.

Setup:
    pip install psutil requests
    set THAP_API_URL, THAP_INGEST_KEY (or THAP_USERNAME/THAP_PASSWORD) as env vars
    python psutil_agent.py

The agent:
  - polls the process table and network connection table every POLL_INTERVAL_SECONDS
  - diffs against the previous poll to find NEW processes and NEW connections only
    (so it doesn't re-report the same steady-state process every cycle)
  - sends events in batches to /api/events/ingest-batch
  - the backend applies the exact same sanitization/detection/scoring pipeline as
    any other collector — nothing here is treated specially

This agent produces real hostnames, real usernames, and real process names from
your machine. Those get pseudonymized by THAP's SanitizationEngine on ingest,
exactly like any other collector's data — you are not sending anything unsanitized
into storage, but what enters the pipeline is genuinely live, not fabricated.
"""
import os
import socket
import time
import getpass
import logging
from datetime import datetime, timezone

import psutil
import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s agent %(levelname)s %(message)s")
logger = logging.getLogger("thap.agent.process_monitor")

API_URL = os.environ.get("THAP_API_URL", "http://localhost:8000")
INGEST_KEY = os.environ.get("THAP_INGEST_KEY", "")
USERNAME = os.environ.get("THAP_USERNAME", "")
PASSWORD = os.environ.get("THAP_PASSWORD", "")
POLL_INTERVAL_SECONDS = float(os.environ.get("THAP_POLL_INTERVAL", "10"))
HOSTNAME = socket.gethostname()

# Suspicious-by-default process names worth flagging even in this simple agent —
# the backend's own rule engine does the real detection; this is just realistic
# process metadata, nothing here decides severity.
INTERESTING_PROCESSES = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe", "regsvr32.exe",
}


def _get_bearer_token() -> str | None:
    if not USERNAME or not PASSWORD:
        return None
    resp = requests.post(f"{API_URL}/api/auth/login", data={"username": USERNAME, "password": PASSWORD}, timeout=10)
    resp.raise_for_status()
    return resp.json()["access_token"]


def _auth_headers(token: str | None) -> dict:
    if INGEST_KEY:
        return {"X-Ingest-Key": INGEST_KEY}
    if token:
        return {"Authorization": f"Bearer {token}"}
    raise RuntimeError("No auth configured — set THAP_INGEST_KEY or THAP_USERNAME/THAP_PASSWORD")


def snapshot_processes() -> dict[int, dict]:
    procs = {}
    for p in psutil.process_iter(["pid", "name", "ppid", "username", "create_time", "cmdline"]):
        try:
            info = p.info
            procs[info["pid"]] = info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return procs


def snapshot_connections() -> list[dict]:
    conns = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
                continue
            conns.append({
                "pid": c.pid, "laddr": c.laddr, "raddr": c.raddr,
                "type": "tcp" if c.type == socket.SOCK_STREAM else "udp",
            })
    except (psutil.AccessDenied, PermissionError):
        logger.warning("Insufficient permissions to list network connections (try running as admin/root for full visibility)")
    return conns


def build_process_event(pid: int, info: dict) -> dict:
    parent_name = None
    try:
        parent = psutil.Process(info.get("ppid"))
        parent_name = parent.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
        pass

    return {
        "source_type": "process_monitor",
        "event_type": "process",
        "event_action": "process_created",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME,
        "username": info.get("username") or getpass.getuser(),
        "process_pid": pid,
        "process_name": info.get("name"),
        "command_line": " ".join(info.get("cmdline") or []) or info.get("name"),
        "parent_pid": info.get("ppid"),
        "parent_name": parent_name,
    }


def build_network_event(conn: dict) -> dict:
    return {
        "source_type": "process_monitor",
        "event_type": "network",
        "event_action": "connection_established",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME,
        "username": getpass.getuser(),
        "source_ip": conn["laddr"].ip if conn["laddr"] else None,
        "source_port": conn["laddr"].port if conn["laddr"] else None,
        "destination_ip": conn["raddr"].ip,
        "destination_port": conn["raddr"].port,
        "protocol": conn["type"],
    }


def send_batch(events: list[dict], token: str | None) -> tuple[bool, bool]:
    """Returns (sent_ok, needs_reauth). needs_reauth is True only when the
    failure was a 401 on the username/password (JWT) auth path, so the caller
    knows to refresh the token rather than just log-and-drop like other
    transient failures."""
    if not events:
        return True, False
    try:
        resp = requests.post(
            f"{API_URL}/api/events/ingest-batch", json=events,
            headers={**_auth_headers(token), "Content-Type": "application/json"}, timeout=15,
        )
        if resp.status_code == 401 and not INGEST_KEY:
            logger.warning("Bearer token expired/rejected (401) — will re-authenticate")
            return False, True
        resp.raise_for_status()
        result = resp.json()
        logger.info("Sent %d events -> accepted=%d failed=%d", len(events), result.get("accepted", 0), result.get("failed", 0))
        return True, False
    except requests.RequestException as e:
        logger.error("Failed to send batch: %s", e)
        return False, False


def is_collector_enabled(token: str | None) -> bool:
    """
    Polls the dashboard's remote Start/Stop switch for this collector. Fails
    open (returns True) on any network/parse error so a transient backend
    hiccup never silently stops monitoring -- only an explicit "Stop" click
    on the dashboard pauses collection.
    """
    try:
        resp = requests.get(
            f"{API_URL}/api/events/control/process_monitor",
            headers=_auth_headers(token), timeout=10,
        )
        resp.raise_for_status()
        return bool(resp.json().get("enabled", True))
    except requests.RequestException:
        return True


def run():
    logger.info("THAP Process Monitor Agent starting — host=%s api=%s", HOSTNAME, API_URL)
    token = _get_bearer_token() if not INGEST_KEY else None

    known_pids: set[int] = set(snapshot_processes().keys())
    known_conns: set[tuple] = set()

    while True:
        try:
            if not is_collector_enabled(token):
                logger.info("Collector paused from dashboard (Stop) — idling, not collecting")
                time.sleep(POLL_INTERVAL_SECONDS)
                continue

            procs = snapshot_processes()
            new_pids = set(procs.keys()) - known_pids
            events = [build_process_event(pid, procs[pid]) for pid in new_pids]

            conns = snapshot_connections()
            conn_keys = {(c["raddr"].ip, c["raddr"].port, c["pid"]) for c in conns if c["raddr"]}
            new_conn_keys = conn_keys - known_conns
            events += [
                build_network_event(c) for c in conns
                if c["raddr"] and (c["raddr"].ip, c["raddr"].port, c["pid"]) in new_conn_keys
            ]

            if events:
                _, needs_reauth = send_batch(events, token)
                if needs_reauth:
                    try:
                        token = _get_bearer_token()
                        # Retry once with the fresh token so this batch isn't just dropped.
                        send_batch(events, token)
                    except requests.RequestException as e:
                        logger.error("Re-authentication failed: %s", e)

            known_pids = set(procs.keys())
            known_conns = conn_keys

        except Exception as e:
            logger.exception("Poll cycle failed: %s", e)

        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
