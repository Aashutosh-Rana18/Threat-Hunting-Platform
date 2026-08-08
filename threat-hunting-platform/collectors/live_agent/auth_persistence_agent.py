"""
THAP Auth + Persistence Agent (Windows only) — reads REAL Windows Security Event
Log for authentication failures/successes (Event ID 4624/4625) and the Task
Scheduler Operational log for scheduled task creation (Event ID 106).

IMPORTANT: reading the Security event log requires Administrator privileges.
Run this from an ELEVATED (Run as Administrator) PowerShell window.

Setup:
    pip install pywin32 requests
    (must run as Administrator)
    $env:THAP_API_URL="http://localhost:8000"
    $env:THAP_INGEST_KEY="<your key>"
    python auth_persistence_agent.py
"""
import os
import socket
import time
import logging
from datetime import datetime, timezone

import requests

try:
    import win32evtlog
except ImportError:
    raise SystemExit("This agent requires pywin32 and Windows. Install with: pip install pywin32")

logging.basicConfig(level=logging.INFO, format="%(asctime)s agent %(levelname)s %(message)s")
logger = logging.getLogger("thap.agent.auth_persistence")

API_URL = os.environ.get("THAP_API_URL", "http://localhost:8000")
INGEST_KEY = os.environ.get("THAP_INGEST_KEY", "")
POLL_INTERVAL_SECONDS = float(os.environ.get("THAP_POLL_INTERVAL", "5"))
HOSTNAME = socket.gethostname()

SECURITY_CHANNEL = "Security"
TASK_CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"

# Tracks last-seen record number per channel, so we never replay old history
_last_record: dict[str, int | None] = {SECURITY_CHANNEL: None, TASK_CHANNEL: None}


def _auth_headers() -> dict:
    if not INGEST_KEY:
        raise RuntimeError("Set THAP_INGEST_KEY")
    return {"X-Ingest-Key": INGEST_KEY}


def _extract_username(inserts: list) -> str:
    for s in inserts:
        if s and "\\" not in s and s not in ("-", "") and len(s) < 64 and not s.isdigit():
            return s
    return "unknown"


def map_logon_failed(inserts: list) -> dict:
    return {
        "source_type": "windows_event_log", "event_type": "authentication",
        "event_action": "logon_failed",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME, "username": _extract_username(inserts),
    }


def map_logon_success(inserts: list) -> dict:
    return {
        "source_type": "windows_event_log", "event_type": "authentication",
        "event_action": "logon_success",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME, "username": _extract_username(inserts),
    }


def map_task_created(inserts: list) -> dict:
    task_name = inserts[0] if inserts else "unknown_task"
    return {
        "source_type": "windows_event_log", "event_type": "scheduled_task",
        "event_action": "task_created",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME, "username": os.environ.get("USERNAME", "unknown"),
        "extra": {"task_name": task_name},
    }


def poll_channel(channel: str, event_id_map: dict) -> list[dict]:
    events_out = []
    last_record = _last_record[channel]
    is_first_poll = last_record is None
    newest_seen = last_record

    try:
        handle = win32evtlog.OpenEventLog(None, channel)
    except Exception as e:
        logger.error("Cannot open '%s' (run as Administrator?): %s", channel, e)
        return []

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    try:
        records = win32evtlog.ReadEventLog(handle, flags, 0)
        if records and is_first_poll:
            # First run: just seed the baseline from "now" — never replay old history
            _last_record[channel] = records[0].RecordNumber
            return []
        while records:
            stop = False
            for event in records:
                if last_record is not None and event.RecordNumber <= last_record:
                    stop = True
                    break
                if newest_seen is None or event.RecordNumber > newest_seen:
                    newest_seen = event.RecordNumber
                mapper = event_id_map.get(event.EventID)
                if mapper:
                    mapped = mapper(event.StringInserts or [])
                    if mapped:
                        events_out.append(mapped)
            if stop:
                break
            records = win32evtlog.ReadEventLog(handle, flags, 0)
    finally:
        win32evtlog.CloseEventLog(handle)

    _last_record[channel] = newest_seen
    events_out.reverse()
    return events_out


def send_batch(events: list[dict]) -> None:
    if not events:
        return
    try:
        resp = requests.post(
            f"{API_URL}/api/events/ingest-batch", json=events,
            headers={**_auth_headers(), "Content-Type": "application/json"}, timeout=15,
        )
        resp.raise_for_status()
        result = resp.json()
        logger.info("Sent %d events -> accepted=%d failed=%d", len(events), result.get("accepted", 0), result.get("failed", 0))
    except requests.RequestException as e:
        logger.error("Failed to send batch: %s", e)


def run():
    logger.info("THAP Auth+Persistence Agent starting — host=%s api=%s", HOSTNAME, API_URL)
    logger.info("Watching: Security log (4624/4625), Task Scheduler log (106)")
    while True:
        try:
            auth_events = poll_channel(SECURITY_CHANNEL, {4625: map_logon_failed, 4624: map_logon_success})
            task_events = poll_channel(TASK_CHANNEL, {106: map_task_created})
            send_batch(auth_events + task_events)
        except Exception as e:
            logger.exception("Poll cycle failed: %s", e)
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()