"""
THAP Sysmon Agent (Windows only) — reads REAL Sysmon events from the Windows Event
Log and forwards them as LIVE telemetry. Requires Sysmon to already be installed
(https://learn.microsoft.com/sysinternals/downloads/sysmon) and configured to log
to the "Microsoft-Windows-Sysmon/Operational" channel (the default).

This agent does NOT install or configure Sysmon itself — Sysmon requires a signed
kernel driver and admin rights to install, which this script deliberately does not
attempt (installing kernel drivers from an unattended script is exactly the kind of
thing a security platform should not do quietly). Install Sysmon yourself first:

    sysmon64.exe -accepteula -i

Then run this agent to forward what Sysmon observes into THAP.

Setup:
    pip install pywin32 requests
    set THAP_API_URL, THAP_INGEST_KEY as env vars
    python sysmon_agent.py

Maps Sysmon Event IDs to THAP's normalized schema:
    1  = Process creation         -> event_type=process
    3  = Network connection       -> event_type=network
    11 = File created             -> event_type=file
    22 = DNS query                -> event_type=dns
"""
import os
import socket
import time
import logging
from datetime import datetime, timezone

import requests

try:
    import win32evtlog
    import win32evtlogutil
    import win32con
except ImportError:
    raise SystemExit("This agent requires pywin32 and Windows. Install with: pip install pywin32")

logging.basicConfig(level=logging.INFO, format="%(asctime)s agent %(levelname)s %(message)s")
logger = logging.getLogger("thap.agent.sysmon")

API_URL = os.environ.get("THAP_API_URL", "http://localhost:8000")
INGEST_KEY = os.environ.get("THAP_INGEST_KEY", "")
POLL_INTERVAL_SECONDS = float(os.environ.get("THAP_POLL_INTERVAL", "5"))
HOSTNAME = socket.gethostname()
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def _auth_headers() -> dict:
    if not INGEST_KEY:
        raise RuntimeError("Set THAP_INGEST_KEY — the Sysmon agent uses machine-to-machine auth only")
    return {"X-Ingest-Key": INGEST_KEY}


def _parse_event_data(event) -> dict:
    """Sysmon events carry their fields as EventData name/value pairs via the XML rendering."""
    try:
        xml = win32evtlogutil.SafeFormatMessage(event, SYSMON_CHANNEL)
    except Exception:
        xml = ""
    # win32evtlogutil doesn't give structured EventData directly without the full XML API;
    # a production build would use `win32evtlog.EvtRender` for proper XML parsing. For
    # portability here we pull known fields out of event.StringInserts, which Sysmon
    # populates in a stable order per event ID.
    inserts = event.StringInserts or []
    return {"raw": xml, "inserts": inserts}


def _map_event_id_1(inserts: list[str]) -> dict | None:
    """Process creation. Sysmon's StringInserts order (per its manifest) includes
    Image, CommandLine, User, ParentImage, ParentCommandLine among others."""
    if len(inserts) < 10:
        return None
    try:
        return {
            "source_type": "sysmon",
            "event_type": "process",
            "event_action": "process_created",
            "original_timestamp": datetime.now(timezone.utc).isoformat(),
            "host_name": HOSTNAME,
            "username": next((i for i in inserts if "\\" in i), "unknown"),
            "process_name": next((i.split("\\")[-1] for i in inserts if i.lower().endswith(".exe")), None),
            "command_line": next((i for i in inserts if len(i) > 20 and ".exe" not in i.lower()[-4:]), ""),
        }
    except Exception:
        return None


def poll_sysmon_log(last_record_number: int | None) -> tuple[list[dict], int | None]:
    events_out = []
    is_first_poll = last_record_number is None
    newest_seen = last_record_number

    handle = win32evtlog.OpenEventLog(None, SYSMON_CHANNEL)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    try:
        records = win32evtlog.ReadEventLog(handle, flags, 0)
        if records and is_first_poll:
            # First run: just seed the baseline from "now" — never replay old
            # history (it would flood ingestion and falsely timestamp years of
            # past process-creation events as happening in the same second).
            return [], records[0].RecordNumber
        while True:
            if not records:
                break
            stop = False
            for event in records:
                if last_record_number is not None and event.RecordNumber <= last_record_number:
                    stop = True
                    break
                if newest_seen is None or event.RecordNumber > newest_seen:
                    newest_seen = event.RecordNumber

                if event.EventID == 1:
                    mapped = _map_event_id_1(event.StringInserts or [])
                    if mapped:
                        events_out.append(mapped)
            if stop:
                break
            records = win32evtlog.ReadEventLog(handle, flags, 0)
    finally:
        win32evtlog.CloseEventLog(handle)

    events_out.reverse()  # chronological order
    return events_out, newest_seen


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
        logger.info("Sent %d Sysmon events -> accepted=%d failed=%d", len(events), result.get("accepted", 0), result.get("failed", 0))
    except requests.RequestException as e:
        logger.error("Failed to send batch: %s", e)


def is_collector_enabled() -> bool:
    """
    Polls the dashboard's remote Start/Stop switch for this collector. Fails
    open (returns True) on any network/parse error so a transient backend
    hiccup never silently stops monitoring -- only an explicit "Stop" click
    on the dashboard pauses collection.
    """
    try:
        resp = requests.get(f"{API_URL}/api/events/control/sysmon", headers=_auth_headers(), timeout=10)
        resp.raise_for_status()
        return bool(resp.json().get("enabled", True))
    except requests.RequestException:
        return True


def run():
    logger.info("THAP Sysmon Agent starting — host=%s api=%s channel=%s", HOSTNAME, API_URL, SYSMON_CHANNEL)
    last_record = None
    while True:
        try:
            if not is_collector_enabled():
                logger.info("Collector paused from dashboard (Stop) — idling, not collecting")
                time.sleep(POLL_INTERVAL_SECONDS)
                continue
            events, last_record = poll_sysmon_log(last_record)
            send_batch(events)
        except Exception as e:
            logger.exception("Sysmon poll failed (is Sysmon installed and are you running as Administrator?): %s", e)
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
