"""
THAP Sysmon Agent (Windows only) — reads REAL Sysmon events from the Windows Event
Log and forwards them as LIVE telemetry. Requires Sysmon to already be installed
(https://learn.microsoft.com/sysinternals/downloads/sysmon) and configured to log
to the "Microsoft-Windows-Sysmon/Operational" channel (the default), with Process
Create / Network Connect / Dns Query rules enabled (sysmon64.exe -c <config.xml>).

This agent does NOT install or configure Sysmon itself — Sysmon requires a signed
kernel driver and admin rights to install, which this script deliberately does not
attempt (installing kernel drivers from an unattended script is exactly the kind of
thing a security platform should not do quietly). Install Sysmon yourself first:

    sysmon64.exe -accepteula -i

Then run this agent (as Administrator — reading the Sysmon channel requires it) to
forward what Sysmon observes into THAP.

Setup:
    pip install pywin32 requests
    set THAP_API_URL, THAP_INGEST_KEY as env vars
    python sysmon_agent.py

Maps Sysmon Event IDs to THAP's normalized schema:
    1  = Process creation         -> event_type=process
    3  = Network connection       -> event_type=network
    11 = File create              -> event_type=file
    15 = FileCreateStreamHash     -> event_type=file (Zone.Identifier ADS -- this is the
                                     one that reliably fires for browser downloads, since
                                     browsers tag downloaded files with the Mark-of-the-Web
                                     alternate data stream, and it comes with a real hash)
    22 = DNS query                -> event_type=dns

NOTE on your sysmon config: Event IDs 11/15/22 only get logged if your Sysmon config XML
actually has <FileCreate>, <FileCreateStreamHash>, and <DnsQuery> rules enabled (onmatch
"exclude" with nothing excluded, or an explicit include). The stock/minimal configs many
people use only enable ProcessCreate (1) and NetworkConnect (3) -- if downloads/DNS aren't
showing up in THAP, check `sysmon64.exe -c` output for these three tags before assuming
this agent is broken.

Implementation note: this uses the modern Windows Event Log API (EvtQuery / EvtNext /
EvtRender), not the legacy win32evtlog.OpenEventLog API. The legacy API targets the
old-style logs (System, Application, Security) and does not reliably enumerate new
records on ETW-backed "Applications and Services Logs" channels like Sysmon's —
it can open the channel without error yet never return newly-written events. The
modern query API is what Sysmon's own channel is designed to be read through, and it
also lets us render each event to XML and pull fields out by name (e.g. "Image",
"DestinationIp") instead of guessing positional order in StringInserts, which shifts
between Sysmon versions/schemas (as seen here: v15.21 schema 4.91 adds FileVersion /
Description / Product / Company / OriginalFileName into event ID 1 that older
schemas don't have).
"""
import os
import socket
import time
import logging
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from pathlib import Path
import sys
import re
import hashlib
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from transport import Sender

try:
    import win32evtlog
except ImportError:
    win32evtlog = None

logging.basicConfig(level=logging.INFO, format="%(asctime)s agent %(levelname)s %(message)s")
logger = logging.getLogger("thap.agent.sysmon")

API_URL = os.environ.get("THAP_API_URL", "http://localhost:8000")
INGEST_KEY = os.environ.get("THAP_INGEST_KEY", "")
POLL_INTERVAL_SECONDS = float(os.environ.get("THAP_POLL_INTERVAL", "5"))
HOSTNAME = socket.gethostname()
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

_EVT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _render_event_xml(handle) -> str:
    return win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)


def _parse_event(xml_str: str) -> tuple[int | None, dict]:
    """Parse a Sysmon event's XML into (event_id, {field_name: field_value})."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None, {}

    system = root.find(f"{_EVT_NS}System")
    event_id = None
    if system is not None:
        eid_el = system.find(f"{_EVT_NS}EventID")
        if eid_el is not None and eid_el.text:
            try:
                event_id = int(eid_el.text)
            except ValueError:
                event_id = None

    data = {}
    event_data = root.find(f"{_EVT_NS}EventData")
    if event_data is not None:
        for d in event_data.findall(f"{_EVT_NS}Data"):
            name = d.get("Name")
            if name:
                data[name] = d.text or ""

    return event_id, data


def _map_event_id_1(f: dict) -> dict | None:
    """Process creation (Sysmon Event ID 1)."""
    if "Image" not in f:
        return None
    return {
        "source_type": "sysmon",
        "event_type": "process",
        "event_action": "process_created",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME,
        "username": f.get("User", "unknown"),
        "process_name": f.get("Image", "").split("\\")[-1] or None,
        "command_line": f.get("CommandLine", ""),
        "parent_name": f.get("ParentImage", "").split("\\")[-1] or None,
    }


def _map_event_id_3(f: dict) -> dict | None:
    """Network connection (Sysmon Event ID 3)."""
    if "DestinationIp" not in f:
        return None
    dest_port = f.get("DestinationPort", "")
    src_port = f.get("SourcePort", "")
    return {
        "source_type": "sysmon",
        "event_type": "network",
        "event_action": "connection_established",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME,
        "username": f.get("User", "unknown"),
        "process_name": f.get("Image", "").split("\\")[-1] or None,
        "protocol": f.get("Protocol"),
        "source_ip": f.get("SourceIp"),
        "source_port": int(src_port) if src_port.isdigit() else None,
        "destination_ip": f.get("DestinationIp"),
        "destination_port": int(dest_port) if dest_port.isdigit() else None,
        # DestinationHostname is the closest thing Sysmon gives us to "site visited"
        # on a raw connection event -- often blank (needs reverse DNS), which is why
        # the dedicated DNS query event (ID 22) below is the more reliable source.
        "dns_query": f.get("DestinationHostname") or None,
    }


def _map_event_id_22(f: dict) -> dict | None:
    """DNS query (Sysmon Event ID 22)."""
    if "QueryName" not in f:
        return None
    return {
        "source_type": "sysmon",
        "event_type": "dns",
        "event_action": "dns_query",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME,
        "username": f.get("User", "unknown"),
        "process_name": f.get("Image", "").split("\\")[-1] or None,
        "dns_query": f.get("QueryName"),
    }


def _map_event_id_11(f: dict) -> dict | None:
    """File create (Sysmon Event ID 11) -- fires for any new file, not just downloads
    (temp files, browser cache writes, installers, etc). Kept as a fallback so file
    activity is captured even when FileCreateStreamHash (15) doesn't fire."""
    if "TargetFilename" not in f:
        return None
    return {
        "source_type": "sysmon",
        "event_type": "file",
        "event_action": "file_created",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME,
        "username": f.get("User", "unknown"),
        "process_name": f.get("Image", "").split("\\")[-1] or None,
        "file_name": f.get("TargetFilename"),
    }


def _map_event_id_15(f: dict) -> dict | None:
    """FileCreateStreamHash (Sysmon Event ID 15) -- fires when a file is written with an
    alternate data stream, which is exactly what happens when a browser (or any app that
    honors Mark-of-the-Web) saves a downloaded file. This is the most reliable Sysmon
    signal for "a file was downloaded" and, unlike event 11, it carries a real hash."""
    if "TargetFilename" not in f:
        return None
    hashes = f.get("Hash", "")
    sha256 = None
    for part in hashes.split(","):
        if part.upper().startswith("SHA256="):
            sha256 = part.split("=", 1)[1]
            break
    return {
        "source_type": "sysmon",
        "event_type": "file",
        "event_action": "file_downloaded",
        "original_timestamp": datetime.now(timezone.utc).isoformat(),
        "host_name": HOSTNAME,
        "username": f.get("User", "unknown"),
        "process_name": f.get("Image", "").split("\\")[-1] or None,
        "file_name": f.get("TargetFilename"),
        "file_sha256": sha256,
    }


_MAPPERS = {1: _map_event_id_1, 3: _map_event_id_3, 11: _map_event_id_11, 15: _map_event_id_15, 22: _map_event_id_22}


SECURITY = "Security"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
TASKS = "Microsoft-Windows-TaskScheduler/Operational"
CHANNELS = {SYSMON_CHANNEL: (1, 3, 11, 13, 15, 22), SECURITY: (4624, 4625, 4720, 4726, 4732, 4698, 1102),
            "System": (7045,), POWERSHELL: (4104,), TASKS: (106,)}
ACTIONS = {4624: ("authentication", "logon_success"), 4625: ("authentication", "logon_failed"),
           4720: ("authentication", "account_created"), 4726: ("authentication", "account_deleted"),
           4732: ("authentication", "admin_added"), 4698: ("scheduled_task", "task_created"),
           106: ("scheduled_task", "task_created"), 7045: ("service", "service_installed"),
           1102: ("authentication", "audit_cleared"), 4104: ("process", "script_block")}


def parse_record(xml, channel):
    system = ET.fromstring(xml).find(_EVT_NS + "System")
    record = int(system.findtext(_EVT_NS + "EventRecordID"))
    stamp = system.find(_EVT_NS + "TimeCreated").get("SystemTime")
    eid, f = _parse_event(xml)
    if eid not in CHANNELS[channel]:
        return record, None
    if channel == SYSMON_CHANNEL:
        if eid == 13:
            path = f.get("TargetObject", "")
            if not re.search(r"\\CurrentVersion\\Run(?:Once)?\\", path, re.I):
                return record, None
            data = dict(source_type="sysmon", event_type="registry", event_action="run_key_set",
                        process_name=f.get("Image", "").split("\\")[-1], username=f.get("User"), file_name=path[-256:])
        else:
            data = _MAPPERS[eid](f)
        if data is None:
            return record, None
        for k, key in [("ProcessId", "process_pid"), ("ParentProcessId", "parent_pid")]:
            if f.get(k, "").isdigit():
                data[key] = int(f[k])
        if eid == 1:
            match = re.search(r"SHA256=([0-9a-f]{64})", f.get("Hashes", ""), re.I)
            if match:
                data["file_sha256"] = match[1].lower()
    else:
        if eid == 4732 and f.get("TargetSid") != "S-1-5-32-544":
            return record, None
        kind, action = ACTIONS[eid]
        if eid == 4624 and f.get("LogonType") == "10":
            action = "rdp_logon_success"
        data = dict(source_type="windows_event_log", event_type=kind, event_action=action,
                    username=f.get("MemberName") or f.get("TargetUserName") or f.get("SubjectUserName") or f.get("UserName"))
        if f.get("IpAddress") not in ("-", "", None):
            data["source_ip"] = f["IpAddress"]
        if eid == 4104:
            data.update(process_name="powershell.exe", command_line=f.get("ScriptBlockText", "")[:8000])
        elif eid in (7045, 4698, 106):
            data["file_name"] = (f.get("ServiceName") or f.get("TaskName") or "")[-256:]
    identity = f"{HOSTNAME}:{channel}:{record}:{stamp}"
    data.update(original_timestamp=stamp, host_name=HOSTNAME, source_event_id=f"{eid}:{record}",
                channel=channel, capture_id=hashlib.sha256(identity.encode()).hexdigest())
    return record, data


def poll(channel, sender):
    previous = sender.offset(channel)
    query = win32evtlog.EvtQuery(channel, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection)
    last = win32evtlog.EvtNext(query, 1)
    latest = int(ET.fromstring(_render_event_xml(last[0])).find(_EVT_NS+"System").findtext(_EVT_NS+"EventRecordID")) if last else 0
    if previous is None:
        sender.save([], (channel, latest))
        return
    if latest < previous:
        logger.warning("Record counter reset in %s", channel)
        previous = 0
    if latest == previous:
        return
    wanted = " or ".join(f"EventID={eid}" for eid in CHANNELS[channel])
    query = win32evtlog.EvtQuery(channel, win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
                                 f"*[System[(EventRecordID > {previous}) and (EventRecordID <= {latest}) and ({wanted})]]")
    while batch := win32evtlog.EvtNext(query, 64):
        records = [parse_record(_render_event_xml(h), channel) for h in batch]
        sender.save([r[1] for r in records], (channel, records[-1][0]))
    sender.save([], (channel, latest))


def run(source="sysmon"):
    if not win32evtlog:
        raise RuntimeError("Windows and pywin32 required")
    sender = Sender(source)
    while True:
        for channel in CHANNELS:
            if (channel == SYSMON_CHANNEL) == (source == "sysmon"):
                try:
                    poll(channel, sender)
                except Exception as exc:
                    logger.warning("Cannot read %s (%s)", channel, getattr(exc, "winerror", type(exc).__name__))
        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run()
