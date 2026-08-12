"""
THAP Process Monitor Agent — a lightweight, cross-platform live telemetry collector.

Unlike Sysmon (Windows-only, requires a kernel driver install), this agent uses
`psutil` to observe REAL running processes, network connections, and login sessions
on the machine it runs on, and forwards them to THAP as genuine LIVE telemetry
(source_type="process_monitor"). This is not synthetic/LAB data — it reflects
whatever is actually running on your machine right now.

Setup:
    pip install psutil requests
    set THAP_API_URL, THAP_INGEST_KEY as env vars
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
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from transport import Sender
from live_agent import registry_watch
import socket
import time
import threading
import getpass
import logging
from datetime import datetime, timezone

import psutil

logging.basicConfig(level=logging.INFO, format="%(asctime)s agent %(levelname)s %(message)s")
logger = logging.getLogger("thap.agent.process_monitor")

API_URL = os.environ.get("THAP_API_URL", "http://localhost:8000")
POLL_INTERVAL_SECONDS = float(os.environ.get("THAP_POLL_INTERVAL", "2"))
HOSTNAME = os.getenv("THAP_HOST_ALIAS") or socket.gethostname()

def snapshot_processes(previous=None) -> dict[int, dict]:
    """Read expensive process details only on creation. Windows can recycle a PID."""
    result = {}
    for proc in psutil.process_iter(["pid", "create_time"]):
        try:
            pid = proc.pid
            prior = (previous or {}).get(pid)
            if prior is not None and proc.info["create_time"] == prior["create_time"]:
                result[pid] = prior
                continue
            result[pid] = dict(proc.info, **proc.as_dict(
                attrs=["name", "ppid", "username", "cmdline"], ad_value=None))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return result


def created_processes(previous, current):
    return [build_process_event(pid, info) for pid, info in current.items()
            if pid not in previous or info["create_time"] != previous[pid]["create_time"]]


def snapshot_connections() -> list[dict]:
    conns = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if not c.raddr:
                continue
            is_tcp = c.type == socket.SOCK_STREAM
            # UDP sockets never report CONN_ESTABLISHED (that status only exists for TCP's
            # handshake state machine) -- filtering on it drops 100% of UDP traffic, which
            # includes QUIC/HTTP3, the transport Chrome/Edge/Firefox now use for most page
            # loads. A UDP socket with a remote address bound IS an active flow; only gate
            # TCP on ESTABLISHED.
            if is_tcp and c.status != psutil.CONN_ESTABLISHED:
                continue
            conns.append({
                "pid": c.pid, "laddr": c.laddr, "raddr": c.raddr,
                "type": "tcp" if is_tcp else "udp",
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
        "original_timestamp": datetime.fromtimestamp(info.get("create_time") or time.time(), timezone.utc).isoformat(),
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


def observe_registry(sender):
    """Keep Windows key sampling independent of process and TCP enumeration."""
    previous = None
    while not sender.stop.is_set():
        try:
            if sender.enabled:
                current = registry_watch.snapshot()
                rows = registry_watch.changes(previous, current, HOSTNAME)
                if rows:
                    sender.save(rows)
                    logger.info("Registry changes captured (%d)", len(rows))
                previous = current
            else:
                previous = None
        except Exception as exc:
            logger.warning("Registry snapshot unavailable (%s, %s)",
                           type(exc).__name__, getattr(exc, "winerror", None))
        sender.stop.wait(min(1.0, max(.25, POLL_INTERVAL_SECONDS)))


def run():
    logger.info("THAP Process Monitor Agent starting with local encrypted buffering")
    sender = Sender("process_monitor")
    # The background sender already polls the authenticated control state.
    # An unreachable API must never add HTTP timeouts to the sampling path.
    baseline = True
    previous = {}
    known_conns = set()
    if os.name == "nt":
        threading.Thread(target=observe_registry, args=(sender,),daemon=True).start()
    while True:
        started = time.monotonic()
        try:
            if not sender.enabled:
                baseline = True
            else:
                procs = snapshot_processes(previous)
                if not baseline:
                    sender.save(created_processes(previous, procs))
                previous = procs
                conns = snapshot_connections()
                def identity(c):
                    return (c["raddr"].ip, c["raddr"].port, c["pid"], c["type"], c["laddr"])
                if not baseline:
                    sender.save(build_network_event(c) for c in conns if identity(c) not in known_conns)
                known_conns = {identity(c) for c in conns}
                baseline = False
        except Exception as exc:
            logger.warning("Poll cycle failed (%s)", type(exc).__name__)
        time.sleep(max(.05, POLL_INTERVAL_SECONDS - (time.monotonic()-started)))


if __name__ == "__main__":
    run()
