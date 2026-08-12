"""Read a Windows Firewall W3C log with durable byte offsets."""
from datetime import datetime, timezone
import os
import socket
from pathlib import Path
import time
import logging
from transport import Sender


def parse(line, names, utc=False):
    d = dict(zip(names, line.split()))
    stamp = datetime.fromisoformat(d["date"]+"T"+d["time"])
    if utc:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return dict(source_type="windows_firewall", event_type="network", event_action=d["action"].lower(),
                host_name=socket.gethostname(), original_timestamp=stamp.astimezone(timezone.utc).isoformat(),
                source_ip=d["src-ip"], destination_ip=d["dst-ip"], protocol=d["protocol"].lower(),
                source_port=int(d["src-port"]) if d.get("src-port","").isdigit() else None,
                destination_port=int(d["dst-port"]) if d.get("dst-port","").isdigit() else None)


def follow(path, sender):
    with path.open("rb") as f:
        ident = f"{os.fstat(f.fileno()).st_ino}:{path.name}"
        utc, names = False, []
        while line := f.readline():
            if not line.startswith(b"#"):
                break
            if line.startswith(b"#Time Format:"):
                utc = b"UTC" in line
            if line.startswith(b"#Fields:"):
                names = line.decode().split()[1:]
        if not names:
            raise ValueError("Missing W3C fields")
        pos = sender.offset(ident)
        f.seek(pos if pos is not None and pos <= path.stat().st_size else 0)
        while line := f.readline():
            if not line.endswith(b"\n"):
                break
            event = None
            if line.strip() and not line.startswith(b"#"):
                try:
                    event = parse(line.decode(errors="replace"), names, utc)
                    event["source_event_id"] = f"{ident}:{f.tell()}"
                except (KeyError, ValueError):
                    logging.warning("Invalid firewall record at offset %d", f.tell())
            sender.save([event], (ident, f.tell()))


if __name__ == "__main__":
    file = Path(os.getenv("THAP_FIREWALL_LOG", os.path.expandvars(r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log")))
    sender = Sender("windows_firewall")
    while True:
        try:
            follow(file, sender)
        except (OSError, ValueError) as exc:
            logging.warning("Firewall source unavailable (%s)", type(exc).__name__)
        time.sleep(2)
