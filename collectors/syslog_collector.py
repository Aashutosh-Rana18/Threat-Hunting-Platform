"""Receive SSH and packet-filter messages on a trusted UDP interface."""
import logging
import os
import re
import socket
from transport import Sender
from datetime import datetime, timedelta, timezone

SSH = re.compile(r"(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\da-fA-F.:]+)")
HEADER = re.compile(r"^(?:<\d+>)?[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d\s+(\S+)")


def parse(line, sender):
    header = HEADER.match(line)
    event = dict(source_type="syslog", host_name=header[1] if header else sender)
    if header:
        now = datetime.now().astimezone()
        try:
            stamp = re.sub(r"^<\d+>", "", header[0]).rsplit(" ", 1)[0]
            ts = datetime.strptime(str(now.year) + " " + stamp, "%Y %b %d %H:%M:%S").astimezone()
            if ts > now + timedelta(days=1):
                ts = ts.replace(year=ts.year-1)
            event["original_timestamp"] = ts.astimezone(timezone.utc).isoformat()
        except ValueError:
            pass
    sudo = re.search(r"sudo(?:\[\d+\])?:\s+(\S+)\s*:.*;\s*USER=root\s*;\s*COMMAND=(.+)$", line)
    if sudo and sudo[1] != "root":
        return dict(event, event_type="process", event_action="sudo_root", process_name="sudo",
                    username=sudo[1], command_line=sudo[2])
    # Cisco IOS extended ACL log, including named access lists.
    ios = re.search(r"%SEC-\d-IPACCESSLOGP: list \S+ (permitted|denied) (\w+) ([\d.]+)\((\d+)\) -> ([\d.]+)\((\d+)\)", line)
    if ios:
        return dict(event, event_type="network", event_action=ios[1], protocol=ios[2],
                    source_ip=ios[3], source_port=int(ios[4]), destination_ip=ios[5], destination_port=int(ios[6]))
    login = SSH.search(line)
    if login:
        return dict(event, event_type="authentication", username=login["user"], source_ip=login["ip"],
                    event_action="logon_failed" if login["result"] == "Failed" else "logon_success")
    fields = dict(re.findall(r'(\w+)="?([^"\s]+)', line))
    # FortiGate traffic logs use key=value fields in arbitrary order.
    if fields.get("type") == "traffic" and {"srcip", "dstip", "dstport"} <= fields.keys():
        event["host_name"] = fields.get("devname", event["host_name"])
        return dict(event, event_type="network",
                    event_action=fields.get("action", "connection"), source_ip=fields["srcip"],
                    destination_ip=fields["dstip"], source_port=int(fields.get("srcport", 0)),
                    destination_port=int(fields["dstport"]), protocol=fields.get("proto"),
                    bytes_sent=int(fields.get("sentbyte", 0)), bytes_received=int(fields.get("rcvdbyte", 0)))
    if {"SRC", "DST", "DPT"} <= fields.keys() and fields["DPT"].isdigit():
        return dict(event, event_type="network", event_action="connection", source_ip=fields["SRC"],
                    destination_ip=fields["DST"], destination_port=int(fields["DPT"]),
                    source_port=fields.get("SPT"), protocol=fields.get("PROTO"))


def main():
    sender = Sender("syslog")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((os.getenv("THAP_SYSLOG_BIND", "127.0.0.1"), 5514))
        while True:
            packet, peer = sock.recvfrom(65535)
            try:
                sender.save([parse(packet.decode(errors="replace"), peer[0])])
            except ValueError:
                logging.warning("Malformed syslog record")


if __name__ == "__main__":
    main()
