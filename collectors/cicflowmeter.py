"""Read CICFlowMeter CSV records as they arrive or replay a finite capture."""
import argparse
import csv
from pathlib import Path
import socket
import sys
import time
from transport import Sender

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.analytics.features import FEATURES


def convert(row, host):
    fields = {k.strip(): v for k, v in row.items() if k}
    aliases = ["Dst Port", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts",
               "TotLen Bwd Pkts", "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Bwd Pkt Len Max",
               "Bwd Pkt Len Min", "Flow IAT Mean", "Flow IAT Std", "SYN Flag Cnt", "ACK Flag Cnt"]
    vector = {name: float(fields.get(name, fields.get(alias))) for name, alias in zip(FEATURES, aliases)}
    return dict(source_type="cicflowmeter", event_type="network", event_action="flow",
                host_name=fields.get("Source IP") or fields.get("Src IP") or host,
                destination_ip=fields.get("Destination IP") or fields.get("Dst IP"),
                source_ip=fields.get("Source IP") or fields.get("Src IP"),
                source_port=fields.get("Source Port") or fields.get("Src Port"),
                protocol=fields.get("Protocol"), destination_port=int(vector["Destination Port"]),
                bytes_sent=int(vector["Total Length of Fwd Packets"]),
                bytes_received=int(vector["Total Length of Bwd Packets"]), flow_features=vector)


def lines(file, follow):
    partial = ""
    while True:
        line = file.readline()
        if line:
            partial += line
            if partial.endswith("\n") or not follow:
                yield partial
                partial = ""
        elif follow:
            time.sleep(0.3)
        else:
            return


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("file")
    parser.add_argument("--follow", action="store_true")
    args = parser.parse_args()
    sender = Sender("cicflowmeter", background=args.follow)
    with open(args.file, encoding="utf-8-sig", errors="replace") as f:
        for row in csv.DictReader(lines(f, args.follow)):
            try:
                payload = convert(row, socket.gethostname())
            except (ValueError, TypeError):
                print("Invalid flow row", file=sys.stderr)
                continue
            sender.save([payload])
    if not args.follow:
        while sender.flush():
            pass
