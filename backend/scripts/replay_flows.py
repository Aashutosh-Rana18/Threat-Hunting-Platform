"""Replay day_model.py holdout CSV and compare the worker with independent predictions."""
import csv
import os
from pathlib import Path
import sys
import time
import uuid

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "collectors"))
from cicflowmeter import convert

api = os.getenv("THAP_API_URL", "http://localhost:8000") + "/api/events"
key = {"X-Ingest-Key": os.environ["THAP_INGEST_KEY"]}
auth = {"Authorization": "Bearer " + os.environ["THAP_TOKEN"]}


def stored():
    r = requests.get(api, params={"limit": 500, "source_type": "cicflowmeter"}, headers=auth, timeout=5)
    r.raise_for_status()
    return r.json()["items"]


with open(sys.argv[1]) as f:
    sample = list(csv.DictReader(f))

for attack in ("True", "False"):
    rows = [r for r in sample if r["attack"] == attack]
    assert rows
    before = {e["id"] for e in stored()}
    events = [convert(row, str(uuid.uuid4())) for row in rows]
    r = requests.post(api + "/ingest-batch", headers=key, json=events, timeout=10)
    assert r.json()["accepted"] == len(rows), r.status_code
    start = time.monotonic()
    while time.monotonic() - start < 60:
        result = [e for e in stored() if e["id"] not in before]
        if len(result) >= len(rows):
            break
        time.sleep(.25)
    assert len(result) == len(rows)
    for event, row in zip(reversed(result), rows):
        assert event["flow_model"] == row["expected_model"] and event["anomaly_score"] == float(row["expected_score"])
        assert event["flow_flagged"] == (float(row["expected_score"]) >= float(row["expected_threshold"]))
    print("AI01" if attack == "True" else "AI02", "PASS", len(rows), "scores verified,",
          sum(e["flow_flagged"] for e in result), "flagged in", round(time.monotonic() - start, 2), "s")
