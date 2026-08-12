"""Generate synthetic event records for a lab. No system commands or remote connections."""
import os
import time
import uuid
import requests

api = os.getenv("THAP_API_URL", "http://localhost:8000") + "/api"
host = "thap-test-story-" + uuid.uuid4().hex
session = requests.Session()
auth = {"Authorization": "Bearer " + os.environ["THAP_TOKEN"]}


def leads():
    response = session.get(api + "/leads?include_members=true", headers=auth, timeout=5)
    response.raise_for_status()
    return {item["id"]: item for item in response.json()}


def event(source, kind, action, **extra):
    return dict(source_type=source, host_name=host, username="demo",
                event_type=kind, event_action=action, **extra)


before = set(leads())
start = time.monotonic()
batch = [
    event("windows_event_log", "authentication", "rdp_logon_success"),
    event("linux_audit", "process", "sudo_root", process_name="sudo"),
    event("sysmon", "scheduled_task", "task_created"),
]
response = session.post(api + "/events/ingest-batch", json=batch,
                        headers={"X-Ingest-Key": os.environ["THAP_INGEST_KEY"]}, timeout=5)
response.raise_for_status()
assert response.json()["accepted"] == 3
while time.monotonic() - start < 10:
    items = [lead for key, lead in leads().items() if key not in before]
    rdp = next((item for item in items if item["attack_techniques"] == ["T1021.001"] and item["priority"] == "MEDIUM"), None)
    if rdp:
        related = [item for item in items if item["affected_hosts"] == rdp["affected_hosts"]]
        if (any(i["attack_techniques"] == ["T1548.003"] and i["priority"] == "HIGH" for i in related)
                and any(i["title"].startswith("Correlated") and i["evidence_count"] == 3 for i in related)):
            for item in related:
                print(item["priority"], item["title"], item["attack_techniques"], item["evidence_count"])
            print("Story PASS in %.2fs" % (time.monotonic() - start))
            break
    time.sleep(0.25)
else:
    raise SystemExit("Missing expected detections or three-stage story")
