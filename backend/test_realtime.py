"""Real-time alert tests against a running stack. Needs: pip install requests
Env: THAP_INGEST_KEY, THAP_TOKEN (from the isolated lab identity helper), THAP_API_URL (optional)."""
import os, sys, time, uuid, requests

API = os.environ.get("THAP_API_URL", "http://localhost:8000")
KEY = {"X-Ingest-Key": os.environ["THAP_INGEST_KEY"]}
AUTH = {"Authorization": "Bearer " + os.environ["THAP_TOKEN"]}


def leads():
    r = requests.get(API + "/api/leads", headers=AUTH, timeout=10)
    r.raise_for_status()
    return {x["id"]: x for x in r.json()}


def ev(kind, action, host, **kw):
    return dict(source_type="sysmon", event_type=kind, event_action=action, host_name=host, username="tester", **kw)


def ps(name, h):
    return [ev("process", "process_created", h, process_name=name, command_line=name + " -nop -w hidden -enc AAAA")]


def fails(n, h):
    return [ev("authentication", "logon_failed", h, source_ip="203.0.113.9") for _ in range(n)]


def scan(n, h):
    return [ev("network", "connection", h, source_ip="203.0.113.7", destination_ip="10.0.0.5", destination_port=p) for p in range(1, n + 1)]


# id, name, events(host), expected (title part, priority) or None for "no alert"
CASES = [
    ("TC01", "Encoded PowerShell", lambda h: ps("powershell.exe", h), ("Encoded Command", "HIGH")),
    ("TC02", "Capital letter name", lambda h: ps("PowerShell.EXE", h), ("Encoded Command", "HIGH")),
    ("TC03", "4 failed logins", lambda h: fails(4, h), None),
    ("TC04", "5 failed logins", lambda h: fails(5, h), ("Brute force login", "HIGH")),
    ("TC05", "Login after brute force", lambda h: fails(6, h) + [ev("authentication", "logon_success", h)], ("after brute force", "CRITICAL")),
    ("TC06", "14 ports", lambda h: scan(14, h), None),
    ("TC07", "15 ports", lambda h: scan(15, h), ("Port scan", "HIGH")),
    ("TC08", "Double extension", lambda h: [ev("file", "file_created", h, file_name="Invoice.PDF.EXE")], ("Double File", "HIGH")),
    ("TC09", "Port 44444", lambda h: [ev("network", "connection", h, destination_ip="203.0.113.5", destination_port=44444)], ("Outbound Destination", "MEDIUM")),
    ("TC10", "Scheduled task", lambda h: [ev("scheduled_task", "task_created", h)], ("Scheduled Task", "MEDIUM")),
    ("TC11", "Normal HTTPS", lambda h: [ev("network", "connection", h, destination_ip="203.0.113.20", destination_port=443)], None),
    ("TC12", "Normal process", lambda h: [ev("process", "process_created", h, process_name="notepad.exe", command_line="notepad.exe")], None),
]

passed, last = 0, None
for cid, name, make, want in CASES:
    before, start = set(leads()), time.monotonic()
    for e in make(f"thap-test-{cid}-{uuid.uuid4().hex[:6]}"):
        response = requests.post(API + "/api/events/ingest", json=e, headers=KEY, timeout=10)
        response.raise_for_status()
        assert response.json()["accepted"], cid
    hit, new = None, []
    while time.monotonic() - start < (10 if want else 5):
        new = [v for k, v in leads().items() if k not in before]
        hit = next((v for v in new if want and want[0] in v["title"] and v["priority"] == want[1] and v["threat_score"] >= {"HIGH": 70, "CRITICAL": 85, "MEDIUM": 50}[want[1]] and time.monotonic() - start <= 10), None)
        if hit:
            break
        time.sleep(0.5)
    ok = bool(hit) if want else not new
    passed += ok
    last = hit or last
    detail = f"{hit['priority']} score={hit['threat_score']} in {time.monotonic() - start:.1f}s" if hit else (
        "no alert" if not new else str([(v["title"], v["priority"]) for v in new]))
    print(f"{cid} {'PASS' if ok else 'FAIL'} {name}: {detail}")

if last:
    for status in ("TRIAGED", "ESCALATED"):
        ok = requests.patch(f"{API}/api/leads/{last['id']}/status", params={"new_status": status}, headers=AUTH, timeout=10).ok
        passed += ok
        print(f"STATUS {status} {'PASS' if ok else 'FAIL'}")
    r = requests.get(f"{API}/api/leads/{last['id']}/report", headers=AUTH, timeout=20)
    ok = r.ok and r.content.startswith(b"%PDF")
    passed += ok
    print(f"PDF {'PASS' if ok else 'FAIL'}")

print(f"{passed}/{len(CASES) + 3} passed")
sys.exit(0 if passed == len(CASES) + 3 else 1)
