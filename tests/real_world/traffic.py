"""Pace HTTP requests and measure time until committed alert evidence is visible."""
import sys
import json
import time
import requests
from datetime import datetime, timezone
from math import ceil
from sqlalchemy import text
from app.config import get_settings
from app.database.session import SessionLocal
from app.models.user import Role, User
from app.security.tokens import create_access_token
from app.services.organization_bootstrap import ensure_default_organization

case, lab = sys.argv[1:]
db = SessionLocal()
assert db.get_bind().url.database == "thap_test" and get_settings().ENV != "production"
assert lab.startswith("thap-test-")
org = ensure_default_organization(db).id
name = lab + "-" + case
db.add(User(username=name, email=name+"@example.invalid", hashed_password="!", role=Role.ADMIN, organization_id=org))
db.commit()
client = requests.Session()
client.headers["Authorization"] = "Bearer " + create_access_token(name,"ADMIN",org)
url = "http://127.0.0.1:8000/api/events/ingest-batch"


def sample(rate, seconds):
    prefix = f"{name}-{rate}-"
    base = db.scalar(text("select count(*) from events"))
    target = rate*seconds
    submitted = 0
    sent = {}
    seen = {}
    size = rate//5
    began = datetime.now(timezone.utc).isoformat()
    start = time.monotonic()

    def observe():
        for cid, in db.execute(text("""
            SELECT e.metadata_v2->>'capture' FROM investigation_leads l,
             LATERAL json_array_elements_text(l.event_ids) AS v(id)
             JOIN events e on e.id=v.id
            WHERE e.metadata_v2->>'capture' like :prefix"""), {"prefix":prefix+"%"}):
            seen.setdefault(cid, time.monotonic()-sent[cid])
        db.rollback()

    for n in range(seconds*5):
        time.sleep(max(0, start+n/5-time.monotonic()))
        stamp = datetime.now(timezone.utc).isoformat()
        batch = []
        for j in range(size):
            i = n*size+j
            probe = i % rate == 0
            cid = prefix + str(i)
            if probe:
                sent[cid] = time.monotonic()
            batch.append(dict(capture_id=cid,source_type="manual",original_timestamp=stamp,
                             event_type="scheduled_task" if probe else ("process" if i % 10 == 0 else "file"),
                             event_action="task_created" if probe else "created",
                             process_name="thap-test-tool.exe",
                             host_name=cid if probe else lab+"-"+str(i%8)))
        response = client.post(url,json=batch,timeout=10)
        response.raise_for_status()
        submitted += response.json()["accepted"]
        if n%5 == 4:
            observe()
            if n%50 == 49:
                print(json.dumps(dict(rate=rate, elapsed=round(time.monotonic()-start,2), accepted=submitted,
                                      alerts=len(seen), last_delay=round(list(seen.values())[-1],3) if seen else None)))
    time.sleep(max(0, start+seconds-time.monotonic()))
    elapsed = time.monotonic()-start
    def count():
        total = db.scalar(text("select count(*) from events"))-base
        db.rollback()
        return total
    by_end = count()
    while time.monotonic()-start < seconds+240:
        observe()
        if count() >= submitted and len(seen) == seconds:
            break
        time.sleep(.2)
    drain = time.monotonic()-start-elapsed
    observed = [row[0] for row in db.execute(text(
        "SELECT metadata_v2->>'capture' FROM events WHERE metadata_v2->>'capture' like :prefix"),
        {"prefix":prefix+"%"})]
    db.rollback()
    expected = {prefix+str(i) for i in range(target)}
    p95 = sorted(seen.values())[ceil(.95*len(seen))-1] if seen else None
    return dict(rate=rate,seconds=seconds,start_utc=began,submitted=submitted,send_seconds=round(elapsed,3),
                at_end=by_end,drain_seconds=round(drain,3),stored=len(observed),missing=len(expected-set(observed)),
                duplicates=len(observed)-len(set(observed)),unexpected=len(set(observed)-expected),
                probes=seconds,committed_alerts=len(seen),alert_p95_s=p95,max_s=max(seen.values(),default=None))


runs = {"probe":[(100,15)], "P01":[(100,1800)], "P02":[(500,10),(1000,10)]}
print(json.dumps(dict(lab=lab, mode="INJECTED", samples=[sample(*a) for a in runs[case]])))
