"""Compare the entire outage queue to committed records including duplicates."""
from lab import *
import sqlite3
import base64
import hashlib
from cryptography.fernet import Fernet

with enrolled() as (credential, alias):
    proc = monitor(credential, alias)
    try:
        time.sleep(4)
        assert proc.poll() is None
        try:
            compose("stop", "backend")
            start = time.monotonic()
            print("API stopped", flush=True)
            pids = []
            for i in range(10):
                with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(6)"]) as p:
                    pids.append(p.pid)
                time.sleep(max(0, start + (i+1)*60 - time.monotonic()))
            stop(proc)
            elapsed = time.monotonic() - start
            db = sqlite3.connect(next((ROOT/".qa"/alias).glob("*.sqlite")))
            f = Fernet(base64.urlsafe_b64encode(hashlib.sha256(("spool-v1:" + credential["key"]).encode()).digest()))
            rows = [json.loads(f.decrypt(r[0])) for r in db.execute("select payload from queue")]
            db.close()
            ids = {r["capture_id"] for r in rows}
            captured = sum(any(r.get("process_pid")==pid for r in rows) for pid in pids)
            print("Buffered", len(rows), "activities", captured, flush=True)
        finally:
            compose("start", "backend")
            for _ in range(50):
                try:
                    if requests.get(api[:-4]+"/health", timeout=2).status_code < 500:
                        break
                except requests.RequestException:
                    pass
                time.sleep(1)
        proc = monitor(credential, alias)
        for _ in range(90):
            found = sql("SELECT metadata_v2->>'capture' FROM events WHERE metadata_v2->>'collector' = '" + credential["id"] + "'").splitlines()
            if ids <= set(found):
                break
            time.sleep(2)
        missing = ids - set(found)
        dup = len([i for i in found if i in ids])-len(ids.intersection(found))
        result("R01", seconds=round(elapsed,2), captured_actions=captured, queued=len(rows),
               missing=len(missing), duplicates=dup, source_ids=sorted(ids), collector=credential["id"])
        assert elapsed >= 600 and captured == 10 and len(rows)==len(ids) and not missing and not dup
    finally:
        stop(proc)
