from lab import *

with enrolled() as (cred, alias):
    p = monitor(cred, alias)
    try:
        for i in range(20):
            stamp = sql("SELECT heartbeat FROM collector_credentials WHERE id='" + cred["id"] + "'")
            if stamp:
                break
            time.sleep(1)
        assert stamp and p.poll() is None
    finally:
        stop(p)
    t = time.monotonic()
    while time.monotonic()-t < 90:
        rows = requests.get("http://127.0.0.1:38025/api/v1/messages",timeout=3).json()["messages"]
        sent = any(cred["id"] in r["Subject"] for r in rows)
        if sent:
            break
        time.sleep(1)
    stale = sql("SELECT stale FROM collector_credentials WHERE id='" + cred["id"] + "'")
    result("R05", collector=cred["id"], stale=stale, seconds=round(time.monotonic()-t,2), mailpit=sent)
    assert stale == "t" and sent
