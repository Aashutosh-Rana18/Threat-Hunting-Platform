from lab import *

def ready(query):
    for _ in range(50):
        try:
            if query():
                return
        except (subprocess.SubprocessError, requests.RequestException):
            pass
        time.sleep(1)
    raise TimeoutError("QA stack did not recover")

baseline = set(sql("select id from events").splitlines())
assert baseline
started = time.monotonic()
compose("restart","redis")
ready(lambda: compose("exec","-T","redis","redis-cli","ping")=="PONG")
compose("restart","postgres")
ready(lambda: sql("select 1")=="1")
ready(lambda: call("GET","/pipeline/health")["redis_connected"])
capture = "thap-test-"+uuid.uuid4().hex
assert call("POST","/events/ingest",json={"source_type":"manual","event_type":"file","file_name":capture,
            "capture_id":capture,"host_name":capture})["accepted"]
ready(lambda: sql("select count(*) from events where metadata_v2->>'capture'='"+capture+"'")=="1")
after = set(sql("select id from events").splitlines())
result("R03",before=len(baseline),after=len(after),missing=len(baseline-after),probe=capture,
       seconds=round(time.monotonic()-started,2))
assert baseline <= after
