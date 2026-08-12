from lab import *

with enrolled() as (cred, alias):
    headers={"X-Ingest-Key":cred["key"]}
    def beat(source):
        return requests.post(api+"/events/heartbeat/"+source,headers=headers,json={},timeout=5).status_code
    before, other = beat("process_monitor"), beat("sysmon")
after = beat("process_monitor")
result("S06",before=before,wrong_source=other,revoked=after)
assert (before,other,after)==(200,403,401)
