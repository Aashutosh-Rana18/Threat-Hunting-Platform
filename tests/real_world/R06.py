from lab import *

tests = [{"event_type":"invalid"}, {"source_type":"sysmon","event_type":"file","extra":{"text":"a"*5300000}},
         {"event_type":"dns","source_type":"sysmon","original_timestamp":"2100-01-01T00:00:00Z"}]
responses = [requests.post(api+"/events/ingest",headers=auth,json=e,timeout=10) for e in tests]
codes = [r.status_code for r in responses]
up = requests.get(api+"/health",timeout=4).ok
result("R06",codes=codes,reasons=[str(r.json().get("detail"))[:90] for r in responses],up=up)
assert codes == [422,413,422] and up
