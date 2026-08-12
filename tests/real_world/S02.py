from identities import *

with fixture_user("VIEWER") as (name,viewer):
    res=requests.post(api+"/events/credentials",headers=viewer,json=dict(name=name,source="sysmon"),timeout=5)
    rows=call("GET","/audit",params={"target":"manage_connectors"})
    found=any(r["action"]=="ACCESS_DENIED" and r["actor"]==name for r in rows)
    result("S02",status=res.status_code,audited=found)
    assert res.status_code==403 and found
