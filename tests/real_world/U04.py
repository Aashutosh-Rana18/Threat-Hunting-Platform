from identities import *

lead=json.loads((evidence/"C04.json").read_text())["alert"]
path="/leads/"+lead
with fixture_user("SOC_ANALYST") as (name, analyst):
    states=[call("GET",path)["status"]]
    try:
        assert states==["NEW"]
        assert call("PATCH",path+"/assign",params={"analyst":name})["assigned_analyst"]==name
        for state in ("ACKNOWLEDGED","INVESTIGATING","ESCALATED","CLOSED"):
            params={"new_status":state}
            if state=="CLOSED":
                r=requests.patch(api+path+"/status",headers=analyst,params=params,timeout=5)
                assert r.status_code==422
                params["disposition"]="FALSE_POSITIVE"
            call("PATCH",path+"/status",params=params,headers=analyst)
            got=call("GET",path)
            assert got["status"]==state
            states.append(got["status"])
            if state=="INVESTIGATING":
                note=call("POST",path+"/notes",params={"note":"Approved QA sleep"},headers=analyst)["notes"][-1]
                assert note["author"]==name and note["text"]=="Approved QA sleep"
        assert got["disposition"]=="FALSE_POSITIVE"
        audit=call("GET","/audit",params={"target":lead})
        assert {a["actor"] for a in audit}>={name,"testadmin"}
        assert [a["details"]["new_status"] for a in reversed(audit) if a["action"]=="LEAD_STATUS_CHANGED"]==states[1:]
        assert {"LEAD_ASSIGNED","LEAD_NOTE_ADDED"}<={a["action"] for a in audit}
        result("U04",alert=lead,states=states,owner=name,verdict=got["disposition"],audit_entries=len(audit))
    finally:
        call("PATCH",path+"/assign",params={"analyst":""})
