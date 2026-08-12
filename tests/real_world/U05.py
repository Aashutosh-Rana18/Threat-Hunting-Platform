"""Injected PDF cross-check. This does not establish a real C01 detection."""
from desktop import *
from io import BytesIO
from pypdf import PdfReader


name="thap-test-"+uuid.uuid4().hex[:10]
host=pseudonym(name)
scenarios=[("authentication","logon_failed",{})]*5+[
    ("authentication","logon_success",{}),
    ("process","process_created",dict(process_name="powershell.exe",command_line="powershell.exe -Enc TEST")),
    ("scheduled_task","task_created",{}),
    ("network","connection_established",dict(destination_ip="192.0.2.15",destination_port=44444))]
rows=[dict(source_type="manual",source_event_id=name+"-"+str(i),event_type=t,event_action=a,host_name=name,username=name,
           original_timestamp=datetime.now(timezone.utc).isoformat(),**extra) for i,(t,a,extra) in enumerate(scenarios)]
assert call("POST","/events/ingest-batch",json=rows)["accepted"]==9
for _ in range(60):
    leads=call("GET","/leads",params={"search":host})
    if len(leads)==1 and leads[0]["evidence_count"]==9:
        break
    time.sleep(.25)
assert len(leads)==1 and leads[0]["priority"]=="CRITICAL"
key=leads[0]["id"]
data=call("GET","/leads/"+key)
replay=call("GET","/leads/"+key+"/replay")["steps"]
assert [e["origin"]["record"] for e in replay]==[row["source_event_id"] for row in rows]
assert {"T1110.001","T1078","T1059.001","T1053.005","T1571"}<=set(data["attack_techniques"])
doc=requests.get(api+"/leads/"+key+"/report",headers=auth,timeout=8)
doc.raise_for_status()
pdf=PdfReader(BytesIO(doc.content))
text="".join("".join(page.extract_text() for page in pdf.pages).split())
values=[host,*data["affected_users"],*data["attack_techniques"],"Recommended actions","CRITICAL",
        *[r["label"] for r in data["threat_score_explanation"]],*[e["origin"]["record"] for e in replay],
        *[e["time"][11:19] for e in replay]]
assert all("".join(v.split()) in text for v in values)
result("U05",alert=key,host=host,pages=len(pdf.pages),validated_fields=len(values),level="CRITICAL",
       source_ids=[r["source_event_id"] for r in rows],evidence=9,mode="INJECTED")
