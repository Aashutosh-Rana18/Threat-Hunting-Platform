"""Only harmless sleep and file read actions. No manually posted events."""
from lab import *
from playwright.sync_api import sync_playwright
import base64
import hmac
import hashlib
import psutil
from contextlib import ExitStack
from datetime import datetime,timezone

web="http://localhost:35173"


def pseudonym(alias):
    secret=next(s.split("=",1)[1] for s in Path(".qa/test.env").read_text().splitlines() if s.startswith("PSEUDONYMIZATION_HMAC_KEY="))
    return "HOST_"+hmac.new((secret+":host").encode(),alias.encode(),hashlib.sha256).hexdigest()[:12].upper()


@contextmanager
def dashboard():
    with sync_playwright() as pw:
        browser=pw.chromium.launch(channel="msedge",headless=True,downloads_path=str(ROOT/".qa"))
        try:
            context=browser.new_context(storage_state={"cookies":[], "origins":[{"origin":web,"localStorage":[
              {"name":"thap_token","value":os.environ["THAP_TOKEN"]},
              {"name":"thap_user","value":json.dumps(dict(username="testadmin",role="ADMIN",is_approved=True))}]}]})
            page=context.new_page()
            page.goto(web+"/investigations")
            page.wait_for_selector("td a",timeout=12000)
            page.wait_for_timeout(650)
            yield page
        finally:
            browser.close()


def process(stack,case):
    if case=="N02":
        path=ROOT/".qa"/("thap-test-"+uuid.uuid4().hex+".txt")
        path.write_text("normal test file")
        stack.callback(path.unlink)
        args=["powershell.exe","-NoProfile","-Command","Get-Content -LiteralPath '"+str(path)+"' -Encoding utf8; Start-Sleep 18"]
    else:
        # Fixed harmless sleep, no external command input.
        sleep=base64.b64encode("Start-Sleep 30".encode("utf-16le")).decode()
        args=["PoWeRsHeLl.ExE","-NoProfile","-eNc",sleep] if case=="D02" else ["powershell.exe","-NoProfile","-EncodedCommand",sleep]
    p=subprocess.Popen(args,creationflags=subprocess.CREATE_NO_WINDOW,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    stack.callback(stop,p)
    return p.pid


def find(page,host,case,started,pids,old=None,timeout=15):
    while time.monotonic()-started < timeout:
        page.wait_for_timeout(125)
        links=page.locator("td a").filter(has_text=host)
        for i in range(links.count()):
            link=links.nth(i)
            if not link.is_visible() or "Encoded Command" not in link.inner_text():
                continue
            key=link.get_attribute("href").split("/")[-1]
            if old==key:
                continue
            hit=call("GET","/leads/"+key)
            replay=call("GET","/leads/"+key+"/replay")["steps"]
            if not set(pids) <= {e["pid"] for e in replay}:
                continue
            row=link.locator("xpath=ancestor::tr")
            if row.locator("td").nth(5).inner_text()!=str(len(pids)):
                continue
            delay=round(time.monotonic()-started,3)
            assert hit["affected_hosts"]==[host] and hit["priority"]=="HIGH" and "T1059.001" in hit["attack_techniques"]
            assert len(replay)==hit["evidence_count"]==len(pids)
            assert all(e["origin"]["record"] and e["evidence"]["process_pid"] in pids and e["evidence"]["source_type"]=="process_monitor" for e in replay)
            fields=dict(alert=key,seconds=delay,host=host,source_ids=[e["origin"]["record"] for e in replay],
                        events=[e["event_id"] for e in replay],evidence=len(replay),level=hit["priority"],techniques=hit["attack_techniques"])
            assert delay <= timeout
            result(case,**fields)
            if case=="D01":
                result("U01",**fields)
            return key,replay[0]["event_id"]
    raise TimeoutError(case+" did not meet evidence and visible row requirements")


def run(case):
    with dashboard() as page, enrolled() as (cred,alias), ExitStack() as stack:
        host=pseudonym(alias)
        agent=monitor(cred,alias)
        stack.callback(stop,agent)
        time.sleep(4)
        assert agent.poll() is None
        page.get_by_label("Host",exact=True).fill(host)
        page.wait_for_timeout(600)
        assert not page.locator("td a").count()
        if case=="P03":
            parser=psutil.Process(agent.pid)
            parser.cpu_percent()
            samples=[]
            for i in range(30):
                time.sleep(2)
                samples.append([parser.cpu_percent()/psutil.cpu_count(),parser.memory_info().rss/1048576])
            result(case,duration=60,cpu_percent=sum(r[0] for r in samples)/len(samples),peak_MiB=max(r[1] for r in samples))
            return
        if case=="R02":
            compose("stop","worker")
        if case=="U02":
            compose("stop","backend")
        start=time.monotonic()
        try:
            pids=[process(stack,case) for _ in range(10 if case=="C03" else 1)]
            if case in ("R02","U02"):
                time.sleep(4)
                if case=="R02":
                    state=compose("exec","-T","redis","redis-cli","XINFO","GROUPS","thap:events:raw").splitlines()
                    assert int(state[state.index("lag")+1])>0
        finally:
            if case in ("R02","U02"):
                compose("start","worker" if case=="R02" else "backend")
        if case=="N02":
            page.wait_for_timeout(15500)
            records=sql("SELECT metadata_v2->>'record' FROM events WHERE host_id='"+host+"' AND process_pid="+str(pids[0]))
            assert records and not [r for r in call("GET","/leads",params={"search":host}) if r["priority"] in ("HIGH","CRITICAL")]
            result(case,host=host,source_ids=records.splitlines(),seconds=round(time.monotonic()-start,2),high_or_critical=0)
            return
        if case in ("C04","N06"):
            key,record=find(page,host,case+"-before",start,pids)
            if case=="N06":
                suppression=call("POST","/suppressions",json=dict(event_id=record,reason="Approved QA sleep",minutes=1))
            call("PATCH","/leads/"+key+"/status",params={"new_status":"CLOSED","disposition":"FALSE_POSITIVE"})
            start=time.monotonic()
            pids=[process(stack,case)]
            if case=="N06":
                page.wait_for_timeout(15500)
                records=sql("SELECT metadata_v2->>'record' FROM events WHERE host_id='"+host+"' AND process_pid="+str(pids[0]))
                assert records and not [r for r in call("GET","/leads",params={"search":host}) if r["status"]!="CLOSED" and r["priority"] in ("HIGH","CRITICAL")]
                result(case,host=host,source_ids=records.splitlines(),suppression=suppression,high_or_critical=0)
                return
            find(page,host,case,start,pids,old=key)
        else:
            find(page,host,case,start,pids,timeout=60 if case in ("R02","U02") else 15)
