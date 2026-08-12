"""Real Windows evidence only. Run after elevated inventory. Secrets are DPAPI protected."""
from desktop import *
import win32crypt
import socket


def checked(page, host, case, rule, expected, level, start, name=None):
    while time.monotonic()-start<15:
        page.wait_for_timeout(120)
        item=page.locator("td a").filter(has_text=rule).filter(has_text=host).first
        if not item.count() or not item.is_visible():
            continue
        lead=item.get_attribute("href").split("/")[-1]
        detail=call("GET","/leads/"+lead)
        steps=call("GET","/leads/"+lead+"/replay")["steps"]
        rows=[e for e in steps if e["origin"]["record"].startswith(tuple(i+":" for i in expected.split(","))) and e["evidence"]]
        if name and case!="D11":
            rows=[e for e in rows if e["evidence"].get("dns_query")==name or e["evidence"].get("file_name","")==name
                  or e["evidence"].get("file_name")==("\\"+name) or e["evidence"].get("username")==user_token(name)]
        if case=="D11":
            rows=[e for e in rows if e["evidence"].get("file_name","").lower().endswith("\\"+name)]
        if not rows:
            continue
        delay=round(time.monotonic()-start,3)
        assert detail["priority"]==level and detail["affected_hosts"]==[host] and delay<=15
        result(case,alert=lead,host=host,seconds=delay,level=level,source_ids=[e["origin"]["record"] for e in rows],
               techniques=detail["attack_techniques"],events=[e["event_id"] for e in rows])
        return
    result(case+"-miss",observed=False,host=host,seconds=round(time.monotonic()-start,2),reason="No qualifying live dashboard row by deadline")
    raise TimeoutError(case)


def user_token(name):
    secret=next(s.split("=",1)[1] for s in Path(".qa/test.env").read_text().splitlines() if s.startswith("PSEUDONYMIZATION_HMAC_KEY="))
    return "USER_"+hmac.new((secret+":user").encode(),name.encode(),hashlib.sha256).hexdigest()[:12].upper()


def run_native(only=None):
    folder=ROOT/".qa"/"thap-test-state"
    assert json.loads((folder/"before.json").read_text(encoding="utf-8-sig"))["elevated"]
    name="thap-test-"+uuid.uuid4().hex[:8]
    run=folder/name
    run.mkdir()
    print(name,flush=True)
    with dashboard() as page, enrolled("sysmon") as (s,_), enrolled("windows_event_log") as (w,_):
        host=pseudonym(name)
        body=json.dumps(dict(name=name,sysmon=s["key"],windows_event_log=w["key"])).encode()
        path=folder/"session.bin"
        path.write_bytes(win32crypt.CryptProtectData(body,None,None,None,None,0))
        local=ROOT/".qa"/"collector-runtime"/"Scripts"/"python.exe"
        os.environ["THAP_PYTHON"]=str(local) if local.is_file() else sys.executable
        script="""$ErrorActionPreference='Stop'
$p=Start-Process -FilePath "$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -Verb RunAs -WindowStyle Hidden -WorkingDirectory (Get-Location).Path -ArgumentList @('-NoProfile','-NonInteractive','-File',('"' + (Resolve-Path 'tests\\real_world\\Windows-Lab.ps1').Path + '"'),'-Name','NAME','-Python',('"' + $env:THAP_PYTHON + '"')) -PassThru -Wait
exit $p.ExitCode"""
        p=subprocess.Popen(["powershell.exe","-NoProfile","-Command",script.replace("'NAME'","'"+name+"'")])
        indicator=None
        monitor_stack=ExitStack()
        try:
            for i in range(150):
                if (run/"ready").exists() or p.poll() is not None:
                    break
                time.sleep(1)
            assert (run/"ready").exists(), "No collector readiness"
            print("reader diagnostics", (run/"ready").read_text(),flush=True)
            page.get_by_label("Host",exact=True).fill(host)
            page.wait_for_timeout(800)
            if only in (None, "D16"):
                domain=name+".invalid"
                indicator=call("POST","/indicators",json=dict(kind="DOMAIN",value=domain,hours=1))
                start=time.monotonic()
                try:
                    socket.getaddrinfo(domain, None)
                except socket.gaierror:
                    pass
                checked(page,host,"D16","Indicator match","22","HIGH",start,domain)
            if only in (None, "D08"):
                start=time.monotonic()
                (run/"account-request").touch()
                checked(page,host,"D08","New local account","4720","MEDIUM",start,name)
            if only in (None, "D10"):
                start=time.monotonic()
                (run/"task-request").touch()
                checked(page,host,"D10","Scheduled Task","4698,106","MEDIUM",start,name)
            if only=="D11-snapshot":
                c,_=monitor_stack.enter_context(enrolled())
                diag=monitor_stack.enter_context((run/"monitor.log").open("w"))
                agent=monitor(c,name,diagnostics=diag)
                monitor_stack.callback(stop,agent)
                time.sleep(5)
                assert agent.poll() is None
                start=time.monotonic()
                (run/"empty-request").touch()
                checked(page,host,"D11","Run key persistence","snapshot","MEDIUM",start,name)
            for case, marker, rule, eid in (("D11","empty","Run key persistence","13"),
                                             ("D12","disabled","New service","7045")):
                if only in (None, case):
                    start=time.monotonic()
                    (run/(marker+"-request")).touch()
                    identifier=name
                    if case=="D12":
                        # System 7045 names the display label on Windows.
                        while time.monotonic()-start < 12:
                            try:
                                actions=json.loads((run/"actions.json").read_text(encoding="utf-8-sig"))
                                if "displayName" in actions:
                                    identifier=actions["displayName"]
                                    assert identifier.startswith(name+"-")
                                    assert actions["serviceAbsent"]
                                    break
                            except (OSError, ValueError):
                                pass
                            page.wait_for_timeout(100)
                        assert identifier!=name
                    checked(page,host,case,rule,eid,"MEDIUM",start,identifier)
            if only == "Sysmon-D01":
                # Secondary independent Sysmon check for D01.
                with ExitStack() as stack:
                    start=time.monotonic()
                    process(stack,"D01")
                    checked(page,host,"Sysmon-D01","Encoded Command","1","HIGH",start)
        finally:
            (run/"stop").touch()
            monitor_stack.close()
            path.unlink(missing_ok=True)
            if indicator:
                key=str(uuid.UUID(indicator["id"]))
                sql("DELETE FROM threat_indicators WHERE id='"+key+"' AND source='LOCAL' AND indicator='"+domain+"'")
            code=p.wait(65)
            if (run/"actions.json").exists():
                info=json.loads((run/"actions.json").read_text(encoding="utf-8-sig"))
                result("windows-actions"+("-"+only if only else ""),name=name,**info)
            assert code==0, f"Check Windows restoration ({code})"
            status=json.loads((evidence/"windows-restore.json").read_text(encoding="utf-8-sig"))
            assert not status["differences"] and not status["listeners"] and not status["ruleCount"]
if __name__=="__main__":
    run_native()
    # Give the independent D01 observation its own monitored session so
    # earlier persistence alerts do not turn this test into a correlation case.
    run_native("Sysmon-D01")
