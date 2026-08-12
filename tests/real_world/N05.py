"""A small, ordinary development session. No downloads or dependency installation on Windows."""
from desktop import *
import shutil

import win32crypt


def native_session():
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
        try:
            for i in range(150):
                if (run/"ready").exists() or p.poll() is not None:
                    break
                time.sleep(1)
            assert (run/"ready").exists(), "No collector readiness"
            print("reader diagnostics", (run/"ready").read_text(),flush=True)
            page.get_by_label("Host",exact=True).fill(host)
            page.wait_for_timeout(800)

            yield host,page
        finally:
            (run/"stop").touch()
            path.unlink(missing_ok=True)
            assert p.wait(90)==0
            status=json.loads((evidence/"windows-restore.json").read_text(encoding="utf-8-sig"))
            assert not status["differences"]


with contextmanager(native_session)() as (host,page),ExitStack() as stack:
    pids={}
    start=time.monotonic()
    for tool,cmd in [
        ("git",["git.exe","status","--short","--untracked-files=all"]),
        ("npm",["npm.cmd","--prefix","frontend","ls","--package-lock-only","--all"]),
        ("pip",[sys.executable,"-m","pip","list","--disable-pip-version-check"]),
        ("docker",DC+["build","frontend"])]:
        cmd[0]=shutil.which(cmd[0])
        env={**os.environ, "npm_config_cache": str(ROOT/".qa"/"npm-cache")}
        env.pop("THAP_TOKEN",None)
        proc=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env,
                              creationflags=subprocess.CREATE_NO_WINDOW)
        stack.callback(stop,proc)
        pids[tool]=proc.pid
        assert proc.wait(timeout=120)==0,tool
    page.wait_for_timeout(15500)
    data=sql("SELECT process_pid,metadata_v2->>'record' FROM events WHERE host_id='"+host+"' AND event_type='process'")
    by_pid={int(line.split("|")[0]):line.split("|")[1] for line in data.splitlines() if line and line.split("|")[0]}
    records={tool:by_pid.get(pid) for tool,pid in pids.items()}
    alarms=[r["id"] for r in call("GET","/leads",params={"search":host,"include_members":"true"}) if r["priority"] in ("HIGH","CRITICAL")]
    result("N05",seconds=round(time.monotonic()-start,2),host=host,source_ids=[v for v in records.values() if v],
           captures=records,high_or_critical=alarms,observed=all(records.values()) and not alarms)
    assert all(records.values()) and not alarms
