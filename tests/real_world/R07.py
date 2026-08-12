"""Read-only, 24-hour local QA health and memory observer. No tokens needed."""
import json
from pathlib import Path
import re
import statistics
import subprocess
import time
from datetime import datetime, timezone
import requests

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = 60
HOURS = 24
SERVICES = ("backend", "worker", "postgres", "redis", "frontend", "mailpit")
NAMES = ["sentinelhunt-demo-"+s+"-1" for s in SERVICES]


def utc():
    return datetime.now(timezone.utc).isoformat()


def docker(*args):
    return subprocess.check_output(["docker", *args], cwd=ROOT, text=True, timeout=30).splitlines()


def mem_mib(usage):
    number, unit = re.fullmatch(r"([0-9.]+)([KMG]iB|B|kB)",usage.split("/")[0].strip()).groups()
    return round(float(number)*dict(B=1/1048576, kB=1000/1048576, KiB=1/1024, MiB=1, GiB=1024)[unit],3)


def snapshot():
    records=docker("inspect","--format","{{.Id}} {{.RestartCount}} {{json .State}}", *NAMES)
    state=[]
    if len(records)!=len(NAMES):
        raise RuntimeError("missing service")
    for record in records:
        identity, restarts, payload = record.split(" ",2)
        service=json.loads(payload)
        if service["Status"]!="running" or ("Health" in service and service["Health"]["Status"]!="healthy"):
            raise RuntimeError("service unavailable")
        state.append((identity, restarts, service["StartedAt"]))
    for url in ("http://127.0.0.1:38000/api/health","http://127.0.0.1:35173/"):
        response=requests.get(url,timeout=5,allow_redirects=False)
        if response.status_code!=200:
            raise RuntimeError("HTTP")
    data=[json.loads(x) for x in docker("stats","--no-stream","--format","{{json .}}",*NAMES)]
    by_name={x["Name"]:mem_mib(x["MemUsage"]) for x in data}
    return state,dict(zip(SERVICES,[by_name[n] for n in NAMES]))


def main():
    folder=ROOT/".qa"
    start=time.monotonic()
    start_wall=time.time()
    first=utc()
    series=[]
    initial=None
    failure=None
    path=folder/"R07-status.json"
    with (folder/("R07-"+str(int(start_wall))+".jsonl")).open("x") as output:
        for i in range(60*HOURS+1):
            target=start+i*SAMPLE
            time.sleep(max(0,target-time.monotonic()))
            stamp=utc()
            try:
                if max(time.monotonic()-target,time.time()-start_wall-i*SAMPLE)>SAMPLE:
                    raise RuntimeError("sampling gap")
                state,mem=snapshot()
                if initial is None:
                    initial=state
                if initial!=state:
                    raise RuntimeError("container restarted")
                series.append(mem)
                row=dict(at=stamp,MiB=mem)
            except Exception as exc:
                failure=str(exc) if type(exc) is RuntimeError else type(exc).__name__
                row=dict(at=stamp,error=failure)
            output.write(json.dumps(row)+chr(10))
            output.flush()
            status=dict(start_utc=first,last_utc=stamp,interval_s=SAMPLE,elapsed_s=round(time.monotonic()-start,2),
                        samples=len(series),failure=failure,state="INTERRUPTED" if failure else "RUNNING")
            if series:
                status["latest_MiB"]=series[-1]
                status["hourly_median_MiB"]={s:[statistics.median(x[s] for x in series[k:k+60])
                    for k in range(0,len(series)-59,60)] for s in SERVICES}
            if not failure and i==60*HOURS:
                # Retain the full trend. Any sustained growth warrants manual investigation.
                status["state"]="COMPLETE - review trends"
            tmp=path.with_suffix(".tmp")
            tmp.write_text(json.dumps(status,indent=2))
            tmp.replace(path)
            if failure:
                raise SystemExit(1)


if __name__=="__main__":
    main()
