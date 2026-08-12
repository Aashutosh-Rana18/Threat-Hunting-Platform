"""Short-lived elevated reader of native channels for Windows verification."""
from pathlib import Path
import sys
import os
import json
import time
import win32crypt
import logging

root = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(root/"collectors"))
from live_agent import sysmon_agent as agent
from transport import Sender


def main():
    folder = root/".qa"/"thap-test-state"
    data = json.loads(win32crypt.CryptUnprotectData((folder/"session.bin").read_bytes(),None,None,None,0)[1])
    run = folder/data["name"]
    os.environ.update(THAP_API_URL="http://127.0.0.1:38000", THAP_SPOOL=str(run),THAP_HOST_ALIAS=data["name"])
    senders = {}
    for source in ("sysmon","windows_event_log"):
        os.environ["THAP_INGEST_KEY"] = data[source]
        senders[source] = Sender(source)
    begin=time.monotonic()
    errors={}
    while time.monotonic()-begin < 135:
        for channel in agent.CHANNELS:
            try:
                agent.poll(channel,senders["sysmon" if channel==agent.SYSMON_CHANNEL else "windows_event_log"])
            except Exception as exc:
                errors[channel]=[type(exc).__name__,getattr(exc,"winerror",None)]
        if not (run/"ready").exists():
            (run/"ready").write_text(json.dumps(errors))
        if (run/"stop").exists():
            time.sleep(1)
            break
        time.sleep(.7)
    (run/"watch-results.json").write_text(json.dumps(errors))


if __name__=="__main__":
    main()
