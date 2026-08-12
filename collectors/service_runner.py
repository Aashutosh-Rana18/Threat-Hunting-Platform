"""Allowlisted, foreground collector entry points for a service manager."""
import os
from pathlib import Path
import subprocess
import sys
from transport import Sender


def command(source):
    base = Path(__file__).resolve().parent
    scripts = {"process_monitor": "live_agent/psutil_agent.py", "syslog":"syslog_collector.py",
               "sysmon":"live_agent/sysmon_agent.py", "windows_event_log":"live_agent/auth_persistence_agent.py",
               "windows_firewall":"windows_firewall.py", "cicflowmeter":"cicflowmeter.py"}
    if source not in scripts:
        raise ValueError("Unsupported service input")
    args = [sys.executable, "-B", str(base / scripts[source])]
    if source == "cicflowmeter":
        args.extend([str(Path(os.environ["THAP_FLOW_FILE"]).resolve(strict=True)), "--follow"])
    return args


def run(source):
    if source != "linux_audit":
        os.execv(sys.executable, command(source))
    import json
    import socket
    from datetime import datetime, timezone
    from linux_agent import linux_event
    sender=Sender(source)
    with subprocess.Popen(["/usr/bin/journalctl","--output=json","--lines=0","--follow","--no-pager",
                           "SYSLOG_IDENTIFIER=sshd","SYSLOG_IDENTIFIER=sudo","SYSLOG_IDENTIFIER=crontab",
                           "SYSLOG_IDENTIFIER=useradd"],stdout=subprocess.PIPE,text=True) as proc:
        for line in proc.stdout:
            row=json.loads(line)
            event=linux_event(row.get("MESSAGE","") if "SYSLOG_IDENTIFIER" not in row else
                              row["SYSLOG_IDENTIFIER"]+": "+str(row.get("MESSAGE","")),socket.gethostname())
            if event:
                event["original_timestamp"]=datetime.fromtimestamp(int(row["__REALTIME_TIMESTAMP"])/1e6,timezone.utc).isoformat()
                event["capture_id"]=row["__CURSOR"][-128:]
                sender.save([event])
    raise RuntimeError("Journal stream ended")


if __name__=="__main__":
    run(sys.argv[1])
