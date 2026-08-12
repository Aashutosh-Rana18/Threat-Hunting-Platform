"""Security, Task Scheduler, PowerShell Operational and System channels."""
from sysmon_agent import run

if __name__ == "__main__":
    run("windows_event_log")
