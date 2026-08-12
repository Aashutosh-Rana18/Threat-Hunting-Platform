"""Follow Linux auth and cron audit lines from journalctl or tail -F on stdin."""
import os
import re
import socket
import sys
from transport import Sender
from syslog_collector import parse


def linux_event(line, host):
    event = parse(line, host)
    change = re.search(r"crontab(?:\[\d+\])?: \(([^)]+)\) REPLACE", line)
    if change:
        event = dict(event_type="scheduled_task", event_action="task_created", username=change[1])
    created = re.search(r"useradd.*new user: name=([^, ]+)", line)
    if created:
        event = dict(event_type="authentication", event_action="account_created", username=created[1])
    if event:
        event.update(source_type="linux_audit", host_name=host)
    return event


if __name__ == "__main__":
    sender = Sender("linux_audit")
    for line in sys.stdin:
        try:
            sender.save([linux_event(line, socket.gethostname())])
        except ValueError as error:
            print(type(error).__name__, file=sys.stderr)
