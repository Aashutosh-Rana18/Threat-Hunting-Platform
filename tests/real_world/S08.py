"""Test generated canaries only. Never display stored content or log lines."""
from lab import *
import secrets

canary=secrets.token_hex(16)
capture="thap-test-"+uuid.uuid4().hex
data=dict(event_type="process",source_type="manual",host_name=capture,capture_id=capture,
          command_line="application --password "+canary+" --token "+canary,
          extra={"token":canary,"nested":["password="+canary]})
accepted=call("POST","/events/ingest",json=data)
assert accepted["accepted"]
stream_id=accepted["stream_message_id"]
queue=compose("exec","-T","redis","redis-cli","XRANGE","thap:events:raw",stream_id,stream_id)
for _ in range(30):
    stored=sql("SELECT raw_payload_sanitized::text FROM events WHERE metadata_v2->>'capture'='"+capture+"'")
    if stored:
        break
    time.sleep(1)
assert stored and queue and capture in queue
logs=compose("logs","--since","3m","backend","worker")
result("S08",source_ids=[capture],queue_redacted=canary not in queue,db_redacted=canary not in stored,
       log_redacted=canary not in logs,log_window_minutes=3)
assert canary not in queue+stored+logs
