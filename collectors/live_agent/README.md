# Endpoint collectors

The [local demo](../../README.md#how-to-test-with-a-sample-alert) works without an endpoint collector. A collector observes activity on an actual computer. Use it only on a host you are authorized to monitor.

| Entry point | Source | Observation method |
| --- | --- | --- |
| psutil_agent.py | process_monitor | Periodic process and connection snapshots |
| sysmon_agent.py | sysmon | Windows Sysmon operational channel |
| auth_persistence_agent.py | windows_event_log | Windows event records for authentication and system changes |

Use the packages in requirements.txt. For each source, enroll a separate credential and supply THAP_API_URL and THAP_INGEST_KEY in the collector process environment. The demo API uses http://127.0.0.1:38000 on the same machine. Remote collectors require HTTPS. Never place a credential in a script or a command line.

The shared transport stores pending events locally. Keep its spool private and let it drain before rotating the key. To retire a collector, stop its process and revoke its credential. Sampling may miss processes that finish between polls. Native channel coverage depends on the logs available to the collector account.
