import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

from app.ingestion.event_bus import RedisStreamsEventBus


def test_publish_serializes_datetime_payload_without_error():
    """Regression test: a validated RawTelemetryEvent's model_dump() includes a real
    datetime object for original_timestamp. json.dumps() must handle this (via
    default=str) or every event carrying a timestamp silently fails to publish —
    exactly what happened with the live psutil_agent.py collector."""
    bus = RedisStreamsEventBus.__new__(RedisStreamsEventBus)  # bypass __init__ (no real redis needed)
    bus.client = MagicMock()

    payload = {
        "source_type": "process_monitor",
        "original_timestamp": datetime(2026, 7, 21, 3, 6, 8, tzinfo=timezone.utc),
        "process_name": "bash",
    }

    bus.publish("thap:events:raw", payload)

    assert bus.client.xadd.called
    stream_arg, fields_arg = bus.client.xadd.call_args[0]
    assert stream_arg == "thap:events:raw"
    decoded = json.loads(fields_arg["data"])
    assert decoded["process_name"] == "bash"
    assert "2026-07-21" in decoded["original_timestamp"]


def test_publish_handles_none_timestamp():
    bus = RedisStreamsEventBus.__new__(RedisStreamsEventBus)
    bus.client = MagicMock()
    bus.publish("thap:events:raw", {"original_timestamp": None, "process_name": "x"})
    fields_arg = bus.client.xadd.call_args[0][1]
    decoded = json.loads(fields_arg["data"])
    assert decoded["original_timestamp"] is None
