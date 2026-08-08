from datetime import datetime, timezone

EVENT_CATEGORY_MAP = {
    "authentication": "identity",
    "process": "process",
    "network": "network",
    "file": "file",
    "dns": "network",
    "registry": "persistence",
    "scheduled_task": "persistence",
    "service": "persistence",
}


def _json_safe(value: dict) -> dict:
    """Recursively convert datetime objects to ISO strings so the dict is safe for a JSON column."""
    safe = {}
    for k, v in value.items():
        if isinstance(v, datetime):
            safe[k] = v.isoformat()
        elif isinstance(v, dict):
            safe[k] = _json_safe(v)
        else:
            safe[k] = v
    return safe


def normalize_event(sanitized: dict, source_type: str, event_type: str, provenance_collector: str) -> dict:
    """Map a sanitized raw dict into fields matching the Event ORM model."""
    now = datetime.now(timezone.utc)
    original_ts = sanitized.get("original_timestamp") or now

    return {
        "event_type": event_type,
        "event_category": EVENT_CATEGORY_MAP.get(event_type, "other"),
        "event_action": sanitized.get("event_action") or event_type,
        "severity": "INFO",
        "original_timestamp": original_ts,
        "source_type": source_type,
        "source_name": provenance_collector,
        "host_id": sanitized.get("host_name"),
        "host_name_token": sanitized.get("host_name"),
        "user_id_token": sanitized.get("username"),
        "process_pid": sanitized.get("process_pid"),
        "process_name": sanitized.get("process_name"),
        "process_command_line_sanitized": sanitized.get("command_line"),
        "process_parent_pid": sanitized.get("parent_pid"),
        "process_parent_name": sanitized.get("parent_name"),
        "source_ip_token": sanitized.get("source_ip"),
        "source_port": sanitized.get("source_port"),
        "destination_ip_token": sanitized.get("destination_ip"),
        "destination_port": sanitized.get("destination_port"),
        "network_protocol": sanitized.get("protocol"),
        "network_bytes_sent": sanitized.get("bytes_sent"),
        "network_bytes_received": sanitized.get("bytes_received"),
        "dns_query": sanitized.get("dns_query"),
        "file_name": sanitized.get("file_name"),
        "file_hash_sha256": sanitized.get("file_sha256"),
        "attack_tactic": sanitized.get("observed_tactic"),
        "attack_technique_id": sanitized.get("observed_technique_id"),
        "provenance_collector": provenance_collector,
        "provenance_original_source": source_type,
        "provenance_processing_steps": ["validated", "sanitized", "normalized"],
        "raw_payload_sanitized": _json_safe(sanitized),
    }
