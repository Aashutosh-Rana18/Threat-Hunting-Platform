from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator

ALLOWED_EVENT_TYPES = {
    "authentication", "process", "network", "file", "dns", "registry", "scheduled_task", "service",
}
ALLOWED_SOURCE_TYPES = {
    "sysmon", "windows_event_log", "linux_audit", "osquery", "wazuh",
    "zeek", "suricata", "netflow", "pcap_metadata", "manual",
    "process_monitor",  # lightweight cross-platform live agent (no driver install required)
}


class RawTelemetryEvent(BaseModel):
    """Schema-validated shape for any inbound telemetry, before sanitization."""

    source_type: str
    event_type: str
    event_action: Optional[str] = None
    original_timestamp: Optional[datetime] = None

    host_name: Optional[str] = None
    username: Optional[str] = None

    process_pid: Optional[int] = None
    process_name: Optional[str] = None
    command_line: Optional[str] = None
    parent_pid: Optional[int] = None
    parent_name: Optional[str] = None

    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    bytes_sent: Optional[int] = None
    bytes_received: Optional[int] = None

    dns_query: Optional[str] = None

    file_name: Optional[str] = None
    file_sha256: Optional[str] = None

    # Optional: some collectors (e.g. EDR agents with built-in ATT&CK mapping) can tag a
    # technique directly, independent of whether one of our own rules also matches it.
    # This lets the Detection Gap Analyzer see techniques that have NO rule at all, not
    # just techniques our rule engine already covers.
    observed_technique_id: Optional[str] = None
    observed_tactic: Optional[str] = None

    # Set server-side at ingestion time from the authenticated caller's
    # organization -- never trust a client-supplied value for this field.
    organization_id: Optional[str] = None

    extra: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_type")
    @classmethod
    def validate_source(cls, v: str) -> str:
        if v not in ALLOWED_SOURCE_TYPES:
            raise ValueError(f"Unsupported source_type '{v}'")
        return v

    @field_validator("event_type")
    @classmethod
    def validate_event_type(cls, v: str) -> str:
        if v not in ALLOWED_EVENT_TYPES:
            raise ValueError(f"Unsupported event_type '{v}'")
        return v
