from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator, model_validator
from app.analytics.features import FEATURES
import math

ALLOWED_EVENT_TYPES = {
    "authentication", "process", "network", "file", "dns", "registry", "scheduled_task", "service",
}
ALLOWED_SOURCE_TYPES = {
    "windows_firewall", "sysmon", "windows_event_log", "linux_audit", "osquery", "wazuh",
    "cicflowmeter", "syslog", "zeek", "suricata", "netflow", "pcap_metadata", "manual",
    "process_monitor",  # lightweight cross-platform live agent (no driver install required)
}


class RawTelemetryEvent(BaseModel):
    """Schema-validated shape for any inbound telemetry, before sanitization."""

    capture_id: str | None = Field(None, max_length=128)
    source_event_id: str | None = Field(None, max_length=100)
    channel: str | None = Field(None, max_length=100)
    source_type: str
    event_type: str
    event_action: Optional[str] = Field(None, max_length=128)
    original_timestamp: Optional[datetime] = None

    host_name: Optional[str] = Field(None, max_length=256)
    username: Optional[str] = Field(None, max_length=256)

    process_pid: Optional[int] = Field(None, ge=0, le=2147483647)
    process_name: Optional[str] = Field(None, max_length=256)
    command_line: Optional[str] = Field(None, max_length=32768)
    parent_pid: Optional[int] = Field(None, ge=0, le=2147483647)
    parent_name: Optional[str] = Field(None, max_length=256)

    source_ip: Optional[str] = Field(None, max_length=128)
    source_port: Optional[int] = Field(None, ge=0, le=65535)
    destination_ip: Optional[str] = Field(None, max_length=128)
    destination_port: Optional[int] = Field(None, ge=0, le=65535)
    protocol: Optional[str] = Field(None, max_length=16)
    bytes_sent: Optional[int] = Field(None, ge=0, le=2147483647)
    bytes_received: Optional[int] = Field(None, ge=0, le=2147483647)

    dns_query: Optional[str] = Field(None, max_length=256)

    file_name: Optional[str] = Field(None, max_length=256)
    file_sha256: Optional[str] = Field(None, max_length=64)

    # Optional: some collectors (e.g. EDR agents with built-in ATT&CK mapping) can tag a
    # technique directly, independent of whether one of our own rules also matches it.
    # This lets the Detection Gap Analyzer see techniques that have NO rule at all, not
    # just techniques our rule engine already covers.
    observed_technique_id: Optional[str] = Field(None, max_length=16)
    observed_tactic: Optional[str] = Field(None, max_length=64)

    # Set server-side at ingestion time from the authenticated caller's
    # organization -- never trust a client-supplied value for this field.
    organization_id: Optional[str] = None

    flow_features: dict[str, float] | None = None

    @model_validator(mode="after")
    def check_flow(self):
        if self.source_type == "cicflowmeter" or self.flow_features is not None:
            f = self.flow_features or {}
            if self.event_type != "network" or set(f) != set(FEATURES) or any(
                not math.isfinite(v) or not 0 <= v <= 1e18 for v in f.values()
            ):
                raise ValueError("Complete, finite CICFlowMeter features required")
            if self.destination_port != f["Destination Port"] or self.destination_port > 65535:
                raise ValueError("Destination port must match flow")
        return self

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
