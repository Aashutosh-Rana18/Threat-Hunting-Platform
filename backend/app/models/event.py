import uuid

from sqlalchemy import Column, String, Float, Integer, DateTime, JSON, Text, ForeignKey
from sqlalchemy.sql import func

from app.database.session import Base


class Event(Base):
    """Vendor-neutral normalized security event (ECS/OCSF-inspired)."""

    __tablename__ = "events"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=True, index=True)

    # event.*
    event_type = Column(String(64), index=True)          # e.g. authentication, process, network, file, dns
    event_category = Column(String(64), index=True)
    event_action = Column(String(128))
    severity = Column(String(16), default="INFO")

    original_timestamp = Column(DateTime(timezone=True), nullable=True)
    collection_timestamp = Column(DateTime(timezone=True), server_default=func.now())
    ingestion_timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    schema_version = Column(String(16), default="1.0")
    processing_status = Column(String(32), default="RECEIVED", index=True)
    # RECEIVED -> VALIDATED -> SANITIZED -> NORMALIZED -> ENRICHED -> ANALYZED -> STORED
    # or -> DEAD_LETTER

    # source.*
    source_type = Column(String(64))   # sysmon, zeek, suricata, wazuh, osquery, lab-generator ...
    source_name = Column(String(128))

    # host.*
    host_id = Column(String(64), index=True, nullable=True)
    host_name_token = Column(String(128), nullable=True)

    # user.*
    user_id_token = Column(String(128), index=True, nullable=True)

    # process.*
    process_pid = Column(Integer, nullable=True)
    process_name = Column(String(256), nullable=True)
    process_command_line_sanitized = Column(Text, nullable=True)
    process_parent_pid = Column(Integer, nullable=True)
    process_parent_name = Column(String(256), nullable=True)

    # network.*
    source_ip_token = Column(String(128), nullable=True, index=True)
    source_port = Column(Integer, nullable=True)
    destination_ip_token = Column(String(128), nullable=True, index=True)
    destination_port = Column(Integer, nullable=True)
    network_protocol = Column(String(16), nullable=True)
    network_bytes_sent = Column(Integer, nullable=True)
    network_bytes_received = Column(Integer, nullable=True)

    # dns.*
    dns_query = Column(String(256), nullable=True)

    # file.*
    file_name = Column(String(256), nullable=True)
    file_hash_sha256 = Column(String(64), nullable=True, index=True)

    # threat.*
    threat_indicator_match = Column(String(64), nullable=True)
    threat_intelligence_confidence = Column(Float, nullable=True)

    # detection.*
    detection_rule_id = Column(String(64), nullable=True)
    detection_rule_name = Column(String(128), nullable=True)

    # attack.*
    attack_tactic = Column(String(64), nullable=True)
    attack_technique_id = Column(String(16), nullable=True)

    # analytics.*
    statistical_score = Column(Float, default=0.0)
    anomaly_score = Column(Float, nullable=True)
    metadata_v2 = Column(JSON)
    score_reasons = Column(JSON)
    flow_model = Column(String(64))
    behavior_score = Column(Float, default=0.0)
    entity_risk = Column(Float, default=0.0)
    threat_score = Column(Float, default=0.0)

    # sanitization.*
    sanitization_policy = Column(String(16), nullable=True)
    sanitization_fields_redacted = Column(JSON, nullable=True)

    # provenance.*
    provenance_collector = Column(String(64), nullable=True)
    provenance_original_source = Column(String(64), nullable=True)
    provenance_processing_steps = Column(JSON, nullable=True)

    # raw payload retained only in LAB/BALANCED contexts per policy, sanitized
    raw_payload_sanitized = Column(JSON, nullable=True)

    data_mode = Column(String(16), default="LIVE")  # LIVE | REPLAY | LAB


class DeadLetterEvent(Base):
    __tablename__ = "dead_letter_events"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), index=True)
    raw_payload = Column(JSON, nullable=True)
    error_reason = Column(Text, nullable=True)
    failed_at = Column(DateTime(timezone=True), server_default=func.now())
    source_type = Column(String(64), nullable=True)
