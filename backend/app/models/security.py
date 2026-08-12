import uuid

from sqlalchemy import Column, String, Float, Integer, Boolean, DateTime, JSON, Text, ForeignKey
from sqlalchemy.sql import func

from app.database.session import Base


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(String(64), primary_key=True)  # e.g. RULE-AUTH-001
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=True)
    logic = Column(JSON, nullable=False)  # simple structured condition (sigma-inspired, not raw code)
    severity = Column(String(16), default="MEDIUM")
    attack_tactic = Column(String(64), nullable=True)
    attack_technique_id = Column(String(16), nullable=True)
    enabled = Column(Boolean, default=True)
    version = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=True, index=True)
    indicator = Column(String(512), nullable=False, index=True)
    indicator_type = Column(String(16), nullable=False)  # IPV4, IPV6, DOMAIN, URL, SHA256, SHA1, MD5
    source = Column(String(64), nullable=False)  # MISP, OTX, ABUSE_CH, VIRUSTOTAL, LAB_TEST
    confidence = Column(Float, default=0.5)
    first_seen = Column(DateTime(timezone=True), server_default=func.now())
    last_seen = Column(DateTime(timezone=True), server_default=func.now())
    expiration = Column(DateTime(timezone=True), nullable=True)
    tags = Column(JSON, nullable=True)
    related_malware = Column(JSON, nullable=True)
    related_campaigns = Column(JSON, nullable=True)


class Entity(Base):
    __tablename__ = "entities"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=True, index=True)
    entity_type = Column(String(16), nullable=False, index=True)  # USER, HOST, PROCESS, IP, DOMAIN, FILE
    entity_key = Column(String(256), nullable=False, index=True)  # token/id used for correlation
    display_label = Column(String(256), nullable=True)
    risk_score = Column(Float, default=0.0)
    last_updated = Column(DateTime(timezone=True), onupdate=func.now(), server_default=func.now())


class EntityRelationship(Base):
    __tablename__ = "entity_relationships"
    organization_id = Column(String(36), ForeignKey("organizations.id"), index=True)

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    source_entity_id = Column(String(36), ForeignKey("entities.id"), index=True)
    target_entity_id = Column(String(36), ForeignKey("entities.id"), index=True)
    relationship_type = Column(String(32), nullable=False)  # LOGGED_INTO, EXECUTED, CONNECTED_TO, RESOLVED_TO, CREATED
    event_id = Column(String(36), ForeignKey("events.id"), nullable=True)
    observed_at = Column(DateTime(timezone=True), server_default=func.now())


class AttackStory(Base):
    __tablename__ = "attack_stories"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=True, index=True)
    affected_entities = Column(JSON, nullable=True)
    start_time = Column(DateTime(timezone=True))
    end_time = Column(DateTime(timezone=True))
    event_sequence = Column(JSON, nullable=False)  # list of event ids in order
    supporting_evidence = Column(JSON, nullable=True)
    attack_techniques = Column(JSON, nullable=True)
    confidence = Column(Float, default=0.0)
    threat_score = Column(Float, default=0.0)
    narrative = Column(JSON, nullable=True)  # list of {time, description}
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class InvestigationLead(Base):
    __tablename__ = "investigation_leads"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=True, index=True)
    disposition = Column(String(16))
    incident_id = Column(String(36), index=True)
    detection_key = Column(String(160), index=True)
    event_ids = Column(JSON, default=list)
    title = Column(String(256), nullable=False)
    priority = Column(String(16), default="MEDIUM")
    threat_score = Column(Float, default=0.0)
    status = Column(String(16), default="NEW")  # NEW, ACKNOWLEDGED, INVESTIGATING, ESCALATED, CLOSED
    affected_hosts = Column(JSON, nullable=True)
    affected_users = Column(JSON, nullable=True)
    related_processes = Column(JSON, nullable=True)
    related_ips = Column(JSON, nullable=True)
    attack_techniques = Column(JSON, nullable=True)
    evidence_count = Column(Integer, default=0)
    attack_story_id = Column(String(36), ForeignKey("attack_stories.id"), nullable=True)
    threat_score_explanation = Column(JSON, nullable=True)
    first_seen = Column(DateTime(timezone=True))
    last_seen = Column(DateTime(timezone=True))
    assigned_analyst = Column(String(64), nullable=True)
    notes = Column(JSON, nullable=True)  # list of {author, text, at}
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AuditLogEntry(Base):
    __tablename__ = "audit_log"
    organization_id = Column(String(36), ForeignKey("organizations.id"), index=True)

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    actor = Column(String(64), nullable=True)
    action = Column(String(128), nullable=False)
    target = Column(String(128), nullable=True)
    details = Column(JSON, nullable=True)
    at = Column(DateTime(timezone=True), server_default=func.now())


class SanitizationAudit(Base):
    __tablename__ = "sanitization_audit"
    organization_id = Column(String(36), ForeignKey("organizations.id"), index=True)

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    event_id = Column(String(36), nullable=False, index=True)
    policy = Column(String(16), nullable=False)
    fields_detected = Column(JSON, nullable=True)
    transformation_type = Column(JSON, nullable=True)  # {field: REDACTED|PSEUDONYMIZED|GENERALIZED}
    processing_result = Column(String(16), default="SUCCESS")
    at = Column(DateTime(timezone=True), server_default=func.now())


class CollectorStatus(Base):
    __tablename__ = "collector_status"
    organization_id = Column(String(36), ForeignKey("organizations.id"), primary_key=True)

    id = Column(String(64), primary_key=True)  # e.g. sysmon, zeek, suricata
    status = Column(String(16), default="DISCONNECTED")  # CONNECTED, DEGRADED, DISCONNECTED, ERROR, NOT_CONFIGURED
    enabled = Column(Boolean, default=True, nullable=False)  # remote on/off switch, controlled from the dashboard
    last_event_at = Column(DateTime(timezone=True), nullable=True)
    last_heartbeat_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)


class HuntMemory(Base):
    """Threat Hunt Memory — remembers investigated patterns and their outcomes."""
    __tablename__ = "hunt_memory"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=True, index=True)
    pattern_signature = Column(String(256), nullable=False, index=True)  # e.g. "RULE-PS-001:HOST"
    entity_type = Column(String(16), nullable=True)
    entity_key = Column(String(256), nullable=True, index=True)
    outcome = Column(String(24), nullable=False)  # CONFIRMED_MALICIOUS, FALSE_POSITIVE, INCONCLUSIVE
    analyst_comment = Column(Text, nullable=True)
    related_lead_id = Column(String(36), nullable=True)
    occurrence_count = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class BaselineSnapshot(Base):
    """Rolling baseline metrics per entity, used for drift detection over time."""
    __tablename__ = "baseline_snapshots"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=True, index=True)
    entity_type = Column(String(16), nullable=False, index=True)
    entity_key = Column(String(256), nullable=False, index=True)
    metric_name = Column(String(64), nullable=False)  # e.g. unique_destinations, event_count
    baseline_value = Column(Float, nullable=False)
    window_start = Column(DateTime(timezone=True), nullable=False)
    window_end = Column(DateTime(timezone=True), nullable=False)
    computed_at = Column(DateTime(timezone=True), server_default=func.now())

class EmailOTP(Base):
    """One-time codes for signup verification, login (default 2nd factor), and password reset."""
    __tablename__ = "email_otps"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    email = Column(String(255), nullable=False, index=True)
    code_hash = Column(String(128), nullable=False)
    purpose = Column(String(20), nullable=False)  # SIGNUP, LOGIN, PASSWORD_RESET
    payload = Column(JSON, nullable=True)  # pending signup data, if purpose == SIGNUP
    expires_at = Column(DateTime(timezone=True), nullable=False)
    attempts = Column(Integer, default=0)
    used = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class RuleOverride(Base):
    __tablename__ = "rule_overrides"
    organization_id = Column(String(36), ForeignKey("organizations.id"), primary_key=True)
    rule_id = Column(String(64), ForeignKey("detection_rules.id"), primary_key=True)
    enabled = Column(Boolean, nullable=False)
    severity = Column(String(16), nullable=False)
    threshold = Column(Integer)
    window_seconds = Column(Integer)


class CollectorCredential(Base):
    __tablename__ = "collector_credentials"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=False, index=True)
    source = Column(String(64), nullable=False)
    name = Column(String(80), nullable=False)
    digest = Column(String(64), nullable=False, unique=True)
    revoked = Column(Boolean, default=False, nullable=False)
    heartbeat = Column(DateTime(timezone=True))
    stale = Column(Boolean, default=False, nullable=False)


class Notification(Base):
    __tablename__ = "notification_outbox"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=False)
    kind = Column(String(16), nullable=False)
    target = Column(String(36), nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    due = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    sent = Column(DateTime(timezone=True))


class Suppression(Base):
    __tablename__ = "suppressions"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=False, index=True)
    owner = Column(String(64), nullable=False)
    reason = Column(String(256), nullable=False)
    rule_id = Column(String(64), nullable=False)
    host = Column(String(64), nullable=False)
    command_digest = Column(String(64), nullable=False)
    expires = Column(DateTime(timezone=True), nullable=False)
    created = Column(DateTime(timezone=True), server_default=func.now())


class RuleRevision(Base):
    __tablename__ = "rule_revisions"
    organization_id = Column(String(36), ForeignKey("organizations.id"), primary_key=True)
    rule_id = Column(String(64), primary_key=True)
    version = Column(Integer, primary_key=True)
    snapshot = Column(JSON, nullable=False)
    actor = Column(String(64), nullable=False)
    created = Column(DateTime(timezone=True), server_default=func.now())
