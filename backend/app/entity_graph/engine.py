from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.security import Entity, EntityRelationship

# Entity risk must reflect RECENT, ELEVATED behavior -- not raw event volume.
# Without decay, any sufficiently busy (but benign) host/user eventually
# saturates to max risk purely from routine telemetry, and every one of ITS
# future events then inherits an inflated entity_risk contribution forever.
# Two corrections:
#   1. Exponential decay -- risk accumulated from old activity fades over time
#      if nothing new escalates it (half-life below).
#   2. Noise floor -- only the portion of an event's own threat_score ABOVE the
#      MODERATE classification threshold (30, see scoring/engine.py) counts
#      meaningfully toward entity risk. Routine LOW-severity telemetry (the
#      overwhelming majority of events on any active host) contributes next
#      to nothing, so it cannot accumulate its way to saturation by volume alone.
RISK_DECAY_HALF_LIFE_SECONDS = 4 * 60 * 60  # 4 hours
NOISE_FLOOR_SCORE = 30.0


def _decayed_risk(current: float, last_updated: datetime | None) -> float:
    if not current or not last_updated:
        return current or 0.0
    now = datetime.now(timezone.utc)
    if last_updated.tzinfo is None:
        last_updated = last_updated.replace(tzinfo=timezone.utc)
    elapsed_seconds = (now - last_updated).total_seconds()
    if elapsed_seconds <= 0:
        return current
    half_lives_elapsed = elapsed_seconds / RISK_DECAY_HALF_LIFE_SECONDS
    return current * (0.5 ** half_lives_elapsed)


def _risk_delta_for_event(threat_score: float) -> float:
    if threat_score <= NOISE_FLOOR_SCORE:
        return threat_score * 0.005  # routine/background telemetry -- near-zero contribution
    return (threat_score - NOISE_FLOOR_SCORE) * 0.3  # only the excess above the noise floor counts


def upsert_entity(db: Session, entity_type: str, entity_key: str, organization_id: str | None, display_label: str | None = None) -> Entity:
    """Looks up (or creates) an Entity scoped to organization_id. Without this
    scoping, two different organizations whose telemetry happens to reference
    the same entity_key -- e.g. two unrelated companies each having a machine
    literally named "DESKTOP-01", which is common -- would silently share one
    Entity row: one org's risk score gets contaminated by the other org's
    activity, and the second org's own dashboard would show nothing for that
    host at all, since it isn't the entity's "owner"."""
    cache = db.info.get("batch_entities")
    identity = organization_id, entity_type, entity_key
    if cache is not None and identity in cache:
        return cache[identity]
    entity = (
        db.query(Entity)
        .filter(Entity.entity_type == entity_type, Entity.entity_key == entity_key, Entity.organization_id == organization_id)
        .first()
    )
    if not entity:
        entity = Entity(
            entity_type=entity_type, entity_key=entity_key, organization_id=organization_id,
            display_label=display_label or entity_key, risk_score=0.0,
        )
        db.add(entity)
        db.flush()
    if cache is not None:
        cache[identity] = entity
    return entity


def link_entities(db: Session, source: Entity, target: Entity, relationship_type: str, event_id: str | None = None) -> None:
    seen = db.info.get("batch_links")
    if seen is not None:
        identity = source.organization_id, source.id, target.id, relationship_type
        if identity in seen:
            return
        seen.add(identity)
    existing = (
        db.query(EntityRelationship)
        .filter(
            EntityRelationship.organization_id == source.organization_id,
            EntityRelationship.source_entity_id == source.id,
            EntityRelationship.target_entity_id == target.id,
            EntityRelationship.relationship_type == relationship_type,
        )
        .first()
    )
    if not existing:
        db.add(EntityRelationship(organization_id=source.organization_id,
            source_entity_id=source.id, target_entity_id=target.id,
            relationship_type=relationship_type, event_id=event_id,
        ))


def bump_risk(db: Session, entity: Entity, delta: float) -> None:
    decayed_current = _decayed_risk(entity.risk_score or 0.0, entity.last_updated)
    entity.risk_score = min(100.0, decayed_current + delta)
    entity.last_updated = datetime.now(timezone.utc)


def update_graph_for_event(db: Session, normalized: dict, event_id: str, threat_score: float, organization_id: str | None = None) -> dict:
    """
    Build/refresh entity nodes and relationships implied by a normalized event.
    Returns the max entity risk touched, for use by the scoring engine.
    """
    risk_delta = _risk_delta_for_event(threat_score)
    touched_entities = []

    user_entity = host_entity = process_entity = src_ip_entity = dst_ip_entity = domain_entity = None

    if normalized.get("user_id_token"):
        user_entity = upsert_entity(db, "USER", normalized["user_id_token"], organization_id)
        bump_risk(db, user_entity, risk_delta)
        touched_entities.append(user_entity)

    if normalized.get("host_id"):
        host_entity = upsert_entity(db, "HOST", normalized["host_id"], organization_id)
        bump_risk(db, host_entity, risk_delta)
        touched_entities.append(host_entity)

    if normalized.get("process_name") and host_entity:
        process_entity = upsert_entity(db, "PROCESS", f"{normalized['host_id']}:{normalized['process_name']}", organization_id, normalized["process_name"])
        bump_risk(db, process_entity, risk_delta)
        touched_entities.append(process_entity)

    if normalized.get("destination_ip_token"):
        dst_ip_entity = upsert_entity(db, "IP", normalized["destination_ip_token"], organization_id)
        bump_risk(db, dst_ip_entity, risk_delta)
        touched_entities.append(dst_ip_entity)

    if normalized.get("source_ip_token"):
        src_ip_entity = upsert_entity(db, "IP", normalized["source_ip_token"], organization_id)
        bump_risk(db, src_ip_entity, risk_delta)
        touched_entities.append(src_ip_entity)

    if normalized.get("dns_query"):
        domain_entity = upsert_entity(db, "DOMAIN", normalized["dns_query"], organization_id)
        bump_risk(db, domain_entity, risk_delta)
        touched_entities.append(domain_entity)

    if normalized.get("file_hash_sha256"):
        file_entity = upsert_entity(db, "FILE", normalized["file_hash_sha256"], organization_id)
        bump_risk(db, file_entity, risk_delta)
        touched_entities.append(file_entity)

    if user_entity and host_entity:
        link_entities(db, user_entity, host_entity, "LOGGED_INTO", event_id)
    if host_entity and process_entity:
        link_entities(db, host_entity, process_entity, "EXECUTED", event_id)
    if process_entity and dst_ip_entity:
        link_entities(db, process_entity, dst_ip_entity, "CONNECTED_TO", event_id)
    if dst_ip_entity and domain_entity:
        link_entities(db, dst_ip_entity, domain_entity, "RESOLVED_TO", event_id)
    if src_ip_entity and host_entity:
        link_entities(db, src_ip_entity, host_entity, "CONNECTED_TO", event_id)

    if "batch_entities" not in db.info:
        db.flush()
    max_risk = max((e.risk_score for e in touched_entities), default=0.0)
    return {"max_entity_risk": max_risk, "touched_entity_ids": [e.id for e in touched_entities]}
