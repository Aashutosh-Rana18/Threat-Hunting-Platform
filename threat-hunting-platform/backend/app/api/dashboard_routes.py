from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.auth.dependencies import require_permission
from app.database.session import get_db
from app.models.event import Event, DeadLetterEvent
from app.models.security import (
    InvestigationLead, Entity, EntityRelationship, AttackStory, ThreatIndicator, CollectorStatus,
)
from app.models.user import User, Role
from app.ingestion.event_bus import get_event_bus
from app.config import get_settings
from app.analytics.ml_anomaly import MLAnomalyEngine
from app.threat_intel.connectors import get_all_connector_statuses
from app.security.audit import log_action
from app.database.scoping import _scoped

router = APIRouter(prefix="/api", tags=["dashboard"])
settings = get_settings()


def _lead_visible_to(query, user: User):
    """ADMIN and THREAT_HUNTER see every lead in the organization. SOC_ANALYST and
    VIEWER only see leads assigned to them or not yet assigned to anyone -- this is
    the basic employee-level scoping layer on top of organization isolation."""
    role = Role(user.role.value if hasattr(user.role, "value") else user.role)
    if role in (Role.ADMIN, Role.THREAT_HUNTER):
        return query
    return query.filter((InvestigationLead.assigned_analyst == user.username) | (InvestigationLead.assigned_analyst.is_(None)))


@router.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    org_id = user.organization_id
    since = datetime.now(timezone.utc) - timedelta(minutes=1)

    events_processed = _scoped(db.query(func.count(Event.id)), Event, org_id).scalar() or 0
    events_last_minute = _scoped(
        db.query(func.count(Event.id)).filter(Event.ingestion_timestamp >= since), Event, org_id
    ).scalar() or 0

    active_leads = _lead_visible_to(
        _scoped(db.query(func.count(InvestigationLead.id)).filter(InvestigationLead.status != "CLOSED"), InvestigationLead, org_id), user
    ).scalar() or 0
    critical_leads = _lead_visible_to(
        _scoped(
            db.query(func.count(InvestigationLead.id)).filter(InvestigationLead.priority == "CRITICAL", InvestigationLead.status != "CLOSED"),
            InvestigationLead, org_id,
        ), user
    ).scalar() or 0

    high_risk_hosts = _scoped(
        db.query(func.count(Entity.id)).filter(Entity.entity_type == "HOST", Entity.risk_score >= 70), Entity, org_id
    ).scalar() or 0
    high_risk_users = _scoped(
        db.query(func.count(Entity.id)).filter(Entity.entity_type == "USER", Entity.risk_score >= 70), Entity, org_id
    ).scalar() or 0

    ioc_matches = _scoped(
        db.query(func.count(Event.id)).filter(Event.threat_indicator_match.isnot(None)), Event, org_id
    ).scalar() or 0
    active_stories = _scoped(db.query(func.count(AttackStory.id)), AttackStory, org_id).scalar() or 0

    avg_score = _scoped(db.query(func.avg(Event.threat_score)), Event, org_id).scalar() or 0.0
    rules_triggered = _scoped(
        db.query(func.count(Event.id)).filter(Event.detection_rule_id.isnot(None)), Event, org_id
    ).scalar() or 0

    return {
        "events_processed": events_processed,
        "events_per_second": round(events_last_minute / 60, 3),
        "active_investigation_leads": active_leads,
        "critical_leads": critical_leads,
        "high_risk_hosts": high_risk_hosts,
        "high_risk_users": high_risk_users,
        "ioc_matches": ioc_matches,
        "active_attack_stories": active_stories,
        "average_threat_score": round(float(avg_score), 1),
        "detection_rules_triggered": rules_triggered,
        "data_mode": settings.DATA_MODE,
        "sanitization_mode": settings.SANITIZATION_MODE,
    }


@router.get("/events")
def list_events(
    db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard")),
    limit: int = Query(50, le=500), offset: int = 0,
    severity: str | None = None, source_type: str | None = None,
    min_score: float | None = None,
):
    q = _scoped(db.query(Event), Event, user.organization_id)
    if severity:
        q = q.filter(Event.severity == severity)
    if source_type:
        q = q.filter(Event.source_type == source_type)
    if min_score is not None:
        q = q.filter(Event.threat_score >= min_score)
    total = q.count()
    rows = q.order_by(Event.ingestion_timestamp.desc()).offset(offset).limit(limit).all()
    return {
        "total": total, "limit": limit, "offset": offset,
        "items": [
            {
                "id": e.id, "time": e.ingestion_timestamp, "source": e.source_type,
                "host": e.host_id, "user": e.user_id_token, "event_type": e.event_type,
                "event_action": e.event_action, "detection_rule": e.detection_rule_name,
                "threat_score": e.threat_score, "attack_technique": e.attack_technique_id,
                "status": e.processing_status, "severity": e.severity,
                "source_ip": e.source_ip_token, "source_port": e.source_port,
                "destination_ip": e.destination_ip_token, "destination_port": e.destination_port,
                "protocol": e.network_protocol, "process_name": e.process_name,
                "process_command_line": e.process_command_line_sanitized,
                "dns_query": e.dns_query, "file_name": e.file_name,
                "statistical_score": e.statistical_score, "behavior_score": e.behavior_score,
                "entity_risk": e.entity_risk, "threat_indicator_match": e.threat_indicator_match,
                "threat_intelligence_confidence": e.threat_intelligence_confidence,
            }
            for e in rows
        ],
    }


@router.get("/events/{event_id}")
def get_event(event_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    e = _scoped(db.query(Event).filter(Event.id == event_id), Event, user.organization_id).first()
    if not e:
        raise HTTPException(404, "Event not found")
    return {c.name: getattr(e, c.name) for c in e.__table__.columns}


@router.get("/leads")
def list_leads(
    db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard")),
    status_filter: str | None = Query(None, alias="status"),
):
    q = _scoped(db.query(InvestigationLead), InvestigationLead, user.organization_id)
    q = _lead_visible_to(q, user)
    if status_filter:
        q = q.filter(InvestigationLead.status == status_filter)
    rows = q.order_by(InvestigationLead.threat_score.desc()).all()
    return [
        {
            "id": l.id, "title": l.title, "priority": l.priority, "threat_score": l.threat_score,
            "status": l.status, "affected_hosts": l.affected_hosts, "affected_users": l.affected_users,
            "attack_techniques": l.attack_techniques, "evidence_count": l.evidence_count,
            "first_seen": l.first_seen, "last_seen": l.last_seen, "assigned_analyst": l.assigned_analyst,
        }
        for l in rows
    ]


@router.get("/leads/{lead_id}")
def get_lead(lead_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    q = _scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id)
    l = _lead_visible_to(q, user).first()
    if not l:
        raise HTTPException(404, "Lead not found")
    story = db.query(AttackStory).filter(AttackStory.id == l.attack_story_id).first() if l.attack_story_id else None
    return {
        "id": l.id, "title": l.title, "priority": l.priority, "threat_score": l.threat_score,
        "status": l.status, "affected_hosts": l.affected_hosts, "affected_users": l.affected_users,
        "related_processes": l.related_processes, "related_ips": l.related_ips,
        "attack_techniques": l.attack_techniques, "evidence_count": l.evidence_count,
        "threat_score_explanation": l.threat_score_explanation,
        "first_seen": l.first_seen, "last_seen": l.last_seen,
        "notes": l.notes, "assigned_analyst": l.assigned_analyst,
        "attack_story": {
            "id": story.id, "narrative": story.narrative, "event_sequence": story.event_sequence,
            "confidence": story.confidence, "attack_techniques": story.attack_techniques,
        } if story else None,
    }


@router.patch("/leads/{lead_id}/status")
def update_lead_status(lead_id: str, new_status: str, db: Session = Depends(get_db), user: User = Depends(require_permission("update_lead_status"))):
    valid = {"NEW", "TRIAGED", "INVESTIGATING", "ESCALATED", "CLOSED"}
    if new_status not in valid:
        raise HTTPException(400, f"status must be one of {valid}")
    q = _scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id)
    l = _lead_visible_to(q, user).first()
    if not l:
        raise HTTPException(404, "Lead not found")
    l.status = new_status
    db.commit()
    log_action(db, user.username, "LEAD_STATUS_CHANGED", target=lead_id, details={"new_status": new_status})
    return {"id": l.id, "status": l.status}


@router.patch("/leads/{lead_id}/assign")
def assign_lead(lead_id: str, analyst: str | None = None, db: Session = Depends(get_db), user: User = Depends(require_permission("update_lead_status"))):
    """Assign a lead to an analyst (defaults to the caller — "assign to me"), or pass
    analyst=null/omit the query param entirely with an empty string to unassign."""
    q = _scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id)
    l = _lead_visible_to(q, user).first()
    if not l:
        raise HTTPException(404, "Lead not found")
    l.assigned_analyst = analyst if analyst else user.username
    db.commit()
    log_action(db, user.username, "LEAD_ASSIGNED", target=lead_id, details={"assigned_analyst": l.assigned_analyst})
    return {"id": l.id, "assigned_analyst": l.assigned_analyst}


@router.post("/leads/{lead_id}/notes")
def add_lead_note(lead_id: str, note: str, db: Session = Depends(get_db), user: User = Depends(require_permission("add_notes"))):
    q = _scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id)
    l = _lead_visible_to(q, user).first()
    if not l:
        raise HTTPException(404, "Lead not found")
    notes = l.notes or []
    notes.append({"author": user.username, "text": note, "at": datetime.now(timezone.utc).isoformat()})
    l.notes = notes
    db.commit()
    return {"id": l.id, "notes": l.notes}


@router.get("/entities")
def list_entities(db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard")), entity_type: str | None = None):
    q = _scoped(db.query(Entity), Entity, user.organization_id)
    if entity_type:
        q = q.filter(Entity.entity_type == entity_type)
    rows = q.order_by(Entity.risk_score.desc()).limit(200).all()
    return [{"id": e.id, "type": e.entity_type, "key": e.entity_key, "label": e.display_label, "risk_score": e.risk_score} for e in rows]


@router.get("/entities/graph")
def get_entity_graph(
    db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard")),
    limit: int = Query(60, le=300), min_risk: float = 0.0, center_entity_id: str | None = None,
):
    org_id = user.organization_id
    if center_entity_id:
        center = _scoped(db.query(Entity).filter(Entity.id == center_entity_id), Entity, org_id).first()
        if not center:
            raise HTTPException(404, "Entity not found")
        rels = db.query(EntityRelationship).filter(
            (EntityRelationship.source_entity_id == center_entity_id) | (EntityRelationship.target_entity_id == center_entity_id)
        ).all()
        entity_ids = {center_entity_id}
        for r in rels:
            entity_ids.add(r.source_entity_id)
            entity_ids.add(r.target_entity_id)
        entities = _scoped(db.query(Entity).filter(Entity.id.in_(entity_ids)), Entity, org_id).all()
    else:
        entities = _scoped(
            db.query(Entity).filter(Entity.risk_score >= min_risk), Entity, org_id
        ).order_by(Entity.risk_score.desc()).limit(limit).all()
        entity_ids = {e.id for e in entities}
        rels = db.query(EntityRelationship).filter(
            EntityRelationship.source_entity_id.in_(entity_ids), EntityRelationship.target_entity_id.in_(entity_ids),
        ).all()

    entity_ids_set = {e.id for e in entities}
    nodes = [
        {"id": e.id, "type": e.entity_type, "label": e.display_label, "risk_score": e.risk_score}
        for e in entities
    ]
    edges = [
        {"id": r.id, "source": r.source_entity_id, "target": r.target_entity_id, "relationship": r.relationship_type}
        for r in rels
        if r.source_entity_id in entity_ids_set and r.target_entity_id in entity_ids_set
    ]
    return {"nodes": nodes, "edges": edges}


@router.get("/entities/{entity_id}")
def get_entity(entity_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    e = _scoped(db.query(Entity).filter(Entity.id == entity_id), Entity, user.organization_id).first()
    if not e:
        raise HTTPException(404, "Entity not found")
    rels = db.query(EntityRelationship).filter(
        (EntityRelationship.source_entity_id == entity_id) | (EntityRelationship.target_entity_id == entity_id)
    ).all()
    neighbors = []
    for r in rels:
        other_id = r.target_entity_id if r.source_entity_id == entity_id else r.source_entity_id
        other = _scoped(db.query(Entity).filter(Entity.id == other_id), Entity, user.organization_id).first()
        if other:
            neighbors.append({"id": other.id, "type": other.entity_type, "label": other.display_label, "relationship": r.relationship_type, "risk_score": other.risk_score})
    return {"id": e.id, "type": e.entity_type, "key": e.entity_key, "label": e.display_label, "risk_score": e.risk_score, "neighbors": neighbors}


@router.get("/attack-stories")
def list_attack_stories(db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    rows = _scoped(db.query(AttackStory), AttackStory, user.organization_id).order_by(AttackStory.created_at.desc()).limit(100).all()
    return [{"id": s.id, "affected_entities": s.affected_entities, "start_time": s.start_time, "end_time": s.end_time, "confidence": s.confidence, "threat_score": s.threat_score, "attack_techniques": s.attack_techniques} for s in rows]


@router.get("/attack-stories/{story_id}")
def get_attack_story(story_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    s = _scoped(db.query(AttackStory).filter(AttackStory.id == story_id), AttackStory, user.organization_id).first()
    if not s:
        raise HTTPException(404, "Attack story not found")
    return {c.name: getattr(s, c.name) for c in s.__table__.columns}


@router.get("/threat-intelligence")
def list_threat_intel(db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    rows = _scoped(db.query(ThreatIndicator), ThreatIndicator, user.organization_id).order_by(ThreatIndicator.last_seen.desc()).limit(200).all()
    return {
        "connector_status": get_all_connector_statuses(),
        "indicators": [
            {"id": i.id, "indicator": i.indicator, "type": i.indicator_type, "source": i.source, "confidence": i.confidence, "first_seen": i.first_seen, "last_seen": i.last_seen}
            for i in rows
        ],
    }


@router.get("/analytics/anomalies")
def get_anomaly_score(host_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    engine = MLAnomalyEngine()
    return engine.score_host(db, host_id)


@router.get("/pipeline/health")
def pipeline_health(db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    bus = get_event_bus()
    collectors = db.query(CollectorStatus).all()  # collector status is org-agnostic (single deployment view)
    dead_letter_count = db.query(func.count(DeadLetterEvent.id)).scalar() or 0

    now = datetime.now(timezone.utc)
    collector_payload = []
    for c in collectors:
        effective_status = c.status
        if c.status == "CONNECTED" and c.last_event_at:
            last_event_at = c.last_event_at if c.last_event_at.tzinfo else c.last_event_at.replace(tzinfo=timezone.utc)
            age_seconds = (now - last_event_at).total_seconds()
            if age_seconds > settings.COLLECTOR_STALE_THRESHOLD_SECONDS:
                effective_status = "DEGRADED"
        collector_payload.append({
            "id": c.id, "status": effective_status, "reported_status": c.status,
            "enabled": c.enabled, "last_event_at": c.last_event_at, "error": c.error_message,
        })

    return {
        "redis_connected": bus.ping(),
        "stream_length": bus.stream_length(settings.EVENT_STREAM_NAME),
        "pending_messages": bus.pending_count(settings.EVENT_STREAM_NAME, settings.EVENT_STREAM_CONSUMER_GROUP),
        "dead_letter_events": dead_letter_count,
        "collectors": collector_payload,
        "data_mode": settings.DATA_MODE,
    }


class CollectorToggleRequest(BaseModel):
    enabled: bool


@router.post("/collectors/{collector_id}/toggle")
def toggle_collector(
    collector_id: str, body: CollectorToggleRequest, db: Session = Depends(get_db),
    user: User = Depends(require_permission("read_dashboard")),
):
    """
    Dashboard Start/Stop button. Flips the remote on/off switch an already-running
    agent polls on its own machine -- this does not, and cannot, launch or kill a
    process on that machine directly (no web app can reach across that boundary).
    """
    row = db.query(CollectorStatus).filter(CollectorStatus.id == collector_id).first()
    if not row:
        row = CollectorStatus(id=collector_id)
        db.add(row)
    row.enabled = body.enabled
    db.commit()
    return {"id": collector_id, "enabled": row.enabled}