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
from app.analytics import flow
from app.analytics.ml_anomaly import MLAnomalyEngine
from app.threat_intel.connectors import get_all_connector_statuses
from app.security.audit import log_action
from app.detection.alerting import mappings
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
    min_score: float | None = None, host: str | None = Query(None, max_length=64),
    process: str | None = Query(None,max_length=256), after: datetime | None = None,
):
    q = _scoped(db.query(Event), Event, user.organization_id)
    if host:
        q = q.filter(Event.host_id==host)
    if process:
        q = q.filter(Event.process_name==process)
    if after:
        q = q.filter(Event.original_timestamp>=after)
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
                "flow_model": e.flow_model, "anomaly_score": e.anomaly_score,
                "flow_flagged": flow.flagged(e), "score_reasons": e.score_reasons,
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
    include_members: bool = False, technique: str = Query("", max_length=128), search: str = Query("", max_length=256),
    offset: int = Query(0, ge=0), limit: int | None = Query(None, ge=1, le=500),
    after: datetime | None = None, before: datetime | None = None, priority: str | None = None,
):
    q = _scoped(db.query(InvestigationLead), InvestigationLead, user.organization_id)
    q = _lead_visible_to(q, user)
    if status_filter:
        q = q.filter(InvestigationLead.status == status_filter)
    from sqlalchemy import or_, String, cast
    if not include_members:
        q = q.filter(InvestigationLead.incident_id.is_(None))
    if priority:
        q = q.filter(InvestigationLead.priority == priority)
    if after:
        q = q.filter(InvestigationLead.last_seen >= after)
    if before:
        q = q.filter(InvestigationLead.first_seen <= before)
    if technique:
        from app.detection.alerting import TECHNIQUES
        ids = [k for k,v in TECHNIQUES.items() if technique.casefold() in " ".join((k,*v)).casefold()]
        q = q.filter(or_(*[cast(InvestigationLead.attack_techniques, String).icontains(k, autoescape=True)
                           for k in ids + [technique]]))
    if search:
        fields = [InvestigationLead.title, InvestigationLead.affected_hosts, InvestigationLead.affected_users,
                  InvestigationLead.related_ips, InvestigationLead.related_processes, InvestigationLead.attack_techniques]
        terms = [cast(f, String).icontains(search, autoescape=True) for f in fields]
        if len(search) == 64:
            terms.append(db.query(Event.id).filter(Event.organization_id == user.organization_id,
                         Event.file_hash_sha256 == search.lower(), cast(InvestigationLead.event_ids, String).contains(Event.id)
                         ).correlate(InvestigationLead).exists())
        q = q.filter(or_(*terms))
    rows = q.order_by(InvestigationLead.last_seen.desc(), InvestigationLead.id).offset(offset).limit(limit).all()
    return [
        {
            "id": lead.id, "title": lead.title, "priority": lead.priority, "threat_score": lead.threat_score,
            "status": lead.status, "disposition": lead.disposition, "incident_id": lead.incident_id, "affected_hosts": lead.affected_hosts, "affected_users": lead.affected_users,
            "attack_techniques": lead.attack_techniques, "mappings": mappings(lead.attack_techniques), "evidence_count": lead.evidence_count,
            "first_seen": lead.first_seen, "last_seen": lead.last_seen, "assigned_analyst": lead.assigned_analyst,
        }
        for lead in rows
    ]


@router.get("/leads/{lead_id}")
def get_lead(lead_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    q = _scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id)
    lead = _lead_visible_to(q, user).first()
    if not lead:
        raise HTTPException(404, "Lead not found")
    story = _scoped(db.query(AttackStory).filter(AttackStory.id == lead.attack_story_id), AttackStory, user.organization_id).first() if lead.attack_story_id else None
    return {
        "id": lead.id, "title": lead.title, "priority": lead.priority, "threat_score": lead.threat_score,
        "status": lead.status, "disposition": lead.disposition, "incident_id": lead.incident_id, "affected_hosts": lead.affected_hosts, "affected_users": lead.affected_users,
        "related_processes": lead.related_processes, "related_ips": lead.related_ips,
        "attack_techniques": lead.attack_techniques, "mappings": mappings(lead.attack_techniques), "evidence_count": lead.evidence_count,
        "threat_score_explanation": lead.threat_score_explanation,
        "first_seen": lead.first_seen, "last_seen": lead.last_seen,
        "notes": lead.notes, "assigned_analyst": lead.assigned_analyst,
        "attack_story": {
            "id": story.id, "narrative": story.narrative, "event_sequence": story.event_sequence,
            "confidence": story.confidence, "attack_techniques": story.attack_techniques,
        } if story else None,
    }


@router.patch("/leads/{lead_id}/status")
def update_lead_status(lead_id: str, new_status: str, disposition: str | None = None, db: Session = Depends(get_db), user: User = Depends(require_permission("update_lead_status"))):
    if new_status == "TRIAGED":
        new_status = "ACKNOWLEDGED"
    valid = {"NEW", "ACKNOWLEDGED", "INVESTIGATING", "ESCALATED", "CLOSED"}
    if new_status not in valid:
        raise HTTPException(400, f"status must be one of {valid}")
    q = _scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id)
    lead = _lead_visible_to(q, user).first()
    if not lead:
        raise HTTPException(404, "Lead not found")
    if new_status == "CLOSED" and disposition not in {"TRUE_POSITIVE", "FALSE_POSITIVE"}:
        raise HTTPException(422, "Select a true or false positive verdict")
    lead.disposition = disposition if new_status == "CLOSED" else None
    lead.status = new_status
    if new_status == "CLOSED":
        db.query(InvestigationLead).filter_by(organization_id=user.organization_id, incident_id=lead.id).update(
            {"status": "CLOSED", "disposition": disposition})
    log_action(db, user.username, "LEAD_STATUS_CHANGED", target=lead_id, details={"new_status": new_status, "disposition": lead.disposition})
    return {"id": lead.id, "status": lead.status}


@router.patch("/leads/{lead_id}/assign")
def assign_lead(lead_id: str, analyst: str | None = None, db: Session = Depends(get_db), user: User = Depends(require_permission("update_lead_status"))):
    """Assign a lead to an analyst (omit the query param entirely to default to
    the caller -- "assign to me"), or pass analyst="" explicitly to unassign.

    These two cases must be distinguished by `is None` vs `== ""`, not by
    truthiness -- both "omitted" and "explicitly empty" are falsy in Python,
    so `analyst if analyst else user.username` previously collapsed them into
    the same behavior (always self-assign), making it impossible to ever
    clear an assignment. That matters beyond cosmetics: SOC_ANALYST/VIEWER
    only see leads assigned to them or unassigned (see _lead_visible_to), so
    a lead that could never be unassigned again became permanently invisible
    to every analyst except whoever it was last assigned to.
    """
    q = _scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id)
    lead = _lead_visible_to(q, user).first()
    if not lead:
        raise HTTPException(404, "Lead not found")
    if analyst is None:
        lead.assigned_analyst = user.username
    elif analyst == "":
        lead.assigned_analyst = None
    else:
        target = db.query(User).filter_by(username=analyst, organization_id=user.organization_id, is_active=True, is_approved=True).first()
        if not target or target.role == Role.VIEWER:
            raise HTTPException(400, "Choose an active analyst from your organization")
        lead.assigned_analyst = analyst
    db.commit()
    log_action(db, user.username, "LEAD_ASSIGNED", target=lead_id, details={"assigned_analyst": lead.assigned_analyst})
    return {"id": lead.id, "assigned_analyst": lead.assigned_analyst}


@router.post("/leads/{lead_id}/notes")
def add_lead_note(lead_id: str, note: str, db: Session = Depends(get_db), user: User = Depends(require_permission("add_notes"))):
    q = _scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id)
    lead = _lead_visible_to(q, user).first()
    if not lead:
        raise HTTPException(404, "Lead not found")
    notes = list(lead.notes or [])
    notes.append({"author": user.username, "text": note, "at": datetime.now(timezone.utc).isoformat()})
    lead.notes = notes
    db.commit()
    log_action(db, user.username, "LEAD_NOTE_ADDED", target=lead_id)
    return {"id": lead.id, "notes": lead.notes}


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
        rels = db.query(EntityRelationship).filter_by(organization_id=user.organization_id).filter(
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
        rels = db.query(EntityRelationship).filter_by(organization_id=user.organization_id).filter(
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
    rels = db.query(EntityRelationship).filter_by(organization_id=user.organization_id).filter(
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


@router.get("/analytics/flows")
def flow_status(db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    rows = db.query(Event).filter_by(organization_id=user.organization_id, source_type="cicflowmeter").order_by(
        Event.ingestion_timestamp.desc()).limit(20)
    scores = db.query(Event.anomaly_score).filter_by(organization_id=user.organization_id,
        source_type="cicflowmeter", flow_model=flow.VERSION).filter(Event.anomaly_score.isnot(None)).order_by(
        Event.ingestion_timestamp.desc(), Event.id.desc()).limit(400)
    loaded = flow.model() is not None
    return {"status": flow.VERSION if loaded else "ML offline",
            "experimental": True, "threshold": flow.threshold() if loaded else None,
            "drift": flow.score_drift([row[0] for row in scores]) if loaded else {"state": "Unavailable"},
            "flows": [{"host": e.host_id, "score": e.anomaly_score, "time": e.ingestion_timestamp,
                       "flagged": flow.flagged(e)} for e in rows]}


@router.get("/analytics/anomalies")
def get_anomaly_score(host_id: str, db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    engine = MLAnomalyEngine()
    return engine.score_host(db, host_id, user.organization_id)


@router.get("/pipeline/health")
def pipeline_health(db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    bus = get_event_bus()
    from app.models.security import CollectorCredential
    agents = db.query(CollectorCredential).filter_by(organization_id=user.organization_id, revoked=False).all()
    collectors = db.query(CollectorStatus).filter_by(organization_id=user.organization_id).all()
    dead_letter_count = db.query(func.count(DeadLetterEvent.id)).filter(DeadLetterEvent.organization_id == user.organization_id).scalar() or 0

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
        "agents": [{"id": a.id, "source": a.source, "name": a.name, "last_heartbeat": a.heartbeat,
                    "status": "STALE" if a.stale else ("CONNECTED" if a.heartbeat else "WAITING")} for a in agents],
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
    if user.role != Role.ADMIN:
        log_action(db, user.username, "ACCESS_DENIED", target="toggle_collector")
        raise HTTPException(403, "Administrator access required")
    row = db.query(CollectorStatus).filter_by(id=collector_id, organization_id=user.organization_id).first()
    if not row:
        row = CollectorStatus(id=collector_id, organization_id=user.organization_id)
        db.add(row)
    row.enabled = body.enabled
    db.commit()
    log_action(db, user.username, "COLLECTOR_TOGGLED", target=collector_id, details={"enabled": body.enabled})
    return {"id": collector_id, "enabled": row.enabled}

@router.get("/rules")
def list_rules(db: Session = Depends(get_db), user: User = Depends(require_permission("read_dashboard"))):
    from app.detection.rule_engine import effective_rules
    return list(effective_rules(db, user.organization_id))


class RuleChange(BaseModel):
    enabled: bool
    severity: str
    threshold: int | None = None
    window_seconds: int | None = None


@router.patch("/rules/{rule_id}")
def change_rule(rule_id: str, body: RuleChange, db: Session = Depends(get_db),
                user: User = Depends(require_permission("manage_detection_rules"))):
    from app.models.security import RuleOverride
    current = next((r for r in list_rules(db, user) if r["rule_id"] == rule_id), None)
    if not current:
        raise HTTPException(404, "Rule not found")
    if body.severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        raise HTTPException(422, "Invalid severity")
    if rule_id == "RULE-DISCOVERY" and (body.threshold is None or body.threshold > 4):
        raise HTTPException(422, "Only four distinct discovery commands are defined")
    for field, maximum in [("threshold", 65535 if rule_id == "RULE-NET-001" else 1000), ("window_seconds", 86400)]:
        value = getattr(body, field)
        if (value is None) != (current[field] is None) or (value is not None and not 2 <= value <= maximum):
            raise HTTPException(422, f"Invalid {field}")
    from app.models.security import RuleRevision
    db.add(RuleRevision(organization_id=user.organization_id, rule_id=rule_id, version=current["version"] + 1,
                        actor=user.username, snapshot={**current, **body.model_dump(), "version": current["version"]+1}))
    db.merge(RuleOverride(organization_id=user.organization_id, rule_id=rule_id, **body.model_dump()))
    log_action(db, user.username, "RULE_UPDATED", target=rule_id, details=body.model_dump())
    return body


class SuppressRequest(BaseModel):
    event_id: str
    reason: str
    minutes: int


@router.post("/suppressions")
def suppress(body: SuppressRequest, db: Session = Depends(get_db), user=Depends(require_permission("manage_detection_rules"))):
    import hashlib
    from app.models.security import Suppression
    row = db.query(Event).filter_by(organization_id=user.organization_id, id=body.event_id).first()
    if not row:
        raise HTTPException(404, "Unknown event")
    if not row.host_id or not row.process_command_line_sanitized or not row.detection_rule_id:
        raise HTTPException(422, "An observed command, host and rule are required")
    if not 1 <= body.minutes <= 1440 or not 3 <= len(body.reason.strip()) <= 256:
        raise HTTPException(422, "Provide reason and duration from 1 to 1440 minutes")
    item = Suppression(organization_id=user.organization_id, owner=user.username, reason=body.reason.strip(),
                       host=row.host_id, rule_id=row.detection_rule_id,
                       command_digest=hashlib.sha256(row.process_command_line_sanitized.encode()).hexdigest(),
                       expires=datetime.now(timezone.utc)+timedelta(minutes=body.minutes))
    db.add(item)
    db.flush()
    log_action(db, user.username, "SUPPRESSION_CREATED", target=item.id, details=body.model_dump())
    return {"id": item.id, "expires": item.expires, "owner": item.owner}


class IndicatorRequest(BaseModel):
    value: str
    kind: str
    hours: int


@router.post("/indicators")
def indicator(body: IndicatorRequest, db: Session = Depends(get_db), user=Depends(require_permission("manage_detection_rules"))):
    from app.sanitization.engine import SanitizationEngine
    import ipaddress
    import re
    value = body.value.strip().lower().rstrip(".")
    if not 1 <= body.hours <= 8760:
        raise HTTPException(422, "Invalid lifetime")
    if body.kind == "DOMAIN" and re.fullmatch(r"[a-z0-9.-]{1,253}", value):
        value = SanitizationEngine().sanitize({"dns_query": value})[0]["dns_query"]
    elif body.kind == "IPV4":
        try:
            value = str(ipaddress.IPv4Address(value))
        except ValueError:
            raise HTTPException(422, "Invalid IPv4")
        value = SanitizationEngine().sanitize({"destination_ip": value})[0]["destination_ip"]
    elif body.kind != "SHA256" or not re.fullmatch("[a-f0-9]{64}", value):
        raise HTTPException(422, "Invalid local indicator")
    item = ThreatIndicator(organization_id=user.organization_id, source="LOCAL", confidence=1, indicator=value,
                           indicator_type=body.kind, expiration=datetime.now(timezone.utc)+timedelta(hours=body.hours))
    db.add(item)
    db.flush()
    log_action(db, user.username, "INDICATOR_CREATED", target=item.id)
    return {"id": item.id, "expiration": item.expiration}


@router.post("/rules/import")
def import_sigma(body: dict, db: Session = Depends(get_db), user=Depends(require_permission("manage_detection_rules"))):
    """Import the exact-match subset of Sigma JSON (also valid YAML). Fail closed for other semantics."""
    import re
    import uuid
    from app.models.security import DetectionRule, RuleRevision
    fields = {"Image": "process_name", "CommandLine": "process_command_line_sanitized", "ParentImage": "process_parent_name"}
    try:
        if not (set(body) <= {"title", "description", "tags", "logsource", "detection", "level", "falsepositives", "id"}):
            raise ValueError
        if not (body["logsource"] == {"category":"process_creation", "product":"windows"}):
            raise ValueError
        if not (set(body["detection"]) == {"selection","condition"} and body["detection"]["condition"] == "selection"):
            raise ValueError
        selection = body["detection"]["selection"]
        if not (isinstance(selection, dict) and selection and selection.keys() <= fields.keys()):
            raise ValueError
        if not (all(isinstance(v, str) and 0 < len(v) <= 256 and not set("*?").intersection(v) for v in selection.values())):
            raise ValueError
        if not (all("\\" not in v and "/" not in v for k,v in selection.items() if k != "CommandLine")):
            raise ValueError
        level = body["level"].upper()
        if not (level in {"LOW","MEDIUM","HIGH","CRITICAL"} and 1 <= len(body["title"]) <= 128):
            raise ValueError
        if not (all(isinstance(body.get(f,""),str) for f in ("title","description"))):
            raise ValueError
        tag, = body["tags"]
        if not (re.fullmatch(r"attack\.t[0-9]{4}(?:\.[0-9]{3})?", tag)):
            raise ValueError
        if not (isinstance(body["falsepositives"],list) and all(isinstance(x,str) for x in body["falsepositives"])):
            raise ValueError
    except (AssertionError, TypeError, KeyError, AttributeError, ValueError):
        raise HTTPException(422, "Unsupported Sigma process selection")
    conditions = [{"field":"event_type", "op":"eq", "value":"process"}]
    conditions.extend({"field":fields[k], "op":"eq", "value":v} for k,v in selection.items())
    row = DetectionRule(id="SIGMA-"+uuid.uuid4().hex, name=body["title"], description=body.get("description",body["title"]),
                        severity=level, attack_tactic="Imported", attack_technique_id=tag[7:].upper(), enabled=False,
                        version=1, logic=dict(match_all=conditions, false_positives=", ".join(body["falsepositives"])))
    db.add(row)
    db.add(RuleRevision(organization_id=user.organization_id, rule_id=row.id, version=1, snapshot=body, actor=user.username))
    log_action(db, user.username, "SIGMA_IMPORTED_DISABLED", target=row.id)
    return {"id":row.id, "enabled":False}


@router.get("/audit")
def audit_log(target: str | None = None, offset: int = Query(0,ge=0), limit: int = Query(100,ge=1,le=500),
              db: Session = Depends(get_db), user=Depends(require_permission("manage_settings"))):
    from app.models.security import AuditLogEntry
    records = db.query(AuditLogEntry).filter_by(organization_id=user.organization_id)
    if target:
        records = records.filter_by(target=target)
    return [{"at":r.at,"actor":r.actor,"action":r.action,"target":r.target,"details":r.details}
            for r in records.order_by(AuditLogEntry.at.desc()).offset(offset).limit(limit)]
