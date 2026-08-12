from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.auth.dependencies import require_permission
from app.database.session import get_db
from app.models.event import Event
from app.api.dashboard_routes import _lead_visible_to
from app.models.security import InvestigationLead, AttackStory
from app.hunting.hypothesis_engine import list_templates, run_hypothesis
from app.hunting.memory import record_outcome, get_context
from app.detection.gap_analyzer import analyze_gaps
from app.analytics.baseline_drift import snapshot_baseline, check_drift
from app.ai import copilot
from app.database.scoping import _scoped

router = APIRouter(prefix="/api", tags=["hunting-ai"])


# --- Hunt Hypothesis Engine -------------------------------------------------

@router.get("/hunts")
def get_hunt_templates(_user=Depends(require_permission("run_hunts"))):
    return {"templates": list_templates()}


class HuntQueryRequest(BaseModel):
    hypothesis_id: str
    params: dict
    window_hours: int = 72


@router.post("/hunts/query")
def query_hunt(payload: HuntQueryRequest, db: Session = Depends(get_db), user=Depends(require_permission("query_builder"))):
    try:
        return run_hypothesis(db, payload.hypothesis_id, payload.params, payload.window_hours, user.organization_id)
    except ValueError as e:
        raise HTTPException(400, str(e))


# --- Threat Hunt Memory -----------------------------------------------------

class MemoryRecordRequest(BaseModel):
    pattern_signature: str
    outcome: str
    entity_type: str | None = None
    entity_key: str | None = None
    analyst_comment: str | None = None
    related_lead_id: str | None = None


@router.post("/hunt-memory")
def record_hunt_outcome(payload: MemoryRecordRequest, db: Session = Depends(get_db), user=Depends(require_permission("add_notes"))):
    try:
        record = record_outcome(
            db, payload.pattern_signature, payload.outcome, user.organization_id,
            payload.entity_type, payload.entity_key, payload.analyst_comment, payload.related_lead_id,
        )
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"id": record.id, "pattern_signature": record.pattern_signature, "outcome": record.outcome}


@router.get("/hunt-memory")
def get_hunt_memory_context(pattern_signature: str, entity_key: str | None = None, db: Session = Depends(get_db), user=Depends(require_permission("read_dashboard"))):
    context = get_context(db, pattern_signature, user.organization_id, entity_key)
    return context or {"found": False}


# --- Detection Gap Analyzer --------------------------------------------------

@router.get("/detection-gaps")
def get_detection_gaps(window_days: int = 30, db: Session = Depends(get_db), user=Depends(require_permission("read_dashboard"))):
    return analyze_gaps(db, window_days, organization_id=user.organization_id)


# --- Baseline Drift Detection ------------------------------------------------

@router.post("/baseline/snapshot")
def create_baseline_snapshot(host_id: str, window_days: int = 14, db: Session = Depends(get_db), user=Depends(require_permission("run_hunts"))):
    snapshots = snapshot_baseline(db, host_id, user.organization_id, window_days)
    return {"host_id": host_id, "snapshots_created": len(snapshots)}


@router.get("/baseline/drift")
def get_baseline_drift(host_id: str, recent_days: int = 1, db: Session = Depends(get_db), user=Depends(require_permission("read_dashboard"))):
    return check_drift(db, host_id, user.organization_id, recent_days)


# --- Investigation Replay -----------------------------------------------------

@router.get("/leads/{lead_id}/replay")
def get_investigation_replay(lead_id: str, db: Session = Depends(get_db), user=Depends(require_permission("read_dashboard"))):
    lead = _lead_visible_to(_scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id), user).first()
    if not lead:
        raise HTTPException(404, "Lead not found")

    story = (
        _scoped(db.query(AttackStory).filter(AttackStory.id == lead.attack_story_id), AttackStory, user.organization_id).first()
        if lead.attack_story_id
        else None
    )
    event_ids = lead.event_ids or (story.event_sequence if story else [])
    events = _scoped(db.query(Event).filter(Event.id.in_(event_ids)), Event, user.organization_id).order_by(Event.original_timestamp.asc(), Event.ingestion_timestamp.asc()).all()

    return {
        "lead_id": lead.id,
        "total_steps": len(events),
        "steps": [
            {
                "index": i,
                "event_id": e.id,
                "time": e.original_timestamp, "received": e.ingestion_timestamp, "origin": e.metadata_v2,
                "evidence": e.raw_payload_sanitized, "parent": e.process_parent_name,
                "pid": e.process_pid, "parent_pid": e.process_parent_pid, "reasons": e.score_reasons,
                "event_type": e.event_type,
                "event_action": e.event_action,
                "host": e.host_id,
                "user": e.user_id_token,
                "process": e.process_name,
                "destination": e.destination_ip_token,
                "detection_rule": e.detection_rule_name,
                "threat_score": e.threat_score,
                "description": f"{e.event_type}.{e.event_action or ''}".rstrip("."),
            }
            for i, e in enumerate(events)
        ],
    }


# --- AI Threat Hunt Copilot ---------------------------------------------------

@router.get("/ai/status")
def ai_status(_user=Depends(require_permission("read_dashboard"))):
    return {"status": copilot.copilot_status(), "provider": copilot.copilot_provider()}


@router.post("/ai/summarize-lead/{lead_id}")
def ai_summarize_lead(lead_id: str, db: Session = Depends(get_db), user=Depends(require_permission("read_dashboard"))):
    lead = _lead_visible_to(_scoped(db.query(InvestigationLead).filter(InvestigationLead.id == lead_id), InvestigationLead, user.organization_id), user).first()
    if not lead:
        raise HTTPException(404, "Lead not found")
    lead_dict = {c.name: getattr(lead, c.name) for c in lead.__table__.columns}
    return copilot.summarize_lead(lead_dict)


@router.post("/ai/explain-attack-story/{story_id}")
def ai_explain_story(story_id: str, db: Session = Depends(get_db), user=Depends(require_permission("read_dashboard"))):
    story = _scoped(db.query(AttackStory).filter(AttackStory.id == story_id), AttackStory, user.organization_id).first()
    if not story:
        raise HTTPException(404, "Attack story not found")
    story_dict = {c.name: getattr(story, c.name) for c in story.__table__.columns}
    return copilot.explain_attack_story(story_dict)


class HypothesisGenRequest(BaseModel):
    context: str


@router.post("/ai/generate-hypothesis")
def ai_generate_hypothesis(payload: HypothesisGenRequest, _user=Depends(require_permission("run_hunts"))):
    return copilot.generate_hunt_hypothesis(payload.context)
