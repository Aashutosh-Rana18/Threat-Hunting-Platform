import uuid

from sqlalchemy.orm import Session

from app.models.event import Event
from app.models.security import AttackStory, InvestigationLead

STAGE_NARRATIVE = {
    "failed_logins": "Multiple authentication failures observed",
    "successful_auth_after_failures": "Successful authentication followed",
    "rare_process_execution": "Rare process execution detected",
    "suspicious_process_relationship": "Suspicious process relationship identified",
    "unusual_network_communication": "Unusual external communication observed",
    "persistence_behavior": "Persistence-related behavior followed",
}


def build_attack_story(db: Session, correlation: dict, threat_score_result: dict, organization_id: str | None) -> AttackStory:
    events = db.query(Event).filter(Event.id.in_(correlation["event_ids"]), Event.organization_id == organization_id).order_by(Event.original_timestamp.asc(), Event.ingestion_timestamp.asc()).all()
    stage_events = correlation.get("stage_events", {})

    narrative = []
    for stage in correlation["stages"]:
        stage_evs = sorted(stage_events.get(stage, []), key=lambda e: e.original_timestamp)
        stage_time = stage_evs[0].original_timestamp if stage_evs else (events[0].original_timestamp if events else None)
        narrative.append({
            "time": stage_time.isoformat() if stage_time else None,
            "description": STAGE_NARRATIVE.get(stage, stage),
        })

    techniques = sorted({e.attack_technique_id for e in events if e.attack_technique_id})
    tactics = sorted({e.attack_tactic for e in events if e.attack_tactic})

    story = AttackStory(
        id=str(uuid.uuid4()),
        organization_id=organization_id,
        affected_entities=[correlation["host_id"]],
        start_time=correlation["start_time"],
        end_time=correlation["end_time"],
        event_sequence=[e.id for e in events],
        supporting_evidence={"evidence_count": len(events), "stages": correlation["stages"]},
        attack_techniques=list(techniques) or tactics,
        confidence=min(0.5 + 0.1 * len(correlation["stages"]), 0.95),
        threat_score=threat_score_result["threat_score"],
        narrative=sorted(narrative, key=lambda n: n["time"] or ""),
    )
    db.add(story)
    db.flush()
    return story


def create_investigation_lead(db: Session, story: AttackStory, correlation: dict, threat_score_result: dict, organization_id: str | None) -> InvestigationLead:
    # Re-scoped by organization_id for the same reason build_attack_story is:
    # correlation["event_ids"] comes from correlate_host_sequence, which is
    # itself now org-scoped, but re-filtering here means this function stays
    # correct even if called with an unscoped correlation dict from elsewhere.
    events = db.query(Event).filter(Event.id.in_(correlation["event_ids"]), Event.organization_id == organization_id).all()
    hosts = sorted({e.host_id for e in events if e.host_id})
    users = sorted({e.user_id_token for e in events if e.user_id_token})
    processes = sorted({e.process_name for e in events if e.process_name})
    ips = sorted({e.destination_ip_token for e in events if e.destination_ip_token})

    lead = InvestigationLead(
        id=str(uuid.uuid4()),
        organization_id=organization_id,
        title=f"Correlated suspicious activity on {correlation['host_id']}",
        priority=threat_score_result["classification"],
        threat_score=threat_score_result["threat_score"],
        status="NEW",
        affected_hosts=hosts,
        affected_users=users,
        related_processes=processes,
        related_ips=ips,
        attack_techniques=story.attack_techniques,
        evidence_count=len(events),
        attack_story_id=story.id,
        threat_score_explanation=threat_score_result["reasons"],
        first_seen=correlation["start_time"],
        last_seen=correlation["end_time"],
        notes=[],
    )
    db.add(lead)
    db.flush()
    return lead
