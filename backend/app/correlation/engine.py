"""
BehaviorCorrelationEngine — links events into a sequence for a host/user within a
rolling time window and detects a configurable set of "story patterns":
  failed_logins -> success -> rare_process -> unusual_network -> persistence
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models.event import Event

DEFAULT_WINDOW_MINUTES = 30
FAILED_LOGIN_THRESHOLD = 3


def get_recent_events_for_host(db: Session, host_id: str, window_minutes: int = DEFAULT_WINDOW_MINUTES) -> list[Event]:
    since = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    return (
        db.query(Event)
        .filter(Event.host_id == host_id, Event.ingestion_timestamp >= since)
        .order_by(Event.ingestion_timestamp.asc())
        .all()
    )


def correlate_host_sequence(db: Session, host_id: str, window_minutes: int = DEFAULT_WINDOW_MINUTES) -> dict | None:
    """
    Look for the canonical attack sequence pattern within the window.
    Returns a correlation result with matched stage events, or None if no pattern found.
    """
    events = get_recent_events_for_host(db, host_id, window_minutes)
    if not events:
        return None

    failed_logins = [e for e in events if e.event_action == "logon_failed"]
    successes = [e for e in events if e.event_type == "authentication" and e.event_action == "logon_success"]
    rare_processes = [e for e in events if e.event_type == "process" and e.statistical_score and e.statistical_score >= 15]
    suspicious_procs = [e for e in events if e.detection_rule_id in ("RULE-PROC-001", "RULE-PS-001")]
    unusual_network = [e for e in events if e.event_type == "network" and (e.threat_indicator_match or e.detection_rule_id == "RULE-NET-001")]
    persistence = [e for e in events if e.event_type in ("scheduled_task", "registry", "service") or e.detection_rule_id == "RULE-PERSIST-001"]

    stages = []
    if len(failed_logins) >= FAILED_LOGIN_THRESHOLD:
        stages.append(("failed_logins", failed_logins))
    if successes and failed_logins:
        stages.append(("successful_auth_after_failures", successes[:1]))
    if rare_processes:
        stages.append(("rare_process_execution", rare_processes))
    if suspicious_procs:
        stages.append(("suspicious_process_relationship", suspicious_procs))
    if unusual_network:
        stages.append(("unusual_network_communication", unusual_network))
    if persistence:
        stages.append(("persistence_behavior", persistence))

    # Require at least 3 distinct stage types to call this a correlated behavior
    if len(stages) < 3:
        return None

    all_event_ids = []
    for _, evs in stages:
        all_event_ids.extend([e.id for e in evs])

    return {
        "host_id": host_id,
        "stages": [name for name, _ in stages],
        "stage_events": {name: evs for name, evs in stages},
        "event_ids": all_event_ids,
        "behavior_score": min(len(stages) * 15, 100),
        "window_minutes": window_minutes,
        "start_time": events[0].ingestion_timestamp,
        "end_time": events[-1].ingestion_timestamp,
    }
