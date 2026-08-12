"""
BehaviorCorrelationEngine — links events into a sequence for a host/user within a
rolling time window and detects a configurable set of "story patterns":
  failed_logins -> success -> rare_process -> unusual_network -> persistence
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models.event import Event

DEFAULT_WINDOW_MINUTES = 15
FAILED_LOGIN_THRESHOLD = 3


def get_recent_events_for_host(db: Session, host_id: str, organization_id: str | None, window_minutes: int = DEFAULT_WINDOW_MINUTES, end=None) -> list[Event]:
    end = end or datetime.now(timezone.utc)
    since = end - timedelta(minutes=window_minutes)
    return (
        db.query(Event)
        .filter(Event.host_id == host_id, Event.organization_id == organization_id, Event.original_timestamp.between(since, end))
        .order_by(Event.original_timestamp.asc(), Event.ingestion_timestamp.asc())
        .all()
    )


def correlate_host_sequence(db: Session, host_id: str, organization_id: str | None, window_minutes: int = DEFAULT_WINDOW_MINUTES, end=None) -> dict | None:
    """
    Look for the canonical attack sequence pattern within the window.
    Returns a correlation result with matched stage events, or None if no pattern found.

    organization_id scoping matters here for the same reason it matters
    everywhere else host_id is used as a lookup key: pseudonymization uses one
    global HMAC key, so two different organizations whose telemetry happens to
    reference the same real hostname (e.g. both have a "DESKTOP-01") produce
    the identical host_id token. Without this filter, their events would be
    merged into a single correlated sequence -- inventing a phantom "attack"
    out of two unrelated companies' separate, unrelated activity, and leaking
    one org's process names/IPs/usernames into the other's investigation.
    """
    end = end or datetime.now(timezone.utc)
    events = db.query(Event).filter(
        Event.organization_id == organization_id, Event.host_id == host_id,
        Event.original_timestamp.between(end-timedelta(minutes=window_minutes), end),
        (Event.event_type.in_(["authentication","scheduled_task","registry","service"])) |
        ((Event.event_type == "process") & (Event.statistical_score >= 15)) |
        Event.detection_rule_id.isnot(None) | Event.threat_indicator_match.isnot(None) |
        Event.attack_tactic.isnot(None)
    ).order_by(Event.original_timestamp, Event.ingestion_timestamp).all()
    if not events:
        return None

    failed_logins = [e for e in events if e.event_action == "logon_failed"]
    successes = [e for e in events if e.event_type == "authentication" and e.event_action == "logon_success"]
    rare_processes = [e for e in events if e.event_type == "process" and not e.detection_rule_id and e.statistical_score and e.statistical_score >= 15]
    suspicious_procs = [e for e in events if e.detection_rule_id in ("RULE-PROC-001", "RULE-PS-001")]
    unusual_network = [e for e in events if e.event_type == "network" and (e.threat_indicator_match or e.detection_rule_id == "RULE-NET-001")]
    persistence = [e for e in events if e.event_type in ("scheduled_task", "registry", "service") or e.detection_rule_id == "RULE-PERSIST-001"]

    stages = []
    if len(failed_logins) >= FAILED_LOGIN_THRESHOLD:
        stages.append(("failed_logins", failed_logins))
    if len({f.user_id_token for f in failed_logins if f.user_id_token}) >= 3:
        stages.append(("multiple_accounts_targeted", failed_logins))
    order = {row.id: n for n, row in enumerate(events)}
    successes = [s for s in successes if sum(f.user_id_token == s.user_id_token and order[f.id] < order[s.id]
                                           for f in failed_logins) >= FAILED_LOGIN_THRESHOLD]
    if successes:
        stages.append(("successful_auth_after_failures", successes[:1]))
    if rare_processes:
        stages.append(("rare_process_execution", rare_processes))
    if suspicious_procs:
        stages.append(("suspicious_process_relationship", suspicious_procs))
    if unusual_network:
        stages.append(("unusual_network_communication", unusual_network))
    for tactic in ("Lateral Movement", "Privilege Escalation", "Discovery", "Defense Evasion", "Initial Access"):
        hits = [e for e in events if e.attack_tactic == tactic and e.detection_rule_id != "RULE-SUCCESS"]
        if hits:
            stages.append((tactic, hits))
    if persistence:
        stages.append(("persistence_behavior", persistence))

    # Require at least 3 distinct stage types to call this a correlated behavior
    if len(stages) < 3:
        return None

    all_event_ids = []
    for _, evs in stages:
        all_event_ids.extend([e.id for e in evs])

    event_ids = set(all_event_ids)
    matched = [e for e in events if e.id in event_ids]
    return {
        "host_id": host_id,
        "stages": [name for name, _ in stages],
        "stage_events": {name: evs for name, evs in stages},
        "event_ids": [e.id for e in matched],
        "behavior_score": min(len(stages) * 15, 100),
        "window_minutes": window_minutes,
        "start_time": matched[0].original_timestamp,
        "end_time": matched[-1].original_timestamp,
    }
