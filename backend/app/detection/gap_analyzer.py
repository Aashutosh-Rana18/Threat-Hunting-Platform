"""
DetectionGapAnalyzer — compares ATT&CK techniques actually observed in telemetry
against the techniques covered by enabled detection rules, surfacing coverage gaps.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.event import Event
from app.detection.rule_engine import effective_rules
from types import SimpleNamespace


def analyze_gaps(db: Session, window_days: int = 30, organization_id: str | None = None) -> dict:
    since = datetime.now(timezone.utc) - timedelta(days=window_days)

    event_filter = [Event.attack_technique_id.isnot(None), Event.ingestion_timestamp >= since]
    event_filter.append(Event.organization_id == organization_id)

    observed_rows = (
        db.query(Event.attack_technique_id, func.count(Event.id))
        .filter(*event_filter)
        .group_by(Event.attack_technique_id)
        .all()
    )
    observed = {technique: count for technique, count in observed_rows}

    rules = [SimpleNamespace(**r) for r in effective_rules(db, organization_id)]
    covered_techniques = {r.attack_technique_id for r in rules if r.attack_technique_id and r.enabled}
    disabled_coverage = {r.attack_technique_id for r in rules if r.attack_technique_id and not r.enabled}

    detected, weak, no_coverage = [], [], []

    for technique, count in observed.items():
        if technique in covered_techniques:
            detected.append({"technique": technique, "observed_count": count, "status": "DETECTED"})
        elif technique in disabled_coverage:
            weak.append({"technique": technique, "observed_count": count, "status": "WEAK_COVERAGE", "reason": "Matching rule exists but is disabled"})
        else:
            no_coverage.append({"technique": technique, "observed_count": count, "status": "NO_COVERAGE"})

    dormant_rules = []
    for r in rules:
        if not r.enabled or not r.attack_technique_id:
            continue
        fired_filter = [Event.detection_rule_id == r.rule_id, Event.ingestion_timestamp >= since]
        fired_filter.append(Event.organization_id == organization_id)
        fired = db.query(func.count(Event.id)).filter(*fired_filter).scalar() or 0
        if fired == 0:
            dormant_rules.append({"rule_id": r.rule_id, "rule_name": r.rule_name, "attack_technique_id": r.attack_technique_id})

    return {
        "window_days": window_days,
        "detected": sorted(detected, key=lambda x: -x["observed_count"]),
        "weak_coverage": weak,
        "no_coverage": no_coverage,
        "dormant_rules": dormant_rules,
        "total_enabled_rules": len([r for r in rules if r.enabled]),
        "total_techniques_observed": len(observed),
    }
