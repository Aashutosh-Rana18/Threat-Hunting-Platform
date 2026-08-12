"""
ThreatScoringEngine — weighted, explainable evidence combination normalized to 0-100.
Every score returned includes a human-readable reasons list — never an unexplained number.
"""
from datetime import datetime, timedelta, timezone

WEIGHTS = {
    "ioc_match": 20,
    "rule_severity": {"LOW": 5, "MEDIUM": 12, "HIGH": 20, "CRITICAL": 25},
    "statistical_deviation": 15,   # scaled by statistical score/100
    "behavioral_correlation": 20,  # scaled by behavior score/100
    "entity_risk": 12,             # scaled by entity risk/100
    "recency_bonus": 5,
}

# An event is only "recent" (and eligible for the recency bonus) if it was
# observed within this window of the current time. Without this, telemetry
# backfilled or replayed from hours/days ago would get the same "active
# investigation window" bonus as something happening right now.
RECENCY_WINDOW_MINUTES = 15


def is_event_recent(original_timestamp: datetime | None, now: datetime | None = None) -> bool:
    if original_timestamp is None:
        return False
    now = now or datetime.now(timezone.utc)
    if original_timestamp.tzinfo is None:
        original_timestamp = original_timestamp.replace(tzinfo=timezone.utc)
    return (now - original_timestamp) <= timedelta(minutes=RECENCY_WINDOW_MINUTES)


def classify(score: float) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 50:
        return "MEDIUM"
    return "LOW"


def compute_threat_score(
    ioc_match: dict | None,
    rule_matches: list[dict],
    statistical_score: float,
    anomaly_score: float,
    behavior_score: float,
    entity_risk: float,
    is_recent: bool = True,
) -> dict:
    total = 0.0
    reasons = []

    if ioc_match:
        contribution = WEIGHTS["ioc_match"] * ioc_match.get("confidence", 0.5)
        total += contribution
        reasons.append({"label": f"High-confidence IOC match ({ioc_match['indicator_type']})", "points": round(contribution, 1)})

    if rule_matches:
        top_severity = max(rule_matches, key=lambda r: WEIGHTS["rule_severity"].get(r["severity"], 0))
        contribution = WEIGHTS["rule_severity"].get(top_severity["severity"], 0)
        total += contribution
        reasons.append({"label": f"Detection rule matched: {top_severity['rule_name']}", "points": contribution})

    if statistical_score > 0:
        contribution = WEIGHTS["statistical_deviation"] * (statistical_score / 100)
        total += contribution
        reasons.append({"label": "Statistical baseline deviation / rare behavior", "points": round(contribution, 1)})

    if anomaly_score > 0:
        # Keep this signal visible without affecting priority, entity risk or incident severity.
        reasons.append({"label": f"Experimental flow score {anomaly_score:g}/100 (informational)", "points": 0})

    if behavior_score > 0:
        contribution = WEIGHTS["behavioral_correlation"] * (behavior_score / 100)
        total += contribution
        reasons.append({"label": "Multi-event behavioral correlation", "points": round(contribution, 1)})

    if entity_risk > 0:
        contribution = WEIGHTS["entity_risk"] * (entity_risk / 100)
        total += contribution
        reasons.append({"label": "Elevated entity risk score", "points": round(contribution, 1)})

    if is_recent and (ioc_match or rule_matches or behavior_score > 0):
        total += WEIGHTS["recency_bonus"]
        reasons.append({"label": "Recent activity (within active investigation window)", "points": WEIGHTS["recency_bonus"]})

    floor = {"MEDIUM": 50, "HIGH": 70, "CRITICAL": 85}.get(top_severity["severity"], 0) if rule_matches else 0
    total = round(sum(r["points"] for r in reasons), 1)
    final_score = round(max(floor, min(total, 100.0)), 1)
    if final_score != total:
        reasons.append({"label": "Severity minimum" if total < floor else "Score cap", "points": round(final_score - total, 1)})
    return {
        "threat_score": final_score,
        "classification": classify(final_score),
        "reasons": reasons,
    }
