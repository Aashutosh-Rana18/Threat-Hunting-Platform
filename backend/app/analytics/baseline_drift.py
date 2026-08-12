"""
BaselineDriftEngine — snapshots a rolling behavioral baseline per host and later
compares a fresh window against the stored snapshot to detect gradual drift
(e.g. a host that historically contacts 15 destinations/day creeping up to 100).
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.event import Event
from app.models.security import BaselineSnapshot

METRICS = ["unique_destinations", "event_count", "process_count"]
DRIFT_THRESHOLD_RATIO = 1.5  # current/baseline >= this ratio is flagged as drift


def _compute_metric(db: Session, host_id: str, organization_id: str | None, metric: str, start: datetime, end: datetime) -> float:
    if metric == "unique_destinations":
        return float(db.query(func.count(func.distinct(Event.destination_ip_token))).filter(
            Event.host_id == host_id, Event.organization_id == organization_id,
            Event.ingestion_timestamp >= start, Event.ingestion_timestamp < end,
            Event.destination_ip_token.isnot(None),
        ).scalar() or 0)
    if metric == "event_count":
        return float(db.query(func.count(Event.id)).filter(
            Event.host_id == host_id, Event.organization_id == organization_id,
            Event.ingestion_timestamp >= start, Event.ingestion_timestamp < end,
        ).scalar() or 0)
    if metric == "process_count":
        return float(db.query(func.count(func.distinct(Event.process_name))).filter(
            Event.host_id == host_id, Event.organization_id == organization_id,
            Event.ingestion_timestamp >= start, Event.ingestion_timestamp < end,
            Event.process_name.isnot(None),
        ).scalar() or 0)
    raise ValueError(f"Unknown metric {metric}")


def snapshot_baseline(db: Session, host_id: str, organization_id: str | None = None, window_days: int = 14) -> list[BaselineSnapshot]:
    """Computes and stores the current baseline for a host over a trailing window."""
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=window_days)
    snapshots = []
    for metric in METRICS:
        value = _compute_metric(db, host_id, organization_id, metric, start, end)
        # average per day so windows of different lengths remain comparable
        daily_avg = value / max(window_days, 1)
        snap = BaselineSnapshot(
            organization_id=organization_id,
            entity_type="HOST", entity_key=host_id, metric_name=metric,
            baseline_value=daily_avg, window_start=start, window_end=end,
        )
        db.add(snap)
        snapshots.append(snap)
    db.commit()
    return snapshots


def check_drift(db: Session, host_id: str, organization_id: str | None = None, recent_days: int = 1) -> dict:
    """Compares the most recent baseline snapshot per metric against current short-window activity.
    Both the stored baseline and the current-window computation are scoped to
    organization_id so one tenant's behavioral profile is never compared
    against -- or leaked to -- another tenant querying the same host_id."""
    results = []
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=recent_days)

    for metric in METRICS:
        prior = (
            db.query(BaselineSnapshot)
            .filter(
                BaselineSnapshot.entity_key == host_id,
                BaselineSnapshot.organization_id == organization_id,
                BaselineSnapshot.metric_name == metric,
            )
            .order_by(BaselineSnapshot.computed_at.desc())
            .first()
        )
        current_total = _compute_metric(db, host_id, organization_id, metric, start, end)
        current_daily = current_total / max(recent_days, 1)

        if not prior:
            results.append({
                "metric": metric, "previous_baseline": None, "current_value": current_daily,
                "deviation": None, "trend": "NO_BASELINE", "drift_detected": False,
            })
            continue

        deviation = (current_daily - prior.baseline_value) / prior.baseline_value if prior.baseline_value > 0 else (1.0 if current_daily > 0 else 0.0)
        drift = current_daily >= prior.baseline_value * DRIFT_THRESHOLD_RATIO and current_daily > 5
        trend = "INCREASING" if deviation > 0.1 else ("DECREASING" if deviation < -0.1 else "STABLE")

        results.append({
            "metric": metric,
            "previous_baseline": round(prior.baseline_value, 2),
            "current_value": round(current_daily, 2),
            "deviation_pct": round(deviation * 100, 1),
            "trend": trend,
            "drift_detected": drift,
        })

    return {"entity": host_id, "affected_entity_type": "HOST", "metrics": results, "any_drift": any(r.get("drift_detected") for r in results)}
