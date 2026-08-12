"""
Explainable statistical analytics used ahead of ML anomaly detection.
Every score here has a plain-language explanation — no black boxes.
"""
from datetime import timedelta

import numpy as np
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.event import Event


def zscore(value: float, mean: float, std: float) -> float:
    if std == 0:
        return 0.0
    return (value - mean) / std


def entity_event_frequency(db: Session, entity_field: str, entity_value: str, organization_id: str | None, window_hours: int = 24) -> int:
    """Count events for an entity (e.g. process_name for a host) in the trailing window."""
    since = func.now() - timedelta(hours=window_hours)
    col = getattr(Event, entity_field)
    return (
        db.query(func.count(Event.id))
        .filter(col == entity_value, Event.organization_id == organization_id, Event.ingestion_timestamp >= since)
        .scalar()
        or 0
    )


def peer_baseline(db: Session, entity_field: str, organization_id: str | None, window_hours: int = 24) -> tuple[float, float]:
    """Compute mean/std of event counts across all distinct values of entity_field
    (peer group baseline), scoped to one organization's own fleet. Without this
    scoping, "how rare is this process on our machines" would be computed
    against every other tenant's processes mixed in too -- a big, noisy
    organization's normal traffic could mask a genuinely rare/suspicious
    process on a small organization's fleet, or vice versa."""
    since = func.now() - timedelta(hours=window_hours)
    col = getattr(Event, entity_field)
    rows = (
        db.query(col, func.count(Event.id))
        .filter(Event.ingestion_timestamp >= since, Event.organization_id == organization_id, col.isnot(None))
        .group_by(col)
        .all()
    )
    counts = [r[1] for r in rows]
    if not counts:
        return 0.0, 0.0
    arr = np.array(counts, dtype=float)
    return float(arr.mean()), float(arr.std())


def statistical_score_for_event(db: Session, normalized: dict) -> dict:
    """
    Returns {"score": float 0-100, "explanation": [str, ...]} using rarity/frequency signals.
    Keeps it cheap: only triggers deeper lookups when a process_name is present.
    """
    explanation = []
    score = 0.0
    organization_id = normalized.get("organization_id")

    process_name = normalized.get("process_name")
    if process_name:
        peers = db.info.get("batch_peers")
        if peers is None:
            freq = entity_event_frequency(db, "process_name", process_name, organization_id, window_hours=24)
            mean, std = peer_baseline(db, "process_name", organization_id, window_hours=24)
        else:
            if organization_id not in peers:
                peers[organization_id] = dict(db.query(Event.process_name, func.count()).filter(
                    Event.organization_id == organization_id, Event.process_name.isnot(None),
                    Event.ingestion_timestamp >= func.now() - timedelta(hours=24)).group_by(Event.process_name).all())
            counts = peers[organization_id]
            freq = counts.get(process_name, 0)
            values = np.fromiter(counts.values(), dtype=float)
            mean, std = (values.mean(), values.std()) if values.size else (0, 0)
            counts[process_name] = freq + 1
        z = zscore(freq, mean, std) if std else 0.0
        if freq <= 2:
            score += 15
            explanation.append(f"Rare process execution ({process_name}: {freq} occurrences in 24h)")
        if z > 3:
            score += 20
            explanation.append(f"Execution frequency {z:.1f} std-dev above peer baseline")

    host, user, end = (normalized.get(k) for k in ("host_id", "user_id_token", "original_timestamp"))
    if host and end:
        from datetime import timezone
        histories = db.info.get("batch_history")
        key = organization_id, host, user
        end = end.replace(tzinfo=end.tzinfo or timezone.utc).astimezone(timezone.utc)
        start = end - timedelta(days=7)
        # A late arrival truncates the upper end of the query. Keep using
        # fresh SQL for this key until the batch ends so later rows cannot
        # lose previously seen, newer observations.
        late = histories is not None and key in histories and (
            histories[key] is None or histories[key][0] > end
        )
        if histories is not None and key in histories and not late:
            rows = [r for r in histories[key][1] if start <= r[2] <= end][:1000]
        else:
            if histories is not None and key in histories:
                db.flush()
            prior = db.query(Event.process_name, Event.destination_ip_token, Event.original_timestamp).filter(
                Event.organization_id == organization_id, Event.host_id == host, Event.user_id_token == user,
                Event.original_timestamp.between(start, end)
            ).order_by(Event.original_timestamp.desc()).limit(1000)
            rows = [(p, d, ts.replace(tzinfo=ts.tzinfo or timezone.utc).astimezone(timezone.utc)) for p,d,ts in prior]
        if histories is not None:
            histories[key] = None if late else (end, [(process_name, normalized.get("destination_ip_token"), end), *rows])
        if len(rows) >= 20:
            dest = normalized.get("destination_ip_token")
            hours = [r[2] for r in rows]
            end = end.replace(tzinfo=end.tzinfo or timezone.utc).astimezone(timezone.utc)
            reasons = []
            if process_name and not any(r[0] == process_name for r in rows):
                reasons.append("New process")
            if dest and not any(r[1] == dest for r in rows):
                reasons.append("New destination")
            if (end - hours[-1]).days and all(h.hour != end.hour for h in hours):
                reasons.append("Unusual UTC hour")
            recent_start = end - timedelta(minutes=5)
            recent = sum(h >= recent_start for h in hours)
            windows = max(1, (end-hours[-1]).total_seconds()/300-1)
            if windows >= 10 and recent > max(20, 3*(len(rows)-recent)/windows):
                reasons.append("Unusual five-minute volume")
            explanation.extend(reason + " for this host and account" for reason in reasons)
            score += 5*len(reasons)
    if normalized.get("event_action") == "logon_failed":
        score += 5
        explanation.append("Authentication failure event")

    return {"score": min(score, 100.0), "explanation": explanation}
