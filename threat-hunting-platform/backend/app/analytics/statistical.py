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


def entity_event_frequency(db: Session, entity_field: str, entity_value: str, window_hours: int = 24) -> int:
    """Count events for an entity (e.g. process_name for a host) in the trailing window."""
    since = func.now() - timedelta(hours=window_hours)
    col = getattr(Event, entity_field)
    return (
        db.query(func.count(Event.id))
        .filter(col == entity_value, Event.ingestion_timestamp >= since)
        .scalar()
        or 0
    )


def peer_baseline(db: Session, entity_field: str, window_hours: int = 24) -> tuple[float, float]:
    """Compute mean/std of event counts across all distinct values of entity_field (peer group baseline)."""
    since = func.now() - timedelta(hours=window_hours)
    col = getattr(Event, entity_field)
    rows = (
        db.query(col, func.count(Event.id))
        .filter(Event.ingestion_timestamp >= since, col.isnot(None))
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

    process_name = normalized.get("process_name")
    if process_name:
        freq = entity_event_frequency(db, "process_name", process_name, window_hours=24)
        mean, std = peer_baseline(db, "process_name", window_hours=24)
        z = zscore(freq, mean, std) if std else 0.0
        if freq <= 2:
            score += 15
            explanation.append(f"Rare process execution ({process_name}: {freq} occurrences in 24h)")
        if z > 3:
            score += 20
            explanation.append(f"Execution frequency {z:.1f} std-dev above peer baseline")

    if normalized.get("event_action") == "logon_failed":
        score += 5
        explanation.append("Authentication failure event")

    return {"score": min(score, 100.0), "explanation": explanation}
