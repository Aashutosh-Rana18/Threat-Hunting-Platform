"""
MLAnomalyEngine — Isolation Forest over behavioral features derived from stored events.

IMPORTANT: this produces an "Anomaly Score" (unsupervised outlier degree), not a
calibrated attack probability. It is explicitly labeled as such everywhere it's surfaced.
"""
from datetime import datetime, timedelta, timezone

import pandas as pd
from sklearn.ensemble import IsolationForest
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.event import Event

FEATURE_COLUMNS = [
    "login_frequency",
    "process_frequency",
    "unique_destinations",
    "failed_auth_count",
    "unusual_hour",
    "connection_volume",
]

MODEL_VERSION = "isoforest-v1"


def _hour_is_unusual(hour: int) -> int:
    # naive business-hours heuristic: 22:00-06:00 flagged as unusual
    return 1 if (hour >= 22 or hour < 6) else 0


def extract_entity_features(db: Session, host_id: str, organization_id: str | None, window_hours: int = 24) -> dict:
    since = datetime.now(timezone.utc) - timedelta(hours=window_hours)

    login_count = db.query(func.count(Event.id)).filter(
        Event.host_id == host_id, Event.organization_id == organization_id, Event.event_type == "authentication",
        Event.ingestion_timestamp >= since,
    ).scalar() or 0

    failed_auth = db.query(func.count(Event.id)).filter(
        Event.host_id == host_id, Event.organization_id == organization_id, Event.event_action == "logon_failed",
        Event.ingestion_timestamp >= since,
    ).scalar() or 0

    process_count = db.query(func.count(Event.id)).filter(
        Event.host_id == host_id, Event.organization_id == organization_id, Event.event_type == "process",
        Event.ingestion_timestamp >= since,
    ).scalar() or 0

    unique_destinations = db.query(func.count(func.distinct(Event.destination_ip_token))).filter(
        Event.host_id == host_id, Event.organization_id == organization_id, Event.event_type == "network",
        Event.ingestion_timestamp >= since,
    ).scalar() or 0

    connection_volume = db.query(func.count(Event.id)).filter(
        Event.host_id == host_id, Event.organization_id == organization_id, Event.event_type == "network",
        Event.ingestion_timestamp >= since,
    ).scalar() or 0

    current_hour = datetime.now(timezone.utc).hour

    return {
        "login_frequency": login_count,
        "process_frequency": process_count,
        "unique_destinations": unique_destinations,
        "failed_auth_count": failed_auth,
        "unusual_hour": _hour_is_unusual(current_hour),
        "connection_volume": connection_volume,
    }


class MLAnomalyEngine:
    """
    Fits Isolation Forest on the feature matrix across all known hosts in the window,
    then scores the target host relative to that population. Requires a minimum
    population size to be meaningful; otherwise reports insufficient data honestly.
    """

    MIN_POPULATION = 5

    def __init__(self, contamination: float = 0.1, random_state: int = 42):
        self.contamination = contamination
        self.random_state = random_state

    def score_host(self, db: Session, host_id: str, organization_id: str | None, window_hours: int = 24) -> dict:
        since = datetime.now(timezone.utc) - timedelta(hours=window_hours)
        host_ids = [
            r[0] for r in db.query(func.distinct(Event.host_id))
            .filter(Event.host_id.isnot(None), Event.organization_id == organization_id, Event.ingestion_timestamp >= since)
            .all()
        ]

        if len(host_ids) < self.MIN_POPULATION:
            return {
                "anomaly_score": None,
                "status": "INSUFFICIENT_DATA",
                "population_size": len(host_ids),
                "model_version": MODEL_VERSION,
                "explanation": [f"Only {len(host_ids)} hosts observed in window; need >= {self.MIN_POPULATION} for a meaningful model."],
            }

        rows = [extract_entity_features(db, h, organization_id, window_hours) for h in host_ids]
        df = pd.DataFrame(rows, columns=FEATURE_COLUMNS)

        model = IsolationForest(contamination=self.contamination, random_state=self.random_state, n_estimators=100)
        model.fit(df.values)

        raw_scores = model.decision_function(df.values)  # higher = more normal
        # normalize to 0-100 where 100 = most anomalous
        normalized = 100 * (raw_scores.max() - raw_scores) / (raw_scores.max() - raw_scores.min() + 1e-9)

        if host_id not in host_ids:
            target_features = extract_entity_features(db, host_id, organization_id, window_hours)
            target_df = pd.DataFrame([target_features], columns=FEATURE_COLUMNS)
            target_raw = model.decision_function(target_df.values)[0]
            target_score = float(100 * (raw_scores.max() - target_raw) / (raw_scores.max() - raw_scores.min() + 1e-9))
            features = target_features
        else:
            idx = host_ids.index(host_id)
            target_score = float(normalized[idx])
            features = rows[idx]

        explanation = []
        if features["failed_auth_count"] > df["failed_auth_count"].mean() + df["failed_auth_count"].std():
            explanation.append("Failed authentication count above population baseline")
        if features["unusual_hour"] == 1:
            explanation.append("Activity occurring during unusual hours")
        if features["unique_destinations"] > df["unique_destinations"].mean() + df["unique_destinations"].std():
            explanation.append("Contacting more unique destinations than peers")
        if not explanation:
            explanation.append("No single feature dominates; anomaly reflects a combination of behaviors")

        return {
            "anomaly_score": round(max(0.0, min(target_score, 100.0)), 2),
            "status": "SCORED",
            "population_size": len(host_ids),
            "model_version": MODEL_VERSION,
            "features": features,
            "explanation": explanation,
        }
