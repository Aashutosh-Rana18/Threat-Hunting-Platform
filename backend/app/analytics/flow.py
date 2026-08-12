"""Shared CICFlowMeter schema. Only load a trusted, locally trained artifact."""
from functools import lru_cache
from pathlib import Path
import logging
import json
import hashlib
import joblib
import numpy as np
from app.analytics.features import FEATURES

VERSION = "cicids2017-days-v4"
MODEL = Path(__file__).resolve().parents[2] / "models" / (VERSION + ".joblib")


@lru_cache(maxsize=1)
def _load(path, modified):
    try:
        manifest=json.loads(path.with_suffix(".json").read_text())
        if hashlib.sha256(path.read_bytes()).hexdigest() != manifest["sha256"]:
            raise ValueError("Artifact does not match training manifest")
        data = joblib.load(path)
        if data["version"] == VERSION and tuple(data["features"]) == FEATURES:
            if data["columns"] == list(range(len(FEATURES))) and 0 < data["threshold"] <= 100:
                return data
    except Exception:
        logging.exception("Unable to load CICIDS flow model")
    return None


def bundle():
    try:
        return _load(MODEL, MODEL.stat().st_mtime_ns)
    except OSError:
        return None


def model():
    current=bundle()
    return current["model"] if current else None


def threshold():
    current=bundle()
    return current["threshold"] if current else None


def flagged(event):
    if not event.flow_model or event.anomaly_score is None:
        return None
    # Historic v1 predictions retain the original 50-point operating threshold.
    cutoff = (event.metadata_v2 or {}).get("flow_threshold")
    if cutoff is None:
        cutoff = threshold() if event.flow_model == VERSION else 50
    return event.anomaly_score >= cutoff if cutoff is not None else None


def score_flow(features):
    forest = model()
    if forest is None:
        return None
    row = np.array([[features[k] for k in FEATURES]], dtype=np.float32)
    return round(float(forest.predict_proba(row)[0, 1]) * 100, 4)


def score_drift(scores):
    """Compare two disjoint windows of scores, newest first, for one model version."""
    if len(scores) < 400:
        return {"state": "Insufficient data", "samples": len(scores), "required": 400}
    bins = np.linspace(0, 100, 11)
    def proportions(values):
        counts = np.histogram(values, bins=bins)[0] + .5
        return counts/counts.sum()
    recent, previous = proportions(scores[:200]), proportions(scores[200:400])
    psi = float(np.sum((recent-previous)*np.log(recent/previous)))
    return {"state": "Review" if psi >= .2 else "Stable", "psi": round(psi, 4),
            "samples": 400, "window": 200, "threshold": .2}
