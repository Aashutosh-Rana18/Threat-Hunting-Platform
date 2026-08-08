from datetime import datetime, timedelta, timezone
import uuid

from app.detection.gap_analyzer import analyze_gaps
from app.detection.rule_engine import seed_default_rules
from app.models.event import Event
from app.models.security import BaselineSnapshot
from app.analytics.baseline_drift import check_drift, snapshot_baseline


def _make_event(**overrides) -> Event:
    defaults = dict(
        id=str(uuid.uuid4()), event_type="process", event_category="process",
        source_type="lab-generator", ingestion_timestamp=datetime.now(timezone.utc),
    )
    defaults.update(overrides)
    return Event(**defaults)


def test_gap_analyzer_flags_uncovered_technique(db_session):
    seed_default_rules(db_session)
    db_session.add(_make_event(attack_technique_id="T9999"))  # not covered by any seeded rule
    db_session.commit()

    result = analyze_gaps(db_session, window_days=30)
    no_coverage_ids = [g["technique"] for g in result["no_coverage"]]
    assert "T9999" in no_coverage_ids


def test_gap_analyzer_flags_detected_technique(db_session):
    seed_default_rules(db_session)
    db_session.add(_make_event(attack_technique_id="T1059.001"))  # covered by RULE-PS-001
    db_session.commit()

    result = analyze_gaps(db_session, window_days=30)
    detected_ids = [g["technique"] for g in result["detected"]]
    assert "T1059.001" in detected_ids


def test_normalization_passes_through_collector_tagged_technique():
    from app.normalization.engine import normalize_event
    normalized = normalize_event(
        {"observed_technique_id": "T1055", "observed_tactic": "Defense Evasion"},
        source_type="wazuh", event_type="file", provenance_collector="wazuh",
    )
    assert normalized["attack_technique_id"] == "T1055"
    assert normalized["attack_tactic"] == "Defense Evasion"


def test_gap_analyzer_flags_technique_with_no_rule_at_all(db_session):
    """A technique tagged by a collector directly (no rule fired) must still surface as
    NO_COVERAGE — this is the whole point of collector-tagged technique hints."""
    seed_default_rules(db_session)
    db_session.add(_make_event(attack_technique_id="T1055", detection_rule_id=None))
    db_session.commit()

    result = analyze_gaps(db_session, window_days=30)
    no_coverage_ids = [g["technique"] for g in result["no_coverage"]]
    assert "T1055" in no_coverage_ids


def test_baseline_drift_reports_no_baseline_when_none_stored(db_session):
    result = check_drift(db_session, "HOST_NEW", recent_days=1)
    assert all(m["trend"] == "NO_BASELINE" for m in result["metrics"])
    assert result["any_drift"] is False


def test_baseline_snapshot_and_drift_detection(db_session):
    host = "HOST_DRIFT_TEST"
    # simulate a low historical baseline stored directly
    now = datetime.now(timezone.utc)
    db_session.add(BaselineSnapshot(
        entity_type="HOST", entity_key=host, metric_name="event_count",
        baseline_value=2.0, window_start=now - timedelta(days=14), window_end=now,
    ))
    for m in ("unique_destinations", "process_count"):
        db_session.add(BaselineSnapshot(
            entity_type="HOST", entity_key=host, metric_name=m,
            baseline_value=1.0, window_start=now - timedelta(days=14), window_end=now,
        ))
    db_session.commit()

    # simulate a big spike in current activity — 20 events today, 6x the daily baseline of 2
    for _ in range(20):
        db_session.add(_make_event(host_id=host, ingestion_timestamp=now))
    db_session.commit()

    result = check_drift(db_session, host, recent_days=1)
    event_count_metric = next(m for m in result["metrics"] if m["metric"] == "event_count")
    assert event_count_metric["drift_detected"] is True
    assert result["any_drift"] is True
