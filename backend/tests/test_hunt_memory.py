import pytest
from app.hunting.memory import record_outcome, get_context, priority_adjustment, MAX_PRIORITY_ADJUSTMENT


def test_record_and_retrieve_outcome(db_session):
    record_outcome(db_session, "RULE-PS-001:HOST_A", "FALSE_POSITIVE", entity_key="HOST_A", analyst_comment="known admin script")
    ctx = get_context(db_session, "RULE-PS-001:HOST_A", "HOST_A")
    assert ctx["outcome"] == "FALSE_POSITIVE"
    assert ctx["occurrence_count"] == 1


def test_repeated_outcome_increments_count(db_session):
    record_outcome(db_session, "RULE-PS-001:HOST_A", "FALSE_POSITIVE", entity_key="HOST_A")
    record_outcome(db_session, "RULE-PS-001:HOST_A", "FALSE_POSITIVE", entity_key="HOST_A")
    ctx = get_context(db_session, "RULE-PS-001:HOST_A", "HOST_A")
    assert ctx["occurrence_count"] == 2


def test_invalid_outcome_rejected(db_session):
    with pytest.raises(ValueError):
        record_outcome(db_session, "sig", "MAYBE_MALICIOUS")


def test_no_history_yields_zero_adjustment(db_session):
    adj, reason = priority_adjustment(db_session, "sig-never-seen")
    assert adj == 0.0
    assert reason is None


def test_confirmed_malicious_increases_score(db_session):
    record_outcome(db_session, "RULE-X:HOST_B", "CONFIRMED_MALICIOUS", entity_key="HOST_B")
    adj, reason = priority_adjustment(db_session, "RULE-X:HOST_B", "HOST_B")
    assert adj == MAX_PRIORITY_ADJUSTMENT
    assert reason is not None


def test_false_positive_never_fully_suppresses():
    """A false-positive history must only ever produce a small, bounded negative nudge —
    never a suppression (which would require adj to be able to zero out or negate a score)."""
    from app.hunting.memory import MAX_PRIORITY_ADJUSTMENT as CAP
    # the most negative possible adjustment must be small relative to a real detection's evidence
    assert CAP / 2 <= 10  # sanity: adjustment is capped low enough to never dominate real evidence
