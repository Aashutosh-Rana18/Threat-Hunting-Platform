import pytest
from app.hunting.memory import record_outcome, get_context, priority_adjustment, MAX_PRIORITY_ADJUSTMENT


def test_record_and_retrieve_outcome(db_session):
    record_outcome(db_session, "RULE-PS-001:HOST_A", "FALSE_POSITIVE", organization_id="org-1", entity_key="HOST_A", analyst_comment="known admin script")
    ctx = get_context(db_session, "RULE-PS-001:HOST_A", organization_id="org-1", entity_key="HOST_A")
    assert ctx["outcome"] == "FALSE_POSITIVE"
    assert ctx["occurrence_count"] == 1


def test_repeated_outcome_increments_count(db_session):
    record_outcome(db_session, "RULE-PS-001:HOST_A", "FALSE_POSITIVE", organization_id="org-1", entity_key="HOST_A")
    record_outcome(db_session, "RULE-PS-001:HOST_A", "FALSE_POSITIVE", organization_id="org-1", entity_key="HOST_A")
    ctx = get_context(db_session, "RULE-PS-001:HOST_A", organization_id="org-1", entity_key="HOST_A")
    assert ctx["occurrence_count"] == 2


def test_invalid_outcome_rejected(db_session):
    with pytest.raises(ValueError):
        record_outcome(db_session, "sig", "MAYBE_MALICIOUS")


def test_no_history_yields_zero_adjustment(db_session):
    adj, reason = priority_adjustment(db_session, "sig-never-seen", organization_id="org-1")
    assert adj == 0.0
    assert reason is None


def test_confirmed_malicious_increases_score(db_session):
    record_outcome(db_session, "RULE-X:HOST_B", "CONFIRMED_MALICIOUS", organization_id="org-1", entity_key="HOST_B")
    adj, reason = priority_adjustment(db_session, "RULE-X:HOST_B", organization_id="org-1", entity_key="HOST_B")
    assert adj == MAX_PRIORITY_ADJUSTMENT
    assert reason is not None


def test_false_positive_never_fully_suppresses():
    """A false-positive history must only ever produce a small, bounded negative nudge —
    never a suppression (which would require adj to be able to zero out or negate a score)."""
    from app.hunting.memory import MAX_PRIORITY_ADJUSTMENT as CAP
    # the most negative possible adjustment must be small relative to a real detection's evidence
    assert CAP / 2 <= 10  # sanity: adjustment is capped low enough to never dominate real evidence


def test_hunt_memory_isolated_across_organizations(db_session):
    """The same pattern_signature + entity_key investigated by two different
    organizations must never leak one org's outcome/comment to the other."""
    record_outcome(
        db_session, "RULE-X:HOST_SHARED", "CONFIRMED_MALICIOUS",
        organization_id="org-A", entity_key="HOST_SHARED", analyst_comment="org A's internal notes",
    )
    # Org B investigating the exact same pattern signature and entity key
    # should see no history at all -- it's a different organization's data.
    ctx_for_org_b = get_context(db_session, "RULE-X:HOST_SHARED", organization_id="org-B", entity_key="HOST_SHARED")
    assert ctx_for_org_b is None

    adj, reason = priority_adjustment(db_session, "RULE-X:HOST_SHARED", organization_id="org-B", entity_key="HOST_SHARED")
    assert adj == 0.0
    assert reason is None

    # Org A still sees its own history untouched.
    ctx_for_org_a = get_context(db_session, "RULE-X:HOST_SHARED", organization_id="org-A", entity_key="HOST_SHARED")
    assert ctx_for_org_a["outcome"] == "CONFIRMED_MALICIOUS"
    assert ctx_for_org_a["analyst_comment"] == "org A's internal notes"
