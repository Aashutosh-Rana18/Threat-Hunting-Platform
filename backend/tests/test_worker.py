"""
worker.process_message is the actual end-to-end ingestion pipeline (sanitize ->
normalize -> IOC match -> rule match -> statistical score -> entity graph ->
correlation -> final scoring -> persist -> lead creation -> pubsub publish),
and previously had zero test coverage at all. These tests cover the two bugs
fixed in it:

  - SanitizationAudit.event_id used to be a random UUID unrelated to the
    actual event it documented.
  - Entity risk used to be driven only by the statistical anomaly score,
    ignoring IOC/rule matches that were already computed in the same
    function -- so a confirmed IOC or rule match on an otherwise-normal host
    contributed ~0 to that host's entity risk.
"""
from unittest.mock import patch

import pytest

from app.worker import process_message
from app.detection.rule_engine import seed_default_rules
from app.models.event import Event
from app.models.security import SanitizationAudit, ThreatIndicator, Entity, InvestigationLead


@pytest.fixture(autouse=True)
def _no_real_redis():
    """process_message publishes to Redis pub/sub at the end -- stub that out
    so these tests don't need a live Redis server."""
    with patch("app.worker.publish_update", lambda *a, **k: None):
        yield


def test_process_message_persists_event_without_error(db_session):
    result = process_message(db_session, {
        "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
        "host_name": "WS-01", "username": "alice", "process_name": "notepad.exe",
    })
    assert result["status"] == "PROCESSED"
    event = db_session.query(Event).filter(Event.id == result["event_id"]).first()
    assert event is not None


def test_sanitization_audit_references_the_real_event(db_session):
    """Regression test: SanitizationAudit.event_id must equal the Event it
    actually documents, not an unrelated random UUID."""
    result = process_message(db_session, {
        "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
        "host_name": "WS-01", "username": "alice", "process_name": "notepad.exe",
    })
    event_id = result["event_id"]
    audit = db_session.query(SanitizationAudit).filter(SanitizationAudit.event_id == event_id).first()
    assert audit is not None, "no SanitizationAudit row references the real event's id"


def test_entity_risk_reflects_ioc_match_not_just_statistical_score(db_session):
    """Regression test: a confirmed IOC hit combined with a rule match must
    move entity risk meaningfully above zero, even though the host's
    statistical baseline is unremarkable (first event ever seen for it)."""
    seed_default_rules(db_session)
    db_session.add(ThreatIndicator(
        id="ioc-test-1", indicator="203.0.113.99", indicator_type="IPV4",
        confidence=0.95, source="test",
    ))
    db_session.commit()

    # Matches RULE-NET-001 (high outbound port) AND the seeded IOC.
    result = process_message(db_session, {
        "source_type": "sysmon", "event_type": "network", "event_action": "connection_established",
        "host_name": "WS-EVIDENCE", "username": "alice",
        "destination_ip": "203.0.113.99", "destination_port": 45000,
        "process_name": "malware.exe",
    })
    assert result["status"] == "PROCESSED"

    host_entity = db_session.query(Entity).filter(Entity.entity_type == "HOST").first()
    assert host_entity is not None
    # Before the fix this was ~0.0 (statistical score alone, first-ever event
    # for a brand-new host is never anomalous by definition).
    assert host_entity.risk_score > 0.5


def test_entity_risk_stays_near_zero_for_routine_event(db_session):
    """A single routine event with no IOC/rule match should NOT jump entity
    risk to a meaningful level -- the noise floor should still apply."""
    result = process_message(db_session, {
        "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
        "host_name": "WS-ROUTINE", "username": "bob", "process_name": "explorer.exe",
    })
    assert result["status"] == "PROCESSED"
    # None of the entities touched by this single benign event should have
    # jumped to a meaningful risk score.
    for e in db_session.query(Entity).all():
        assert e.risk_score < 5.0


# --- Cross-tenant isolation in the entity graph / correlation / attack story pipeline ---
#
# Pseudonymization uses one global HMAC key (see app.sanitization.engine), so
# two different organizations whose telemetry happens to reference the same
# real-world identifier -- most commonly a generic hostname like "DESKTOP-01"
# -- produce the identical token. Every lookup keyed on that token (entity
# upsert, correlation, attack-story/lead construction, the hunt query
# builder) must filter by organization_id, or one org's activity silently
# contaminates, gets merged into, or becomes queryable by another org.

def test_entities_are_not_shared_across_organizations_with_same_hostname(db_session):
    process_message(db_session, {
        "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
        "host_name": "DESKTOP-01", "username": "admin", "process_name": "powershell.exe",
        "organization_id": "org-a",
    })
    process_message(db_session, {
        "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
        "host_name": "DESKTOP-01", "username": "admin", "process_name": "mimikatz.exe",
        "organization_id": "org-b",
    })

    hosts = db_session.query(Entity).filter(Entity.entity_type == "HOST").all()
    assert len(hosts) == 2, "each org must get its own Entity row even when the token collides"
    orgs_seen = {h.organization_id for h in hosts}
    assert orgs_seen == {"org-a", "org-b"}

    org_a_hosts = db_session.query(Entity).filter(Entity.entity_type == "HOST", Entity.organization_id == "org-a").all()
    org_b_hosts = db_session.query(Entity).filter(Entity.entity_type == "HOST", Entity.organization_id == "org-b").all()
    assert len(org_a_hosts) == 1
    assert len(org_b_hosts) == 1, "org-b's own host must not be invisible on its own dashboard"


def test_investigation_lead_never_mixes_two_organizations_evidence(db_session):
    """A correlated attack-story/lead built for one org must contain only
    that org's own users/processes/hosts, even if a colliding host_id also
    has unrelated activity from a different org in the same time window."""
    host = "DESKTOP-01"
    for i in range(3):
        process_message(db_session, {
            "source_type": "sysmon", "event_type": "authentication", "event_action": "logon_failed",
            "host_name": host, "username": f"user{i}", "organization_id": "org-a",
        })
    process_message(db_session, {
        "source_type": "sysmon", "event_type": "authentication", "event_action": "logon_success",
        "host_name": host, "username": "admin", "organization_id": "org-a",
    })
    process_message(db_session, {
        "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
        "host_name": host, "username": "admin", "process_name": "powershell.exe", "organization_id": "org-a",
    })
    ev = db_session.query(Event).filter(Event.event_type == "process", Event.organization_id == "org-a").first()
    ev.statistical_score = 20.0
    db_session.commit()
    process_message(db_session, {
        "source_type": "sysmon", "event_type": "network", "event_action": "connection_established",
        "host_name": host, "username": "admin", "destination_ip": "203.0.113.50", "destination_port": 47000,
        "organization_id": "org-a",
    })

    # A different org, same colliding host_id, in the same window.
    process_message(db_session, {
        "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
        "host_name": host, "username": "orgb-secret-user", "process_name": "orgb-confidential-tool.exe",
        "organization_id": "org-b",
    })

    org_a_leads = db_session.query(InvestigationLead).filter(InvestigationLead.organization_id == "org-a").all()
    assert len(org_a_leads) == 1
    lead = org_a_leads[0]
    assert "orgb-confidential-tool.exe" not in (lead.related_processes or [])
    assert not any("orgb" in (u or "") for u in (lead.affected_users or []))

    org_b_leads = db_session.query(InvestigationLead).filter(InvestigationLead.organization_id == "org-b").all()
    assert all("orgb-confidential-tool.exe" not in (lead_b.related_processes or []) or lead_b.organization_id == "org-b" for lead_b in org_b_leads)


def test_hunt_query_builder_cannot_see_another_orgs_evidence(db_session):
    """The hunt hypothesis query builder (run_hypothesis) is a direct,
    user-facing query tool -- it must never return another organization's
    real event evidence for a token that organization doesn't own."""
    from app.hunting.hypothesis_engine import run_hypothesis

    process_message(db_session, {
        "source_type": "sysmon", "event_type": "authentication", "event_action": "logon_failed",
        "host_name": "DESKTOP-01", "username": "orgA-user", "organization_id": "org-a",
    })
    process_message(db_session, {
        "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
        "host_name": "DESKTOP-01", "username": "orgA-user", "process_name": "confidential-org-a-tool.exe",
        "organization_id": "org-a",
    })
    ev = db_session.query(Event).filter(Event.event_type == "process", Event.organization_id == "org-a").first()
    ev.statistical_score = 20.0
    db_session.commit()

    real_token = db_session.query(Event.user_id_token).filter(Event.organization_id == "org-a", Event.event_type == "process").first()[0]

    # org-b probing org-a's real, exact token must get nothing back.
    cross_org_result = run_hypothesis(db_session, "account_compromise", {"user_id_token": real_token}, organization_id="org-b")
    assert cross_org_result["related_processes"] == []
    assert cross_org_result["evidence_found"] == []

    # org-a querying its own token gets its real evidence.
    own_org_result = run_hypothesis(db_session, "account_compromise", {"user_id_token": real_token}, organization_id="org-a")
    assert "confidential-org-a-tool.exe" in own_org_result["related_processes"]


def test_statistical_baseline_does_not_mix_across_organizations(db_session):
    """Regression test for two bugs at once: (1) organization_id used to be
    set on `normalized` AFTER statistical_score_for_event was called, so
    every event's statistical score was computed as if organization_id were
    always None; (2) entity_event_frequency/peer_baseline didn't scope by
    organization_id at all, so one org's process-frequency data leaked into
    another org's "how rare is this on our fleet" baseline."""
    # Org A runs "rare-tool.exe" a lot -- NOT rare for Org A.
    for _ in range(10):
        process_message(db_session, {
            "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
            "host_name": "ORG-A-HOST", "username": "alice", "process_name": "rare-tool.exe",
            "organization_id": "org-a",
        })

    # Org B runs it for the first time -- genuinely rare for Org B, and must
    # be scored as such regardless of how common it is for Org A.
    result = process_message(db_session, {
        "source_type": "sysmon", "event_type": "process", "event_action": "process_start",
        "host_name": "ORG-B-HOST", "username": "bob", "process_name": "rare-tool.exe",
        "organization_id": "org-b",
    })
    event = db_session.query(Event).filter(Event.id == result["event_id"]).first()
    assert event.statistical_score >= 15, (
        "a process seen for the first time in org-b must be scored as rare, "
        "even though org-a runs it constantly"
    )
