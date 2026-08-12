from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from app.analytics import flow
from app.api.ingestion_routes import stream_payload
from app.config import Settings
from app.detection.rule_engine import seed_default_rules
from app.models.event import Event
from app.models.security import InvestigationLead, RuleOverride, AttackStory
from app.schemas.ingestion import RawTelemetryEvent
from app.scoring.engine import classify
from app.worker import process_message


@pytest.fixture
def deliver(db_session):
    seed_default_rules(db_session)
    with patch("app.worker.publish_update"), patch("app.worker.notify_alert"):
        def send(kind, action, **fields):
            event = dict(event_type=kind, event_action=action, source_type="sysmon", host_name="test", username="test", organization_id="A")
            result = process_message(db_session, {**event, **fields})
            return db_session.get(Event, result["event_id"])
        yield send


def test_bands():
    assert list(map(classify, [0,49.9,50,69.9,70,84.9,85,100])) == [
        "LOW","LOW","MEDIUM","MEDIUM","HIGH","HIGH","CRITICAL","CRITICAL"]


def test_failed_login_threshold_respects_org_user_time(deliver, db_session):
    for _ in range(4):
        deliver("authentication", "logon_failed")
    deliver("authentication", "logon_failed", organization_id="B")
    deliver("authentication", "logon_failed", username="another")
    deliver("authentication", "logon_failed", original_timestamp=datetime.now(timezone.utc)-timedelta(minutes=6))
    assert not db_session.query(InvestigationLead).count()
    assert deliver("authentication", "logon_failed").threat_score >= 70
    assert deliver("authentication", "logon_success").threat_score >= 85


def test_weaker_repeats_do_not_reduce_priority(deliver, db_session):
    deliver("process", "sudo_root", process_name="SUDO")
    db_session.add(RuleOverride(organization_id="A", rule_id="RULE-SUDO", severity="MEDIUM", enabled=True))
    db_session.commit()
    deliver("process", "sudo_root", process_name="sudo")
    lead = db_session.query(InvestigationLead).one()
    assert (lead.priority, lead.evidence_count, lead.attack_techniques) == ("HIGH", 2, ["T1548.003"])
    assert sum(r["points"] for r in lead.threat_score_explanation) == pytest.approx(lead.threat_score)
    lead.status = "CLOSED"
    db_session.commit()
    deliver("process", "sudo_root", process_name="sudo")
    assert db_session.query(InvestigationLead).count() == 2


def test_rdp_and_story(deliver, db_session):
    assert deliver("authentication", "rdp_logon_success").attack_technique_id == "T1021.001"
    deliver("process", "sudo_root", process_name="sudo")
    deliver("scheduled_task", "task_created")
    assert len(db_session.query(AttackStory).one().event_sequence) == 3
    assert db_session.query(InvestigationLead).count() == 4
    assert db_session.query(InvestigationLead).filter_by(incident_id=None).count() == 1


def test_override_scope(deliver, db_session):
    db_session.add(RuleOverride(organization_id="A", rule_id="RULE-RDP", severity="HIGH", enabled=False))
    db_session.commit()
    assert not deliver("authentication", "rdp_logon_success").detection_rule_id
    assert deliver("authentication", "rdp_logon_success", organization_id="B").severity == "MEDIUM"


def test_flow_offline_is_null(deliver, monkeypatch, tmp_path):
    monkeypatch.setattr(flow, "MODEL", tmp_path / "missing.joblib")
    features = dict.fromkeys(flow.FEATURES, 1)
    row = deliver("network", "flow", source_type="cicflowmeter", destination_port=1, flow_features=features)
    assert row.anomaly_score is None and row.flow_model is None


def test_stream_has_no_raw_identity_or_nested_secrets():
    payload = stream_payload(RawTelemetryEvent(event_type="network", source_type="sysmon",
        host_name="realhost", username="alice", source_ip="fd00::1234", destination_ip="10.0.0.6",
        command_line='tool --token "hidden text"', extra={"nested": [{"api_key": "hidden"}]}), {"organization_id": "A"})
    for value in ["realhost", "alice", "fd00::1234", "10.0.0.6", "hidden"]:
        assert value not in str(payload)


def test_default_production_settings_rejected():
    with pytest.raises(RuntimeError):
        Settings(ENV="production", JWT_SECRET_KEY="CHANGE_ME_IN_PRODUCTION_ENV_VAR")


def test_v2_risk_and_single_incident(deliver, db_session):
    for _ in range(5):
        deliver("authentication", "logon_failed")
    deliver("authentication", "logon_success")
    deliver("process", "process_created", process_name="PowerShell.EXE", command_line="PowerShell -eNc AAAA")
    deliver("scheduled_task", "task_created")
    deliver("network", "connection_established", destination_ip="192.0.2.20", destination_port=44444)
    incident = db_session.query(InvestigationLead).filter_by(incident_id=None).one()
    assert incident.priority == "CRITICAL" and incident.evidence_count == 9
    assert {"T1110.001","T1078","T1059.001","T1053.005","T1571"} <= set(incident.attack_techniques)
    assert sum(reason["points"] for reason in incident.threat_score_explanation) == pytest.approx(incident.threat_score)


@pytest.mark.parametrize("kind,action,tech", [
    ("authentication","account_created","T1136.001"), ("authentication","admin_added","T1098"),
    ("registry","run_key_set","T1547.001"), ("service","service_installed","T1543.003"),
    ("authentication","audit_cleared","T1070.001")])
def test_os_actions(deliver,kind,action,tech):
    assert deliver(kind,action).attack_technique_id == tech


def test_indicator_expiry(deliver,db_session):
    from app.models.security import ThreatIndicator
    i = ThreatIndicator(organization_id="A", indicator_type="DOMAIN", source="LOCAL", confidence=1,
                        indicator="example.test",expiration=datetime.now(timezone.utc)-timedelta(days=1))
    db_session.add(i)
    db_session.commit()
    assert not deliver("dns","dns_query",dns_query="example.test").threat_indicator_match
    i.expiration = datetime.now(timezone.utc)+timedelta(hours=1)
    db_session.commit()
    assert deliver("dns","dns_query",dns_query="EXAMPLE.test.").attack_technique_id == "T1071.004"


def test_delivery_replay_is_idempotent(db_session,deliver):
    value = {"event_type":"process","event_action":"process_created","source_type":"sysmon","host_name":"demo",
             "capture_id":"unit-1","process_name":"invoice.pdf.exe"}
    payload = stream_payload(RawTelemetryEvent(**value), {"organization_id":"A","collector_id":"c1"})
    first = process_message(db_session,payload)
    assert process_message(db_session,payload) == {"status":"DUPLICATE","event_id":first["event_id"]}
    assert db_session.query(InvestigationLead).one().evidence_count == 1


def test_drift_has_warmup_and_disjoint_windows():
    assert flow.score_drift([7]*399)["state"]=="Insufficient data"
    assert flow.score_drift([10,50,100,0]*100)["psi"]==0
    assert flow.score_drift([100]*200+[0]*200)["state"]=="Review"


def test_discovery_window_counts_distinct_commands(deliver, db_session):
    for command in ("whoami /all", "net user", "net user", "net group"):
        assert not deliver("process","process_created",command_line=command).detection_rule_id
    row=deliver("process","process_created",command_line="systeminfo")
    assert row.detection_rule_id=="RULE-DISCOVERY"
    lead=db_session.query(InvestigationLead).one()
    assert lead.evidence_count==4 and set(lead.attack_techniques)=={"T1082","T1087"}


def test_batch_commit_is_idempotent_and_applies_rules_in_order(db_session):
    from app.worker import store_batch
    seed_default_rules(db_session)
    def fixture(i,kind,action,**kw):
        row=RawTelemetryEvent(source_type="sysmon",event_type=kind,event_action=action,
                              capture_id=str(i),host_name="lab",username="analyst",**kw)
        return str(i), stream_payload(row,{"organization_id":"A","collector_id":"device"})
    rows=[fixture(i,"file","file_created",file_name="safe.txt") for i in range(20)]
    rows.extend(fixture(i,"authentication","logon_failed") for i in range(20,25))
    rows.append(fixture(25,"authentication","logon_success"))
    outputs=store_batch(db_session,rows+[rows[-1]])
    assert len([c for c,_ in outputs if c.endswith(":events")])==26
    assert db_session.query(Event).count()==26
    assert db_session.query(InvestigationLead).filter_by(priority="CRITICAL").count()==1
    assert store_batch(db_session,rows)==[]
    assert db_session.query(Event).count()==26


def test_flow_decision_uses_scoring_time_threshold_if_model_goes_offline():
    row = Event(flow_model=flow.VERSION, anomaly_score=9.0, metadata_v2={"flow_threshold": 9.0})
    with patch("app.analytics.flow.bundle", return_value=None):
        assert flow.flagged(row) is True
        row.anomaly_score = 8.9999
        assert flow.flagged(row) is False
        row.metadata_v2 = {}
        assert flow.flagged(row) is None
        row.flow_model = "cicids2017-v1"
        assert flow.flagged(row) is False
        row.anomaly_score = 50
        assert flow.flagged(row) is True


def test_out_of_order_batch_does_not_discard_newer_history(db_session):
    from app.analytics.statistical import statistical_score_for_event
    now = datetime.now(timezone.utc)
    db_session.info.update(batch_history={}, batch_peers={})
    for i in range(22):
        db_session.add(Event(organization_id="A", host_id="host", user_id_token="user",
                             original_timestamp=now-timedelta(minutes=i), process_name="normal"))
    db_session.flush()
    def score(when):
        return statistical_score_for_event(db_session, dict(
            organization_id="A", host_id="host", user_id_token="user",
            original_timestamp=when, process_name="another"))
    assert "New process for this host and account" in score(now)["explanation"]
    assert "New process for this host and account" not in score(now-timedelta(days=1))["explanation"]
    assert "New process for this host and account" in score(now+timedelta(seconds=1))["explanation"]
