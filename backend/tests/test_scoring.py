from app.scoring.engine import compute_threat_score, classify


def test_classification_bands():
    assert classify(10) == "LOW"
    assert classify(35) == "LOW"
    assert classify(55) == "MEDIUM"
    assert classify(75) == "HIGH"
    assert classify(90) == "CRITICAL"


def test_no_evidence_yields_zero_score():
    result = compute_threat_score(None, [], 0, 0, 0, 0, is_recent=False)
    assert result["threat_score"] == 0.0
    assert result["classification"] == "LOW"
    assert result["reasons"] == []


def test_score_always_has_explanation_when_evidence_present():
    result = compute_threat_score(
        ioc_match={"indicator_type": "IPV4", "confidence": 0.9},
        rule_matches=[{"rule_name": "test rule", "severity": "HIGH"}],
        statistical_score=50, anomaly_score=0, behavior_score=0, entity_risk=0,
    )
    assert result["threat_score"] > 0
    assert len(result["reasons"]) >= 2
    for reason in result["reasons"]:
        assert "label" in reason and "points" in reason


def test_score_capped_at_100():
    result = compute_threat_score(
        ioc_match={"indicator_type": "SHA256", "confidence": 1.0},
        rule_matches=[{"rule_name": "critical rule", "severity": "CRITICAL"}],
        statistical_score=100, anomaly_score=100, behavior_score=100, entity_risk=100,
    )
    assert result["threat_score"] <= 100.0


def test_more_evidence_yields_higher_score():
    low = compute_threat_score(None, [], 10, 0, 0, 0, is_recent=False)
    high = compute_threat_score(
        {"indicator_type": "IPV4", "confidence": 0.9},
        [{"rule_name": "r", "severity": "HIGH"}],
        50, 50, 50, 50,
    )
    assert high["threat_score"] > low["threat_score"]


def test_is_event_recent():
    from datetime import datetime, timedelta, timezone
    from app.scoring.engine import is_event_recent

    now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert is_event_recent(now - timedelta(minutes=5), now=now) is True
    assert is_event_recent(now - timedelta(hours=3), now=now) is False
    assert is_event_recent(None, now=now) is False


def test_experimental_flow_has_no_priority_effect():
    for rules in ([],[{"rule_name":"medium","severity":"MEDIUM"}],[{"rule_name":"high","severity":"HIGH"}]):
        reference=compute_threat_score(None,rules,100,0,100,100)
        measured=compute_threat_score(None,rules,100,100,100,100)
        assert measured["classification"]==reference["classification"]
        assert measured["threat_score"]==reference["threat_score"]
        assert any(r["points"]==0 and "Experimental" in r["label"] for r in measured["reasons"])
    assert compute_threat_score(None,[],0,100,0,0)["threat_score"]==0
