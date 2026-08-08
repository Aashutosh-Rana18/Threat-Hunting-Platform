import pytest
from app.hunting.hypothesis_engine import run_hypothesis, list_templates


def test_list_templates_returns_all_four():
    templates = list_templates()
    ids = {t["id"] for t in templates}
    assert ids == {"account_compromise", "lateral_movement", "data_exfiltration", "persistence_established"}


def test_unknown_hypothesis_raises(db_session):
    with pytest.raises(ValueError):
        run_hypothesis(db_session, "not_a_real_hypothesis", {})


def test_missing_required_param_raises(db_session):
    with pytest.raises(ValueError):
        run_hypothesis(db_session, "account_compromise", {})


def test_account_compromise_runs_with_no_data(db_session):
    result = run_hypothesis(db_session, "account_compromise", {"user_id_token": "USER_TEST"})
    assert result["hypothesis_id"] == "account_compromise"
    assert "confidence" in result
    assert isinstance(result["evidence_found"], list)
    assert isinstance(result["evidence_missing"], list)


def test_lateral_movement_requires_process_name(db_session):
    with pytest.raises(ValueError):
        run_hypothesis(db_session, "lateral_movement", {"user_id_token": "irrelevant"})
