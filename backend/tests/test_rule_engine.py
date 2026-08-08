from app.detection.rule_engine import evaluate_rules, seed_default_rules


def test_seed_default_rules_is_idempotent(db_session):
    created_first = seed_default_rules(db_session)
    created_second = seed_default_rules(db_session)
    assert created_first == 5
    assert created_second == 0


def test_encoded_powershell_rule_matches(db_session):
    seed_default_rules(db_session)
    normalized = {
        "event_type": "process",
        "process_name": "powershell.exe",
        "process_command_line_sanitized": "powershell.exe -nop -w hidden -enc SQBFAFgA",
    }
    matches = evaluate_rules(db_session, normalized)
    rule_ids = [m["rule_id"] for m in matches]
    assert "RULE-PS-001" in rule_ids


def test_benign_process_does_not_match(db_session):
    seed_default_rules(db_session)
    normalized = {"event_type": "process", "process_name": "explorer.exe", "process_command_line_sanitized": "explorer.exe"}
    matches = evaluate_rules(db_session, normalized)
    assert matches == []


def test_auth_failure_rule_matches(db_session):
    seed_default_rules(db_session)
    normalized = {"event_type": "authentication", "event_action": "logon_failed"}
    matches = evaluate_rules(db_session, normalized)
    assert any(m["rule_id"] == "RULE-AUTH-001" for m in matches)


def test_suspicious_parent_child_matches(db_session):
    seed_default_rules(db_session)
    normalized = {
        "event_type": "process", "process_name": "powershell.exe", "process_parent_name": "winword.exe",
    }
    matches = evaluate_rules(db_session, normalized)
    assert any(m["rule_id"] == "RULE-PROC-001" for m in matches)
