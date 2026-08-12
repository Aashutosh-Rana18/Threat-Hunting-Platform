from app.detection.rule_engine import evaluate_rules, seed_default_rules


def test_seed_default_rules_is_idempotent(db_session):
    created_first = seed_default_rules(db_session)
    created_second = seed_default_rules(db_session)
    from app.detection.rule_engine import DEFAULT_RULES
    assert created_first == len(DEFAULT_RULES) == 25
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


def test_suspicious_tld_dns_query_matches(db_session):
    seed_default_rules(db_session)
    normalized = {"event_type": "dns", "dns_query": "totally-legit-update.tk"}
    matches = evaluate_rules(db_session, normalized)
    assert any(m["rule_id"] == "RULE-DNS-001" for m in matches)


def test_ordinary_dns_query_does_not_match(db_session):
    seed_default_rules(db_session)
    normalized = {"event_type": "dns", "dns_query": "www.google.com"}
    matches = evaluate_rules(db_session, normalized)
    assert matches == []


def test_dynamic_dns_query_matches(db_session):
    seed_default_rules(db_session)
    normalized = {"event_type": "dns", "dns_query": "attacker-c2.duckdns.org"}
    matches = evaluate_rules(db_session, normalized)
    assert any(m["rule_id"] == "RULE-DNS-002" for m in matches)


def test_executable_download_matches(db_session):
    seed_default_rules(db_session)
    normalized = {"event_type": "file", "event_action": "file_downloaded", "file_name": "totally-not-malware.exe"}
    matches = evaluate_rules(db_session, normalized)
    assert any(m["rule_id"] == "RULE-FILE-001" for m in matches)


def test_ordinary_file_creation_does_not_match_download_rule(db_session):
    """A routine file_created event (not a browser download) for the same
    extension must not trigger RULE-FILE-001, which is specifically scoped
    to file_downloaded to avoid being noisy on every .exe write."""
    seed_default_rules(db_session)
    normalized = {"event_type": "file", "event_action": "file_created", "file_name": "setup.exe"}
    matches = evaluate_rules(db_session, normalized)
    assert not any(m["rule_id"] == "RULE-FILE-001" for m in matches)


def test_double_extension_masquerading_matches(db_session):
    seed_default_rules(db_session)
    normalized = {"event_type": "file", "file_name": "Q3_invoice.pdf.exe"}
    matches = evaluate_rules(db_session, normalized)
    assert any(m["rule_id"] == "RULE-FILE-002" for m in matches)


def test_ordinary_pdf_does_not_match_masquerading_rule(db_session):
    seed_default_rules(db_session)
    normalized = {"event_type": "file", "file_name": "Q3_invoice.pdf"}
    matches = evaluate_rules(db_session, normalized)
    assert matches == []


def test_tld_substring_in_subdomain_label_does_not_false_positive(db_session):
    """Regression test: '.gq' appearing as a subdomain label (not the actual
    TLD) must not match RULE-DNS-001 -- it needs to genuinely be the domain's
    suffix, checked with 'endswith', not just appear anywhere in the string."""
    seed_default_rules(db_session)
    normalized = {"event_type": "dns", "dns_query": "portal.gq.legituniversity.edu"}
    matches = evaluate_rules(db_session, normalized)
    assert not any(m["rule_id"] == "RULE-DNS-001" for m in matches)


def test_dynamic_dns_provider_as_fake_subdomain_does_not_false_positive(db_session):
    """Regression test: 'duckdns.org' appearing as a subdomain label of a
    completely different real domain (e.g. an attacker-controlled site named
    to look like it) must not match -- only a genuine duckdns.org (sub)domain
    should."""
    seed_default_rules(db_session)
    normalized = {"event_type": "dns", "dns_query": "duckdns.org.attacker-phish.com"}
    matches = evaluate_rules(db_session, normalized)
    assert not any(m["rule_id"] == "RULE-DNS-002" for m in matches)


def test_endswith_operator_matches_correctly(db_session):
    seed_default_rules(db_session)
    assert any(m["rule_id"] == "RULE-DNS-001" for m in evaluate_rules(db_session, {"event_type": "dns", "dns_query": "sub.evil.tk"}))
    assert any(m["rule_id"] == "RULE-DNS-002" for m in evaluate_rules(db_session, {"event_type": "dns", "dns_query": "c2.duckdns.org"}))


def test_powershell_switch_boundaries(db_session):
    seed_default_rules(db_session)
    event = dict(event_type="process", process_name="PowerShell.EXE")
    for cmd in ["Out-File data.txt -Encoding ascii", "powershell -NoProfile", "Get-Process iexplore"]:
        assert not evaluate_rules(db_session, dict(event, process_command_line_sanitized=cmd))
    for cmd in ["powershell -Enc AAAA", "pwsh -EncodedCommand AAAA", "powershell -w Hidden", "IEX (test)", "DownloadString(...)"]:
        assert evaluate_rules(db_session, dict(event, process_command_line_sanitized=cmd))[0]["severity"] == "HIGH"
