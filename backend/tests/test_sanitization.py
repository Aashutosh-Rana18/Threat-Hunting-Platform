import secrets
from datetime import datetime, timezone

from app.sanitization.engine import (
    SanitizationEngine, redact_secrets, pseudonymize_user, pseudonymize_host,
)


def test_redacts_password_in_command_line():
    sample = secrets.token_hex(12)
    text = f"net use \\\\host\\share /user:admin password={sample}!"
    redacted, found = redact_secrets(text)
    assert sample not in redacted
    assert "password_kv" in found


def test_redacts_bearer_token():
    sample = secrets.token_hex(12)
    text = f"Authorization: Bearer {sample}"
    redacted, found = redact_secrets(text)
    assert sample not in redacted


def test_redacts_aws_key():
    sample = "AKIA" + secrets.token_hex(8).upper()
    text = f"export AWS_ACCESS_KEY_ID={sample}"
    redacted, found = redact_secrets(text)
    assert sample not in redacted
    assert "aws_key" in found


def test_no_false_positive_on_benign_command():
    text = "powershell.exe -Command Get-Process"
    redacted, found = redact_secrets(text)
    assert redacted == text
    assert found == []


def test_pseudonymization_is_deterministic():
    token1 = pseudonymize_user("operator@example.test")
    token2 = pseudonymize_user("operator@example.test")
    assert token1 == token2
    assert token1.startswith("USER_")


def test_pseudonymization_differs_by_scope():
    user_token = pseudonymize_user("shared-value")
    host_token = pseudonymize_host("shared-value")
    assert user_token != host_token


def test_pseudonymization_differs_for_different_input():
    assert pseudonymize_user("alice") != pseudonymize_user("bob")


def test_sanitization_engine_pseudonymizes_username_and_host():
    engine = SanitizationEngine(policy="BALANCED")
    sanitized, audit = engine.sanitize({
        "username": "alice", "host_name": "WORKSTATION-01", "command_line": "whoami",
    })
    assert sanitized["username"].startswith("USER_")
    assert sanitized["host_name"].startswith("HOST_")
    assert "username" in audit["fields_detected"]
    assert audit["policy"] == "BALANCED"


def test_sanitization_engine_redacts_secret_in_command_line():
    engine = SanitizationEngine(policy="LAB")
    sample = secrets.token_hex(12)
    sanitized, audit = engine.sanitize({"command_line": f"connect.exe --token={sample}"})
    assert sample not in sanitized["command_line"]


def test_sanitization_never_logs_raw_secret_in_audit():
    engine = SanitizationEngine(policy="BALANCED")
    sample = secrets.token_hex(12)
    _, audit = engine.sanitize({"command_line": f"password={sample}"})
    assert sample not in str(audit)


def test_strict_policy_actually_generalizes_timestamp():
    engine = SanitizationEngine(policy="STRICT")
    raw = {"original_timestamp": datetime(2026, 1, 1, 12, 37, 42, 123456, tzinfo=timezone.utc)}
    sanitized, audit = engine.sanitize(raw)

    assert audit["transformation_type"]["original_timestamp"] == "GENERALIZED"
    out = sanitized["original_timestamp"]
    # Bucketed to a 5-minute boundary, seconds/microseconds zeroed.
    assert out.minute % 5 == 0
    assert out.second == 0
    assert out.microsecond == 0
    assert out != raw["original_timestamp"]
