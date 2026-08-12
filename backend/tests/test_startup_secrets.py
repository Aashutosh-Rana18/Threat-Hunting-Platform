from app.main import check_production_secrets, DEFAULT_SECRET_VALUE

REAL_DB_URL = "postgresql+psycopg2://someuser:s0m3r34lp4ss@postgres:5432/thap"


def test_no_warning_when_everything_is_real():
    assert check_production_secrets("a-real-secret", "another-real-secret", REAL_DB_URL) == []


def test_flags_default_jwt_secret():
    assert check_production_secrets(DEFAULT_SECRET_VALUE, "a-real-secret", REAL_DB_URL) == ["JWT_SECRET_KEY"]


def test_flags_default_hmac_key():
    assert check_production_secrets("a-real-secret", DEFAULT_SECRET_VALUE, REAL_DB_URL) == ["PSEUDONYMIZATION_HMAC_KEY"]


def test_flags_both_secret_defaults():
    result = check_production_secrets(DEFAULT_SECRET_VALUE, DEFAULT_SECRET_VALUE, REAL_DB_URL)
    assert set(result) == {"JWT_SECRET_KEY", "PSEUDONYMIZATION_HMAC_KEY"}


def test_flags_change_me_postgres_password():
    """Block the legacy example password even on older deployments."""
    url = "postgresql+psycopg2://thap:change_me@postgres:5432/thap"
    assert check_production_secrets("real", "real", url) == ["POSTGRES_PASSWORD"]


def test_flags_bare_default_postgres_credentials():
    """Even without the literal word "change_me", the bare thap:thap default
    credential pair (docker-compose.yml's own fallback if POSTGRES_USER/
    POSTGRES_PASSWORD are left entirely unset) should also be flagged."""
    url = "postgresql+psycopg2://thap:thap@postgres:5432/thap"
    assert check_production_secrets("real", "real", url) == ["POSTGRES_PASSWORD"]
