from app.security.passwords import hash_password, verify_password
from app.security.tokens import create_access_token, decode_access_token
from app.models.user import Role, ROLE_PERMISSIONS


def test_password_hash_and_verify():
    hashed = hash_password("CorrectHorseBatteryStaple1!")
    assert hashed != "CorrectHorseBatteryStaple1!"
    assert verify_password("CorrectHorseBatteryStaple1!", hashed)
    assert not verify_password("WrongPassword", hashed)


def test_password_hash_is_argon2():
    hashed = hash_password("somepassword")
    assert hashed.startswith("$argon2")


def test_jwt_roundtrip():
    token = create_access_token(subject="alice", role="ADMIN")
    payload = decode_access_token(token)
    assert payload is not None
    assert payload["sub"] == "alice"
    assert payload["role"] == "ADMIN"


def test_jwt_invalid_token_rejected():
    assert decode_access_token("not.a.valid.token") is None


def test_rbac_viewer_cannot_manage_users():
    assert "manage_users" not in ROLE_PERMISSIONS[Role.VIEWER]


def test_rbac_admin_has_all_permissions():
    admin_perms = ROLE_PERMISSIONS[Role.ADMIN]
    for role, perms in ROLE_PERMISSIONS.items():
        assert perms.issubset(admin_perms), f"ADMIN missing permissions held by {role}"


def test_rbac_threat_hunter_can_run_hunts_but_not_manage_connectors():
    perms = ROLE_PERMISSIONS[Role.THREAT_HUNTER]
    assert "run_hunts" in perms
    assert "manage_connectors" not in perms
