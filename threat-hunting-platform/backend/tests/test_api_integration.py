import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.session import Base, get_db
import app.models  # noqa: F401
from app.main import app
from app.models.user import User, Role
from app.security.passwords import hash_password


@pytest.fixture()
def client(monkeypatch):
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    # Every login (outside MFA) requires a follow-up email-OTP step. Pin the
    # generated code so tests can complete that step deterministically
    # instead of needing to scrape it out of logs/email.
    monkeypatch.setattr("app.api.auth_routes.generate_otp", lambda: "123456")

    # The rate limiter (5 logins/minute) is a module-level singleton with
    # in-memory storage that otherwise persists across tests in this same
    # pytest process, causing later tests to spuriously 429.
    from app.security.rate_limit import limiter
    limiter.reset()

    db = TestingSessionLocal()
    db.add(User(id="admin-1", username="admin", email="admin@test.local",
                hashed_password=hash_password("AdminPass123!"), role=Role.ADMIN))
    db.add(User(id="viewer-1", username="viewer", email="viewer@test.local",
                hashed_password=hash_password("ViewerPass123!"), role=Role.VIEWER))
    db.commit()
    db.close()

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def _login(client: TestClient, username: str, password: str) -> str:
    res = client.post("/api/auth/login", data={"username": username, "password": password})
    assert res.status_code == 200, res.text
    body = res.json()
    if body.get("access_token"):
        return body["access_token"]
    # Mandatory email-OTP step (client fixture pins the code to "123456").
    assert body.get("email_otp_required"), body
    otp_res = client.post("/api/auth/otp/verify-login", json={
        "email_otp_token": body["email_otp_token"], "code": "123456",
    })
    assert otp_res.status_code == 200, otp_res.text
    return otp_res.json()["access_token"]


def test_health_check_no_auth_required(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_login_with_correct_credentials(client):
    token = _login(client, "admin", "AdminPass123!")
    assert token


def test_login_with_wrong_password_rejected(client):
    res = client.post("/api/auth/login", data={"username": "admin", "password": "wrong"})
    assert res.status_code == 401


def test_me_endpoint_requires_auth(client):
    res = client.get("/api/auth/me")
    assert res.status_code == 401


def test_me_endpoint_returns_correct_user(client):
    token = _login(client, "admin", "AdminPass123!")
    res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.json()["username"] == "admin"
    assert res.json()["role"] == "ADMIN"


def test_viewer_cannot_register_new_users(client):
    token = _login(client, "viewer", "ViewerPass123!")
    res = client.post(
        "/api/auth/register",
        json={"username": "newuser", "email": "new@test.local", "password": "Pass1234!", "role": "VIEWER"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 403


def test_admin_can_register_new_users(client):
    token = _login(client, "admin", "AdminPass123!")
    res = client.post(
        "/api/auth/register",
        json={"username": "newuser", "email": "new@test.local", "password": "Pass1234!", "role": "SOC_ANALYST"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 201
    assert res.json()["role"] == "SOC_ANALYST"


def test_viewer_cannot_list_users(client):
    token = _login(client, "viewer", "ViewerPass123!")
    res = client.get("/api/auth/users", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 403


def test_admin_can_list_users(client):
    token = _login(client, "admin", "AdminPass123!")
    res = client.post(
        "/api/auth/register",
        json={"username": "newuser2", "email": "new2@test.local", "password": "Pass1234!", "role": "VIEWER"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert res.status_code == 201
    res = client.get("/api/auth/users", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    usernames = {u["username"] for u in res.json()}
    assert "newuser2" in usernames


def test_dashboard_summary_shape(client):
    token = _login(client, "admin", "AdminPass123!")
    res = client.get("/api/dashboard/summary", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    body = res.json()
    for field in ("events_processed", "active_investigation_leads", "average_threat_score", "data_mode"):
        assert field in body


def test_viewer_can_read_dashboard(client):
    token = _login(client, "viewer", "ViewerPass123!")
    res = client.get("/api/dashboard/summary", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200


def test_leads_list_empty_initially(client):
    token = _login(client, "admin", "AdminPass123!")
    res = client.get("/api/leads", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.json() == []


def test_lead_not_found_returns_404(client):
    token = _login(client, "admin", "AdminPass123!")
    res = client.get("/api/leads/does-not-exist", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 404


def test_hunt_templates_endpoint(client):
    token = _login(client, "admin", "AdminPass123!")
    res = client.get("/api/hunts", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    ids = {t["id"] for t in res.json()["templates"]}
    assert "account_compromise" in ids


def test_viewer_cannot_run_hunt_query(client):
    token = _login(client, "viewer", "ViewerPass123!")
    res = client.post(
        "/api/hunts/query", headers={"Authorization": f"Bearer {token}"},
        json={"hypothesis_id": "account_compromise", "params": {"user_id_token": "USER_X"}},
    )
    assert res.status_code == 403


def test_detection_gaps_endpoint_runs(client):
    token = _login(client, "admin", "AdminPass123!")
    res = client.get("/api/detection-gaps", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert "detected" in res.json()


def test_ai_status_reports_not_configured(client):
    token = _login(client, "admin", "AdminPass123!")
    res = client.get("/api/ai/status", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.json()["status"] == "NOT_CONFIGURED"


def test_no_token_rejected_on_protected_route(client):
    res = client.get("/api/leads")
    assert res.status_code == 401


def test_malformed_token_rejected(client):
    res = client.get("/api/leads", headers={"Authorization": "Bearer not-a-real-token"})
    assert res.status_code == 401


# --- Cross-organization isolation (P1-1 regression coverage) ---------------
# Two orgs, a lead belonging to org A, and a user in org B who must never be
# able to read it -- via the list endpoint, the detail endpoint, the replay
# endpoint, or the AI summarize endpoint.

@pytest.fixture()
def two_org_client(client):
    from app.database.session import get_db
    from app.models.organization import Organization
    from app.models.security import InvestigationLead
    from app.main import app as fastapi_app

    db_gen = fastapi_app.dependency_overrides[get_db]()
    db = next(db_gen)
    try:
        org_a = Organization(id="org-a", name="Org A")
        org_b = Organization(id="org-b", name="Org B")
        db.add_all([org_a, org_b])
        db.add(User(id="user-a", username="user_a", email="a@test.local",
                     hashed_password=hash_password("PasswordA123!"), role=Role.VIEWER, organization_id="org-a"))
        db.add(User(id="user-b", username="user_b", email="b@test.local",
                     hashed_password=hash_password("PasswordB123!"), role=Role.VIEWER, organization_id="org-b"))
        lead = InvestigationLead(id="lead-in-org-a", organization_id="org-a", title="Suspicious activity")
        db.add(lead)
        db.commit()
    finally:
        db.close()
    return client


def test_org_b_cannot_list_org_a_lead(two_org_client):
    token = _login(two_org_client, "user_b", "PasswordB123!")
    res = two_org_client.get("/api/leads", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert all(item["id"] != "lead-in-org-a" for item in res.json())


def test_org_b_cannot_read_org_a_lead_detail(two_org_client):
    token = _login(two_org_client, "user_b", "PasswordB123!")
    res = two_org_client.get("/api/leads/lead-in-org-a", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 404


def test_org_b_cannot_replay_org_a_lead(two_org_client):
    token = _login(two_org_client, "user_b", "PasswordB123!")
    res = two_org_client.get("/api/leads/lead-in-org-a/replay", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 404


def test_org_b_cannot_ai_summarize_org_a_lead(two_org_client):
    token = _login(two_org_client, "user_b", "PasswordB123!")
    res = two_org_client.post("/api/ai/summarize-lead/lead-in-org-a", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 404


def test_org_a_can_read_its_own_lead(two_org_client):
    token = _login(two_org_client, "user_a", "PasswordA123!")
    res = two_org_client.get("/api/leads/lead-in-org-a", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.json()["id"] == "lead-in-org-a"
