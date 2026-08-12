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


def test_register_duplicate_email_rejected_cleanly(client):
    """Previously this hit an unhandled IntegrityError (500) instead of a
    clean validation error, because only username uniqueness was checked."""
    token = _login(client, "admin", "AdminPass123!")
    headers = {"Authorization": f"Bearer {token}"}
    first = client.post(
        "/api/auth/register",
        json={"username": "person-one", "email": "shared@test.local", "password": "Pass1234!", "role": "VIEWER"},
        headers=headers,
    )
    assert first.status_code == 201

    second = client.post(
        "/api/auth/register",
        json={"username": "person-two", "email": "shared@test.local", "password": "Pass1234!", "role": "VIEWER"},
        headers=headers,
    )
    assert second.status_code == 400
    assert "email" in second.json()["detail"].lower()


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


# --- Signup self-enrollment approval gate ------------------------------------------
#
# A user who signs up naming a brand-new organization becomes that org's admin
# immediately. A user who signs up naming an ALREADY-EXISTING organization
# must NOT get immediate access -- previously they did, as an instantly-active
# VIEWER, meaning anyone who simply knew or guessed a company's name could
# self-enroll into that company's live dashboard. They should now be created
# as an unapproved VIEWER with zero permissions until an admin of that org
# approves them.

def _signup_and_verify(client: TestClient, username: str, email: str, org_name: str) -> dict:
    signup_res = client.post("/api/auth/signup", json={
        "username": username, "email": email, "password": "Pass1234!", "organization_name": org_name,
    })
    assert signup_res.status_code == 200, signup_res.text
    verify_res = client.post("/api/auth/signup/verify", json={
        "signup_token": signup_res.json()["signup_token"], "code": "123456",
    })
    assert verify_res.status_code == 200, verify_res.text
    return verify_res.json()


def test_first_signup_to_new_org_is_approved_admin(client):
    body = _signup_and_verify(client, "founder", "founder@newco.local", "New Co")
    assert body["role"] == "ADMIN"
    token = body["access_token"]
    res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.json()["is_approved"] is True
    # An approved admin can actually use the API.
    dash = client.get("/api/dashboard/summary", headers={"Authorization": f"Bearer {token}"})
    assert dash.status_code == 200


def test_second_signup_to_existing_org_is_unapproved_and_has_no_access(client):
    founder = _signup_and_verify(client, "founder2", "founder2@newco2.local", "New Co Two")
    founder_token = founder["access_token"]

    joiner = _signup_and_verify(client, "joiner", "joiner@newco2.local", "New Co Two")
    assert joiner["role"] == "VIEWER"
    joiner_token = joiner["access_token"]

    # Can authenticate (so the frontend can show a "pending approval" state)...
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {joiner_token}"})
    assert me.status_code == 200
    assert me.json()["is_approved"] is False

    # ...but has zero permissions until approved -- this is the actual fix.
    dash = client.get("/api/dashboard/summary", headers={"Authorization": f"Bearer {joiner_token}"})
    assert dash.status_code == 403

    # The org's admin sees them as pending in the user list.
    users_res = client.get("/api/auth/users", headers={"Authorization": f"Bearer {founder_token}"})
    assert users_res.status_code == 200
    joiner_entry = next(u for u in users_res.json() if u["username"] == "joiner")
    assert joiner_entry["is_approved"] is False

    # Once approved by that org's admin, access works.
    approve_res = client.post(
        f"/api/auth/users/{joiner_entry['id']}/approve", headers={"Authorization": f"Bearer {founder_token}"},
    )
    assert approve_res.status_code == 200
    assert approve_res.json()["is_approved"] is True

    dash_after = client.get("/api/dashboard/summary", headers={"Authorization": f"Bearer {joiner_token}"})
    assert dash_after.status_code == 200


def test_admin_cannot_approve_user_in_a_different_organization(client):
    org_a_founder = _signup_and_verify(client, "founder_a", "founder_a@orga.local", "Org A")
    org_b_founder = _signup_and_verify(client, "founder_b", "founder_b@orgb.local", "Org B")
    org_a_joiner = _signup_and_verify(client, "joiner_a", "joiner_a@orga.local", "Org A")
    assert org_a_joiner["role"] == "VIEWER"

    joiner_id = next(
        u["id"] for u in client.get(
            "/api/auth/users", headers={"Authorization": f"Bearer {org_a_founder['access_token']}"},
        ).json()
        if u["username"] == "joiner_a"
    )

    # Org B's admin has no visibility into -- and cannot approve -- Org A's pending user.
    cross_org_res = client.post(
        f"/api/auth/users/{joiner_id}/approve",
        headers={"Authorization": f"Bearer {org_b_founder['access_token']}"},
    )
    assert cross_org_res.status_code == 404


# --- MFA disable requires password confirmation --------------------------------------

def test_mfa_disable_requires_correct_password(client):
    """Regression test: disabling MFA used to only need a valid session
    token. A hijacked/stolen token alone should not be enough to strip 2FA
    off an account -- the current password must be re-confirmed."""
    import pyotp

    token = _login(client, "admin", "AdminPass123!")
    headers = {"Authorization": f"Bearer {token}"}

    setup_res = client.post("/api/auth/mfa/setup", headers=headers)
    assert setup_res.status_code == 200
    secret = setup_res.json()["secret"]

    code = pyotp.TOTP(secret).now()
    enable_res = client.post("/api/auth/mfa/enable", json={"code": code}, headers=headers)
    assert enable_res.status_code == 200
    assert enable_res.json()["mfa_enabled"] is True

    assert client.post("/api/auth/mfa/setup", headers=headers).status_code == 409
    # Wrong password must be rejected, and MFA must remain enabled.
    wrong_res = client.post("/api/auth/mfa/disable", json={"password": "totally-wrong-password"}, headers=headers)
    assert wrong_res.status_code == 401
    me_after_wrong = client.get("/api/auth/me", headers=headers)
    assert me_after_wrong.json()["mfa_enabled"] is True

    # Correct password disables it.
    right_res = client.post("/api/auth/mfa/disable", json={"password": "AdminPass123!"}, headers=headers)
    assert right_res.status_code == 200
    assert right_res.json()["mfa_enabled"] is False


# --- Lead assignment / unassignment ---------------------------------------------------

def test_lead_can_be_unassigned_after_being_assigned(two_org_client):
    """Regression test: assign_lead used to collapse "omit analyst" and
    "analyst=''" into the same self-assign behavior, so a lead could never be
    returned to the unassigned pool once assigned -- and SOC_ANALYST/VIEWER
    only see leads assigned to them or unassigned, so it became permanently
    invisible to every other analyst."""
    from app.database.session import get_db
    from app.main import app as fastapi_app

    db_gen = fastapi_app.dependency_overrides[get_db]()
    db = next(db_gen)
    try:
        db.add(User(id="analyst-a", username="analyst_a", email="analyst_a@test.local",
                     hashed_password=hash_password("AnalystA123!"), role=Role.SOC_ANALYST, organization_id="org-a"))
        db.commit()
    finally:
        db.close()

    token = _login(two_org_client, "analyst_a", "AnalystA123!")
    headers = {"Authorization": f"Bearer {token}"}

    assign_res = two_org_client.patch("/api/leads/lead-in-org-a/assign", headers=headers)
    assert assign_res.status_code == 200
    assert assign_res.json()["assigned_analyst"] == "analyst_a"

    unassign_res = two_org_client.patch("/api/leads/lead-in-org-a/assign?analyst=", headers=headers)
    assert unassign_res.status_code == 200
    assert unassign_res.json()["assigned_analyst"] is None

    lead_res = two_org_client.get("/api/leads/lead-in-org-a", headers=headers)
    assert lead_res.json()["assigned_analyst"] is None


def test_cors_and_security_headers(client):
    response = client.get("/api/health", headers={"Origin": "https://unknown.example"})
    assert "access-control-allow-origin" not in response.headers
    for name in ("content-security-policy", "strict-transport-security", "x-content-type-options", "x-frame-options"):
        assert name in response.headers


def test_viewer_cannot_change_rules_or_submit_events(client):
    token = _login(client, "viewer", "ViewerPass123!")
    headers = {"Authorization": "Bearer " + token}
    assert client.patch("/api/rules/RULE-PS-001", json={"enabled": False, "severity": "LOW"}, headers=headers).status_code == 403
    assert client.post("/api/events/ingest", json={"source_type":"sysmon","event_type":"process"}, headers=headers).status_code == 403


def test_report_not_visible_to_another_tenant(two_org_client):
    token = _login(two_org_client, "user_b", "PasswordB123!")
    response = two_org_client.get("/api/leads/lead-in-org-a/report", headers={"Authorization":"Bearer " + token})
    assert response.status_code == 404


def test_lab_login_rate_limit(client):
    statuses = [client.post("/api/auth/login", data={"username":"viewer","password":"ViewerPass123!"}).status_code
                for _ in range(6)]
    assert statuses == [200]*5 + [429]


def test_v2_missing_and_expired_http_and_ws(client, monkeypatch):
    from starlette.websockets import WebSocketDisconnect
    from app.security import tokens
    monkeypatch.setattr(tokens.settings,"ACCESS_TOKEN_EXPIRE_MINUTES",-5)
    expired = tokens.create_access_token("admin","ADMIN")
    for token in [None,expired]:
        assert client.get("/api/leads", headers={"Authorization":"Bearer "+token} if token else {}).status_code == 401
        with pytest.raises(WebSocketDisconnect) as error:
            with client.websocket_connect("/ws/leads", subprotocols=["thap",token] if token else []):
                pytest.fail("unauthenticated socket accepted")
        assert error.value.code == 4401


def test_v2_otp_limiter(client):
    # Synthetic invalid session, no real OTPs or account attempts.
    codes = [client.post("/api/auth/otp/verify-login", json={"email_otp_token":"invalid","code":"unused"}).status_code for _ in range(6)]
    assert codes == [401]*5+[429]


def test_v2_denied_login_limiter(client, monkeypatch):
    # The verifier always returns false. No passwords are tested against a credential store.
    monkeypatch.setattr("app.api.auth_routes.verify_password", lambda *_: False)
    responses = [client.post("/api/auth/login", data={"username":"viewer","password":"unit-fixture"}).status_code for _ in range(6)]
    assert responses == [401]*5 + [429]


def test_v2_production_gates():
    import secrets
    from app.config import Settings
    base = dict(ENV="production", COLLECTOR_INGEST_KEY="", ALLOWED_ORIGINS="https://localhost", JWT_SECRET_KEY=secrets.token_hex(32),
                PSEUDONYMIZATION_HMAC_KEY=secrets.token_hex(32), DATABASE_URL="postgresql://qa:"+secrets.token_hex(20)+"@db/qa")
    with pytest.raises(RuntimeError,match="TLS"):
        Settings(**base,TLS_GATEWAY=False)
    with pytest.raises(RuntimeError,match="secrets"):
        Settings(**{**base,"JWT_SECRET_KEY":"change_me"},TLS_GATEWAY=True)
    assert Settings(**base,TLS_GATEWAY=True)


def test_incident_pdf_data_cannot_change_page_structure():
    from app.api.report_routes import IncidentPDF
    from io import BytesIO
    from pypdf import PdfReader
    pdf = IncidentPDF()
    literal = r"data (text) \ /OpenAction <script> SELECT 'example'"
    for _ in range(80):
        pdf.line(literal)
    data = BytesIO()
    pdf.write(data)
    reader = PdfReader(data)
    assert len(reader.pages) >= 2
    assert "/OpenAction" not in reader.trailer["/Root"]
    assert "".join(p.extract_text() for p in reader.pages).count(literal) == 80
