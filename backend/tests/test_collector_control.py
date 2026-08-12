import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.session import Base, get_db
import app.models  # noqa: F401
from app.main import app
from app.models.user import Role, User
from app.security.passwords import hash_password
from app.security.tokens import create_access_token


@pytest.fixture()
def client():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    from app.security.rate_limit import limiter
    limiter.reset()

    db = TestingSessionLocal()
    from app.services.organization_bootstrap import ensure_default_organization
    org = ensure_default_organization(db).id
    db.add(User(username="operator", email="operator@test.local", hashed_password="!", role=Role.ADMIN, organization_id=org))
    db.add(User(id="v1", username="viewer1", email="v1@test.local",
                hashed_password=hash_password("Pass123!"), role=Role.VIEWER, organization_id="org1"))
    db.commit()
    db.close()

    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _viewer_token():
    return create_access_token(subject="viewer1", role=Role.VIEWER.value, organization_id="org1")


def test_new_collector_defaults_to_enabled(client):
    resp = client.get("/api/events/control/process_monitor", headers={"X-Ingest-Key": "testcollectorkey"})
    assert resp.status_code == 200
    assert resp.json() == {"enabled": True}


def test_dashboard_toggle_off_then_agent_sees_it(client):
    token = create_access_token("operator", "ADMIN")

    # Turn it off from the "dashboard" (viewer JWT)
    resp = client.post(
        "/api/collectors/process_monitor/toggle",
        headers={"Authorization": f"Bearer {token}"},
        json={"enabled": False},
    )
    assert resp.status_code == 200
    assert resp.json() == {"id": "process_monitor", "enabled": False}

    # The agent (collector-key auth) polling right after must see it's paused
    resp = client.get("/api/events/control/process_monitor", headers={"X-Ingest-Key": "testcollectorkey"})
    assert resp.status_code == 200
    assert resp.json() == {"enabled": False}

    # Turn it back on
    resp = client.post(
        "/api/collectors/process_monitor/toggle",
        headers={"Authorization": f"Bearer {token}"},
        json={"enabled": True},
    )
    assert resp.json()["enabled"] is True
    resp = client.get("/api/events/control/process_monitor", headers={"X-Ingest-Key": "testcollectorkey"})
    assert resp.json()["enabled"] is True


def test_pipeline_health_reports_enabled_field(client):
    token = create_access_token("operator", "ADMIN")
    client.post(
        "/api/collectors/sysmon/toggle",
        headers={"Authorization": f"Bearer {token}"},
        json={"enabled": False},
    )
    resp = client.get("/api/pipeline/health", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    sysmon = next(c for c in resp.json()["collectors"] if c["id"] == "sysmon")
    assert sysmon["enabled"] is False


def test_viewer_cannot_stop_collector(client):
    resp = client.post("/api/collectors/sysmon/toggle", headers={"Authorization": "Bearer " + _viewer_token()},
                       json={"enabled": False})
    assert resp.status_code == 403
