"""Creates a test admin (test database only) and prints its login token. Run from backend/:
PYTHONPATH=. python make_test_token.py"""
import app.models  # noqa: F401
from app.database.session import SessionLocal
from app.models.user import Role, User
from app.security.tokens import create_access_token
from app.services.organization_bootstrap import ensure_default_organization

from app.config import get_settings
from sqlalchemy.engine import make_url

settings = get_settings()
if settings.ENV.lower() == "production" or not (make_url(settings.DATABASE_URL).database or "").endswith("_test"):
    raise SystemExit("Only permitted on a development database ending in _test")
db = SessionLocal()
org = ensure_default_organization(db).id
existing = db.query(User).filter_by(username="testadmin").first()
if existing and (existing.organization_id != org or existing.role != Role.ADMIN):
    raise SystemExit("Test admin conflicts with existing account")
if not existing:
    db.add(User(username="testadmin", email="testadmin@example.com", hashed_password="!", role=Role.ADMIN, organization_id=org))
    db.commit()
print(create_access_token("testadmin", "ADMIN", org))
