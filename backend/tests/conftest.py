import os
import secrets
import sys

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(48))
os.environ.setdefault("PSEUDONYMIZATION_HMAC_KEY", "test-hmac-key")
os.environ.setdefault("SANITIZATION_MODE", "BALANCED")
os.environ.setdefault("COLLECTOR_INGEST_KEY", "testcollectorkey")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, scoped_session
from sqlalchemy.pool import StaticPool

from app.database.session import Base
from app.database.session import engine as _global_engine
import app.models  # noqa: F401 — registers all ORM models


@pytest.fixture(scope="session", autouse=True)
def _create_schema_for_global_engine():
    """
    The app itself no longer creates its own schema (that's now Alembic's job,
    run once via the Docker entrypoint before the app starts). Tests still
    exercise code paths -- like the startup event's seed_default_rules() --
    that use the app's real, non-overridden SessionLocal/engine, so this
    fixture does for the test session what the Docker entrypoint does for a
    real deployment: ensure that engine's schema actually exists first.
    """
    Base.metadata.create_all(bind=_global_engine)


@pytest.fixture()
def db_session():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = scoped_session(sessionmaker(bind=engine))
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
