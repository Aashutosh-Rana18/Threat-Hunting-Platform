from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

from app.config import get_settings

settings = get_settings()

if settings.DATABASE_URL.startswith("sqlite"):
    # SQLite's default pooling for ":memory:" is SingletonThreadPool, which
    # hands out one dedicated connection PER THREAD. Since FastAPI/Starlette
    # dispatch sync request handlers to a worker thread pool, a schema created
    # on one thread (e.g. a test fixture) would be invisible to requests
    # served on another thread ("no such table" errors). StaticPool keeps a
    # single shared connection for the whole process, which is what tests
    # (and any other sqlite usage) actually need.
    from sqlalchemy.pool import StaticPool

    engine = create_engine(
        settings.DATABASE_URL,
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
        future=True,
    )
else:
    engine = create_engine(settings.DATABASE_URL, pool_pre_ping=True, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)

Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
