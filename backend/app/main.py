import asyncio
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.database.session import Base, engine
from app.security.rate_limit import limiter
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
import app.models  # noqa: F401 — registers all ORM models on Base.metadata
from app.api.auth_routes import router as auth_router
from app.api.ingestion_routes import router as ingestion_router
from app.api.dashboard_routes import router as dashboard_router
from app.api.websocket_routes import router as ws_router
from app.api.hunting_ai_routes import router as hunting_ai_router
from app.websocket.pubsub_bridge import run_pubsub_listener
from app.detection.rule_engine import seed_default_rules
from app.services.organization_bootstrap import backfill_users_without_organization
from app.database.session import SessionLocal

logging.basicConfig(level=logging.INFO, format="%(asctime)s api %(levelname)s %(message)s")
logger = logging.getLogger("thap.api")

settings = get_settings()

app = FastAPI(title=settings.APP_NAME, version="0.1.0")

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.ALLOWED_ORIGINS.split(",")],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Ingest-Key"],
)

MAX_BODY_BYTES = 5 * 1024 * 1024

class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > MAX_BODY_BYTES:
            return JSONResponse(status_code=413, content={"detail": "Request body too large"})
        return await call_next(request)

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
            response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response

app.add_middleware(BodySizeLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)

app.include_router(auth_router)
app.include_router(ingestion_router)
app.include_router(dashboard_router)
app.include_router(ws_router)
app.include_router(hunting_ai_router)


@app.on_event("startup")
async def on_startup():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        created = seed_default_rules(db)
        if created:
            logger.info("Seeded %d default detection rules", created)
        backfilled = backfill_users_without_organization(db)
        if backfilled:
            logger.info("Backfilled %d users into the default organization", backfilled)
    finally:
        db.close()
    asyncio.create_task(run_pubsub_listener())
    logger.info("THAP API started in %s mode, data_mode=%s", settings.ENV, settings.DATA_MODE)


@app.get("/api/health")
def health():
    return {"status": "ok", "app": settings.APP_NAME}
