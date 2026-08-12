import asyncio
import logging

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from app.models.event import DeadLetterEvent
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.database.session import SessionLocal
from app.security.rate_limit import limiter
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
import app.models as _models  # noqa: F401 — registers all ORM models on Base.metadata
from app.api.report_routes import router as report_router
from app.api.auth_routes import router as auth_router
from app.api.ingestion_routes import router as ingestion_router
from app.api.dashboard_routes import router as dashboard_router
from app.api.websocket_routes import router as ws_router
from app.api.hunting_ai_routes import router as hunting_ai_router
from app.websocket.pubsub_bridge import run_pubsub_listener
from app.detection.rule_engine import seed_default_rules
from app.services.organization_bootstrap import backfill_users_without_organization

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

@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    org = getattr(request.state, "ingest_org", None)
    if org:
        with SessionLocal() as db:
            for error in exc.errors()[:100]:
                reason = ".".join(map(str, error["loc"])) + " " + error["type"]
                db.add(DeadLetterEvent(organization_id=org, error_reason=reason))
            db.commit()
        return JSONResponse(status_code=422, content={"detail": "Invalid telemetry. Check event fields and types."})
    return await request_validation_exception_handler(request, exc)


MAX_BODY_BYTES = 5 * 1024 * 1024

class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        content_length = request.headers.get("content-length")
        if settings.ENV.lower() == "production" and request.url.scheme != "https" and request.url.path != "/api/health":
            return JSONResponse(status_code=403, content={"detail": "HTTPS required"})
        if content_length and (not content_length.isdecimal() or len(content_length)>10):
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
        if request.method in {"POST", "PATCH", "PUT"} and not content_length:
            return JSONResponse(status_code=411, content={"detail": "Content-Length required"})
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
app.include_router(report_router)
app.include_router(ingestion_router)
app.include_router(dashboard_router)
app.include_router(ws_router)
app.include_router(hunting_ai_router)


DEFAULT_SECRET_VALUE = "CHANGE_ME_IN_PRODUCTION_ENV_VAR"


def check_production_secrets(jwt_secret: str, hmac_key: str, database_url: str) -> list[str]:
    """Returns the names of any secret still left at its insecure placeholder
    default. Pure/pull-free so it's trivially unit-testable without touching
    the cached global Settings singleton. Whether that's acceptable (dev) or
    fatal (production) is decided by the caller, not here."""
    insecure_defaults = {"JWT_SECRET_KEY": jwt_secret, "PSEUDONYMIZATION_HMAC_KEY": hmac_key}
    flagged = [name for name, value in insecure_defaults.items() if not value.strip() or value.strip().lower() in {DEFAULT_SECRET_VALUE.lower(), "change_me", "changeme"}]
    # DATABASE_URL isn't a single value to compare, but it's built (see
    # docker-compose.yml) from POSTGRES_PASSWORD, whose .env.example value is
    # literally "change_me" -- and Postgres's port is exposed directly to the
    # host, so a deployer who copies the example file without editing that
    # line ends up running a real database behind a publicly-documented,
    # guessable password.
    if "change_me" in database_url or "://thap:thap@" in database_url:
        flagged.append("POSTGRES_PASSWORD")
    return flagged


@app.on_event("startup")
async def on_startup():
    # A deployer who forgets to set JWT_SECRET_KEY / PSEUDONYMIZATION_HMAC_KEY
    # in production leaves the app fully functional but signing every JWT
    # (and pseudonymizing every username/hostname) with a value that is
    # published verbatim in this repo's source code -- anyone could forge a
    # valid admin token, or pre-compute the pseudonymization tokens for guessed
    # hostnames/usernames. Refuse to start in that state rather than running
    # insecurely and silently.
    still_default = check_production_secrets(settings.JWT_SECRET_KEY, settings.PSEUDONYMIZATION_HMAC_KEY, settings.DATABASE_URL)
    if settings.ENV.lower() == "production" and "*" in settings.ALLOWED_ORIGINS:
        raise RuntimeError("Production requires explicit CORS origins")
    if still_default:
        if settings.ENV.lower() == "production":
            raise RuntimeError(
                f"Refusing to start in production with default value(s) for: {', '.join(still_default)}. "
                "Set these via environment variables before deploying."
            )
        logger.warning(
            "Using INSECURE DEFAULT value(s) for: %s. This is only acceptable for local development.",
            ", ".join(still_default),
        )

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
    app.state.pubsub_task = asyncio.create_task(run_pubsub_listener())
    logger.info("THAP API started in %s mode, data_mode=%s", settings.ENV, settings.DATA_MODE)


@app.on_event("shutdown")
async def on_shutdown():
    # Without this, the pubsub listener's Redis connection is simply
    # orphaned when the app process exits (or, in tests, when TestClient's
    # event loop closes) -- its own __del__ finalizer then tries to clean up
    # after the loop is already gone, producing a harmless but noisy
    # "RuntimeError: Event loop is closed" on every shutdown. Cancelling the
    # task here gives it a clean chance to close its connection first.
    task = getattr(app.state, "pubsub_task", None)
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            logger.warning("Background task stopped with %s", type(exc).__name__)


@app.get("/api/health")
def health():
    return {"status": "ok", "app": settings.APP_NAME}
