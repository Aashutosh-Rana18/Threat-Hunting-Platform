from datetime import datetime, timezone, timedelta
import hashlib
import secrets
import uuid
from fastapi import APIRouter, Depends, Request, HTTPException, Response
from app.models.security import CollectorCredential
from app.security.audit import log_action
from app.auth.dependencies import require_permission
from app.schemas.ingestion import ALLOWED_SOURCE_TYPES
from pydantic import Field
from app.sanitization.engine import SanitizationEngine
from pydantic import BaseModel
import logging

from sqlalchemy.orm import Session

from app.auth.dependencies import require_collector_or_user
from app.ingestion.event_bus import get_event_bus
from app.config import get_settings
from app.database.session import get_db
from app.models.security import CollectorStatus
from app.schemas.ingestion import RawTelemetryEvent

router = APIRouter(prefix="/api/events", tags=["ingestion"])
settings = get_settings()
logger = logging.getLogger("thap.api.ingestion")


def ingestion_identity(request: Request, auth=Depends(require_collector_or_user("ingest_events"))):
    request.state.ingest_org = auth["organization_id"]
    return auth


def verify_source(auth, source, timestamp=None):
    if auth.get("source") and auth["source"] != source:
        raise HTTPException(403, "Collector source mismatch")
    if timestamp is not None:
        now = datetime.now(timezone.utc)
        if timestamp.tzinfo is None or not now - timedelta(days=30) <= timestamp <= now + timedelta(minutes=5):
            raise HTTPException(422, "Expected timezone and timestamp within retention window")


def stream_payload(event, auth):
    # Redis may persist the stream. Redact before publishing, keeping the
    # audit metadata outside the client schema so it cannot be supplied by HTTP.
    payload, audit = SanitizationEngine().sanitize(event.model_dump())
    payload["organization_id"] = auth["organization_id"]
    payload["_sanitization"] = audit
    payload["_collector"] = auth.get("collector_id", auth.get("username"))
    capture = event.capture_id or str(uuid.uuid4())
    payload["_event_id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, str((auth["organization_id"], payload["_collector"], event.source_type, capture))))
    return payload


class IngestResponse(BaseModel):
    accepted: bool
    stream_message_id: str | None = None
    reason: str | None = None


class ControlResponse(BaseModel):
    enabled: bool


@router.get("/control/{source_type}", response_model=ControlResponse)
def get_collector_control(
    source_type: str, db: Session = Depends(get_db),
    auth=Depends(require_collector_or_user("read_dashboard")),
):
    """
    Agents poll this before each collection cycle. Lets the dashboard's
    Start/Stop button remotely pause an already-running agent without the
    person needing to kill and relaunch the local process.
    Defaults to enabled=True for a collector that's never registered a
    preference yet, so a brand-new agent works out of the box.
    """
    verify_source(auth, source_type)
    row = db.query(CollectorStatus).filter_by(id=source_type, organization_id=auth["organization_id"]).first()
    return ControlResponse(enabled=row.enabled if row else True)


@router.post("/ingest", response_model=IngestResponse)
def ingest_event(event: RawTelemetryEvent, db: Session = Depends(get_db), auth=Depends(ingestion_identity)):
    """
    Accepts a single raw telemetry event, pushes it onto the Redis Stream.
    Schema validation happens here (fast rejection) and again in the worker (defense in depth).
    Accepts either a telemetry agent's X-Ingest-Key or an authenticated user's JWT.
    """
    verify_source(auth, event.source_type, event.original_timestamp)
    if not get_collector_control(event.source_type, db, auth).enabled:
        return IngestResponse(accepted=False, reason="Collector paused")
    bus = get_event_bus()
    try:
        payload = stream_payload(event, auth)
        message_id = bus.publish(settings.EVENT_STREAM_NAME, payload)
        return IngestResponse(accepted=True, stream_message_id=message_id)
    except Exception:
        return IngestResponse(accepted=False, reason="Queue unavailable")


@router.post("/ingest-batch")
def ingest_batch(events: list[RawTelemetryEvent], db: Session = Depends(get_db), auth=Depends(ingestion_identity)):
    bus = get_event_bus()
    for event in events:
        verify_source(auth, event.source_type, event.original_timestamp)
    paused = {c.id for c in db.query(CollectorStatus).filter_by(organization_id=auth["organization_id"], enabled=False)}
    payloads = [stream_payload(event, auth) for event in events if event.source_type not in paused]
    try:
        ids = bus.publish_many(settings.EVENT_STREAM_NAME, payloads)
    except Exception as exc:
        logger.error("Batch enqueue failed (%s)", type(exc).__name__)
        raise HTTPException(503, "Queue unavailable, retry with the same capture IDs")
    return {"accepted": len(ids), "failed": len(events)-len(ids)}


class Enroll(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    source: str


@router.post("/credentials")
def issue_key(body: Enroll, response: Response, db: Session = Depends(get_db),
              user=Depends(require_permission("manage_connectors"))):
    if body.source not in ALLOWED_SOURCE_TYPES:
        raise HTTPException(422, "Unknown source")
    secret = "thap2_" + secrets.token_urlsafe(32)
    key = CollectorCredential(organization_id=user.organization_id, name=body.name, source=body.source,
                              digest=hashlib.sha256(secret.encode()).hexdigest())
    db.add(key)
    db.flush()
    log_action(db, user.username, "COLLECTOR_ENROLLED", target=key.id)
    response.headers["Cache-Control"] = "no-store"
    return {"id": key.id, "key": secret}


@router.delete("/credentials/{key_id}")
def revoke(key_id: str, db: Session = Depends(get_db), user=Depends(require_permission("manage_connectors"))):
    key = db.query(CollectorCredential).filter_by(id=key_id, organization_id=user.organization_id).first()
    if not key:
        raise HTTPException(404, "Unknown collector")
    key.revoked = True
    log_action(db, user.username, "COLLECTOR_REVOKED", target=key.id)
    return {"revoked": True}


@router.post("/heartbeat/{source}")
def heartbeat(source: str, db: Session = Depends(get_db), auth=Depends(ingestion_identity)):
    enabled = get_collector_control(source, db, auth).enabled
    if auth.get("collector_id"):
        key = db.query(CollectorCredential).filter_by(id=auth["collector_id"], organization_id=auth["organization_id"]).one()
        key.heartbeat = datetime.now(timezone.utc)
        key.stale = False
        db.commit()
    return {"enabled": enabled}
