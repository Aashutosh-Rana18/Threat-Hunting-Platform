from fastapi import APIRouter, Depends
from pydantic import BaseModel
import logging

from app.auth.dependencies import require_collector_or_user
from app.ingestion.event_bus import get_event_bus
from app.config import get_settings
from app.schemas.ingestion import RawTelemetryEvent

router = APIRouter(prefix="/api/events", tags=["ingestion"])
settings = get_settings()
logger = logging.getLogger("thap.api.ingestion")


class IngestResponse(BaseModel):
    accepted: bool
    stream_message_id: str | None = None
    reason: str | None = None


@router.post("/ingest", response_model=IngestResponse)
def ingest_event(event: RawTelemetryEvent, auth=Depends(require_collector_or_user("read_dashboard"))):
    """
    Accepts a single raw telemetry event, pushes it onto the Redis Stream.
    Schema validation happens here (fast rejection) and again in the worker (defense in depth).
    Accepts either a telemetry agent's X-Ingest-Key or an authenticated user's JWT.
    """
    bus = get_event_bus()
    try:
        payload = event.model_dump()
        payload["organization_id"] = auth.get("organization_id")
        message_id = bus.publish(settings.EVENT_STREAM_NAME, payload)
        return IngestResponse(accepted=True, stream_message_id=message_id)
    except Exception as e:
        return IngestResponse(accepted=False, reason=str(e))


@router.post("/ingest-batch")
def ingest_batch(events: list[RawTelemetryEvent], auth=Depends(require_collector_or_user("read_dashboard"))):
    bus = get_event_bus()
    ids = []
    failed = 0
    for event in events:
        try:
            payload = event.model_dump()
            payload["organization_id"] = auth.get("organization_id")
            ids.append(bus.publish(settings.EVENT_STREAM_NAME, payload))
        except Exception as e:
            logger.error("Failed to publish event to stream: %s", e)
            failed += 1
    return {"accepted": len(ids), "failed": failed}
