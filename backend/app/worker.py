"""
Standalone async worker process.

Run with: python -m app.worker

Pipeline: Redis Stream -> Validate -> Sanitize -> Normalize -> IOC Match ->
          Rule Detection -> Statistical Analytics -> Correlation ->
          Entity Graph Update -> Threat Scoring -> Attack Story / Lead ->
          Postgres -> Redis Pub/Sub -> (FastAPI WebSocket)
"""
import logging
import socket
import time
import uuid
from datetime import datetime, timezone

from pydantic import ValidationError

from app.config import get_settings
from app.database.session import SessionLocal, Base, engine
import app.models  # noqa: F401 — registers all ORM models on Base.metadata
from app.ingestion.event_bus import get_event_bus
from app.schemas.ingestion import RawTelemetryEvent
from app.sanitization.engine import SanitizationEngine
from app.normalization.engine import normalize_event
from app.threat_intel.ioc_matcher import match_iocs
from app.threat_intel.live_lookup import enrich_raw_event_with_live_intel
from app.detection.rule_engine import evaluate_rules
from app.analytics.statistical import statistical_score_for_event
from app.correlation.engine import correlate_host_sequence
from app.entity_graph.engine import update_graph_for_event
from app.scoring.engine import compute_threat_score, is_event_recent
from app.attack_story.engine import build_attack_story, create_investigation_lead
from app.hunting.memory import priority_adjustment
from app.services.organization_bootstrap import ensure_default_organization
from app.models.event import Event, DeadLetterEvent
from app.models.security import SanitizationAudit, CollectorStatus, InvestigationLead
from app.websocket.pubsub_bridge import publish_update

logging.basicConfig(level=logging.INFO, format="%(asctime)s worker %(levelname)s %(message)s")
logger = logging.getLogger("thap.worker")

settings = get_settings()
CONSUMER_NAME = f"worker-{socket.gethostname()}-{uuid.uuid4().hex[:6]}"


def _update_collector_status(db, source_type: str, ok: bool, error: str | None = None):
    status_row = db.query(CollectorStatus).filter(CollectorStatus.id == source_type).first()
    if not status_row:
        status_row = CollectorStatus(id=source_type)
        db.add(status_row)
    status_row.status = "CONNECTED" if ok else "ERROR"
    status_row.last_event_at = datetime.now(timezone.utc)
    status_row.last_heartbeat_at = datetime.now(timezone.utc)
    status_row.error_message = error
    db.commit()


def process_message(db, raw_payload: dict) -> dict:
    """Runs the full pipeline for one raw telemetry payload. Returns a summary dict."""

    # 1. Schema validation
    try:
        validated = RawTelemetryEvent(**raw_payload)
    except ValidationError as e:
        dead = DeadLetterEvent(raw_payload=raw_payload, error_reason=str(e), source_type=raw_payload.get("source_type"))
        db.add(dead)
        db.commit()
        return {"status": "DEAD_LETTER", "reason": "schema_validation_failed"}

    raw_dict = validated.model_dump()
    if not raw_dict.get("organization_id"):
        raw_dict["organization_id"] = ensure_default_organization(db).id

    # 1b. Live threat-intel enrichment -- MUST run on the raw, pre-sanitization
    #     dict. Once sanitize() runs, source_ip/destination_ip/file_sha256 are
    #     irreversible HMAC tokens and can no longer be looked up against a
    #     public feed. Only the verdict (no raw indicator value) is kept.
    live_intel = enrich_raw_event_with_live_intel(raw_dict)

    # 2. Sanitize
    engine_s = SanitizationEngine()
    sanitized, audit = engine_s.sanitize(raw_dict)
    db.add(SanitizationAudit(event_id=str(uuid.uuid4()), **{
        "policy": audit["policy"],
        "fields_detected": audit["fields_detected"],
        "transformation_type": audit["transformation_type"],
        "processing_result": audit["processing_result"],
    }))

    # 3. Normalize
    normalized = normalize_event(sanitized, validated.source_type, validated.event_type, provenance_collector=validated.source_type)

    # 4. IOC match -- static local DB first, then live feeds fill any gap
    ioc_hit = match_iocs(db, normalized)
    if ioc_hit:
        normalized["threat_indicator_match"] = ioc_hit["indicator_id"]
        normalized["threat_intelligence_confidence"] = ioc_hit["confidence"]
    elif live_intel:
        live_hit = next((v for v in live_intel.values() if v.get("malicious")), None)
        if live_hit:
            # Synthesize an ioc_hit-shaped dict so scoring (step 9) treats a live
            # feed match the same way it treats a static-DB match.
            ioc_hit = {
                "indicator_id": f"LIVE:{live_hit['source']}",
                "indicator_type": "LIVE_INTEL",
                "source": live_hit["source"],
                "confidence": live_hit["confidence"],
            }
            normalized["threat_indicator_match"] = ioc_hit["indicator_id"]
            normalized["threat_intelligence_confidence"] = live_hit["confidence"]

    # 5. Rule-based detection
    rule_matches = evaluate_rules(db, normalized)
    if rule_matches:
        top = rule_matches[0]
        normalized["detection_rule_id"] = top["rule_id"]
        normalized["detection_rule_name"] = top["rule_name"]
        normalized["attack_tactic"] = top["attack_tactic"]
        normalized["attack_technique_id"] = top["attack_technique_id"]
        normalized["severity"] = top["severity"]

    # 6. Statistical analytics
    stat_result = statistical_score_for_event(db, normalized)
    normalized["statistical_score"] = stat_result["score"]

    normalized["data_mode"] = settings.DATA_MODE
    normalized["organization_id"] = raw_dict.get("organization_id")

    # Persist the event first (correlation/entity graph queries need it in DB)
    event_row = Event(id=str(uuid.uuid4()), **normalized)
    db.add(event_row)
    db.flush()

    # 7. Entity graph update
    graph_result = update_graph_for_event(db, normalized, event_row.id, threat_score=stat_result["score"])
    org_id_for_event = normalized.get("organization_id")
    if org_id_for_event and graph_result.get("touched_entity_ids"):
        from app.models.security import Entity as _Entity
        db.query(_Entity).filter(_Entity.id.in_(graph_result["touched_entity_ids"]), _Entity.organization_id.is_(None)).update(
            {"organization_id": org_id_for_event}, synchronize_session=False,
        )

    # 8. Behavior correlation (host-level)
    correlation = None
    if normalized.get("host_id"):
        correlation = correlate_host_sequence(db, normalized["host_id"])

    behavior_score = correlation["behavior_score"] if correlation else 0.0

    # 9. Explainable threat scoring
    score_result = compute_threat_score(
        ioc_match=ioc_hit,
        rule_matches=rule_matches,
        statistical_score=stat_result["score"],
        anomaly_score=0.0,  # ML anomaly scored on-demand via API (expensive to run per-event)
        behavior_score=behavior_score,
        entity_risk=graph_result["max_entity_risk"],
        is_recent=is_event_recent(normalized.get("original_timestamp")),
    )

    # 9b. Threat Hunt Memory — bounded nudge from prior investigation outcomes for this exact
    #     pattern+entity. Never overrides evidence-based scoring, only adjusts it slightly.
    if rule_matches and normalized.get("host_id"):
        pattern_signature = f"{rule_matches[0]['rule_id']}:{normalized['host_id']}"
        adjustment, reason = priority_adjustment(db, pattern_signature, normalized["host_id"])
        if adjustment:
            score_result["threat_score"] = max(0.0, min(100.0, score_result["threat_score"] + adjustment))
            score_result["reasons"].append({"label": reason, "points": adjustment})
    event_row.threat_score = score_result["threat_score"]
    event_row.behavior_score = behavior_score
    event_row.entity_risk = graph_result["max_entity_risk"]
    event_row.processing_status = "STORED"

    story = None
    lead = None
    if correlation:
        recent_open_lead = None
        for candidate in db.query(InvestigationLead).filter(InvestigationLead.status != "CLOSED").order_by(InvestigationLead.created_at.desc()).limit(20):
            if candidate.affected_hosts and correlation["host_id"] in candidate.affected_hosts:
                recent_open_lead = candidate
                break

        if recent_open_lead:
            # Same host already has an active investigation from this correlation window — update it in place
            recent_open_lead.threat_score = max(recent_open_lead.threat_score, score_result["threat_score"])
            recent_open_lead.evidence_count = len(correlation["event_ids"])
            recent_open_lead.last_seen = correlation["end_time"]
            recent_open_lead.threat_score_explanation = score_result["reasons"]
            recent_open_lead.priority = score_result["classification"]
            lead = recent_open_lead
        else:
            story = build_attack_story(db, correlation, score_result)
            lead = create_investigation_lead(db, story, correlation, score_result)
            if org_id_for_event:
                story.organization_id = org_id_for_event
                lead.organization_id = org_id_for_event

    db.commit()
    _update_collector_status(db, validated.source_type, ok=True)

    # 10. Publish to pub/sub -> WebSocket
    publish_update("thap:pubsub:events", {
        "id": event_row.id, "event_type": event_row.event_type, "host": event_row.host_id,
        "threat_score": event_row.threat_score, "detection_rule": event_row.detection_rule_name,
        "ingestion_timestamp": event_row.ingestion_timestamp, "organization_id": org_id_for_event,
    })
    if rule_matches:
        publish_update("thap:pubsub:detections", {
            "event_id": event_row.id, "rules": rule_matches, "organization_id": org_id_for_event,
        })
    if lead:
        publish_update("thap:pubsub:leads", {
            "id": lead.id, "title": lead.title, "priority": lead.priority,
            "threat_score": lead.threat_score, "status": lead.status, "organization_id": org_id_for_event,
        })

    return {"status": "PROCESSED", "event_id": event_row.id, "threat_score": score_result["threat_score"], "lead_created": bool(lead)}


def run_worker_loop():
    Base.metadata.create_all(bind=engine)
    bus = get_event_bus()
    bus.ensure_consumer_group(settings.EVENT_STREAM_NAME, settings.EVENT_STREAM_CONSUMER_GROUP)
    logger.info("Worker %s started, consuming stream=%s group=%s", CONSUMER_NAME, settings.EVENT_STREAM_NAME, settings.EVENT_STREAM_CONSUMER_GROUP)

    while True:
        try:
            messages = bus.read_group(
                settings.EVENT_STREAM_NAME, settings.EVENT_STREAM_CONSUMER_GROUP, CONSUMER_NAME,
                count=10, block_ms=5000,
            )
        except Exception as e:
            logger.error("Redis read error: %s", e)
            time.sleep(2)
            continue

        for message_id, payload in messages:
            db = SessionLocal()
            try:
                result = process_message(db, payload)
                logger.info("Processed %s -> %s", message_id, result)
            except Exception as e:
                db.rollback()
                logger.exception("Pipeline error on message %s: %s", message_id, e)
                try:
                    dead = DeadLetterEvent(
                        raw_payload=payload,
                        error_reason=str(e),
                        source_type=payload.get("source_type") if isinstance(payload, dict) else None,
                    )
                    db.add(dead)
                    db.commit()
                except Exception:
                    db.rollback()
                    logger.exception("Failed to write dead-letter record for message %s", message_id)
            finally:
                db.close()
                bus.ack(settings.EVENT_STREAM_NAME, settings.EVENT_STREAM_CONSUMER_GROUP, message_id)


if __name__ == "__main__":
    run_worker_loop()
