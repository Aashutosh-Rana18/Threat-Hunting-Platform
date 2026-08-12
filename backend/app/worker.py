"""
Standalone async worker process.

Run with: python -m app.worker

Pipeline: Redis Stream -> Validate -> Sanitize -> Normalize -> IOC Match ->
          Rule Detection -> Statistical Analytics -> Correlation ->
          Entity Graph Update -> Threat Scoring -> Attack Story / Lead ->
          Postgres -> Redis Pub/Sub -> (FastAPI WebSocket)
"""
import logging
import json
import socket
import time
import uuid
from datetime import datetime, timezone

from pydantic import ValidationError

from app.config import get_settings
from app.database.session import SessionLocal
import app.models  # noqa: F401 — registers all ORM models on Base.metadata
from app.ingestion.event_bus import get_event_bus
from app.schemas.ingestion import RawTelemetryEvent
from app.sanitization.engine import SanitizationEngine
from app.normalization.engine import normalize_event
from app.threat_intel.ioc_matcher import match_iocs
from app.threat_intel.live_lookup import enrich_raw_event_with_live_intel
from app.detection.rule_engine import evaluate_rules
from app.analytics.flow import score_flow, VERSION, threshold
from app.analytics.statistical import statistical_score_for_event
from app.correlation.engine import correlate_host_sequence
from app.entity_graph.engine import update_graph_for_event
from app.scoring.engine import compute_threat_score, is_event_recent
from app.detection.alerting import record_alert
from app.notifications import outbox
from app.models.security import Notification
from threading import Thread
from sqlalchemy import text
from app.services.organization_bootstrap import ensure_default_organization
from app.models.event import Event, DeadLetterEvent
from app.models.security import SanitizationAudit, CollectorStatus
from app.websocket.pubsub_bridge import publish_update

logging.basicConfig(level=logging.INFO, format="%(asctime)s worker %(levelname)s %(message)s")
logger = logging.getLogger("thap.worker")

settings = get_settings()
CONSUMER_NAME = f"worker-{socket.gethostname()}-{uuid.uuid4().hex[:6]}"


def _update_collector_status(db, org, source_type: str, ok: bool, error: str | None = None):
    status_row = db.query(CollectorStatus).filter_by(id=source_type, organization_id=org).first()
    if not status_row:
        status_row = CollectorStatus(id=source_type, organization_id=org)
        db.add(status_row)
    status_row.status = "CONNECTED" if ok else "ERROR"
    status_row.last_event_at = datetime.now(timezone.utc)
    status_row.last_heartbeat_at = datetime.now(timezone.utc)
    status_row.error_message = error
    if "batch_outputs" not in db.info:
        db.commit()


def process_message(db, raw_payload: dict) -> dict:
    """Runs the full pipeline for one raw telemetry payload. Returns a summary dict."""

    batch = db.info.get("batch_outputs")
    # 1. Schema validation
    try:
        validated = RawTelemetryEvent(**raw_payload)
    except ValidationError as e:
        dead = DeadLetterEvent(organization_id=raw_payload.get("organization_id"), error_reason=str(e.errors(include_input=False, include_context=False)))
        db.add(dead)
        if batch is None:
            db.commit()
        return {"status": "DEAD_LETTER", "reason": "schema_validation_failed"}

    raw_dict = validated.model_dump()
    if not raw_dict.get("organization_id"):
        raw_dict["organization_id"] = ensure_default_organization(db).id

    # Trusted HTTP producers sanitize before queueing. Keep compatibility
    # with legacy stream records and direct local worker calls.
    audit = raw_payload.get("_sanitization")
    if audit is None:
        sanitized, audit = SanitizationEngine().sanitize(raw_dict)
    else:
        sanitized = raw_dict
    live_intel = enrich_raw_event_with_live_intel(sanitized)

    event_id = raw_payload.get("_event_id") or str(uuid.uuid4())
    audit_row = SanitizationAudit(organization_id=raw_dict["organization_id"], event_id=event_id, **{
        "policy": audit["policy"],
        "fields_detected": audit["fields_detected"],
        "transformation_type": audit["transformation_type"],
        "processing_result": audit["processing_result"],
    })

    # 3. Normalize
    normalized = normalize_event(sanitized, validated.source_type, validated.event_type, provenance_collector=validated.source_type)

    normalized["organization_id"] = raw_dict["organization_id"]
    # Serialize events for one tenant/host across concurrent PostgreSQL workers.
    if batch is None and db.get_bind().dialect.name == "postgresql":
        key = f"{raw_dict['organization_id']}:{normalized['host_id'] or normalized['source_ip_token']}"
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": key})

    if batch is not None:
        if event_id in db.info["batch_seen"]:
            return {"status": "DUPLICATE", "event_id": event_id}
        db.info["batch_seen"].add(event_id)
    elif db.query(Event.id).filter_by(id=event_id, organization_id=raw_dict["organization_id"]).first():
        db.rollback()
        return {"status": "DUPLICATE", "event_id": event_id}
    normalized["metadata_v2"] = {"collector": raw_payload.get("_collector"), "record": validated.source_event_id,
                                 "channel": validated.channel, "capture": validated.capture_id}
    db.add(audit_row)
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

    # 6. Statistical analytics and live flow scoring
    normalized["data_mode"] = settings.DATA_MODE
    stat_result = statistical_score_for_event(db, normalized)
    normalized["statistical_score"] = stat_result["score"]
    normalized["metadata_v2"]["baseline"] = stat_result["explanation"]

    ml = score_flow(validated.flow_features) if validated.flow_features else None
    if ml is not None:
        normalized["metadata_v2"]["flow_threshold"] = threshold()
    normalized["anomaly_score"] = ml
    normalized["flow_model"] = VERSION if ml is not None else None

    # Persist the event first (correlation/entity graph queries need it in DB)
    event_row = Event(id=event_id, ingestion_timestamp=datetime.now(timezone.utc), **normalized)
    db.add(event_row)
    # Only events that can themselves be part of a story need the history
    # query. History-dependent detection rules flush before reading earlier rows.
    story_candidate = bool(
        rule_matches or normalized["event_type"] in ("authentication", "scheduled_task", "registry", "service")
        or (normalized["event_type"] == "network" and ioc_hit)
        or (normalized["event_type"] == "process" and stat_result["score"] >= 15)
    )
    if batch is None or story_candidate:
        db.flush()

    # Estimate risk before updating entities to avoid a circular dependency.
    preliminary_score = compute_threat_score(
        ioc_match=ioc_hit,
        rule_matches=rule_matches,
        statistical_score=stat_result["score"],
        anomaly_score=ml or 0,
        behavior_score=0.0,
        entity_risk=0.0,
        is_recent=is_event_recent(normalized.get("original_timestamp")),
    )
    org_id_for_event = normalized.get("organization_id")
    # organization_id is passed straight into upsert_entity() (see
    # entity_graph/engine.py) so entities are looked up/created scoped to
    # this org from the start -- without this, two different organizations
    # whose telemetry happens to reference the same entity_key (e.g. two
    # unrelated companies each having a host literally named "DESKTOP-01")
    # would silently share one Entity row, contaminating each other's risk
    # scores and making the second org's own entity invisible on its own
    # dashboard (which filters by organization_id).
    graph_result = update_graph_for_event(db, normalized, event_row.id, threat_score=preliminary_score["threat_score"], organization_id=org_id_for_event)

    # 8. Behavior correlation (host-level)
    correlation = None
    # No story stage consumes an unmatched file or DNS row. They still pass
    # through normalization, IOC, rule, statistics, graph, scoring and storage.
    if normalized.get("host_id") and story_candidate:
        correlation = correlate_host_sequence(db, normalized["host_id"], org_id_for_event, end=event_row.original_timestamp)
        if correlation and event_row.id not in correlation["event_ids"]:
            correlation = None

    behavior_score = correlation["behavior_score"] if correlation else 0.0

    # 9. Explainable threat scoring
    score_result = compute_threat_score(
        ioc_match=ioc_hit,
        rule_matches=rule_matches,
        statistical_score=stat_result["score"],
        anomaly_score=ml or 0,
        behavior_score=behavior_score,
        entity_risk=graph_result["max_entity_risk"],
        is_recent=is_event_recent(normalized.get("original_timestamp")),
    )

    event_row.score_reasons = score_result["reasons"]
    event_row.threat_score = score_result["threat_score"]
    event_row.behavior_score = behavior_score
    event_row.entity_risk = graph_result["max_entity_risk"]
    event_row.processing_status = "STORED"

    alerts = []
    for rule in rule_matches:
        if rule["severity"] == "LOW":
            continue
        result = score_result if rule is rule_matches[0] else compute_threat_score(
            ioc_hit, [rule], stat_result["score"], event_row.anomaly_score or 0,
            behavior_score, graph_result["max_entity_risk"], is_event_recent(event_row.original_timestamp))
        alerts.append(record_alert(db, event_row, rule, result))
    if correlation and event_row.id in correlation["event_ids"]:
        alerts.append(record_alert(db, event_row, None, score_result, correlation))

    for lead, notify in alerts:
        if notify:
            notify_alert(db, lead)
    if batch is None:
        db.commit()
        _update_collector_status(db, org_id_for_event, validated.source_type, ok=True)
        emit = publish_update
    else:
        db.info["batch_sources"].add((org_id_for_event, validated.source_type))
        def emit(channel, payload):
            batch.append((channel, payload))

    # 10. Publish to pub/sub -> WebSocket
    emit("thap:pubsub:events", {
        "id": event_row.id, "event_type": event_row.event_type, "host": event_row.host_id,
        "threat_score": event_row.threat_score, "detection_rule": event_row.detection_rule_name,
        "ingestion_timestamp": event_row.ingestion_timestamp, "organization_id": org_id_for_event,
    })
    if rule_matches:
        emit("thap:pubsub:detections", {
            "event_id": event_row.id, "rules": rule_matches, "organization_id": org_id_for_event,
        })
    for lead, notify in alerts:
        emit("thap:pubsub:leads", {
            "changed": True, "organization_id": org_id_for_event,
        })

    return {"status": "PROCESSED", "event_id": event_row.id, "threat_score": score_result["threat_score"], "lead_created": bool(alerts)}


def notify_alert(db, lead):
    db.add(Notification(kind="alert", target=lead.id, organization_id=lead.organization_id))


def store_batch(db, messages):
    """Share lookups only within one transaction. Keep per-host event order."""
    ids = [msg["_event_id"] for _, msg in messages]
    if db.get_bind().dialect.name == "postgresql":
        locks = sorted({f"{m.get('organization_id')}:{m.get('host_name') or m.get('source_ip')}" for _,m in messages})
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(name, 0)) "
                        "FROM unnest(CAST(:keys AS text[])) AS t(name) ORDER BY name"), {"keys":locks})
    existing = {i for i, in db.query(Event.id).filter(Event.id.in_(ids))}
    db.info.update(batch_seen=existing, batch_outputs=[], batch_sources=set(), batch_history={},
                   batch_rules={}, batch_peers={}, batch_entities={}, batch_links=set())
    try:
        for _,payload in messages:
            process_message(db,payload)
        for org, source in sorted(db.info["batch_sources"]):
            _update_collector_status(db,org,source,ok=True)
        db.commit()
        return db.info["batch_outputs"]
    finally:
        for key in list(db.info):
            if key.startswith("batch_"):
                del db.info[key]


def consume_batch(bus, stream, group, messages):
    if not messages:
        return
    for mid, payload in messages:
        payload.setdefault("_event_id", str(uuid.uuid5(uuid.NAMESPACE_URL, stream + ":" + mid)))
    try:
        with SessionLocal() as db:
            outputs = store_batch(db, messages)
    except Exception as exc:
        # Isolate a rejected record without acknowledging it or dropping its neighbours.
        from sqlalchemy.exc import OperationalError
        if len(messages) == 1 or isinstance(exc, OperationalError):
            logger.error("Pending batch %s (%s)", messages[0][0], type(exc).__name__)
            return
        split = len(messages)//2
        consume_batch(bus, stream, group, messages[:split])
        consume_batch(bus, stream, group, messages[split:])
        return
    try:
        with bus.client.pipeline(transaction=False) as pipe:
            for channel, data in outputs:
                pipe.publish(channel,json.dumps(data,default=str))
            pipe.xack(stream,group,*[mid for mid,_ in messages])
            pipe.execute()
    except Exception as exc:
        logger.error("Delivery pending (%s)",type(exc).__name__)


def run_worker_loop():
    bus = get_event_bus()
    stream, group = settings.EVENT_STREAM_NAME, settings.EVENT_STREAM_CONSUMER_GROUP
    Thread(target=outbox.run, daemon=True).start()
    cursor = "0-0"
    next_recovery = 0
    while True:
        try:
            messages = []
            if time.monotonic() >= next_recovery:
                bus.ensure_consumer_group(stream, group)
                cursor, messages = bus.recover(stream, group, CONSUMER_NAME, cursor)
                next_recovery = time.monotonic() + (5 if cursor == "0-0" else 0)
            if not messages:
                # Drain bursts in larger transactions. XREADGROUP returns immediately
                # when there are fewer items, so idle hosts do not wait for a batch.
                messages = bus.read_group(stream, group, CONSUMER_NAME, count=192, block_ms=1000)
        except Exception as exc:
            logger.error("Stream unavailable (%s)", type(exc).__name__)
            next_recovery = 0
            time.sleep(2)
            continue
        consume_batch(bus, stream, group, messages)


if __name__ == "__main__":
    run_worker_loop()
