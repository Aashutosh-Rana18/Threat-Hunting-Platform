"""
HuntHypothesisEngine — converts a small set of supported hypotheses into
validated, parameterized queries. No free-form SQL is ever constructed from
user or AI input; only these pre-built templates run against the database.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.event import Event

HYPOTHESIS_TEMPLATES = {
    "account_compromise": {
        "label": "An account may have been compromised and used to execute unusual processes.",
        "required_params": ["user_id_token"],
    },
    "lateral_movement": {
        "label": "A process or file hash is spreading across multiple hosts, suggesting lateral movement.",
        "required_params": ["process_name"],
    },
    "data_exfiltration": {
        "label": "A host is sending unusually high outbound volume to a small number of destinations.",
        "required_params": ["host_id"],
    },
    "persistence_established": {
        "label": "Persistence mechanisms (scheduled tasks, services, registry) were created after suspicious activity.",
        "required_params": ["host_id"],
    },
}


def list_templates() -> list[dict]:
    return [{"id": k, **v} for k, v in HYPOTHESIS_TEMPLATES.items()]


def _account_compromise(db: Session, params: dict, window_hours: int, organization_id: str | None) -> dict:
    user = params["user_id_token"]
    since = datetime.now(timezone.utc) - timedelta(hours=window_hours)

    failed_logins = db.query(Event).filter(
        Event.user_id_token == user, Event.organization_id == organization_id,
        Event.event_action == "logon_failed", Event.ingestion_timestamp >= since,
    ).count()
    rare_processes = db.query(Event).filter(
        Event.user_id_token == user, Event.organization_id == organization_id, Event.event_type == "process",
        Event.statistical_score >= 15, Event.ingestion_timestamp >= since,
    ).all()
    hosts = [r[0] for r in db.query(func.distinct(Event.host_id)).filter(
        Event.user_id_token == user, Event.organization_id == organization_id,
        Event.ingestion_timestamp >= since, Event.host_id.isnot(None),
    ).all()]
    processes = [r[0] for r in db.query(func.distinct(Event.process_name)).filter(
        Event.user_id_token == user, Event.organization_id == organization_id,
        Event.ingestion_timestamp >= since, Event.process_name.isnot(None),
    ).all()]
    network = db.query(Event).filter(
        Event.user_id_token == user, Event.organization_id == organization_id,
        Event.event_type == "network", Event.ingestion_timestamp >= since,
    ).count()

    evidence_found, evidence_missing = [], []
    (evidence_found if failed_logins >= 3 else evidence_missing).append(
        f"{failed_logins} authentication failures in window" if failed_logins >= 3
        else "No significant authentication failure pattern"
    )
    (evidence_found if rare_processes else evidence_missing).append(
        f"{len(rare_processes)} rare process executions" if rare_processes else "No rare process executions observed"
    )

    confidence = min(0.3 + 0.2 * (failed_logins >= 3) + 0.2 * bool(rare_processes) + 0.1 * (network > 0), 0.95)

    return {
        "evidence_found": evidence_found,
        "evidence_missing": evidence_missing,
        "related_hosts": hosts,
        "related_users": [user],
        "related_processes": processes,
        "related_network_connections": network,
        "confidence": round(confidence, 2),
        "suggested_next_investigation": (
            "Review full authentication timeline and correlate with process execution on affected hosts."
            if confidence > 0.5 else
            "Insufficient evidence for this hypothesis at this time; continue monitoring."
        ),
    }


def _lateral_movement(db: Session, params: dict, window_hours: int, organization_id: str | None) -> dict:
    process_name = params["process_name"]
    since = datetime.now(timezone.utc) - timedelta(hours=window_hours)

    hosts = [r[0] for r in db.query(func.distinct(Event.host_id)).filter(
        Event.process_name == process_name, Event.organization_id == organization_id,
        Event.ingestion_timestamp >= since, Event.host_id.isnot(None),
    ).all()]
    users = [r[0] for r in db.query(func.distinct(Event.user_id_token)).filter(
        Event.process_name == process_name, Event.organization_id == organization_id,
        Event.ingestion_timestamp >= since, Event.user_id_token.isnot(None),
    ).all()]

    evidence_found, evidence_missing = [], []
    if len(hosts) >= 2:
        evidence_found.append(f"Process '{process_name}' observed on {len(hosts)} distinct hosts")
    else:
        evidence_missing.append(f"Process '{process_name}' observed on only {len(hosts)} host(s) — no spread pattern")

    confidence = min(0.2 + 0.15 * len(hosts), 0.9) if len(hosts) >= 2 else 0.15

    return {
        "evidence_found": evidence_found,
        "evidence_missing": evidence_missing,
        "related_hosts": hosts,
        "related_users": users,
        "related_processes": [process_name],
        "related_network_connections": 0,
        "confidence": round(confidence, 2),
        "suggested_next_investigation": (
            "Compare process hash/command-line across all affected hosts to confirm identical tooling."
            if len(hosts) >= 2 else "Continue monitoring; no cross-host spread detected yet."
        ),
    }


def _data_exfiltration(db: Session, params: dict, window_hours: int, organization_id: str | None) -> dict:
    host = params["host_id"]
    since = datetime.now(timezone.utc) - timedelta(hours=window_hours)

    net_events = db.query(Event).filter(
        Event.host_id == host, Event.organization_id == organization_id,
        Event.event_type == "network", Event.ingestion_timestamp >= since,
    ).all()
    total_bytes = sum((e.network_bytes_sent or 0) for e in net_events)
    unique_destinations = len({e.destination_ip_token for e in net_events if e.destination_ip_token})

    evidence_found, evidence_missing = [], []
    if total_bytes > 1_000_000 and unique_destinations <= 3:
        evidence_found.append(f"{total_bytes} bytes sent to only {unique_destinations} destination(s)")
    else:
        evidence_missing.append("No concentrated high-volume outbound pattern observed")

    confidence = 0.6 if (total_bytes > 1_000_000 and unique_destinations <= 3) else 0.2

    return {
        "evidence_found": evidence_found,
        "evidence_missing": evidence_missing,
        "related_hosts": [host],
        "related_users": [],
        "related_processes": [],
        "related_network_connections": len(net_events),
        "confidence": round(confidence, 2),
        "suggested_next_investigation": "Identify the destination(s) and validate against threat intelligence." if confidence > 0.4 else "No action indicated.",
    }


def _persistence_established(db: Session, params: dict, window_hours: int, organization_id: str | None) -> dict:
    host = params["host_id"]
    since = datetime.now(timezone.utc) - timedelta(hours=window_hours)

    persistence_events = db.query(Event).filter(
        Event.host_id == host, Event.organization_id == organization_id,
        Event.event_type.in_(["scheduled_task", "registry", "service"]),
        Event.ingestion_timestamp >= since,
    ).all()
    preceding_suspicious = db.query(Event).filter(
        Event.host_id == host, Event.organization_id == organization_id,
        Event.detection_rule_id.isnot(None), Event.ingestion_timestamp >= since,
    ).count()

    evidence_found, evidence_missing = [], []
    if persistence_events:
        evidence_found.append(f"{len(persistence_events)} persistence-related events on {host}")
    else:
        evidence_missing.append("No persistence-related telemetry observed")
    if preceding_suspicious:
        evidence_found.append(f"{preceding_suspicious} other detection rule matches on same host in window")

    confidence = min(0.3 + 0.2 * bool(persistence_events) + 0.1 * bool(preceding_suspicious), 0.9)

    return {
        "evidence_found": evidence_found,
        "evidence_missing": evidence_missing,
        "related_hosts": [host],
        "related_users": [],
        "related_processes": [],
        "related_network_connections": 0,
        "confidence": round(confidence, 2),
        "suggested_next_investigation": "Review the scheduled task/service configuration for persistence indicators." if persistence_events else "No persistence detected; low priority.",
    }


HANDLERS = {
    "account_compromise": _account_compromise,
    "lateral_movement": _lateral_movement,
    "data_exfiltration": _data_exfiltration,
    "persistence_established": _persistence_established,
}


def run_hypothesis(db: Session, hypothesis_id: str, params: dict, window_hours: int = 72, organization_id: str | None = None) -> dict:
    if hypothesis_id not in HYPOTHESIS_TEMPLATES:
        raise ValueError(f"Unknown hypothesis template '{hypothesis_id}'")

    template = HYPOTHESIS_TEMPLATES[hypothesis_id]
    missing = [p for p in template["required_params"] if p not in params or not params[p]]
    if missing:
        raise ValueError(f"Missing required parameters for '{hypothesis_id}': {missing}")

    result = HANDLERS[hypothesis_id](db, params, window_hours, organization_id)
    result["hypothesis_id"] = hypothesis_id
    result["hypothesis_label"] = template["label"]
    result["window_hours"] = window_hours
    return result
