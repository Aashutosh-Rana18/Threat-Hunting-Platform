"""
Threat Hunt Memory — stores investigation outcomes so lead prioritization can learn
from history. Per spec: a prior false-positive verdict NEVER auto-suppresses a new
detection — context and environment change. It's only ever used to surface prior
context to the analyst and apply a small, bounded prioritization adjustment.
"""
from sqlalchemy.orm import Session

from app.models.security import HuntMemory

MAX_PRIORITY_ADJUSTMENT = 8.0  # points, bounded — memory nudges, never overrides evidence


def record_outcome(
    db: Session, pattern_signature: str, outcome: str,
    organization_id: str | None = None,
    entity_type: str | None = None, entity_key: str | None = None,
    analyst_comment: str | None = None, related_lead_id: str | None = None,
) -> HuntMemory:
    if outcome not in {"CONFIRMED_MALICIOUS", "FALSE_POSITIVE", "INCONCLUSIVE"}:
        raise ValueError("outcome must be CONFIRMED_MALICIOUS, FALSE_POSITIVE, or INCONCLUSIVE")

    existing = (
        db.query(HuntMemory)
        .filter(
            HuntMemory.pattern_signature == pattern_signature,
            HuntMemory.entity_key == entity_key,
            HuntMemory.organization_id == organization_id,
        )
        .first()
    )
    if existing:
        existing.outcome = outcome
        existing.analyst_comment = analyst_comment or existing.analyst_comment
        existing.related_lead_id = related_lead_id or existing.related_lead_id
        existing.occurrence_count = (existing.occurrence_count or 1) + 1
        db.commit()
        return existing

    record = HuntMemory(
        organization_id=organization_id,
        pattern_signature=pattern_signature, entity_type=entity_type, entity_key=entity_key,
        outcome=outcome, analyst_comment=analyst_comment, related_lead_id=related_lead_id, occurrence_count=1,
    )
    db.add(record)
    db.commit()
    db.flush()
    return record


def get_context(db: Session, pattern_signature: str, organization_id: str | None = None, entity_key: str | None = None) -> dict | None:
    """Returns prior investigation context for a pattern, if any exists. Always
    scoped to organization_id -- one tenant's investigation history/comments
    must never surface to another tenant, even for an identical pattern
    signature or entity key."""
    q = db.query(HuntMemory).filter(
        HuntMemory.pattern_signature == pattern_signature,
        HuntMemory.organization_id == organization_id,
    )
    if entity_key:
        q = q.filter(HuntMemory.entity_key == entity_key)
    record = q.order_by(HuntMemory.updated_at.desc()).first()
    if not record:
        return None
    return {
        "outcome": record.outcome,
        "occurrence_count": record.occurrence_count,
        "analyst_comment": record.analyst_comment,
        "last_seen": record.updated_at or record.created_at,
    }


def priority_adjustment(db: Session, pattern_signature: str, organization_id: str | None = None, entity_key: str | None = None) -> tuple[float, str | None]:
    """
    Returns (adjustment, reason). Bounded nudge only — never suppresses a detection outright.
    Confirmed-malicious history nudges score UP; a single prior false-positive nudges it
    DOWN slightly (never to zero), since repeated confirmed FPs for the exact same pattern
    on the exact same entity are informative but not authoritative.
    """
    context = get_context(db, pattern_signature, organization_id, entity_key)
    if not context:
        return 0.0, None

    if context["outcome"] == "CONFIRMED_MALICIOUS":
        return MAX_PRIORITY_ADJUSTMENT, f"Prior confirmed-malicious outcome for this pattern (seen {context['occurrence_count']}x)"
    if context["outcome"] == "FALSE_POSITIVE":
        # capped small negative nudge — evidence-based scoring still dominates
        return -min(MAX_PRIORITY_ADJUSTMENT / 2, 4.0), f"Previously marked false positive for this pattern (seen {context['occurrence_count']}x) — verify context hasn't changed"
    return 0.0, None
