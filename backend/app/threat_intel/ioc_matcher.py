from sqlalchemy.orm import Session

from app.models.security import ThreatIndicator


def match_iocs(db: Session, normalized: dict) -> dict | None:
    """
    Check normalized event fields against stored threat indicators.
    Returns evidence dict if matched, else None. Never fabricates a match.
    """
    candidates = []
    if normalized.get("destination_ip_token"):
        candidates.append(("IPV4", normalized["destination_ip_token"]))
    if normalized.get("source_ip_token"):
        candidates.append(("IPV4", normalized["source_ip_token"]))
    if normalized.get("dns_query"):
        candidates.append(("DOMAIN", normalized["dns_query"]))
    if normalized.get("file_hash_sha256"):
        candidates.append(("SHA256", normalized["file_hash_sha256"]))

    for indicator_type, value in candidates:
        if not value:
            continue
        hit = (
            db.query(ThreatIndicator)
            .filter(ThreatIndicator.indicator_type == indicator_type, ThreatIndicator.indicator == value)
            .first()
        )
        if hit:
            return {
                "indicator_id": hit.id,
                "indicator": hit.indicator,
                "indicator_type": hit.indicator_type,
                "source": hit.source,
                "confidence": hit.confidence,
            }
    return None
