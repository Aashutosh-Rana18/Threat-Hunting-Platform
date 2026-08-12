"""
Real-time threat-intel lookups against live feeds (VirusTotal, AlienVault OTX).

IMPORTANT -- call this ONLY on the RAW event dict, before SanitizationEngine.sanitize()
runs. By the time an event reaches normalize_event(), source_ip/destination_ip/
file_hash_sha256 have already been replaced with irreversible HMAC tokens
(IP_TOKEN_..., etc.) by the sanitization engine. A public threat-intel API cannot
look up a hashed token, so this module is useless (and was previously never wired
in) if called anywhere after sanitize().

Only the verdict (malicious/clean, confidence, source, detail) is ever returned or
persisted -- the raw indicator value itself is never written to the database by
this module, preserving the sanitized-data-only guarantee used elsewhere.
"""
import json
import logging

import redis

from app.config import get_settings
from app.threat_intel.connectors import ConnectorStatus, OTXConnector, VirusTotalConnector

logger = logging.getLogger("thap.live_lookup")
settings = get_settings()

CACHE_TTL_SECONDS = 6 * 60 * 60  # 6 hours: balances freshness against provider rate limits

_redis_client = None


def _get_redis():
    global _redis_client
    if _redis_client is None:
        _redis_client = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True)
    return _redis_client


def _cache_get(key: str):
    try:
        raw = _get_redis().get(key)
        return json.loads(raw) if raw is not None else "MISS"
    except Exception as e:
        logger.warning("live_lookup cache read failed for %s: %s", key, e)
        return "MISS"


def _cache_set(key: str, value: dict | None) -> None:
    try:
        _get_redis().setex(key, CACHE_TTL_SECONDS, json.dumps(value))
    except Exception as e:
        logger.warning("live_lookup cache write failed for %s: %s", key, e)


def _verdict_from_vt(result: dict) -> dict | None:
    if result.get("status") != ConnectorStatus.CONNECTED:
        return None
    stats = (
        result.get("data", {}).get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    )
    malicious = stats.get("malicious", 0)
    return {
        "source": "VIRUSTOTAL",
        "malicious": malicious > 0,
        "confidence": round(min(0.95, 0.4 + malicious * 0.05), 2) if malicious else 0.2,
        "detail": f"{malicious} vendors flagged malicious" if malicious else "no vendors flagged malicious",
    }


def _verdict_from_otx(result: dict) -> dict | None:
    if result.get("status") != ConnectorStatus.CONNECTED:
        return None
    pulses = result.get("data", {}).get("pulse_info", {}).get("count", 0)
    return {
        "source": "ALIENVAULT_OTX",
        "malicious": pulses > 0,
        "confidence": round(min(0.9, 0.3 + pulses * 0.1), 2) if pulses else 0.15,
        "detail": f"seen in {pulses} OTX pulse(s)" if pulses else "not seen in any OTX pulses",
    }


def lookup_ip_live(ip: str) -> dict | None:
    """Live OTX reputation lookup for a RAW (pre-sanitization) IP address."""
    from ipaddress import ip_address
    if not ip or not settings.OTX_API_KEY or ip.startswith("IP_TOKEN_") or not ip_address(ip).is_global:
        return None
    cache_key = f"iocintel:ip:{ip}"
    cached = _cache_get(cache_key)
    if cached != "MISS":
        return cached
    verdict = _verdict_from_otx(OTXConnector().lookup_ip(ip))
    _cache_set(cache_key, verdict)
    return verdict


def lookup_hash_live(sha256: str) -> dict | None:
    """Live VirusTotal lookup for a RAW (pre-sanitization) file SHA-256 hash."""
    if not sha256 or not settings.VIRUSTOTAL_API_KEY:
        return None
    cache_key = f"iocintel:hash:{sha256}"
    cached = _cache_get(cache_key)
    if cached != "MISS":
        return cached
    verdict = _verdict_from_vt(VirusTotalConnector().lookup_hash(sha256))
    _cache_set(cache_key, verdict)
    return verdict


def enrich_raw_event_with_live_intel(raw_dict: dict) -> dict:
    """
    Look up only public addresses and hashes retained after sanitization.

    Returns a dict keyed by raw field name, e.g.:
        {"destination_ip": {...verdict...}, "file_sha256": {...verdict...}}
    Fields with no configured connector, no value, or no conclusive result are
    simply omitted. Never raises: a live-intel outage must never break telemetry
    ingestion or dead-letter an otherwise-valid event.
    """
    verdicts: dict = {}
    try:
        for field, fn in (
            ("destination_ip", lookup_ip_live),
            ("source_ip", lookup_ip_live),
            ("file_sha256", lookup_hash_live),
        ):
            value = raw_dict.get(field)
            if not value:
                continue
            result = fn(value)
            if result:
                verdicts[field] = result
    except Exception as e:
        logger.warning("live threat-intel enrichment failed, continuing without it: %s", e)
    return verdicts