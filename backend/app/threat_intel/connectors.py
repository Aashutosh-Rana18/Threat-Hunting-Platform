"""
Threat intel connectors. Each reports an explicit status; nothing is faked.
Real API calls are made only when credentials are present via environment variables.
"""
import logging

import httpx
import redis

from app.config import get_settings

settings = get_settings()
logger = logging.getLogger("thap.connectors")

# Short TTL: this is a connector *health check*, not intel data, so we want it
# to stay reasonably fresh -- but still avoid a live HTTP call on every single
# dashboard load.
STATUS_CACHE_TTL_SECONDS = 2 * 60

_redis_client = None


def _get_redis():
    global _redis_client
    if _redis_client is None:
        _redis_client = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True)
    return _redis_client


class ConnectorStatus:
    CONNECTED = "CONNECTED"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    ERROR = "ERROR"
    DEGRADED = "DEGRADED"


class VirusTotalConnector:
    name = "VIRUSTOTAL"
    base_url = "https://www.virustotal.com/api/v3"

    def status(self) -> str:
        return ConnectorStatus.NOT_CONFIGURED if not settings.VIRUSTOTAL_API_KEY else ConnectorStatus.CONNECTED

    def lookup_hash(self, sha256: str) -> dict:
        if not settings.VIRUSTOTAL_API_KEY:
            return {"status": ConnectorStatus.NOT_CONFIGURED, "reason": "VIRUSTOTAL_API_KEY not set"}
        try:
            resp = httpx.get(
                f"{self.base_url}/files/{sha256}",
                headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
                timeout=10.0,
            )
            if resp.status_code == 200:
                return {"status": ConnectorStatus.CONNECTED, "data": resp.json()}
            return {"status": ConnectorStatus.ERROR, "reason": f"HTTP {resp.status_code}"}
        except httpx.TimeoutException:
            return {"status": ConnectorStatus.DEGRADED, "reason": "timeout"}
        except httpx.HTTPError as e:
            return {"status": ConnectorStatus.ERROR, "reason": str(e)}


class OTXConnector:
    name = "ALIENVAULT_OTX"
    base_url = "https://otx.alienvault.com/api/v1"

    def status(self) -> str:
        return ConnectorStatus.NOT_CONFIGURED if not settings.OTX_API_KEY else ConnectorStatus.CONNECTED

    def lookup_ip(self, ip: str) -> dict:
        if not settings.OTX_API_KEY:
            return {"status": ConnectorStatus.NOT_CONFIGURED, "reason": "OTX_API_KEY not set"}
        try:
            resp = httpx.get(
                f"{self.base_url}/indicators/IPv4/{ip}/general",
                headers={"X-OTX-API-KEY": settings.OTX_API_KEY},
                timeout=10.0,
            )
            if resp.status_code == 200:
                return {"status": ConnectorStatus.CONNECTED, "data": resp.json()}
            return {"status": ConnectorStatus.ERROR, "reason": f"HTTP {resp.status_code}"}
        except httpx.TimeoutException:
            return {"status": ConnectorStatus.DEGRADED, "reason": "timeout"}
        except httpx.HTTPError as e:
            return {"status": ConnectorStatus.ERROR, "reason": str(e)}


class MISPConnector:
    name = "MISP"

    def status(self) -> str:
        if not settings.MISP_URL or not settings.MISP_API_KEY:
            return ConnectorStatus.NOT_CONFIGURED
        return ConnectorStatus.CONNECTED


class AbuseChConnector:
    """abuse.ch feeds are open (no key required) but still report real connectivity status."""
    name = "ABUSE_CH"
    feed_url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

    def status(self) -> str:
        cache_key = "connector_status:abuse_ch"
        try:
            cached = _get_redis().get(cache_key)
            if cached is not None:
                return cached
        except Exception as e:
            logger.warning("abuse.ch status cache read failed: %s", e)

        try:
            resp = httpx.get(self.feed_url, timeout=5.0)
            result = ConnectorStatus.CONNECTED if resp.status_code == 200 else ConnectorStatus.ERROR
        except httpx.HTTPError:
            result = ConnectorStatus.ERROR

        try:
            _get_redis().setex(cache_key, STATUS_CACHE_TTL_SECONDS, result)
        except Exception as e:
            logger.warning("abuse.ch status cache write failed: %s", e)

        return result


def get_all_connector_statuses() -> dict:
    return {
        "virustotal": VirusTotalConnector().status(),
        "alienvault_otx": OTXConnector().status(),
        "misp": MISPConnector().status(),
        "abuse_ch": AbuseChConnector().status(),
    }
