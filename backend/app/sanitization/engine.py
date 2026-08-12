"""
SanitizationEngine — the mandatory gate before analytics/AI ever see telemetry.

Pipeline: Raw Data -> Sensitive Data Discovery -> Secret Detection ->
          Policy Evaluation -> Redaction/Pseudonymization -> Normalization
"""
import hashlib
import ipaddress
import hmac
import re
from datetime import datetime

from app.config import get_settings

settings = get_settings()

# --- Secret / sensitive-data detectors -------------------------------------------------

SECRET_PATTERNS = {
    "collector_credential": re.compile(r"\bthap2_[\w-]{20,}"),
    "jwt": re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+"),
    "ingestion_header": re.compile(r"(?i)x-ingest-key\s*[:=]\s*\S+"),
    "private_key": re.compile(r"-----BEGIN [^\n]*?PRIVATE KEY-----.*?-----END [^\n]*?PRIVATE KEY-----", re.S),
    "password_kv": re.compile(r"""(?i)\b(?:password|passwd|pwd)\b["']?\s*(?:[:=]\s*|\s+)(?:"[^"]*"|'[^']*'|\S+)"""),
    "secret_argument": re.compile(r"""(?i)\b(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|private[_-]?key)\b["']?\s*(?:[:=]\s*|\s+)(?:"[^"]*"|'[^']*'|\S+)"""),
    "authorization_header": re.compile(r"(?i)authorization\s*[:=]\s*\S+(?:\s+\S+)?"),
    "bearer_token": re.compile(r"(?i)bearer\s+[a-z0-9\-_.]+"),
    "api_key": re.compile(r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]?[a-z0-9\-_]{8,}"),
    "aws_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "private_key_block": re.compile(r"-----BEGIN( RSA| EC| OPENSSH)? PRIVATE KEY-----"),
    "connection_string": re.compile(r"(?i)(mongodb|postgres(?:ql)?|mysql|redis)://[^\s]+:[^\s]+@[^\s]+"),
    "generic_token": re.compile(r"(?i)(token|secret)\s*[:=]\s*['\"]?[a-z0-9\-_.]{12,}"),
    "cookie": re.compile(r"(?i)cookie\s*[:=]\s*\S+"),
}

EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
INTERNAL_IP_PATTERN = re.compile(
    r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)


def _hmac_token(value: str, scope: str = "default") -> str:
    """Deterministic keyed pseudonymization: same input -> same token within a scope."""
    key = f"{settings.PSEUDONYMIZATION_HMAC_KEY}:{scope}".encode()
    digest = hmac.new(key, value.encode(), hashlib.sha256).hexdigest()[:12].upper()
    return digest


def pseudonymize_user(value: str) -> str:
    return f"USER_{_hmac_token(value, 'user')}"


def pseudonymize_host(value: str) -> str:
    return f"HOST_{_hmac_token(value, 'host')}"


def pseudonymize_ip(value: str) -> str:
    return f"IP_TOKEN_{_hmac_token(value, 'ip')}"


def pseudonymize_domain(value: str) -> str:
    return f"DOMAIN_TOKEN_{_hmac_token(value, 'domain')}"


def generalize_timestamp(dt: datetime, bucket_minutes: int = 5) -> datetime:
    minute = (dt.minute // bucket_minutes) * bucket_minutes
    return dt.replace(minute=minute, second=0, microsecond=0)


def redact_secrets(text: str) -> tuple[str, list[str]]:
    """Return (redacted_text, list_of_detected_secret_types)."""
    detected = []
    if not text:
        return text, detected
    result = text
    for name, pattern in SECRET_PATTERNS.items():
        if pattern.search(result):
            detected.append(name)
            result = pattern.sub(f"[REDACTED_{name.upper()}]", result)
    return result, detected


def private_address(value):
    try:
        address = ipaddress.ip_address(value)
        return (address.version == 6 and address.is_private and not address.is_loopback) or address.is_link_local
    except ValueError:
        return False


def clean_text(value):
    text = redact_secrets(value)[0]
    text = INTERNAL_IP_PATTERN.sub(lambda match: pseudonymize_ip(match[0]), text)
    text = EMAIL_PATTERN.sub(lambda match: pseudonymize_user(match[0]), text)
    return re.sub(r"(?i)([\\/]users[\\/]|/home/)([^/\\\s]+)", lambda m: m[1] + pseudonymize_user(m[2]), text)


def clean_extra(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if re.search(r"password|passwd|token|secret|key|cookie|authorization", k, re.I)
                else clean_extra(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean_extra(v) for v in value]
    return clean_text(value) if isinstance(value, str) else value


class SanitizationEngine:
    """
    Applies STRICT / BALANCED / LAB policy to a raw telemetry dict and produces:
      - sanitized_fields: dict ready for normalization
      - audit: {fields_detected, transformation_type, policy}
    """

    def __init__(self, policy: str | None = None):
        self.policy = (policy or settings.SANITIZATION_MODE).upper()

    def sanitize(self, raw: dict) -> tuple[dict, dict]:
        fields_detected: list[str] = []
        transformation_type: dict[str, str] = {}
        sanitized = dict(raw)

        # 1. Command line — secret redaction always, regardless of policy
        if raw.get("command_line"):
            redacted, secrets_found = redact_secrets(raw["command_line"])
            sanitized["command_line"] = redacted
            if secrets_found:
                fields_detected.extend(secrets_found)
                transformation_type["command_line"] = "REDACTED"

        # 2. Username -> pseudonymized identifier (kept for correlation across policies)
        if raw.get("username"):
            fields_detected.append("username")
            sanitized["username"] = pseudonymize_user(raw["username"])
            transformation_type["username"] = "PSEUDONYMIZED"

        # 3. Hostname
        if raw.get("host_name"):
            fields_detected.append("host_name")
            sanitized["host_name"] = pseudonymize_host(raw["host_name"])
            transformation_type["host_name"] = "PSEUDONYMIZED"

        # 4. Internal IPs — pseudonymize; public IPs kept for IOC matching purposes
        for ip_field in ("source_ip", "destination_ip"):
            val = raw.get(ip_field)
            if val and "%" in val:
                # Windows appends an IPv6 zone/scope id (e.g. "::1%0") which is not
                # part of the address identity -- strip it so loopback/internal
                # checks and IOC/exclusion-list comparisons match reliably
                # regardless of which interface index the OS happened to report.
                val = val.split("%", 1)[0]
            if val and (INTERNAL_IP_PATTERN.match(val) or private_address(val)):
                fields_detected.append(ip_field)
                sanitized[ip_field] = pseudonymize_ip(val)
                transformation_type[ip_field] = "PSEUDONYMIZED"
            elif val:
                # public/external IP retained as-is for threat-intel matching (all policies)
                sanitized[ip_field] = val

        # 5. DNS query domain — pseudonymize under STRICT only (needed in BALANCED for IOC match)
        if raw.get("dns_query") and self.policy == "STRICT":
            fields_detected.append("dns_query")
            sanitized["dns_query"] = pseudonymize_domain(raw["dns_query"])
            transformation_type["dns_query"] = "PSEUDONYMIZED"

        sanitized["extra"] = clean_extra(raw.get("extra", {}))
        for field in ("command_line", "file_name", "process_name", "parent_name", "event_action", "dns_query", "source_ip", "destination_ip",
                      "file_sha256", "observed_tactic", "observed_technique_id", "protocol", "source_event_id",
                      "capture_id", "channel"):
            if sanitized.get(field):
                sanitized[field] = clean_text(sanitized[field])

        # 7. Timestamp generalization only under STRICT
        if raw.get("original_timestamp") and self.policy == "STRICT":
            ts = raw["original_timestamp"]
            if isinstance(ts, str):
                ts = datetime.fromisoformat(ts)
            sanitized["original_timestamp"] = generalize_timestamp(ts)
            transformation_type["original_timestamp"] = "GENERALIZED"

        audit = {
            "policy": self.policy,
            "fields_detected": sorted(set(fields_detected)),
            "transformation_type": transformation_type,
            "processing_result": "SUCCESS",
        }
        return sanitized, audit
