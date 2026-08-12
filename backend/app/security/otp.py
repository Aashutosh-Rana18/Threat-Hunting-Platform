import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from app.config import get_settings

OTP_LENGTH = 6
OTP_EXPIRY_MINUTES = 10
MAX_ATTEMPTS = 5


def generate_otp() -> str:
    return "".join(secrets.choice("0123456789") for _ in range(OTP_LENGTH))


def hash_otp(code: str) -> str:
    # Keyed HMAC instead of bare SHA-256: with only 1,000,000 possible 6-digit
    # codes, an unkeyed hash could be reversed via a precomputed table in well
    # under a second by anyone with read access to the email_otps table.
    settings = get_settings()
    return hmac.new(settings.PSEUDONYMIZATION_HMAC_KEY.encode(), code.encode(), hashlib.sha256).hexdigest()


def otp_expiry() -> datetime:
    return datetime.now(timezone.utc) + timedelta(minutes=OTP_EXPIRY_MINUTES)
