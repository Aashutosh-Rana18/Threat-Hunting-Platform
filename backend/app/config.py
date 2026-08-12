"""
Central application configuration.
All secrets/config come from environment variables — nothing is hardcoded.
"""
from functools import lru_cache
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_NAME: str = "THAP - SentinelHunt AI"
    ENV: str = "development"
    TLS_GATEWAY: bool = False

    # Database
    DATABASE_URL: str = "postgresql+psycopg2://thap:thap@localhost:5432/thap"

    # Redis Streams (event bus)
    REDIS_URL: str = "redis://localhost:6379/0"
    EVENT_STREAM_NAME: str = "thap:events:raw"
    EVENT_STREAM_CONSUMER_GROUP: str = "thap-workers"

    # Auth
    JWT_SECRET_KEY: str = "CHANGE_ME_IN_PRODUCTION_ENV_VAR"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Collector ingest key — separate service-account-style auth for machine-to-machine
    # telemetry agents, so agents never need a human user's password. Empty = disabled
    # (agents must use a normal user JWT instead).
    COLLECTOR_ORGANIZATION_ID: str = ""
    COLLECTOR_INGEST_KEY: str = ""

    # A collector is considered stale (DEGRADED) if no event has arrived in this many
    # seconds, even if its last reported status was CONNECTED.
    COLLECTOR_STALE_THRESHOLD_SECONDS: int = 120

    # Pseudonymization (HMAC key for deterministic tokenization)
    PSEUDONYMIZATION_HMAC_KEY: str = "CHANGE_ME_IN_PRODUCTION_ENV_VAR"

    # Sanitization
    SANITIZATION_MODE: str = "BALANCED"  # STRICT | BALANCED | LAB

    # Data mode
    DATA_MODE: str = "LIVE"  # LIVE only -- LAB mode has been fully removed from this deployment

    # Threat intel (optional; empty = connector reports NOT_CONFIGURED)
    VIRUSTOTAL_API_KEY: str = ""
    OTX_API_KEY: str = ""
    MISP_URL: str = ""
    MISP_API_KEY: str = ""

    # AI Copilot (optional; empty = copilot reports NOT_CONFIGURED)
    ANTHROPIC_API_KEY: str = ""
    AI_COPILOT_MODEL: str = "claude-sonnet-4-6"

    # Alternative AI provider (used automatically if ANTHROPIC_API_KEY is empty)
    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o-mini"

    # Alternative AI provider (used automatically if neither of the above is set)
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash"

    # CORS
    ALLOWED_ORIGINS: str = "http://localhost:5173"

    # Email OTP (optional; empty SMTP_HOST = dev mode, use a private SMTP sink in development)
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = ""
    SMTP_USE_TLS: bool = True

    @model_validator(mode="after")
    def production_configuration(self):
        if self.ENV.lower() == "production":
            from urllib.parse import urlsplit
            from sqlalchemy.engine import make_url
            if not self.TLS_GATEWAY or not all(urlsplit(o.strip()).scheme == "https" and urlsplit(o.strip()).hostname
                                               and "*" not in o for o in self.ALLOWED_ORIGINS.split(",")):
                raise RuntimeError("Production requires a TLS gateway and explicit HTTPS origins")
            keys = [self.JWT_SECRET_KEY, self.PSEUDONYMIZATION_HMAC_KEY]
            if self.COLLECTOR_INGEST_KEY:
                keys.append(self.COLLECTOR_INGEST_KEY)
            if any(len(key.strip()) < 32 or "change_me" in key.lower() for key in keys) or len(set(keys)) != len(keys):
                raise RuntimeError("Set distinct, non-default production secrets of at least 32 characters")
            if make_url(self.DATABASE_URL).password in {None, "", "thap", "change_me", "postgres"}:
                raise RuntimeError("Set a non-default production database password")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
