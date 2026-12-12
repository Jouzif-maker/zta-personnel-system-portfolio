"""Configuration module: every runtime setting comes from environment variables."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    secret_key: str
    db_path: str
    redis_url: str | None
    risk_threshold: float
    token_ttl_minutes: int
    max_failed_logins: int
    zscore_threshold: float
    log_level: str


def load_settings() -> Settings:
    secret = os.environ.get("ZTA_SECRET_KEY", "")
    if len(secret) < 32:
        raise RuntimeError("ZTA_SECRET_KEY must be set and be at least 32 characters long")
    return Settings(
        secret_key=secret,
        db_path=os.environ.get("ZTA_DB_PATH", "data/zta.db"),
        redis_url=os.environ.get("ZTA_REDIS_URL") or None,
        risk_threshold=float(os.environ.get("ZTA_RISK_THRESHOLD", "0.20")),  # D8: Unit 6 ROC sweep
        token_ttl_minutes=int(os.environ.get("ZTA_TOKEN_TTL_MINUTES", "15")),
        max_failed_logins=int(os.environ.get("ZTA_MAX_FAILED_LOGINS", "5")),
        zscore_threshold=float(os.environ.get("ZTA_ZSCORE_THRESHOLD", "3.0")),
        log_level=os.environ.get("ZTA_LOG_LEVEL", "INFO"),
    )
