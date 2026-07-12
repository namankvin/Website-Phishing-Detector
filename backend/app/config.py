"""Environment-backed application configuration."""

from dataclasses import dataclass
import os


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = "ThreatLens API"
    app_version: str = "0.4.0"
    environment: str = os.getenv("THREATLENS_ENV", "development")
    host: str = os.getenv("THREATLENS_HOST", "127.0.0.1")
    port: int = int(os.getenv("THREATLENS_PORT", "8000"))
    log_level: str = os.getenv("THREATLENS_LOG_LEVEL", "info")
    google_safe_browsing_api_key: str = os.getenv(
        "GOOGLE_SAFE_BROWSING_API_KEY", ""
    ).strip()
    provider_timeout_seconds: float = float(
        os.getenv("THREATLENS_PROVIDER_TIMEOUT_SECONDS", "3.0")
    )


settings = Settings()
