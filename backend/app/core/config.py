from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_ENV: str = "development"
    APP_NAME: str = "SecureScan"
    APP_BASE_URL: str = "http://localhost:3000"
    API_BASE_URL: str = "http://localhost:8000"

    DATABASE_URL: str = "sqlite+aiosqlite:///./securescan_dev.db"
    REDIS_URL: str = "redis://localhost:6379/0"
    RABBITMQ_URL: str = "amqp://securescan:securescan_dev_pw@localhost:5672/"

    JWT_SECRET_KEY: str = "dev-only-change-me-in-prod-at-least-32-bytes-long"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    ENCRYPTION_MASTER_KEY: str = ""
    CSRF_SECRET_KEY: str = "dev-only-csrf-secret-key-change-in-prod"

    OIDC_ISSUER_URL: str = ""
    OIDC_CLIENT_ID: str = ""
    OIDC_CLIENT_SECRET: str = ""

    SCANNER_MAX_REQUESTS_PER_SCAN: int = 500
    SCANNER_MAX_RPS_PER_TARGET: int = 5
    SCANNER_REQUEST_TIMEOUT_SEC: int = 10
    SCANNER_ALLOW_PASSIVE_UNVERIFIED: bool = False
    KILL_SWITCH_ACTIVE_SCANS: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()
