from functools import lru_cache

from cryptography.fernet import Fernet
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_ENVS = {"development", "dev", "test"}
_DEV_JWT_DEFAULT = "dev-only-change-me-in-prod-at-least-32-bytes-long"
_DEV_CSRF_DEFAULT = "dev-only-csrf-secret-key-change-in-prod"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_ENV: str = "development"
    APP_NAME: str = "SecureScan"
    APP_BASE_URL: str = "http://localhost:3000"
    API_BASE_URL: str = "http://localhost:8000"

    DATABASE_URL: str = "sqlite+aiosqlite:///./securescan_dev.db"
    REDIS_URL: str = "redis://localhost:6379/0"
    RABBITMQ_URL: str = "amqp://securescan:securescan_dev_pw@localhost:5672/"

    JWT_SECRET_KEY: str = _DEV_JWT_DEFAULT
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    ENCRYPTION_MASTER_KEY: str = ""
    CSRF_SECRET_KEY: str = _DEV_CSRF_DEFAULT

    OIDC_ISSUER_URL: str = ""
    OIDC_CLIENT_ID: str = ""
    OIDC_CLIENT_SECRET: str = ""

    SCANNER_MAX_REQUESTS_PER_SCAN: int = 500
    SCANNER_MAX_RPS_PER_TARGET: int = 5
    SCANNER_REQUEST_TIMEOUT_SEC: int = 10
    SCANNER_ALLOW_PASSIVE_UNVERIFIED: bool = False
    KILL_SWITCH_ACTIVE_SCANS: bool = False

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        if self.APP_ENV.lower() in _DEV_ENVS:
            return self
        if self.JWT_SECRET_KEY == _DEV_JWT_DEFAULT or len(self.JWT_SECRET_KEY) < 32:
            raise ValueError(
                "JWT_SECRET_KEY must be set to a strong secret (>=32 chars) outside development/test"
            )
        if self.CSRF_SECRET_KEY == _DEV_CSRF_DEFAULT:
            raise ValueError(
                "CSRF_SECRET_KEY must be changed from the default outside development/test"
            )
        if not self.ENCRYPTION_MASTER_KEY:
            raise ValueError(
                "ENCRYPTION_MASTER_KEY must be set to a valid Fernet key outside development/test"
            )
        Fernet(self.ENCRYPTION_MASTER_KEY.encode("utf-8"))
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
