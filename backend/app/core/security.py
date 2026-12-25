import base64
import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet

from app.core.config import get_settings

_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

SECRET_PATTERNS = [
    re.compile(
        r"(?i)(authorization\s*[:=]\s*)(bearer\s+[a-z0-9\-._~+/]+=*|basic\s+[a-z0-9+/=]+)"
    ),
    re.compile(
        r"(?i)(api[_-]?key|token|secret|password|passwd|pwd)\s*[:=]\s*['\"]?([a-z0-9\-._~+/]{6,})['\"]?"
    ),
    re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
]


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_secure_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def _get_fernet() -> Fernet:
    settings = get_settings()
    raw_key = settings.ENCRYPTION_MASTER_KEY
    if raw_key:
        return Fernet(raw_key.encode("utf-8"))
    if settings.APP_ENV.lower() not in {"development", "dev", "test"}:
        raise RuntimeError(
            "ENCRYPTION_MASTER_KEY must be configured in non-development environments"
        )
    # Derive deterministic 32-byte key from JWT_SECRET_KEY in dev/test only
    digest = hashlib.sha256(settings.JWT_SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def create_access_token(
    subject: str,
    org_id: str | None = None,
    role: str | None = None,
    mfa_verified: bool = False,
    expires_delta: timedelta | None = None,
) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    expire = now + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload: dict[str, Any] = {
        "sub": subject,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "jti": secrets.token_hex(16),
        "type": "access",
        "mfa": mfa_verified,
    }
    if org_id:
        payload["org_id"] = org_id
    if role:
        payload["role"] = role
    return jwt.encode(
        payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM
    )


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    return jwt.decode(
        token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
    )


def generate_mfa_secret() -> str:
    return pyotp.random_base32()


def verify_mfa_code(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)


def redact_secrets(data: Any) -> Any:
    """Recursively redact sensitive keys and token patterns from logs and evidence."""
    if isinstance(data, dict):
        redacted = {}
        for k, v in data.items():
            kl = str(k).lower()
            if any(
                s in kl
                for s in (
                    "password",
                    "secret",
                    "token",
                    "api_key",
                    "authorization",
                    "cookie",
                    "credential",
                )
            ):
                redacted[k] = "[REDACTED]"
            else:
                redacted[k] = redact_secrets(v)
        return redacted
    if isinstance(data, list):
        return [redact_secrets(item) for item in data]
    if isinstance(data, str):
        text = data
        for pattern in SECRET_PATTERNS:
            text = pattern.sub(
                lambda m: (
                    f"{m.group(1)}[REDACTED]"
                    if m.lastindex and m.lastindex >= 2
                    else "[REDACTED]"
                ),
                text,
            )
        return text
    return data
