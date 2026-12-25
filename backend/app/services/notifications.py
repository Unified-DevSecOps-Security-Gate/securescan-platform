import hashlib
import hmac
import json
import logging

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import decrypt_secret, redact_secrets
from app.core.ssrf import SSRFBlockedError, validate_public_target_url
from app.models.enums import IntegrationType
from app.models.platform import Integration

logger = logging.getLogger(__name__)


def sign_webhook_payload(secret: str, body_bytes: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()


async def dispatch_org_notifications(
    db: AsyncSession,
    *,
    org_id: str,
    event_type: str,
    payload: dict,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    """Dispatch signed webhook / Slack / Teams / Email notifications for security events."""
    res = await db.execute(
        select(Integration).where(
            Integration.org_id == org_id, Integration.enabled.is_(True)
        )
    )
    integrations = list(res.scalars().all())
    if not integrations:
        return 0

    safe_payload = redact_secrets(
        {"event": event_type, "org_id": org_id, "data": payload}
    )
    body_bytes = json.dumps(safe_payload, sort_keys=True).encode("utf-8")

    client_kwargs = {"timeout": 5.0}
    if transport is not None:
        client_kwargs["transport"] = transport

    sent = 0
    async with httpx.AsyncClient(**client_kwargs) as client:
        for integ in integrations:
            if integ.integration_type in {
                IntegrationType.WEBHOOK,
                IntegrationType.SLACK,
                IntegrationType.TEAMS,
            }:
                url = integ.config.get("url")
                if not url:
                    continue
                try:
                    validate_public_target_url(url, allow_http=False)
                except SSRFBlockedError as exc:
                    logger.warning(
                        "Blocked unsafe webhook URL for integration %s: %s",
                        integ.id,
                        exc,
                    )
                    continue
                headers = {
                    "Content-Type": "application/json",
                    "X-SecureScan-Event": event_type,
                }
                if integ.secret_enc:
                    secret = decrypt_secret(integ.secret_enc)
                    headers["X-SecureScan-Signature"] = (
                        f"sha256={sign_webhook_payload(secret, body_bytes)}"
                    )
                try:
                    resp = await client.post(
                        url,
                        content=body_bytes,
                        headers=headers,
                        follow_redirects=False,
                    )
                    if 200 <= resp.status_code < 300:
                        sent += 1
                except Exception as exc:
                    logger.warning(
                        "Webhook delivery failed for integration %s: %s",
                        integ.id,
                        exc,
                    )
    return sent
