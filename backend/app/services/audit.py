import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import redact_secrets
from app.models.identity import utcnow
from app.models.platform import AuditLog

GENESIS_HASH = "0" * 64


def compute_record_hash(
    prev_hash: str,
    org_id: str | None,
    actor_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None,
    metadata: dict[str, Any],
    created_at_iso: str,
) -> str:
    payload = json.dumps(
        {
            "prev_hash": prev_hash,
            "org_id": org_id,
            "actor_id": actor_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "metadata": metadata,
            "created_at": created_at_iso,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _norm_ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.isoformat()


async def record_audit_event(
    db: AsyncSession,
    *,
    org_id: str | None,
    actor_id: str | None,
    actor_type: str = "user",
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    """Append a hash-chained, secret-redacted audit log entry."""
    stmt = (
        select(AuditLog).order_by(desc(AuditLog.created_at), desc(AuditLog.id)).limit(1)
    )
    if org_id:
        stmt = (
            select(AuditLog)
            .where(AuditLog.org_id == org_id)
            .order_by(desc(AuditLog.created_at), desc(AuditLog.id))
            .limit(1)
        )
    result = await db.execute(stmt)
    last_entry = result.scalar_one_or_none()
    prev_hash = last_entry.record_hash if last_entry else GENESIS_HASH

    safe_meta = redact_secrets(metadata or {})
    now = utcnow()
    record_hash = compute_record_hash(
        prev_hash=prev_hash,
        org_id=org_id,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        metadata=safe_meta,
        created_at_iso=_norm_ts(now),
    )
    entry = AuditLog(
        org_id=org_id,
        actor_id=actor_id,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        metadata_redacted=safe_meta,
        ip_address=ip_address,
        prev_hash=prev_hash,
        record_hash=record_hash,
        created_at=now,
    )
    db.add(entry)
    await db.flush()
    return entry


async def verify_audit_chain(db: AsyncSession, org_id: str) -> tuple[bool, int]:
    """Verify hash-chain integrity for an organization's audit log."""
    stmt = (
        select(AuditLog)
        .where(AuditLog.org_id == org_id)
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
    )
    result = await db.execute(stmt)
    entries = list(result.scalars().all())
    expected_prev = GENESIS_HASH
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return False, len(entries)
        recomputed = compute_record_hash(
            prev_hash=entry.prev_hash,
            org_id=entry.org_id,
            actor_id=entry.actor_id,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            metadata=entry.metadata_redacted,
            created_at_iso=_norm_ts(entry.created_at),
        )
        if entry.record_hash != recomputed:
            return False, len(entries)
        expected_prev = entry.record_hash
    return True, len(entries)
