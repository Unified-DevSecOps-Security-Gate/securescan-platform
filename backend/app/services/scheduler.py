from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.assets import Asset
from app.models.enums import ScanStatus, VerificationStatus
from app.models.identity import Organization, utcnow
from app.models.scans import ScanJob, ScanSchedule
from app.services.audit import record_audit_event


async def run_due_scheduled_scans(db: AsyncSession) -> int:
    """Enqueue ScanJobs for all enabled schedules on verified & authorized assets."""
    res = await db.execute(select(ScanSchedule).where(ScanSchedule.enabled.is_(True)))
    schedules = list(res.scalars().all())
    launched = 0
    now = utcnow()

    for sched in schedules:
        asset_res = await db.execute(
            select(Asset).where(
                Asset.id == sched.asset_id, Asset.org_id == sched.org_id
            )
        )
        asset = asset_res.scalar_one_or_none()
        if (
            not asset
            or asset.verification_status != VerificationStatus.VERIFIED
            or not asset.authorization_confirmed_at
        ):
            continue

        job = ScanJob(
            org_id=sched.org_id,
            asset_id=asset.id,
            profile=sched.profile,
            status=ScanStatus.QUEUED,
            scope_snapshot=asset.scope_config,
        )
        db.add(job)
        sched.last_run_at = now
        await db.flush()
        await record_audit_event(
            db,
            org_id=sched.org_id,
            actor_id=sched.id,
            actor_type="scheduler",
            action="scan.scheduled_launched",
            resource_type="scan_job",
            resource_id=job.id,
            metadata={"asset_id": asset.id, "cron_expr": sched.cron_expr},
        )
        launched += 1

    await db.commit()
    return launched


async def purge_expired_retention_data(db: AsyncSession, org_id: str) -> int:
    """Delete completed/failed/cancelled scan jobs older than Organization.retention_days."""
    org_res = await db.execute(select(Organization).where(Organization.id == org_id))
    org = org_res.scalar_one_or_none()
    if not org:
        return 0

    cutoff = utcnow() - timedelta(days=org.retention_days)
    stmt = delete(ScanJob).where(
        ScanJob.org_id == org_id,
        ScanJob.created_at < cutoff,
        ScanJob.status.in_(
            [ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED]
        ),
    )
    result = await db.execute(stmt)
    deleted_count = result.rowcount or 0
    await record_audit_event(
        db,
        org_id=org_id,
        actor_id="system",
        actor_type="retention_policy",
        action="org.retention_purged",
        resource_type="organization",
        resource_id=org_id,
        metadata={
            "retention_days": org.retention_days,
            "deleted_scan_jobs": deleted_count,
        },
    )
    await db.commit()
    return deleted_count
