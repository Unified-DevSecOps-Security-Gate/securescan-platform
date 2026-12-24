import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import AuthContext, require_org_roles
from app.core.ssrf import SSRFBlockedError, validate_public_target_url
from app.models.assets import Asset
from app.models.enums import (
    AssetType,
    Role,
    ScanProfile,
    ScanStatus,
    VerificationStatus,
)
from app.models.findings import FindingOccurrence
from app.models.identity import Organization, utcnow
from app.models.scans import ScanJob, ScanSchedule
from app.schemas.scans import (
    ScanCreateRequest,
    ScanJobResponse,
    ScheduleCreateRequest,
    ScheduleResponse,
    WorkerResultsPayload,
)
from app.services.audit import record_audit_event
from app.services.findings_ingest import ingest_scan_findings

router = APIRouter(prefix="/scans", tags=["Scans & Schedules"])


async def _publish_scan_job(job: ScanJob, target_uri: str) -> None:
    """Publish scan job to RabbitMQ if available; silently skip in standalone unit tests."""
    settings = get_settings()
    try:
        import aio_pika

        conn = await aio_pika.connect_robust(settings.RABBITMQ_URL, timeout=2.0)
        async with conn:
            ch = await conn.channel()
            await ch.declare_queue("securescan.jobs", durable=True)
            msg = json.dumps(
                {
                    "scan_id": job.id,
                    "org_id": job.org_id,
                    "asset_id": job.asset_id,
                    "target_uri": target_uri,
                    "profile": job.profile.value,
                    "scope": job.scope_snapshot,
                }
            ).encode("utf-8")
            await ch.default_exchange.publish(
                aio_pika.Message(
                    body=msg, delivery_mode=aio_pika.DeliveryMode.PERSISTENT
                ),
                routing_key="securescan.jobs",
            )
    except Exception:
        # Queue may not be running in local unit-test mode
        pass


@router.get("", response_model=list[ScanJobResponse])
async def list_scans(
    auth: AuthContext = Depends(
        require_org_roles(
            Role.OWNER,
            Role.ADMIN,
            Role.ANALYST,
            Role.DEVELOPER,
            Role.VIEWER,
            Role.SERVICE_ACCOUNT,
        )
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(ScanJob)
        .where(ScanJob.org_id == auth.org_id)
        .order_by(ScanJob.created_at.desc())
    )
    return [
        ScanJobResponse.model_validate(j, from_attributes=True)
        for j in res.scalars().all()
    ]


@router.post("", response_model=ScanJobResponse, status_code=status.HTTP_201_CREATED)
async def launch_scan(
    payload: ScanCreateRequest,
    request: Request,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST, Role.SERVICE_ACCOUNT)
    ),
    db: AsyncSession = Depends(get_db),
):
    settings = get_settings()
    if settings.KILL_SWITCH_ACTIVE_SCANS and payload.profile != ScanProfile.PASSIVE:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Active scanning temporarily paused by kill switch",
        )

    asset_res = await db.execute(
        select(Asset).where(Asset.id == payload.asset_id, Asset.org_id == auth.org_id)
    )
    asset = asset_res.scalar_one_or_none()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found"
        )

    org_res = await db.execute(
        select(Organization).where(Organization.id == auth.org_id)
    )
    org = org_res.scalar_one()

    is_passive = payload.profile == ScanProfile.PASSIVE
    if asset.verification_status != VerificationStatus.VERIFIED:
        if not (is_passive and org.allow_passive_unverified):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Asset ownership verification required before scanning",
            )

    if not is_passive and not asset.authorization_confirmed_at:
        if payload.confirm_authorization:
            asset.authorization_confirmed_at = utcnow()
            asset.authorization_confirmed_by = (
                auth.actor_id if auth.actor_type == "user" else None
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Explicit scan authorization confirmation required before active scanning",
            )

    if asset.asset_type in {AssetType.WEBSITE, AssetType.API}:
        try:
            validate_public_target_url(asset.target_uri, allow_http=False)
        except SSRFBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            )

    job = ScanJob(
        org_id=auth.org_id,
        asset_id=asset.id,
        created_by=auth.actor_id if auth.actor_type == "user" else None,
        profile=payload.profile,
        status=ScanStatus.QUEUED,
        scope_snapshot=asset.scope_config,
        auth_confirmed_by=auth.actor_id,
    )
    db.add(job)
    await db.flush()

    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        actor_type=auth.actor_type,
        action="scan.launched",
        resource_type="scan_job",
        resource_id=job.id,
        metadata={"asset_id": asset.id, "profile": payload.profile.value},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    await _publish_scan_job(job, asset.target_uri)
    return ScanJobResponse.model_validate(job, from_attributes=True)


@router.get("/compare")
async def compare_scans(
    base: str = Query(...),
    head: str = Query(...),
    auth: AuthContext = Depends(
        require_org_roles(
            Role.OWNER, Role.ADMIN, Role.ANALYST, Role.DEVELOPER, Role.VIEWER
        )
    ),
    db: AsyncSession = Depends(get_db),
):
    base_occ = await db.execute(
        select(FindingOccurrence.finding_id).where(
            FindingOccurrence.org_id == auth.org_id,
            FindingOccurrence.scan_job_id == base,
        )
    )
    head_occ = await db.execute(
        select(FindingOccurrence.finding_id).where(
            FindingOccurrence.org_id == auth.org_id,
            FindingOccurrence.scan_job_id == head,
        )
    )
    base_ids = set(base_occ.scalars().all())
    head_ids = set(head_occ.scalars().all())
    return {
        "base_scan_id": base,
        "head_scan_id": head,
        "new_finding_ids": sorted(head_ids - base_ids),
        "resolved_finding_ids": sorted(base_ids - head_ids),
        "persisting_finding_ids": sorted(base_ids & head_ids),
    }


@router.get("/{scan_id}", response_model=ScanJobResponse)
async def get_scan(
    scan_id: str,
    auth: AuthContext = Depends(
        require_org_roles(
            Role.OWNER,
            Role.ADMIN,
            Role.ANALYST,
            Role.DEVELOPER,
            Role.VIEWER,
            Role.SERVICE_ACCOUNT,
        )
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(ScanJob).where(ScanJob.id == scan_id, ScanJob.org_id == auth.org_id)
    )
    job = res.scalar_one_or_none()
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found"
        )
    return ScanJobResponse.model_validate(job, from_attributes=True)


@router.post("/{scan_id}/cancel", response_model=ScanJobResponse)
async def cancel_scan(
    scan_id: str,
    request: Request,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(ScanJob).where(ScanJob.id == scan_id, ScanJob.org_id == auth.org_id)
    )
    job = res.scalar_one_or_none()
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found"
        )
    if job.status in {ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Scan already finished"
        )
    job.status = ScanStatus.CANCELLED
    job.finished_at = utcnow()
    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="scan.cancelled",
        resource_type="scan_job",
        resource_id=job.id,
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return ScanJobResponse.model_validate(job, from_attributes=True)


@router.post("/{scan_id}/results", response_model=ScanJobResponse)
async def submit_worker_results(
    scan_id: str,
    payload: WorkerResultsPayload,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST, Role.SERVICE_ACCOUNT)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(ScanJob).where(ScanJob.id == scan_id, ScanJob.org_id == auth.org_id)
    )
    job = res.scalar_one_or_none()
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found"
        )
    if job.status == ScanStatus.CANCELLED:
        return ScanJobResponse.model_validate(job, from_attributes=True)

    asset_res = await db.execute(
        select(Asset).where(Asset.id == job.asset_id, Asset.org_id == auth.org_id)
    )
    asset = asset_res.scalar_one()

    stats = await ingest_scan_findings(
        db,
        scan_job=job,
        asset=asset,
        raw_findings=[f.model_dump() for f in payload.findings],
    )
    now = utcnow()
    job.worker_id = payload.worker_id
    job.status = payload.status
    job.error_message = payload.error_message
    job.started_at = job.started_at or now
    job.finished_at = now
    job.stats = stats

    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        actor_type=auth.actor_type,
        action="scan.completed",
        resource_type="scan_job",
        resource_id=job.id,
        metadata={"stats": stats, "status": payload.status.value},
    )
    await db.commit()
    return ScanJobResponse.model_validate(job, from_attributes=True)


@router.get("/schedules/list", response_model=list[ScheduleResponse])
async def list_schedules(
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST, Role.VIEWER)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(ScanSchedule).where(ScanSchedule.org_id == auth.org_id)
    )
    return [
        ScheduleResponse.model_validate(s, from_attributes=True)
        for s in res.scalars().all()
    ]


@router.post(
    "/schedules", response_model=ScheduleResponse, status_code=status.HTTP_201_CREATED
)
async def create_schedule(
    payload: ScheduleCreateRequest,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST)
    ),
    db: AsyncSession = Depends(get_db),
):
    asset_res = await db.execute(
        select(Asset).where(Asset.id == payload.asset_id, Asset.org_id == auth.org_id)
    )
    if not asset_res.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found"
        )
    sched = ScanSchedule(
        org_id=auth.org_id,
        asset_id=payload.asset_id,
        profile=payload.profile,
        cron_expr=payload.cron_expr,
    )
    db.add(sched)
    await db.commit()
    return ScheduleResponse.model_validate(sched, from_attributes=True)
