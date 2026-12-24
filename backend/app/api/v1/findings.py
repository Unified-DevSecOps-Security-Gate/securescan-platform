from datetime import UTC

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import AuthContext, require_org_roles
from app.models.enums import FindingStatus, Role, Severity, SuppressionType
from app.models.findings import (
    Finding,
    FindingComment,
    FindingOccurrence,
    FindingSuppression,
)
from app.models.identity import utcnow
from app.schemas.findings import (
    FindingCommentRequest,
    FindingCommentResponse,
    FindingResponse,
    FindingSuppressRequest,
    FindingUpdateRequest,
)
from app.services.audit import record_audit_event

router = APIRouter(prefix="/findings", tags=["Findings & Triage"])


@router.get("", response_model=list[FindingResponse])
async def list_findings(
    severity: Severity | None = Query(default=None),
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
    asset_id: str | None = Query(default=None),
    assigned_to: str | None = Query(default=None),
    search: str | None = Query(default=None),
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
    stmt = select(Finding).where(Finding.org_id == auth.org_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if status_filter:
        stmt = stmt.where(Finding.status == status_filter)
    if asset_id:
        stmt = stmt.where(Finding.asset_id == asset_id)
    if assigned_to:
        stmt = stmt.where(Finding.assigned_to == assigned_to)
    if search:
        stmt = stmt.where(Finding.title.ilike(f"%{search}%"))
    stmt = stmt.order_by(Finding.risk_score.desc(), Finding.last_seen_at.desc())
    res = await db.execute(stmt)
    return [
        FindingResponse.model_validate(f, from_attributes=True)
        for f in res.scalars().all()
    ]


@router.get("/{finding_id}")
async def get_finding_detail(
    finding_id: str,
    auth: AuthContext = Depends(
        require_org_roles(
            Role.OWNER, Role.ADMIN, Role.ANALYST, Role.DEVELOPER, Role.VIEWER
        )
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Finding).where(Finding.id == finding_id, Finding.org_id == auth.org_id)
    )
    finding = res.scalar_one_or_none()
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found"
        )

    comments_res = await db.execute(
        select(FindingComment)
        .where(
            FindingComment.finding_id == finding.id,
            FindingComment.org_id == auth.org_id,
        )
        .order_by(FindingComment.created_at.asc())
    )
    occ_res = await db.execute(
        select(FindingOccurrence)
        .where(
            FindingOccurrence.finding_id == finding.id,
            FindingOccurrence.org_id == auth.org_id,
        )
        .order_by(FindingOccurrence.detected_at.desc())
    )
    return {
        "finding": FindingResponse.model_validate(finding, from_attributes=True),
        "comments": [
            FindingCommentResponse.model_validate(c, from_attributes=True)
            for c in comments_res.scalars().all()
        ],
        "history": [
            {
                "scan_job_id": o.scan_job_id,
                "state": o.state_at_scan,
                "detected_at": o.detected_at,
            }
            for o in occ_res.scalars().all()
        ],
    }


@router.patch("/{finding_id}", response_model=FindingResponse)
async def update_finding(
    finding_id: str,
    payload: FindingUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST, Role.DEVELOPER)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Finding).where(Finding.id == finding_id, Finding.org_id == auth.org_id)
    )
    finding = res.scalar_one_or_none()
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found"
        )

    if payload.status is not None:
        if payload.status in {
            FindingStatus.ACCEPTED_RISK,
            FindingStatus.FALSE_POSITIVE,
        }:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Use /suppress endpoint with reason and expiry date",
            )
        finding.status = payload.status
    if payload.assigned_to is not None:
        finding.assigned_to = payload.assigned_to
    if payload.labels is not None:
        finding.labels = payload.labels
    if payload.due_date is not None:
        finding.due_date = payload.due_date

    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="finding.updated",
        resource_type="finding",
        resource_id=finding.id,
        metadata=payload.model_dump(exclude_none=True, mode="json"),
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return FindingResponse.model_validate(finding, from_attributes=True)


@router.post("/{finding_id}/suppress", response_model=FindingResponse)
async def suppress_finding(
    finding_id: str,
    payload: FindingSuppressRequest,
    request: Request,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST)
    ),
    db: AsyncSession = Depends(get_db),
):
    exp = (
        payload.expires_at
        if payload.expires_at.tzinfo
        else payload.expires_at.replace(tzinfo=UTC)
    )
    if exp <= utcnow():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Suppression expiry must be in the future",
        )

    res = await db.execute(
        select(Finding).where(Finding.id == finding_id, Finding.org_id == auth.org_id)
    )
    finding = res.scalar_one_or_none()
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found"
        )

    sup = FindingSuppression(
        org_id=auth.org_id,
        finding_id=finding.id,
        suppression_type=payload.suppression_type,
        reason=payload.reason,
        expires_at=exp,
        created_by=auth.actor_id if auth.actor_type == "user" else None,
        active=True,
    )
    db.add(sup)
    finding.status = (
        FindingStatus.ACCEPTED_RISK
        if payload.suppression_type == SuppressionType.ACCEPTED_RISK
        else FindingStatus.FALSE_POSITIVE
    )

    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="finding.suppressed",
        resource_type="finding",
        resource_id=finding.id,
        metadata={
            "type": payload.suppression_type.value,
            "reason": payload.reason,
            "expires_at": exp.isoformat(),
        },
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return FindingResponse.model_validate(finding, from_attributes=True)


@router.post("/{finding_id}/retest", response_model=FindingResponse)
async def request_retest(
    finding_id: str,
    request: Request,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST, Role.DEVELOPER)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Finding).where(Finding.id == finding_id, Finding.org_id == auth.org_id)
    )
    finding = res.scalar_one_or_none()
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found"
        )
    finding.status = FindingStatus.RETEST_REQUESTED
    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="finding.retest_requested",
        resource_type="finding",
        resource_id=finding.id,
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return FindingResponse.model_validate(finding, from_attributes=True)


@router.post(
    "/{finding_id}/comments",
    response_model=FindingCommentResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_comment(
    finding_id: str,
    payload: FindingCommentRequest,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST, Role.DEVELOPER)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Finding).where(Finding.id == finding_id, Finding.org_id == auth.org_id)
    )
    if not res.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found"
        )
    comment = FindingComment(
        org_id=auth.org_id,
        finding_id=finding_id,
        author_id=auth.actor_id if auth.actor_type == "user" else None,
        body=payload.body,
    )
    db.add(comment)
    await db.commit()
    return FindingCommentResponse.model_validate(comment, from_attributes=True)
