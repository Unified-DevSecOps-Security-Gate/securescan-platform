from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import AuthContext, require_org_roles
from app.core.security import encrypt_secret
from app.models.enums import Confidence, FindingStatus, IntegrationType, Role, Severity
from app.models.findings import Finding, FindingOccurrence
from app.models.platform import CiPolicy, Integration
from app.services.audit import record_audit_event

router = APIRouter(tags=["Integrations & CI/CD Gates"])

SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

CONFIDENCE_RANK = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
    Confidence.CONFIRMED: 3,
}


class IntegrationCreateRequest(BaseModel):
    integration_type: IntegrationType
    name: str = Field(min_length=2, max_length=120)
    config: dict = Field(default_factory=dict)
    secret_value: str | None = None


class CiPolicyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    fail_on_severity: Severity = Severity.CRITICAL
    fail_on_confidence: Confidence = Confidence.CONFIRMED
    new_only: bool = True


class CiEvaluateRequest(BaseModel):
    scan_job_id: str
    policy_id: str | None = None


@router.get("/integrations")
async def list_integrations(
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(Integration).where(Integration.org_id == auth.org_id))
    return [
        {
            "id": i.id,
            "type": i.integration_type,
            "name": i.name,
            "config": i.config,
            "enabled": i.enabled,
            "created_at": i.created_at,
        }
        for i in res.scalars().all()
    ]


@router.post("/integrations", status_code=status.HTTP_201_CREATED)
async def create_integration(
    payload: IntegrationCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    integ = Integration(
        org_id=auth.org_id,
        integration_type=payload.integration_type,
        name=payload.name,
        config=payload.config,
        secret_enc=encrypt_secret(payload.secret_value)
        if payload.secret_value
        else None,
    )
    db.add(integ)
    await db.flush()
    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="integration.created",
        resource_type="integration",
        resource_id=integ.id,
        metadata={"type": payload.integration_type.value, "name": payload.name},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return {
        "id": integ.id,
        "type": integ.integration_type,
        "name": integ.name,
        "enabled": integ.enabled,
    }


@router.delete("/integrations/{integration_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_integration(
    integration_id: str,
    request: Request,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Integration).where(
            Integration.id == integration_id, Integration.org_id == auth.org_id
        )
    )
    integ = res.scalar_one_or_none()
    if not integ:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Integration not found"
        )
    await db.delete(integ)
    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="integration.deleted",
        resource_type="integration",
        resource_id=integration_id,
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()


@router.post("/ci/policies", status_code=status.HTTP_201_CREATED)
async def create_ci_policy(
    payload: CiPolicyCreateRequest,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    pol = CiPolicy(
        org_id=auth.org_id,
        name=payload.name,
        fail_on_severity=payload.fail_on_severity,
        fail_on_confidence=payload.fail_on_confidence,
        new_only=payload.new_only,
    )
    db.add(pol)
    await db.commit()
    return {
        "id": pol.id,
        "name": pol.name,
        "fail_on_severity": pol.fail_on_severity,
        "new_only": pol.new_only,
    }


@router.post("/ci/evaluate")
async def evaluate_ci_gate(
    payload: CiEvaluateRequest,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST, Role.SERVICE_ACCOUNT)
    ),
    db: AsyncSession = Depends(get_db),
):
    pol = None
    if payload.policy_id:
        pol_res = await db.execute(
            select(CiPolicy).where(
                CiPolicy.id == payload.policy_id, CiPolicy.org_id == auth.org_id
            )
        )
        pol = pol_res.scalar_one_or_none()
    threshold_sev = pol.fail_on_severity if pol else Severity.CRITICAL
    threshold_conf = pol.fail_on_confidence if pol else Confidence.CONFIRMED
    new_only = pol.new_only if pol else True

    occ_res = await db.execute(
        select(FindingOccurrence, Finding)
        .join(Finding, Finding.id == FindingOccurrence.finding_id)
        .where(
            FindingOccurrence.org_id == auth.org_id,
            FindingOccurrence.scan_job_id == payload.scan_job_id,
        )
    )
    blocking = []
    for occ, finding in occ_res.all():
        if finding.status in {
            FindingStatus.ACCEPTED_RISK,
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.FIXED,
            FindingStatus.CLOSED,
        }:
            continue
        if new_only and occ.state_at_scan not in {"new", "regressed", "reopened"}:
            continue
        if (
            SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[threshold_sev]
            and CONFIDENCE_RANK[finding.confidence] >= CONFIDENCE_RANK[threshold_conf]
        ):
            blocking.append(
                {
                    "id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity.value,
                }
            )

    return {"passed": len(blocking) == 0, "blocking_findings": blocking}
