from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import AuthContext, require_org_roles
from app.models.enums import Role
from app.models.platform import AuditLog
from app.schemas.auth import AuditLogResponse
from app.services.audit import verify_audit_chain

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get("", response_model=list[AuditLogResponse])
async def list_audit_logs(
    action: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST)
    ),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(AuditLog).where(AuditLog.org_id == auth.org_id)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    stmt = stmt.order_by(desc(AuditLog.created_at)).limit(limit)
    res = await db.execute(stmt)
    return [
        AuditLogResponse.model_validate(row, from_attributes=True)
        for row in res.scalars().all()
    ]


@router.get("/verify-integrity")
async def verify_integrity(
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    valid, count = await verify_audit_chain(db, auth.org_id)
    return {"org_id": auth.org_id, "chain_valid": valid, "entries_checked": count}
