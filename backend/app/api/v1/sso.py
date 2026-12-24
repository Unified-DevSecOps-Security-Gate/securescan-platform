from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import create_access_token, generate_secure_token
from app.models.identity import OrgMembership, User
from app.schemas.auth import TokenResponse
from app.services.audit import record_audit_event

router = APIRouter(prefix="/auth/oidc", tags=["Enterprise SSO (Phase 4)"])


class OidcCallbackRequest(BaseModel):
    oidc_sub: str
    email: EmailStr
    full_name: str


@router.get("/login")
async def oidc_login_url():
    settings = get_settings()
    if not settings.OIDC_ISSUER_URL or not settings.OIDC_CLIENT_ID:
        return {
            "configured": False,
            "detail": "Set OIDC_ISSUER_URL and OIDC_CLIENT_ID to enable enterprise IdP redirect.",
        }
    state = generate_secure_token(16)
    params = urlencode(
        {
            "client_id": settings.OIDC_CLIENT_ID,
            "response_type": "code",
            "scope": "openid email profile",
            "redirect_uri": f"{settings.API_BASE_URL}/api/v1/auth/oidc/callback",
            "state": state,
        }
    )
    return {
        "configured": True,
        "authorization_url": f"{settings.OIDC_ISSUER_URL}/authorize?{params}",
        "state": state,
    }


@router.post("/callback", response_model=TokenResponse)
async def oidc_callback(
    payload: OidcCallbackRequest, request: Request, db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(User).where(User.oidc_sub == payload.oidc_sub, User.is_active.is_(True))
    )
    user = res.scalar_one_or_none()
    if not user:
        email_res = await db.execute(
            select(User).where(
                User.email == payload.email.lower(), User.is_active.is_(True)
            )
        )
        user = email_res.scalar_one_or_none()
        if not user:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User not provisioned in any organization",
            )
        user.oidc_sub = payload.oidc_sub

    mem_res = await db.execute(
        select(OrgMembership).where(OrgMembership.user_id == user.id).limit(1)
    )
    membership = mem_res.scalar_one_or_none()
    org_id = membership.org_id if membership else None
    role = membership.role if membership else None

    await record_audit_event(
        db,
        org_id=org_id,
        actor_id=user.id,
        action="user.oidc_signed_in",
        resource_type="user",
        resource_id=user.id,
        metadata={"oidc_sub": payload.oidc_sub},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()

    token = create_access_token(
        subject=user.id,
        org_id=org_id,
        role=role.value if role else None,
        mfa_verified=True,  # Enterprise IdP assertion
    )
    return TokenResponse(access_token=token, org_id=org_id, role=role)
