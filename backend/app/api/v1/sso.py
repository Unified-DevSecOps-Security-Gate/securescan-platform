import secrets
import time
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import create_access_token, generate_secure_token
from app.models.identity import OrgMembership, User
from app.schemas.auth import TokenResponse
from app.services.audit import record_audit_event

router = APIRouter(prefix="/auth/oidc", tags=["Enterprise SSO (Phase 4)"])

# Short-lived in-memory OAuth state store (use Redis in multi-replica deployments)
_OIDC_STATES: dict[str, float] = {}
_STATE_TTL_SECONDS = 600


class OidcCallbackRequest(BaseModel):
    code: str
    state: str


def _consume_oidc_state(state: str) -> bool:
    now = time.monotonic()
    expired = [k for k, exp in _OIDC_STATES.items() if exp < now]
    for k in expired:
        _OIDC_STATES.pop(k, None)
    for stored_state in list(_OIDC_STATES):
        if secrets.compare_digest(stored_state, state):
            _OIDC_STATES.pop(stored_state, None)
            return True
    return False


async def _exchange_oidc_code(code: str) -> dict:
    """Exchange an authorization code with the configured OIDC provider for verified user claims."""
    settings = get_settings()
    token_url = f"{settings.OIDC_ISSUER_URL.rstrip('/')}/token"
    userinfo_url = f"{settings.OIDC_ISSUER_URL.rstrip('/')}/userinfo"
    redirect_uri = f"{settings.API_BASE_URL}/api/v1/auth/oidc/callback"

    async with httpx.AsyncClient(timeout=10.0) as client:
        token_resp = await client.post(
            token_url,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": settings.OIDC_CLIENT_ID,
                "client_secret": settings.OIDC_CLIENT_SECRET,
            },
        )
        if token_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="OIDC authorization code exchange failed",
            )
        access_token = token_resp.json().get("access_token")
        if not access_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="OIDC provider did not return an access token",
            )
        userinfo_resp = await client.get(
            userinfo_url,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if userinfo_resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Failed to fetch verified OIDC userinfo",
            )
        return userinfo_resp.json()


@router.get("/login")
async def oidc_login_url():
    settings = get_settings()
    if not settings.OIDC_ISSUER_URL or not settings.OIDC_CLIENT_ID:
        return {
            "configured": False,
            "detail": "Set OIDC_ISSUER_URL and OIDC_CLIENT_ID to enable enterprise IdP redirect.",
        }
    state = generate_secure_token(24)
    _OIDC_STATES[state] = time.monotonic() + _STATE_TTL_SECONDS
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
        "authorization_url": f"{settings.OIDC_ISSUER_URL.rstrip('/')}/authorize?{params}",
        "state": state,
    }


@router.post("/callback", response_model=TokenResponse)
async def oidc_callback(
    payload: OidcCallbackRequest, request: Request, db: AsyncSession = Depends(get_db)
):
    settings = get_settings()
    if (
        not settings.OIDC_ISSUER_URL
        or not settings.OIDC_CLIENT_ID
        or not settings.OIDC_CLIENT_SECRET
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OIDC SSO is not configured",
        )

    if not _consume_oidc_state(payload.state):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired OIDC state",
        )

    claims = await _exchange_oidc_code(payload.code)
    oidc_sub = claims.get("sub")
    email = (claims.get("email") or "").lower()
    email_verified = bool(claims.get("email_verified", False))
    if not oidc_sub or not email:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="OIDC provider did not return required sub/email claims",
        )

    res = await db.execute(
        select(User).where(User.oidc_sub == oidc_sub, User.is_active.is_(True))
    )
    user = res.scalar_one_or_none()
    if not user:
        if not email_verified:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="OIDC email must be verified before linking an existing account",
            )
        email_res = await db.execute(
            select(User).where(User.email == email, User.is_active.is_(True))
        )
        user = email_res.scalar_one_or_none()
        if not user:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User not provisioned in any organization",
            )
        if user.oidc_sub and user.oidc_sub != oidc_sub:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is already linked to a different OIDC identity",
            )
        user.oidc_sub = oidc_sub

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
        metadata={"oidc_sub": oidc_sub},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()

    token = create_access_token(
        subject=user.id,
        org_id=org_id,
        role=role.value if role else None,
        mfa_verified=True,  # Verified by enterprise IdP exchange
    )
    return TokenResponse(access_token=token, org_id=org_id, role=role)
