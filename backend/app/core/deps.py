from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import decode_access_token, hash_token
from app.models.enums import Role
from app.models.identity import ApiKey, OrgMembership, User

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass
class AuthContext:
    actor_id: str
    actor_type: str  # "user" or "service_account"
    org_id: str | None
    role: Role | None
    mfa_verified: bool
    email: str | None = None
    scopes: list[str] | None = None


async def get_current_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    x_organization_id: str | None = Header(default=None, alias="X-Organization-ID"),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: AsyncSession = Depends(get_db),
) -> AuthContext:
    # 1. Service Account API Key authentication
    if x_api_key:
        key_hash = hash_token(x_api_key)
        res = await db.execute(
            select(ApiKey).where(
                ApiKey.key_hash == key_hash, ApiKey.revoked_at.is_(None)
            )
        )
        api_key = res.scalar_one_or_none()
        if not api_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key"
            )
        if api_key.expires_at:
            exp = (
                api_key.expires_at
                if api_key.expires_at.tzinfo
                else api_key.expires_at.replace(tzinfo=UTC)
            )
            if exp < datetime.now(UTC):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED, detail="API key expired"
                )
        if x_organization_id and x_organization_id != api_key.org_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-tenant access denied",
            )
        return AuthContext(
            actor_id=api_key.id,
            actor_type="service_account",
            org_id=api_key.org_id,
            role=api_key.role,
            mfa_verified=True,
            scopes=api_key.scopes,
        )

    # 2. Bearer JWT authentication
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required"
        )

    try:
        payload = decode_access_token(credentials.credentials)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token"
        )

    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token subject"
        )

    res = await db.execute(
        select(User).where(User.id == user_id, User.is_active.is_(True))
    )
    user = res.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User inactive or not found",
        )

    target_org_id = x_organization_id or payload.get("org_id")
    role: Role | None = None

    if target_org_id:
        mem_res = await db.execute(
            select(OrgMembership).where(
                OrgMembership.org_id == target_org_id, OrgMembership.user_id == user.id
            )
        )
        membership = mem_res.scalar_one_or_none()
        if not membership:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Not a member of this organization",
            )
        role = membership.role

    return AuthContext(
        actor_id=user.id,
        actor_type="user",
        org_id=target_org_id,
        role=role,
        mfa_verified=bool(payload.get("mfa", False)),
        email=user.email,
    )


def require_org_roles(*allowed_roles: Role):
    async def _dependency(auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
        if not auth.org_id or not auth.role:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Organization context required",
            )
        if auth.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions"
            )
        return auth

    return _dependency
