import re
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import AuthContext, get_current_auth, require_org_roles
from app.core.security import generate_secure_token, hash_password, hash_token
from app.models.enums import Role
from app.models.identity import ApiKey, Organization, OrgMembership, User
from app.schemas.auth import (
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    InviteMemberRequest,
    MemberResponse,
    OrgCreateRequest,
    OrgResponse,
    SecuritySettingsUpdate,
    UpdateMemberRoleRequest,
)
from app.services.audit import record_audit_event

router = APIRouter(prefix="/orgs", tags=["Organizations & RBAC"])


@router.get("", response_model=list[OrgResponse])
async def list_my_orgs(
    auth: AuthContext = Depends(get_current_auth), db: AsyncSession = Depends(get_db)
):
    if auth.actor_type == "service_account" and auth.org_id:
        res = await db.execute(
            select(Organization).where(Organization.id == auth.org_id)
        )
    else:
        res = await db.execute(
            select(Organization)
            .join(OrgMembership, OrgMembership.org_id == Organization.id)
            .where(OrgMembership.user_id == auth.actor_id)
        )
    orgs = res.scalars().all()
    return [OrgResponse.model_validate(o, from_attributes=True) for o in orgs]


@router.post("", response_model=OrgResponse, status_code=status.HTTP_201_CREATED)
async def create_org(
    payload: OrgCreateRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    if auth.actor_type != "user":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Service accounts cannot create organizations",
        )
    base_slug = re.sub(r"[^a-z0-9]+", "-", payload.name.lower()).strip("-") or "org"
    slug = base_slug
    counter = 1
    while (
        await db.execute(select(Organization).where(Organization.slug == slug))
    ).scalar_one_or_none():
        slug = f"{base_slug}-{counter}"
        counter += 1
    org = Organization(name=payload.name, slug=slug)
    db.add(org)
    await db.flush()
    db.add(OrgMembership(org_id=org.id, user_id=auth.actor_id, role=Role.OWNER))
    await record_audit_event(
        db,
        org_id=org.id,
        actor_id=auth.actor_id,
        action="org.created",
        resource_type="organization",
        resource_id=org.id,
        metadata={"name": org.name},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return OrgResponse.model_validate(org, from_attributes=True)


@router.get("/{org_id}/members", response_model=list[MemberResponse])
async def list_members(
    org_id: str,
    auth: AuthContext = Depends(
        require_org_roles(
            Role.OWNER, Role.ADMIN, Role.ANALYST, Role.DEVELOPER, Role.VIEWER
        )
    ),
    db: AsyncSession = Depends(get_db),
):
    if auth.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied"
        )
    res = await db.execute(
        select(OrgMembership, User)
        .join(User, User.id == OrgMembership.user_id)
        .where(OrgMembership.org_id == org_id)
    )
    rows = res.all()
    return [
        MemberResponse(
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=mem.role,
            mfa_enabled=user.mfa_enabled,
            created_at=mem.created_at,
        )
        for mem, user in rows
    ]


@router.post(
    "/{org_id}/members/invite",
    response_model=MemberResponse,
    status_code=status.HTTP_201_CREATED,
)
async def invite_member(
    org_id: str,
    payload: InviteMemberRequest,
    request: Request,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    if auth.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied"
        )
    if payload.role == Role.OWNER and auth.role != Role.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only owners can assign owner role",
        )

    res = await db.execute(select(User).where(User.email == payload.email.lower()))
    user = res.scalar_one_or_none()
    if not user:
        user = User(
            email=payload.email.lower(),
            full_name=payload.full_name,
            password_hash=hash_password(generate_secure_token(24)),
        )
        db.add(user)
        await db.flush()

    existing_mem = await db.execute(
        select(OrgMembership).where(
            OrgMembership.org_id == org_id, OrgMembership.user_id == user.id
        )
    )
    if existing_mem.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="User is already a member"
        )

    mem = OrgMembership(
        org_id=org_id, user_id=user.id, role=payload.role, invited_by=auth.actor_id
    )
    db.add(mem)
    await db.flush()

    await record_audit_event(
        db,
        org_id=org_id,
        actor_id=auth.actor_id,
        action="member.invited",
        resource_type="org_membership",
        resource_id=mem.id,
        metadata={"invited_email": user.email, "role": payload.role.value},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return MemberResponse(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=mem.role,
        mfa_enabled=user.mfa_enabled,
        created_at=mem.created_at,
    )


@router.patch("/{org_id}/members/{user_id}", response_model=MemberResponse)
async def update_member_role(
    org_id: str,
    user_id: str,
    payload: UpdateMemberRoleRequest,
    request: Request,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    if auth.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied"
        )
    if payload.role == Role.OWNER and auth.role != Role.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only owners can grant owner role",
        )

    res = await db.execute(
        select(OrgMembership, User)
        .join(User, User.id == OrgMembership.user_id)
        .where(OrgMembership.org_id == org_id, OrgMembership.user_id == user_id)
    )
    row = res.first()
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Member not found"
        )
    mem, user = row
    old_role = mem.role.value
    mem.role = payload.role

    await record_audit_event(
        db,
        org_id=org_id,
        actor_id=auth.actor_id,
        action="member.role_changed",
        resource_type="org_membership",
        resource_id=mem.id,
        metadata={
            "target_user_id": user_id,
            "old_role": old_role,
            "new_role": payload.role.value,
        },
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return MemberResponse(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=mem.role,
        mfa_enabled=user.mfa_enabled,
        created_at=mem.created_at,
    )


@router.post(
    "/{org_id}/api-keys",
    response_model=ApiKeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_api_key(
    org_id: str,
    payload: ApiKeyCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    if auth.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied"
        )

    raw_key = f"ss_live_{generate_secure_token(24)}"
    prefix = raw_key[:14]
    expires_at = (
        datetime.now(UTC) + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days
        else None
    )

    api_key = ApiKey(
        org_id=org_id,
        created_by=auth.actor_id,
        name=payload.name,
        key_prefix=prefix,
        key_hash=hash_token(raw_key),
        role=Role.SERVICE_ACCOUNT,
        scopes=payload.scopes,
        expires_at=expires_at,
    )
    db.add(api_key)
    await db.flush()

    await record_audit_event(
        db,
        org_id=org_id,
        actor_id=auth.actor_id,
        action="api_key.created",
        resource_type="api_key",
        resource_id=api_key.id,
        metadata={"name": payload.name, "key_prefix": prefix, "scopes": payload.scopes},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return ApiKeyCreateResponse(
        id=api_key.id,
        name=api_key.name,
        key_prefix=prefix,
        raw_key=raw_key,
        scopes=api_key.scopes,
        expires_at=expires_at,
    )


@router.patch("/{org_id}/security-settings", response_model=OrgResponse)
async def update_security_settings(
    org_id: str,
    payload: SecuritySettingsUpdate,
    request: Request,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER)),
    db: AsyncSession = Depends(get_db),
):
    if auth.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied"
        )
    res = await db.execute(select(Organization).where(Organization.id == org_id))
    org = res.scalar_one_or_none()
    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found"
        )
    if payload.retention_days is not None:
        org.retention_days = payload.retention_days
    if payload.require_mfa_for_privileged is not None:
        org.require_mfa_for_privileged = payload.require_mfa_for_privileged
    if payload.allow_passive_unverified is not None:
        org.allow_passive_unverified = payload.allow_passive_unverified

    await record_audit_event(
        db,
        org_id=org_id,
        actor_id=auth.actor_id,
        action="org.security_settings_updated",
        resource_type="organization",
        resource_id=org_id,
        metadata=payload.model_dump(exclude_none=True),
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return OrgResponse.model_validate(org, from_attributes=True)


@router.post("/{org_id}/retention/purge")
async def trigger_retention_purge(
    org_id: str,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER)),
    db: AsyncSession = Depends(get_db),
):
    if auth.org_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied"
        )
    from app.services.scheduler import purge_expired_retention_data

    deleted = await purge_expired_retention_data(db, org_id)
    return {"org_id": org_id, "deleted_scan_jobs": deleted}
