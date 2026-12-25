import re

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import AuthContext, get_current_auth
from app.core.security import (
    create_access_token,
    decrypt_secret,
    encrypt_secret,
    generate_mfa_secret,
    hash_password,
    verify_mfa_code,
    verify_password,
)
from app.models.enums import Role
from app.models.identity import Organization, OrgMembership, User
from app.schemas.auth import (
    LoginRequest,
    MfaSetupResponse,
    MfaVerifyRequest,
    RegisterRequest,
    TokenResponse,
)
from app.services.audit import record_audit_event

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "org"


@router.post(
    "/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED
)
async def register(
    payload: RegisterRequest, request: Request, db: AsyncSession = Depends(get_db)
):
    existing = await db.execute(select(User).where(User.email == payload.email.lower()))
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Email already registered"
        )

    base_slug = _slugify(payload.organization_name)
    slug = base_slug
    counter = 1
    while (
        await db.execute(select(Organization).where(Organization.slug == slug))
    ).scalar_one_or_none():
        slug = f"{base_slug}-{counter}"
        counter += 1

    org = Organization(name=payload.organization_name, slug=slug)
    user = User(
        email=payload.email.lower(),
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
    )
    db.add_all([org, user])
    await db.flush()

    membership = OrgMembership(org_id=org.id, user_id=user.id, role=Role.OWNER)
    db.add(membership)
    await db.flush()

    await record_audit_event(
        db,
        org_id=org.id,
        actor_id=user.id,
        action="user.registered",
        resource_type="user",
        resource_id=user.id,
        metadata={"email": user.email, "org_slug": org.slug},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()

    token = create_access_token(
        subject=user.id, org_id=org.id, role=Role.OWNER.value, mfa_verified=False
    )
    return TokenResponse(access_token=token, org_id=org.id, role=Role.OWNER)


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest, request: Request, db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(User).where(
            User.email == payload.email.lower(), User.is_active.is_(True)
        )
    )
    user = res.scalar_one_or_none()
    if (
        not user
        or not user.password_hash
        or not verify_password(payload.password, user.password_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials"
        )

    mfa_verified = False
    if user.mfa_enabled:
        if not payload.mfa_code:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="MFA code required"
            )
        secret = decrypt_secret(user.mfa_secret_enc or "")
        if not verify_mfa_code(secret, payload.mfa_code):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA code"
            )
        mfa_verified = True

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
        action="user.signed_in",
        resource_type="user",
        resource_id=user.id,
        metadata={"mfa_verified": mfa_verified},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()

    token = create_access_token(
        subject=user.id,
        org_id=org_id,
        role=role.value if role else None,
        mfa_verified=mfa_verified,
    )
    return TokenResponse(access_token=token, org_id=org_id, role=role)


@router.post("/mfa/setup", response_model=MfaSetupResponse)
async def setup_mfa(
    auth: AuthContext = Depends(get_current_auth), db: AsyncSession = Depends(get_db)
):
    if auth.actor_type != "user":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only user accounts support MFA",
        )
    res = await db.execute(select(User).where(User.id == auth.actor_id))
    user = res.scalar_one()
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled for this account",
        )
    secret = generate_mfa_secret()
    user.mfa_secret_enc = encrypt_secret(secret)
    await db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="SecureScan")
    return MfaSetupResponse(secret=secret, provisioning_uri=uri)


@router.post("/mfa/verify")
async def verify_mfa(
    payload: MfaVerifyRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(select(User).where(User.id == auth.actor_id))
    user = res.scalar_one()
    if not user.mfa_secret_enc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="MFA not initialized"
        )
    secret = decrypt_secret(user.mfa_secret_enc)
    if not verify_mfa_code(secret, payload.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code"
        )
    user.mfa_enabled = True
    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=user.id,
        action="user.mfa_enabled",
        resource_type="user",
        resource_id=user.id,
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return {"status": "mfa_enabled"}
