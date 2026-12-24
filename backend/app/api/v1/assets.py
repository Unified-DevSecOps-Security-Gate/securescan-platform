from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import AuthContext, require_org_roles
from app.core.security import encrypt_secret, generate_secure_token
from app.core.ssrf import SSRFBlockedError, validate_public_target_url
from app.models.assets import Asset, AssetVerification, ScanCredential
from app.models.enums import AssetType, Role, VerificationMethod, VerificationStatus
from app.models.identity import utcnow
from app.schemas.assets import (
    AssetCreateRequest,
    AssetResponse,
    AssetUpdateRequest,
    AuthorizeScanRequest,
    ScanCredentialCreateRequest,
    VerificationChallengeRequest,
    VerificationChallengeResponse,
    VerificationCheckResponse,
)
from app.services.audit import record_audit_event
from app.services.verification import (
    build_verification_target,
    verify_dns_txt,
    verify_http_file,
)

router = APIRouter(prefix="/assets", tags=["Assets & Verification"])


@router.get("", response_model=list[AssetResponse])
async def list_assets(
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
        select(Asset)
        .where(Asset.org_id == auth.org_id)
        .order_by(Asset.created_at.desc())
    )
    return [
        AssetResponse.model_validate(a, from_attributes=True)
        for a in res.scalars().all()
    ]


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
async def create_asset(
    payload: AssetCreateRequest,
    request: Request,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST)
    ),
    db: AsyncSession = Depends(get_db),
):
    if payload.asset_type in {AssetType.WEBSITE, AssetType.API}:
        try:
            validate_public_target_url(payload.target_uri, allow_http=False)
        except SSRFBlockedError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
            )

    initial_status = (
        VerificationStatus.VERIFIED
        if payload.asset_type in {AssetType.MOBILE, AssetType.DESKTOP}
        else VerificationStatus.PENDING
    )
    asset = Asset(
        org_id=auth.org_id,
        name=payload.name,
        asset_type=payload.asset_type,
        target_uri=payload.target_uri,
        criticality=payload.criticality,
        internet_exposed=payload.internet_exposed,
        data_sensitivity=payload.data_sensitivity,
        scope_config=payload.scope_config.model_dump(),
        verification_status=initial_status,
        verified_at=utcnow() if initial_status == VerificationStatus.VERIFIED else None,
    )
    db.add(asset)
    await db.flush()

    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        actor_type=auth.actor_type,
        action="asset.created",
        resource_type="asset",
        resource_id=asset.id,
        metadata={
            "asset_type": payload.asset_type.value,
            "target_uri": payload.target_uri,
        },
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return AssetResponse.model_validate(asset, from_attributes=True)


@router.get("/{asset_id}", response_model=AssetResponse)
async def get_asset(
    asset_id: str,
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
        select(Asset).where(Asset.id == asset_id, Asset.org_id == auth.org_id)
    )
    asset = res.scalar_one_or_none()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found"
        )
    return AssetResponse.model_validate(asset, from_attributes=True)


@router.patch("/{asset_id}", response_model=AssetResponse)
async def update_asset(
    asset_id: str,
    payload: AssetUpdateRequest,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.org_id == auth.org_id)
    )
    asset = res.scalar_one_or_none()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found"
        )
    if payload.name is not None:
        asset.name = payload.name
    if payload.criticality is not None:
        asset.criticality = payload.criticality
    if payload.internet_exposed is not None:
        asset.internet_exposed = payload.internet_exposed
    if payload.data_sensitivity is not None:
        asset.data_sensitivity = payload.data_sensitivity
    if payload.scope_config is not None:
        asset.scope_config = payload.scope_config.model_dump()
    await db.commit()
    return AssetResponse.model_validate(asset, from_attributes=True)


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: str,
    request: Request,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.org_id == auth.org_id)
    )
    asset = res.scalar_one_or_none()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found"
        )
    await db.delete(asset)
    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="asset.deleted",
        resource_type="asset",
        resource_id=asset_id,
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()


@router.post(
    "/{asset_id}/verify/challenge", response_model=VerificationChallengeResponse
)
async def create_verification_challenge(
    asset_id: str,
    payload: VerificationChallengeRequest,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.org_id == auth.org_id)
    )
    asset = res.scalar_one_or_none()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found"
        )

    token = generate_secure_token(18)
    location, instructions = build_verification_target(
        asset.target_uri, payload.method, token
    )
    verification = AssetVerification(
        org_id=auth.org_id,
        asset_id=asset.id,
        method=payload.method,
        challenge_token=token,
        expected_location=location,
        status=VerificationStatus.PENDING,
    )
    db.add(verification)
    await db.commit()
    return VerificationChallengeResponse(
        verification_id=verification.id,
        asset_id=asset.id,
        method=payload.method,
        challenge_token=token,
        expected_location=location,
        instructions=instructions,
    )


@router.post("/{asset_id}/verify/check", response_model=VerificationCheckResponse)
async def check_verification(
    asset_id: str,
    request: Request,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.org_id == auth.org_id)
    )
    asset = res.scalar_one_or_none()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found"
        )

    vres = await db.execute(
        select(AssetVerification)
        .where(
            AssetVerification.asset_id == asset.id,
            AssetVerification.org_id == auth.org_id,
        )
        .order_by(AssetVerification.created_at.desc())
        .limit(1)
    )
    verification = vres.scalar_one_or_none()
    if not verification:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No verification challenge generated",
        )

    if verification.method == VerificationMethod.DNS_TXT:
        ok, evidence = await verify_dns_txt(
            verification.expected_location, verification.challenge_token
        )
    elif verification.method == VerificationMethod.HTTP_FILE:
        ok, evidence = await verify_http_file(
            verification.expected_location, verification.challenge_token
        )
    else:
        ok, evidence = True, {"method": "account_upload"}

    now = utcnow()
    verification.checked_at = now
    verification.evidence = evidence
    verification.status = (
        VerificationStatus.VERIFIED if ok else VerificationStatus.FAILED
    )
    if ok:
        asset.verification_status = VerificationStatus.VERIFIED
        asset.verified_at = now
    else:
        asset.verification_status = VerificationStatus.FAILED

    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="asset.verification_checked",
        resource_type="asset",
        resource_id=asset.id,
        metadata={
            "method": verification.method.value,
            "status": asset.verification_status.value,
        },
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return VerificationCheckResponse(
        asset_id=asset.id,
        verification_status=asset.verification_status,
        method=verification.method,
        checked_at=now,
        evidence=evidence,
    )


@router.post("/{asset_id}/authorize-scan", response_model=AssetResponse)
async def authorize_asset_scan(
    asset_id: str,
    payload: AuthorizeScanRequest,
    request: Request,
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST)
    ),
    db: AsyncSession = Depends(get_db),
):
    if not payload.confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit confirmation required",
        )
    res = await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.org_id == auth.org_id)
    )
    asset = res.scalar_one_or_none()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found"
        )
    if asset.verification_status != VerificationStatus.VERIFIED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Asset ownership must be verified first",
        )

    asset.authorization_confirmed_at = utcnow()
    asset.authorization_confirmed_by = (
        auth.actor_id if auth.actor_type == "user" else None
    )
    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="asset.scan_authorized",
        resource_type="asset",
        resource_id=asset.id,
        metadata={"note": payload.authorization_note},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return AssetResponse.model_validate(asset, from_attributes=True)


@router.post("/{asset_id}/credentials", status_code=status.HTTP_201_CREATED)
async def add_scan_credential(
    asset_id: str,
    payload: ScanCredentialCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_org_roles(Role.OWNER, Role.ADMIN)),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Asset).where(Asset.id == asset_id, Asset.org_id == auth.org_id)
    )
    asset = res.scalar_one_or_none()
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found"
        )

    cred = ScanCredential(
        org_id=auth.org_id,
        asset_id=asset.id,
        label=payload.label,
        auth_type=payload.auth_type,
        secret_enc=encrypt_secret(payload.secret_value),
    )
    db.add(cred)
    await db.flush()
    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="asset.credential_added",
        resource_type="scan_credential",
        resource_id=cred.id,
        metadata={"asset_id": asset.id, "auth_type": payload.auth_type},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    return {"id": cred.id, "label": cred.label, "auth_type": cred.auth_type}
