import hashlib
import os
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.scans import _publish_scan_job
from app.core.database import get_db
from app.core.deps import AuthContext, require_org_roles
from app.models.assets import Asset
from app.models.enums import AssetType, Role, ScanProfile, ScanStatus
from app.models.identity import utcnow
from app.models.scans import ScanJob
from app.services.audit import record_audit_event

router = APIRouter(prefix="/assets", tags=["Phase 2 Artifacts"])

MAX_ARTIFACT_BYTES = 50 * 1024 * 1024  # 50 MB limit
ARTIFACT_STORAGE_DIR = Path(os.getenv("ARTIFACT_STORAGE_DIR", "./artifact_store"))

# ZIP magic bytes (APK, AAB, IPA, ZIP-packaged desktop apps) or JSON manifest
ALLOWED_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"{")


@router.post("/{asset_id}/artifacts", status_code=status.HTTP_201_CREATED)
async def upload_artifact(
    asset_id: str,
    request: Request,
    file: UploadFile = File(...),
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
    if asset.asset_type not in {AssetType.MOBILE, AssetType.DESKTOP, AssetType.REPO}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Artifact upload only supported for mobile, desktop, or repo assets",
        )

    content = await file.read(MAX_ARTIFACT_BYTES + 1)
    if len(content) > MAX_ARTIFACT_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Artifact exceeds 50 MB size limit",
        )
    if len(content) < 4 or not any(
        content.startswith(prefix) for prefix in ALLOWED_MAGIC_PREFIXES
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid artifact file signature",
        )

    sha256_digest = hashlib.sha256(content).hexdigest()
    safe_name = os.path.basename(file.filename or "artifact.bin").replace("..", "_")
    org_dir = ARTIFACT_STORAGE_DIR / auth.org_id / asset.id
    org_dir.mkdir(parents=True, exist_ok=True)
    dest = org_dir / f"{sha256_digest[:16]}_{safe_name}"
    dest.write_bytes(content)

    # Create a queued static scan job for the uploaded artifact
    profile = (
        ScanProfile.MOBILE_STATIC
        if asset.asset_type == AssetType.MOBILE
        else ScanProfile.STANDARD
    )
    job = ScanJob(
        org_id=auth.org_id,
        asset_id=asset.id,
        created_by=auth.actor_id if auth.actor_type == "user" else None,
        profile=profile,
        status=ScanStatus.QUEUED,
        scope_snapshot={
            "artifact_path": str(dest),
            "sha256": sha256_digest,
            "filename": safe_name,
        },
        auth_confirmed_by=auth.actor_id,
    )
    db.add(job)
    await db.flush()

    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="asset.artifact_uploaded",
        resource_type="asset",
        resource_id=asset.id,
        metadata={
            "filename": safe_name,
            "sha256": sha256_digest,
            "size_bytes": len(content),
            "scan_job_id": job.id,
        },
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()
    await _publish_scan_job(job, str(dest))
    return {
        "asset_id": asset.id,
        "scan_job_id": job.id,
        "filename": safe_name,
        "sha256": sha256_digest,
        "size_bytes": len(content),
        "uploaded_at": utcnow(),
    }
