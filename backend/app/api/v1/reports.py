import csv
import io
import json
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import AuthContext, require_org_roles
from app.models.assets import Asset
from app.models.enums import (
    FindingStatus,
    Role,
    ScanStatus,
    Severity,
    VerificationStatus,
)
from app.models.findings import Finding
from app.models.identity import utcnow
from app.models.scans import ScanJob
from app.services.audit import record_audit_event

router = APIRouter(tags=["Dashboard & Reports"])


@router.get("/dashboard/metrics")
async def get_dashboard_metrics(
    auth: AuthContext = Depends(
        require_org_roles(
            Role.OWNER, Role.ADMIN, Role.ANALYST, Role.DEVELOPER, Role.VIEWER
        )
    ),
    db: AsyncSession = Depends(get_db),
):
    total_assets = (
        await db.execute(
            select(func.count(Asset.id)).where(Asset.org_id == auth.org_id)
        )
    ).scalar() or 0
    awaiting_verification = (
        await db.execute(
            select(func.count(Asset.id)).where(
                Asset.org_id == auth.org_id,
                Asset.verification_status == VerificationStatus.PENDING,
            )
        )
    ).scalar() or 0

    open_statuses = {
        FindingStatus.OPEN,
        FindingStatus.IN_PROGRESS,
        FindingStatus.RETEST_REQUESTED,
    }
    findings_res = await db.execute(
        select(Finding).where(Finding.org_id == auth.org_id)
    )
    all_findings = list(findings_res.scalars().all())

    by_severity = {s.value: 0 for s in Severity}
    now = utcnow()
    new_7d = 0
    new_30d = 0
    for f in all_findings:
        if f.status in open_statuses:
            by_severity[f.severity.value] += 1
        fs = (
            f.first_seen_at
            if f.first_seen_at.tzinfo
            else f.first_seen_at.replace(tzinfo=now.tzinfo)
        )
        if fs >= now - timedelta(days=7):
            new_7d += 1
        if fs >= now - timedelta(days=30):
            new_30d += 1

    scans_res = await db.execute(select(ScanJob).where(ScanJob.org_id == auth.org_id))
    scans = list(scans_res.scalars().all())
    completed = sum(1 for s in scans if s.status == ScanStatus.COMPLETED)
    finished = sum(
        1 for s in scans if s.status in {ScanStatus.COMPLETED, ScanStatus.FAILED}
    )
    scan_success_rate = round((completed / finished) * 100, 1) if finished else 100.0

    return {
        "total_assets": total_assets,
        "assets_awaiting_verification": awaiting_verification,
        "open_findings_by_severity": by_severity,
        "new_findings_7d": new_7d,
        "new_findings_30d": new_30d,
        "total_scans": len(scans),
        "scan_success_rate": scan_success_rate,
    }


@router.post("/reports/export")
async def export_report(
    request: Request,
    fmt: str = Query(default="json", pattern="^(json|csv|sarif|pdf)$"),
    auth: AuthContext = Depends(
        require_org_roles(Role.OWNER, Role.ADMIN, Role.ANALYST, Role.VIEWER)
    ),
    db: AsyncSession = Depends(get_db),
):
    res = await db.execute(
        select(Finding)
        .where(Finding.org_id == auth.org_id)
        .order_by(Finding.risk_score.desc())
    )
    findings = list(res.scalars().all())

    await record_audit_event(
        db,
        org_id=auth.org_id,
        actor_id=auth.actor_id,
        action="report.exported",
        resource_type="report",
        metadata={"format": fmt, "finding_count": len(findings)},
        ip_address=request.client.host if request.client else None,
    )
    await db.commit()

    if fmt == "json":
        payload = [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "risk_score": f.risk_score,
                "location": f.location,
                "cwe_id": f.cwe_id,
                "status": f.status.value,
                "remediation": f.remediation,
            }
            for f in findings
        ]
        return Response(
            content=json.dumps(payload, indent=2), media_type="application/json"
        )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "ID",
                "Title",
                "Severity",
                "Confidence",
                "RiskScore",
                "Location",
                "CWE",
                "Status",
            ]
        )
        for f in findings:
            writer.writerow(
                [
                    f.id,
                    f.title,
                    f.severity.value,
                    f.confidence.value,
                    f.risk_score,
                    f.location,
                    f.cwe_id or "",
                    f.status.value,
                ]
            )
        return Response(content=buf.getvalue(), media_type="text/csv")

    if fmt == "sarif":
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "SecureScan", "version": "1.0.0"}},
                    "results": [
                        {
                            "ruleId": f.cwe_id or f.scanner_name,
                            "level": "error"
                            if f.severity in {Severity.CRITICAL, Severity.HIGH}
                            else "warning",
                            "message": {"text": f"{f.title}: {f.explanation}"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": f.location}
                                    }
                                }
                            ],
                        }
                        for f in findings
                    ],
                }
            ],
        }
        return Response(
            content=json.dumps(sarif, indent=2), media_type="application/sarif+json"
        )

    if fmt == "pdf":
        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=letter)
        c.setFont("Helvetica-Bold", 16)
        c.drawString(50, 750, "SecureScan Vulnerability Report")
        c.setFont("Helvetica", 10)
        c.drawString(
            50, 730, f"Organization: {auth.org_id} | Total Findings: {len(findings)}"
        )
        y = 700
        for f in findings[:30]:
            c.drawString(
                50,
                y,
                f"[{f.severity.value.upper()}] {f.title[:65]} (Risk: {f.risk_score})",
            )
            y -= 18
            if y < 60:
                c.showPage()
                y = 750
        c.save()
        return Response(content=buf.getvalue(), media_type="application/pdf")

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported format"
    )
