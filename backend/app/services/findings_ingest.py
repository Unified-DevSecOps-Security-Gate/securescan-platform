from datetime import UTC

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import redact_secrets
from app.models.assets import Asset
from app.models.enums import Confidence, FindingStatus, Severity
from app.models.findings import Finding, FindingOccurrence, FindingSuppression
from app.models.identity import utcnow
from app.models.scans import ScanJob
from app.services.risk_scoring import compute_finding_fingerprint, compute_risk_score


async def ingest_scan_findings(
    db: AsyncSession,
    *,
    scan_job: ScanJob,
    asset: Asset,
    raw_findings: list[dict],
) -> dict[str, int]:
    """Deduplicate findings, evaluate expired suppressions, and record scan occurrences."""
    now = utcnow()
    stats = {
        "new": 0,
        "existing": 0,
        "reopened": 0,
        "regressed": 0,
        "critical_high_new": 0,
    }
    seen_fingerprints: set[str] = set()

    for item in raw_findings:
        severity = Severity(item["severity"])
        confidence = Confidence(item["confidence"])
        scanner_name = item["scanner_name"]
        title = item["title"]
        location = item["location"]

        fp = compute_finding_fingerprint(asset.id, scanner_name, title, location)
        seen_fingerprints.add(fp)

        risk_score = compute_risk_score(
            severity=severity,
            confidence=confidence,
            exploitability=float(item.get("exploitability", 5.0)),
            internet_exposed=asset.internet_exposed,
            asset_criticality=asset.criticality,
            data_sensitivity=asset.data_sensitivity,
        )

        existing_res = await db.execute(
            select(Finding).where(
                Finding.org_id == asset.org_id,
                Finding.asset_id == asset.id,
                Finding.fingerprint == fp,
            )
        )
        finding = existing_res.scalar_one_or_none()
        safe_evidence = redact_secrets(item.get("evidence", {}))

        if not finding:
            finding = Finding(
                org_id=asset.org_id,
                asset_id=asset.id,
                fingerprint=fp,
                title=title,
                location=location,
                scanner_name=scanner_name,
                scanner_version=item.get("scanner_version", "1.0.0"),
                severity=severity,
                confidence=confidence,
                risk_score=risk_score,
                cvss_score=item.get("cvss_score"),
                cvss_vector=item.get("cvss_vector"),
                cwe_id=item.get("cwe_id"),
                owasp_category=item.get("owasp_category"),
                evidence_redacted=safe_evidence,
                explanation=item.get("explanation", ""),
                reproduction_safe=item.get("reproduction_safe", ""),
                remediation=item.get("remediation", ""),
                references=item.get("references", []),
                status=FindingStatus.OPEN,
                first_seen_at=now,
                last_seen_at=now,
                first_scan_id=scan_job.id,
                last_scan_id=scan_job.id,
            )
            db.add(finding)
            await db.flush()
            state_at_scan = "new"
            stats["new"] += 1
            if severity in {Severity.CRITICAL, Severity.HIGH}:
                stats["critical_high_new"] += 1
        else:
            finding.last_seen_at = now
            finding.last_scan_id = scan_job.id
            finding.evidence_redacted = safe_evidence
            finding.risk_score = risk_score

            # Check expired suppression
            if finding.status in {
                FindingStatus.ACCEPTED_RISK,
                FindingStatus.FALSE_POSITIVE,
            }:
                sup_res = await db.execute(
                    select(FindingSuppression)
                    .where(
                        FindingSuppression.finding_id == finding.id,
                        FindingSuppression.active.is_(True),
                    )
                    .order_by(FindingSuppression.created_at.desc())
                    .limit(1)
                )
                sup = sup_res.scalar_one_or_none()
                if sup:
                    exp = (
                        sup.expires_at
                        if sup.expires_at.tzinfo
                        else sup.expires_at.replace(tzinfo=UTC)
                    )
                    if exp < now:
                        sup.active = False
                        finding.status = FindingStatus.OPEN
                        state_at_scan = "reopened"
                        stats["reopened"] += 1
                    else:
                        state_at_scan = "existing"
                        stats["existing"] += 1
                else:
                    state_at_scan = "existing"
                    stats["existing"] += 1
            elif finding.status in {FindingStatus.FIXED, FindingStatus.CLOSED}:
                finding.status = FindingStatus.OPEN
                state_at_scan = "regressed"
                stats["regressed"] += 1
            else:
                state_at_scan = "existing"
                stats["existing"] += 1

        db.add(
            FindingOccurrence(
                org_id=asset.org_id,
                finding_id=finding.id,
                scan_job_id=scan_job.id,
                state_at_scan=state_at_scan,
                detected_at=now,
            )
        )

    await db.flush()
    return stats
