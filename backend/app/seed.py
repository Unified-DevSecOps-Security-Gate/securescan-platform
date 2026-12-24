"""
Idempotent demo seed script for local development.
Contains NO real credentials or production secrets.
"""

import asyncio

from sqlalchemy import select

from app.core.database import AsyncSessionLocal, Base, engine
from app.core.security import generate_secure_token, hash_password
from app.models.assets import Asset
from app.models.enums import (
    AssetType,
    Confidence,
    FindingStatus,
    Role,
    Severity,
    VerificationStatus,
)
from app.models.findings import Finding
from app.models.identity import Organization, OrgMembership, User, utcnow
from app.services.risk_scoring import compute_finding_fingerprint, compute_risk_score


async def seed_demo_data() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        existing = await db.execute(
            select(Organization).where(Organization.slug == "demo-security-org")
        )
        if existing.scalar_one_or_none():
            print("Demo data already seeded.")
            return

        org = Organization(
            name="Demo Security Org", slug="demo-security-org", plan="enterprise"
        )
        demo_pw = generate_secure_token(16)
        user = User(
            email="demo-owner@securescan.local",
            full_name="Demo Security Owner",
            password_hash=hash_password(demo_pw),
        )
        db.add_all([org, user])
        await db.flush()

        db.add(OrgMembership(org_id=org.id, user_id=user.id, role=Role.OWNER))

        asset = Asset(
            org_id=org.id,
            name="Demo Customer Portal",
            asset_type=AssetType.WEBSITE,
            target_uri="https://portal.demo.example",
            criticality="high",
            internet_exposed=True,
            data_sensitivity="confidential",
            scope_config={
                "allowed_paths": ["/"],
                "excluded_paths": ["/logout"],
                "max_requests": 200,
                "max_rps": 3,
            },
            verification_status=VerificationStatus.VERIFIED,
            verified_at=utcnow(),
            authorization_confirmed_at=utcnow(),
            authorization_confirmed_by=user.id,
        )
        db.add(asset)
        await db.flush()

        fp = compute_finding_fingerprint(
            asset.id,
            "web_passive_headers",
            "Missing Content-Security-Policy Header",
            "https://portal.demo.example",
        )
        finding = Finding(
            org_id=org.id,
            asset_id=asset.id,
            fingerprint=fp,
            title="Missing Content-Security-Policy Header",
            location="https://portal.demo.example",
            scanner_name="web_passive_headers",
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            risk_score=compute_risk_score(
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                exploitability=4.0,
                internet_exposed=True,
                asset_criticality="high",
                data_sensitivity="confidential",
            ),
            cwe_id="CWE-693",
            owasp_category="A05:2021-Security Misconfiguration",
            evidence_redacted={"missing_header": "content-security-policy"},
            explanation="Response lacks a Content-Security-Policy header.",
            reproduction_safe="Inspect HTTP response headers from https://portal.demo.example.",
            remediation="Add a strict Content-Security-Policy header.",
            status=FindingStatus.OPEN,
        )
        db.add(finding)
        await db.commit()
        print(f"Seeded demo org '{org.slug}' with asset '{asset.name}'.")


if __name__ == "__main__":
    asyncio.run(seed_demo_data())
