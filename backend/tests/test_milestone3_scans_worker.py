import pytest

from app.models.enums import Confidence, Severity
from app.services.risk_scoring import compute_risk_score


def test_risk_scoring_prioritization():
    crit_exposed = compute_risk_score(
        severity=Severity.CRITICAL,
        confidence=Confidence.CONFIRMED,
        exploitability=9.0,
        internet_exposed=True,
        asset_criticality="critical",
        data_sensitivity="restricted",
    )
    low_internal = compute_risk_score(
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        exploitability=2.0,
        internet_exposed=False,
        asset_criticality="low",
        data_sensitivity="internal",
    )
    assert crit_exposed > low_internal
    assert crit_exposed >= 90.0
    assert low_internal < 35.0


@pytest.mark.asyncio
async def test_scan_lifecycle_and_deduplication(client, monkeypatch):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "scan@corp.example",
            "full_name": "Scan Lead",
            "password": "StrongPassword!2026",
            "organization_name": "Scan Corp",
        },
    )
    token = reg.json()["access_token"]
    org_id = reg.json()["org_id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}

    monkeypatch.setattr(
        "app.api.v1.assets.validate_public_target_url",
        lambda url, allow_http=False: ("app.scan.example", ["93.184.216.34"]),
    )
    monkeypatch.setattr(
        "app.api.v1.scans.validate_public_target_url",
        lambda url, allow_http=False: ("app.scan.example", ["93.184.216.34"]),
    )

    asset_resp = await client.post(
        "/api/v1/assets",
        json={
            "name": "App",
            "asset_type": "website",
            "target_uri": "https://app.scan.example",
            "criticality": "high",
        },
        headers=headers,
    )
    asset_id = asset_resp.json()["id"]

    blocked = await client.post(
        "/api/v1/scans",
        json={"asset_id": asset_id, "profile": "standard"},
        headers=headers,
    )
    assert blocked.status_code == 403

    await client.post(
        f"/api/v1/assets/{asset_id}/verify/challenge",
        json={"method": "dns_txt"},
        headers=headers,
    )

    async def mock_dns(d, t):
        return True, {"matched": True}

    monkeypatch.setattr("app.api.v1.assets.verify_dns_txt", mock_dns)
    await client.post(f"/api/v1/assets/{asset_id}/verify/check", headers=headers)

    scan1 = await client.post(
        "/api/v1/scans",
        json={
            "asset_id": asset_id,
            "profile": "standard",
            "confirm_authorization": True,
        },
        headers=headers,
    )
    assert scan1.status_code == 201
    scan1_id = scan1.json()["id"]

    findings = [
        {
            "title": "Missing HSTS Header",
            "location": "https://app.scan.example",
            "scanner_name": "web_passive_headers",
            "severity": "high",
            "confidence": "confirmed",
            "exploitability": 3.5,
            "cwe_id": "CWE-319",
            "explanation": "HSTS missing",
            "reproduction_safe": "GET /",
            "remediation": "Add HSTS",
        },
        {
            "title": "Exposed Sensitive File (/.env)",
            "location": "https://app.scan.example/.env",
            "scanner_name": "web_passive_exposure",
            "severity": "critical",
            "confidence": "high",
            "exploitability": 9.0,
            "cwe_id": "CWE-200",
            "evidence": {"token": "secret_leak_test"},
            "explanation": ".env exposed",
            "reproduction_safe": "GET /.env",
            "remediation": "Remove .env",
        },
    ]

    res1 = await client.post(
        f"/api/v1/scans/{scan1_id}/results",
        json={
            "worker_id": "worker-test-1",
            "status": "completed",
            "findings": findings,
        },
        headers=headers,
    )
    assert res1.status_code == 200
    assert res1.json()["stats"]["new"] == 2
    assert res1.json()["stats"]["existing"] == 0

    scan2 = await client.post(
        "/api/v1/scans",
        json={"asset_id": asset_id, "profile": "standard"},
        headers=headers,
    )
    scan2_id = scan2.json()["id"]
    res2 = await client.post(
        f"/api/v1/scans/{scan2_id}/results",
        json={
            "worker_id": "worker-test-2",
            "status": "completed",
            "findings": findings,
        },
        headers=headers,
    )
    assert res2.status_code == 200
    assert res2.json()["stats"]["new"] == 0
    assert res2.json()["stats"]["existing"] == 2
