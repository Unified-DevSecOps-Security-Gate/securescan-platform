from datetime import UTC, datetime, timedelta

import pytest


@pytest.mark.asyncio
async def test_findings_workflow_reports_and_ci_gate(client, monkeypatch):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "lead@sec.example",
            "full_name": "Sec Lead",
            "password": "StrongPassword!2026",
            "organization_name": "SecOps Corp",
        },
    )
    token = reg.json()["access_token"]
    org_id = reg.json()["org_id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}

    monkeypatch.setattr(
        "app.api.v1.assets.validate_public_target_url",
        lambda url, allow_http=False: ("api.sec.example", ["93.184.216.34"]),
    )
    monkeypatch.setattr(
        "app.api.v1.scans.validate_public_target_url",
        lambda url, allow_http=False: ("api.sec.example", ["93.184.216.34"]),
    )

    asset = (
        await client.post(
            "/api/v1/assets",
            json={
                "name": "Prod API",
                "asset_type": "api",
                "target_uri": "https://api.sec.example",
                "criticality": "critical",
            },
            headers=headers,
        )
    ).json()
    asset_id = asset["id"]

    await client.post(
        f"/api/v1/assets/{asset_id}/verify/challenge",
        json={"method": "dns_txt"},
        headers=headers,
    )

    async def mock_dns(d, t):
        return True, {"matched": True}

    monkeypatch.setattr("app.api.v1.assets.verify_dns_txt", mock_dns)
    await client.post(f"/api/v1/assets/{asset_id}/verify/check", headers=headers)

    scan = (
        await client.post(
            "/api/v1/scans",
            json={
                "asset_id": asset_id,
                "profile": "api",
                "confirm_authorization": True,
            },
            headers=headers,
        )
    ).json()

    await client.post(
        f"/api/v1/scans/{scan['id']}/results",
        json={
            "worker_id": "worker-1",
            "status": "completed",
            "findings": [
                {
                    "title": "Exposed .env Secrets",
                    "location": "https://api.sec.example/.env",
                    "scanner_name": "web_passive_exposure",
                    "severity": "critical",
                    "confidence": "confirmed",
                    "cwe_id": "CWE-200",
                    "explanation": "Public .env file",
                    "reproduction_safe": "GET /.env",
                    "remediation": "Block /.env",
                }
            ],
        },
        headers=headers,
    )

    # CI Gate must fail on new confirmed critical finding
    ci_fail = await client.post(
        "/api/v1/ci/evaluate", json={"scan_job_id": scan["id"]}, headers=headers
    )
    assert ci_fail.status_code == 200
    assert ci_fail.json()["passed"] is False
    assert len(ci_fail.json()["blocking_findings"]) == 1

    # List findings & add comment
    findings = (await client.get("/api/v1/findings", headers=headers)).json()
    assert len(findings) == 1
    fid = findings[0]["id"]

    comment = await client.post(
        f"/api/v1/findings/{fid}/comments",
        json={"body": "Investigating with infra team"},
        headers=headers,
    )
    assert comment.status_code == 201

    # Suppress with reason and future expiry -> CI gate should now pass
    future = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    sup = await client.post(
        f"/api/v1/findings/{fid}/suppress",
        json={
            "suppression_type": "accepted_risk",
            "reason": "Mitigated by WAF rule pending deploy",
            "expires_at": future,
        },
        headers=headers,
    )
    assert sup.status_code == 200
    assert sup.json()["status"] == "accepted_risk"

    ci_pass = await client.post(
        "/api/v1/ci/evaluate", json={"scan_job_id": scan["id"]}, headers=headers
    )
    assert ci_pass.json()["passed"] is True

    # Dashboard metrics & exports (JSON, CSV, SARIF, PDF)
    metrics = await client.get("/api/v1/dashboard/metrics", headers=headers)
    assert metrics.status_code == 200
    assert metrics.json()["total_assets"] == 1

    for fmt in ("json", "csv", "sarif", "pdf"):
        exp = await client.post(f"/api/v1/reports/export?fmt={fmt}", headers=headers)
        assert exp.status_code == 200
        assert len(exp.content) > 20
