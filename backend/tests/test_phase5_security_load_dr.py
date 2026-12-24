import asyncio

import pytest

from app.core.config import get_settings
from app.services.audit import verify_audit_chain


@pytest.mark.asyncio
async def test_phase5_sqli_idor_and_kill_switch_abuse(client, monkeypatch):
    reg_a = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "a@p5.example",
            "full_name": "Org A",
            "password": "StrongPassword!2026",
            "organization_name": "P5 Alpha",
        },
    )
    token_a, org_a = reg_a.json()["access_token"], reg_a.json()["org_id"]
    headers_a = {"Authorization": f"Bearer {token_a}", "X-Organization-ID": org_a}

    reg_b = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "b@p5.example",
            "full_name": "Org B",
            "password": "StrongPassword!2026",
            "organization_name": "P5 Beta",
        },
    )
    token_b, org_b = reg_b.json()["access_token"], reg_b.json()["org_id"]
    headers_b = {"Authorization": f"Bearer {token_b}", "X-Organization-ID": org_b}

    monkeypatch.setattr(
        "app.api.v1.assets.validate_public_target_url",
        lambda url, allow_http=False: ("p5.example", ["93.184.216.34"]),
    )
    monkeypatch.setattr(
        "app.api.v1.scans.validate_public_target_url",
        lambda url, allow_http=False: ("p5.example", ["93.184.216.34"]),
    )

    asset_a = (
        await client.post(
            "/api/v1/assets",
            json={
                "name": "Alpha Web",
                "asset_type": "website",
                "target_uri": "https://p5.example",
            },
            headers=headers_a,
        )
    ).json()

    # IDOR / BOLA: Org B cannot read or delete Org A's asset
    assert (
        await client.get(f"/api/v1/assets/{asset_a['id']}", headers=headers_b)
    ).status_code == 404
    assert (
        await client.delete(f"/api/v1/assets/{asset_a['id']}", headers=headers_b)
    ).status_code == 404

    # SQL injection attempt in findings search parameter is safely parameterized
    sqli_resp = await client.get(
        "/api/v1/findings?search=' OR '1'='1'; DROP TABLE findings;--",
        headers=headers_a,
    )
    assert sqli_resp.status_code == 200
    assert sqli_resp.json() == []

    # Global active scan kill switch blocks active scans
    settings = get_settings()
    monkeypatch.setattr(settings, "KILL_SWITCH_ACTIVE_SCANS", True)
    ks_resp = await client.post(
        "/api/v1/scans",
        json={"asset_id": asset_a["id"], "profile": "standard"},
        headers=headers_a,
    )
    assert ks_resp.status_code == 503


@pytest.mark.asyncio
async def test_phase5_concurrent_scan_load_and_dr_audit_integrity(
    client, db_session, monkeypatch
):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "load@p5.example",
            "full_name": "Load Test",
            "password": "StrongPassword!2026",
            "organization_name": "Load Corp",
        },
    )
    token, org_id = reg.json()["access_token"], reg.json()["org_id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}

    monkeypatch.setattr(
        "app.api.v1.assets.validate_public_target_url",
        lambda url, allow_http=False: ("load.example", ["93.184.216.34"]),
    )
    monkeypatch.setattr(
        "app.api.v1.scans.validate_public_target_url",
        lambda url, allow_http=False: ("load.example", ["93.184.216.34"]),
    )

    asset = (
        await client.post(
            "/api/v1/assets",
            json={
                "name": "Load Web",
                "asset_type": "website",
                "target_uri": "https://load.example",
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

    # Concurrent scan launches
    launches = await asyncio.gather(
        *[
            client.post(
                "/api/v1/scans",
                json={
                    "asset_id": asset_id,
                    "profile": "standard",
                    "confirm_authorization": True,
                },
                headers=headers,
            )
            for _ in range(5)
        ]
    )
    assert all(r.status_code == 201 for r in launches)

    # Disaster Recovery check: audit log hash chain remains valid across all concurrent writes
    valid, count = await verify_audit_chain(db_session, org_id)
    assert valid is True
    assert count >= 7
