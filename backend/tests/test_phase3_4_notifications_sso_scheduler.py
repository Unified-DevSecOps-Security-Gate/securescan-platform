import httpx
import pytest

from app.models.enums import ScanProfile
from app.models.scans import ScanSchedule
from app.services.notifications import dispatch_org_notifications, sign_webhook_payload
from app.services.scheduler import purge_expired_retention_data, run_due_scheduled_scans


@pytest.mark.asyncio
async def test_phase3_webhook_dispatch_and_phase4_sso_scheduler(
    client, db_session, monkeypatch
):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "ent@corp.example",
            "full_name": "Enterprise Owner",
            "password": "StrongPassword!2026",
            "organization_name": "Enterprise Corp",
        },
    )
    token = reg.json()["access_token"]
    org_id = reg.json()["org_id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}

    # 1. Phase 3 signed webhook notification
    await client.post(
        "/api/v1/integrations",
        json={
            "integration_type": "webhook",
            "name": "SOC Webhook",
            "config": {"url": "https://hooks.corp.example/securescan"},
            "secret_value": "whsec_test_12345",
        },
        headers=headers,
    )

    captured = {}

    def hook_handler(request: httpx.Request) -> httpx.Response:
        captured["sig"] = request.headers.get("x-securescan-signature")
        captured["body"] = request.content
        return httpx.Response(200, json={"ok": True})

    sent = await dispatch_org_notifications(
        db_session,
        org_id=org_id,
        event_type="finding.critical",
        payload={"title": "Exposed .env", "api_key": "should_be_redacted"},
        transport=httpx.MockTransport(hook_handler),
    )
    assert sent == 1
    assert (
        captured["sig"]
        == f"sha256={sign_webhook_payload('whsec_test_12345', captured['body'])}"
    )
    assert b"should_be_redacted" not in captured["body"]

    # 2. Phase 4 OIDC SSO callback
    sso_resp = await client.post(
        "/api/v1/auth/oidc/callback",
        json={
            "oidc_sub": "oidc|ent-123",
            "email": "ent@corp.example",
            "full_name": "Enterprise Owner",
        },
    )
    assert sso_resp.status_code == 200
    assert sso_resp.json()["org_id"] == org_id

    # 3. Phase 4 Scheduled scan runner
    monkeypatch.setattr(
        "app.api.v1.assets.validate_public_target_url",
        lambda url, allow_http=False: ("app.ent.example", ["93.184.216.34"]),
    )
    asset = (
        await client.post(
            "/api/v1/assets",
            json={
                "name": "Ent App",
                "asset_type": "website",
                "target_uri": "https://app.ent.example",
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
    await client.post(
        f"/api/v1/assets/{asset_id}/authorize-scan",
        json={"confirmed": True, "authorization_note": "Authorized"},
        headers=headers,
    )

    db_session.add(
        ScanSchedule(
            org_id=org_id,
            asset_id=asset_id,
            profile=ScanProfile.STANDARD,
            cron_expr="0 2 * * *",
        )
    )
    await db_session.commit()

    launched = await run_due_scheduled_scans(db_session)
    assert launched == 1

    # 4. Phase 4 Retention purge
    purged = await purge_expired_retention_data(db_session, org_id)
    assert purged == 0
