import httpx
import pyotp
import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from app.core.config import Settings
from app.core.security import _get_fernet
from app.services.notifications import dispatch_org_notifications


@pytest.mark.asyncio
async def test_webhook_ssrf_blocks_metadata_and_loopback(client, db_session):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "ssrf-hook@sec.example",
            "full_name": "Hook Admin",
            "password": "StrongPassword!2026",
            "organization_name": "Hook Corp",
        },
    )
    token = reg.json()["access_token"]
    org_id = reg.json()["org_id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}

    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "https://localhost/internal-hook",
    ):
        await client.post(
            "/api/v1/integrations",
            json={
                "integration_type": "webhook",
                "name": f"Bad {bad_url}",
                "config": {"url": bad_url},
            },
            headers=headers,
        )

    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200)

    sent = await dispatch_org_notifications(
        db_session,
        org_id=org_id,
        event_type="finding.critical",
        payload={"title": "Test"},
        transport=httpx.MockTransport(handler),
    )
    assert sent == 0
    assert called is False


@pytest.mark.asyncio
async def test_mfa_setup_cannot_overwrite_enabled_mfa(client):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "mfa-lock@sec.example",
            "full_name": "MFA User",
            "password": "StrongPassword!2026",
            "organization_name": "MFA Corp",
        },
    )
    token = reg.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    setup = await client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    code = pyotp.TOTP(secret).now()

    verify = await client.post(
        "/api/v1/auth/mfa/verify", json={"code": code}, headers=headers
    )
    assert verify.status_code == 200

    overwrite = await client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert overwrite.status_code == 400


@pytest.mark.asyncio
async def test_ci_policy_respects_fail_on_confidence(client, monkeypatch):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "ci-conf@sec.example",
            "full_name": "CI Lead",
            "password": "StrongPassword!2026",
            "organization_name": "CI Conf Corp",
        },
    )
    token = reg.json()["access_token"]
    org_id = reg.json()["org_id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}

    monkeypatch.setattr(
        "app.api.v1.assets.validate_public_target_url",
        lambda url, allow_http=False: ("ci.conf.example", ["93.184.216.34"]),
    )
    monkeypatch.setattr(
        "app.api.v1.scans.validate_public_target_url",
        lambda url, allow_http=False: ("ci.conf.example", ["93.184.216.34"]),
    )

    asset = (
        await client.post(
            "/api/v1/assets",
            json={
                "name": "CI Web",
                "asset_type": "website",
                "target_uri": "https://ci.conf.example",
            },
            headers=headers,
        )
    ).json()
    await client.post(
        f"/api/v1/assets/{asset['id']}/verify/challenge",
        json={"method": "dns_txt"},
        headers=headers,
    )

    async def mock_dns(d, t):
        return True, {"matched": True}

    monkeypatch.setattr("app.api.v1.assets.verify_dns_txt", mock_dns)
    await client.post(f"/api/v1/assets/{asset['id']}/verify/check", headers=headers)

    scan = (
        await client.post(
            "/api/v1/scans",
            json={
                "asset_id": asset["id"],
                "profile": "standard",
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
                    "title": "Potential Open Redirect",
                    "location": "https://ci.conf.example/?next=x",
                    "scanner_name": "web_active_redirect",
                    "severity": "high",
                    "confidence": "high",
                    "explanation": "Unvalidated redirect",
                    "reproduction_safe": "GET /?next=https://example.invalid",
                    "remediation": "Allowlist redirect destinations",
                }
            ],
        },
        headers=headers,
    )

    pol_strict = (
        await client.post(
            "/api/v1/ci/policies",
            json={
                "name": "Fail High+ Confidence",
                "fail_on_severity": "high",
                "fail_on_confidence": "high",
                "new_only": True,
            },
            headers=headers,
        )
    ).json()
    res_fail = await client.post(
        "/api/v1/ci/evaluate",
        json={"scan_job_id": scan["id"], "policy_id": pol_strict["id"]},
        headers=headers,
    )
    assert res_fail.json()["passed"] is False

    pol_confirmed = (
        await client.post(
            "/api/v1/ci/policies",
            json={
                "name": "Confirmed Only",
                "fail_on_severity": "high",
                "fail_on_confidence": "confirmed",
                "new_only": True,
            },
            headers=headers,
        )
    ).json()
    res_pass = await client.post(
        "/api/v1/ci/evaluate",
        json={"scan_job_id": scan["id"], "policy_id": pol_confirmed["id"]},
        headers=headers,
    )
    assert res_pass.json()["passed"] is True


def test_production_settings_reject_default_secrets_and_invalid_fernet(monkeypatch):
    with pytest.raises(ValidationError):
        Settings(APP_ENV="production", _env_file=None)

    valid_fernet = Fernet.generate_key().decode("utf-8")
    prod = Settings(
        APP_ENV="production",
        JWT_SECRET_KEY="a" * 48,
        CSRF_SECRET_KEY="b" * 48,
        ENCRYPTION_MASTER_KEY=valid_fernet,
        _env_file=None,
    )
    assert prod.APP_ENV == "production"

    monkeypatch.setattr(
        "app.core.security.get_settings",
        lambda: Settings(
            APP_ENV="development",
            ENCRYPTION_MASTER_KEY="not-a-valid-fernet-key",
            _env_file=None,
        ),
    )
    with pytest.raises(ValueError):
        _get_fernet()
