import pyotp
import pytest
from sqlalchemy import select

from app.core.security import redact_secrets
from app.models.platform import AuditLog
from app.services.audit import verify_audit_chain


@pytest.mark.asyncio
async def test_register_login_mfa_and_security_headers(client):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "owner@acme.example",
            "full_name": "Alice Owner",
            "password": "StrongPassword!2026",
            "organization_name": "Acme Corp",
        },
    )
    assert reg.status_code == 201
    assert reg.headers["x-content-type-options"] == "nosniff"
    assert reg.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in reg.headers["content-security-policy"]
    token = reg.json()["access_token"]

    # Setup MFA
    mfa_setup = await client.post(
        "/api/v1/auth/mfa/setup", headers={"Authorization": f"Bearer {token}"}
    )
    assert mfa_setup.status_code == 200
    secret = mfa_setup.json()["secret"]
    code = pyotp.TOTP(secret).now()

    mfa_verify = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"code": code},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert mfa_verify.status_code == 200

    # Login without MFA code must be rejected
    bad_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "owner@acme.example", "password": "StrongPassword!2026"},
    )
    assert bad_login.status_code == 403

    # Login with valid MFA code succeeds
    good_login = await client.post(
        "/api/v1/auth/login",
        json={
            "email": "owner@acme.example",
            "password": "StrongPassword!2026",
            "mfa_code": pyotp.TOTP(secret).now(),
        },
    )
    assert good_login.status_code == 200


@pytest.mark.asyncio
async def test_rbac_and_tenant_isolation(client):
    # Org A Owner
    reg_a = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "alice@orga.example",
            "full_name": "Alice A",
            "password": "StrongPassword!2026",
            "organization_name": "Org Alpha",
        },
    )
    token_a = reg_a.json()["access_token"]
    org_a = reg_a.json()["org_id"]

    # Org B Owner
    reg_b = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "bob@orgb.example",
            "full_name": "Bob B",
            "password": "StrongPassword!2026",
            "organization_name": "Org Beta",
        },
    )
    token_b = reg_b.json()["access_token"]
    org_b = reg_b.json()["org_id"]

    # Tenant escape attempt: Alice tries to list Org B members
    escape_resp = await client.get(
        f"/api/v1/orgs/{org_b}/members",
        headers={"Authorization": f"Bearer {token_a}", "X-Organization-ID": org_b},
    )
    assert escape_resp.status_code == 403

    # Invite a Viewer to Org A
    inv = await client.post(
        f"/api/v1/orgs/{org_a}/members/invite",
        json={
            "email": "viewer@orga.example",
            "full_name": "Vic Viewer",
            "role": "viewer",
        },
        headers={"Authorization": f"Bearer {token_a}", "X-Organization-ID": org_a},
    )
    assert inv.status_code == 201

    # Service Account API key creation
    key_resp = await client.post(
        f"/api/v1/orgs/{org_a}/api-keys",
        json={"name": "CI Runner", "scopes": ["scans:read", "ci:evaluate"]},
        headers={"Authorization": f"Bearer {token_a}", "X-Organization-ID": org_a},
    )
    assert key_resp.status_code == 201
    raw_key = key_resp.json()["raw_key"]
    assert raw_key.startswith("ss_live_")

    # Service account cannot access Org B
    sa_escape = await client.get(
        f"/api/v1/orgs/{org_b}/members",
        headers={"X-API-Key": raw_key, "X-Organization-ID": org_b},
    )
    assert sa_escape.status_code == 403


@pytest.mark.asyncio
async def test_audit_log_hash_chain_and_redaction(client, db_session):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "sec@audit.example",
            "full_name": "Sec Admin",
            "password": "StrongPassword!2026",
            "organization_name": "Audit Corp",
        },
    )
    token = reg.json()["access_token"]
    org_id = reg.json()["org_id"]

    await client.post(
        f"/api/v1/orgs/{org_id}/api-keys",
        json={"name": "Deploy Key"},
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": org_id},
    )

    verify_resp = await client.get(
        "/api/v1/audit-logs/verify-integrity",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": org_id},
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["chain_valid"] is True
    assert verify_resp.json()["entries_checked"] >= 2

    # Tamper with an audit log entry directly in DB and verify chain detects tampering
    res = await db_session.execute(
        select(AuditLog).where(AuditLog.org_id == org_id).limit(1)
    )
    entry = res.scalar_one()
    entry.action = "tampered.action"
    await db_session.commit()

    valid, _ = await verify_audit_chain(db_session, org_id)
    assert valid is False


def test_secret_redaction():
    sample = {
        "authorization": "Bearer supersecrettoken12345",
        "nested": {
            "api_key": "ss_live_1234567890",
            "note": "token=ghp_abcdefghijklmnopqrstuvwxyz123456",
        },
    }
    redacted = redact_secrets(sample)
    assert redacted["authorization"] == "[REDACTED]"
    assert redacted["nested"]["api_key"] == "[REDACTED]"
    assert "[REDACTED]" in redacted["nested"]["note"]
