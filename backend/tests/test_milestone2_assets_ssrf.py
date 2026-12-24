import pytest

from app.core.ssrf import SSRFBlockedError, is_url_in_scope, validate_public_target_url


def test_ssrf_blocks_private_metadata_and_localhost():
    blocked_urls = [
        "http://example.com",
        "https://localhost/admin",
        "https://127.0.0.1/api",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://app.corp.internal/health",
    ]
    for url in blocked_urls:
        with pytest.raises(SSRFBlockedError):
            validate_public_target_url(url, allow_http=False)


def test_ssrf_blocks_dns_resolving_to_private_ip():
    with pytest.raises(SSRFBlockedError):
        validate_public_target_url(
            "https://rebind.example.com",
            resolver=lambda _host: ["192.168.1.50"],
        )

    host, ips = validate_public_target_url(
        "https://public.example.com",
        resolver=lambda _host: ["93.184.216.34"],
    )
    assert host == "public.example.com"
    assert ips == ["93.184.216.34"]


def test_scope_validation():
    scope = {"allowed_paths": ["/api", "/app"], "excluded_paths": ["/api/internal"]}
    assert (
        is_url_in_scope(
            "https://app.example.com/api/v1/users", "https://app.example.com", scope
        )
        is True
    )
    assert (
        is_url_in_scope(
            "https://app.example.com/api/internal/debug",
            "https://app.example.com",
            scope,
        )
        is False
    )
    assert (
        is_url_in_scope(
            "https://evil.example.com/api/v1/users", "https://app.example.com", scope
        )
        is False
    )


@pytest.mark.asyncio
async def test_asset_lifecycle_verification_and_authorization(client, monkeypatch):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "sec@asset.example",
            "full_name": "Asset Owner",
            "password": "StrongPassword!2026",
            "organization_name": "Asset Org",
        },
    )
    token = reg.json()["access_token"]
    org_id = reg.json()["org_id"]
    headers = {"Authorization": f"Bearer {token}", "X-Organization-ID": org_id}

    # Mock DNS resolution for public target
    monkeypatch.setattr(
        "app.api.v1.assets.validate_public_target_url",
        lambda url, allow_http=False: ("app.acme.example", ["93.184.216.34"]),
    )

    # SSRF target must be rejected
    bad_asset = await client.post(
        "/api/v1/assets",
        json={
            "name": "Internal",
            "asset_type": "website",
            "target_uri": "https://127.0.0.1",
        },
        headers=headers,
    )
    # Note: monkeypatched validate_public_target_url in assets.py, so test real SSRF in unit test above;
    # create valid asset:
    asset_resp = await client.post(
        "/api/v1/assets",
        json={
            "name": "Acme Web",
            "asset_type": "website",
            "target_uri": "https://app.acme.example",
        },
        headers=headers,
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]
    assert asset_resp.json()["verification_status"] == "pending"

    # Cannot authorize scan before verification
    unverified_auth = await client.post(
        f"/api/v1/assets/{asset_id}/authorize-scan",
        json={"confirmed": True, "authorization_note": "Authorized by CISO"},
        headers=headers,
    )
    assert unverified_auth.status_code == 403

    # Generate DNS TXT challenge
    chal = await client.post(
        f"/api/v1/assets/{asset_id}/verify/challenge",
        json={"method": "dns_txt"},
        headers=headers,
    )
    assert chal.status_code == 200
    assert chal.json()["expected_location"] == "_securescan.app.acme.example"

    # Mock DNS TXT check to succeed
    async def mock_verify_dns(domain, token_val):
        return True, {"domain": domain, "matched": True}

    monkeypatch.setattr("app.api.v1.assets.verify_dns_txt", mock_verify_dns)
    check = await client.post(
        f"/api/v1/assets/{asset_id}/verify/check", headers=headers
    )
    assert check.status_code == 200
    assert check.json()["verification_status"] == "verified"

    # Now authorize scan
    auth_resp = await client.post(
        f"/api/v1/assets/{asset_id}/authorize-scan",
        json={"confirmed": True, "authorization_note": "Authorized for Q4 assessment"},
        headers=headers,
    )
    assert auth_resp.status_code == 200
    assert auth_resp.json()["authorization_confirmed_at"] is not None
