import io
import shutil
import zipfile

import pytest


@pytest.mark.asyncio
async def test_phase2_artifact_upload_validation_and_isolation(client):
    reg_a = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "mob@orga.example",
            "full_name": "Mobile Lead",
            "password": "StrongPassword!2026",
            "organization_name": "Mobile Org A",
        },
    )
    token_a = reg_a.json()["access_token"]
    org_a = reg_a.json()["org_id"]
    headers_a = {"Authorization": f"Bearer {token_a}", "X-Organization-ID": org_a}

    reg_b = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "other@orgb.example",
            "full_name": "Other Org",
            "password": "StrongPassword!2026",
            "organization_name": "Other Org B",
        },
    )
    token_b = reg_b.json()["access_token"]
    org_b = reg_b.json()["org_id"]

    # Create mobile asset
    asset = (
        await client.post(
            "/api/v1/assets",
            json={
                "name": "Android App",
                "asset_type": "mobile",
                "target_uri": "com.example.app",
            },
            headers=headers_a,
        )
    ).json()
    asset_id = asset["id"]

    # Reject invalid magic bytes
    bad_upload = await client.post(
        f"/api/v1/assets/{asset_id}/artifacts",
        files={"file": ("evil.exe", b"MZ\x90\x00invalid", "application/octet-stream")},
        headers=headers_a,
    )
    assert bad_upload.status_code == 400

    # Valid APK (ZIP) upload succeeds and queues mobile_static scan
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            '<manifest><application android:debuggable="true"/></manifest>',
        )
    buf.seek(0)

    good_upload = await client.post(
        f"/api/v1/assets/{asset_id}/artifacts",
        files={
            "file": (
                "app-release.apk",
                buf.read(),
                "application/vnd.android.package-archive",
            )
        },
        headers=headers_a,
    )
    assert good_upload.status_code == 201
    assert good_upload.json()["filename"] == "app-release.apk"
    assert len(good_upload.json()["sha256"]) == 64

    # Cross-tenant upload must be denied
    buf.seek(0)
    cross_upload = await client.post(
        f"/api/v1/assets/{asset_id}/artifacts",
        files={"file": ("app.apk", buf.read(), "application/octet-stream")},
        headers={"Authorization": f"Bearer {token_b}", "X-Organization-ID": org_b},
    )
    assert cross_upload.status_code == 404

    shutil.rmtree("./artifact_store", ignore_errors=True)
