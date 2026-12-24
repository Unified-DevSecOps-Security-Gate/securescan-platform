import json
import zipfile

from app.scanners.desktop_static import analyze_desktop_package
from app.scanners.mobile_static import analyze_android_artifact
from app.scanners.sbom_scanner import generate_cyclonedx_sbom


def test_android_apk_static_analyzer(tmp_path):
    apk_path = tmp_path / "test.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr(
            "AndroidManifest.xml",
            "<manifest>"
            '<uses-permission android:name="android.permission.READ_SMS"/>'
            '<application android:debuggable="true" android:usesCleartextTraffic="true">'
            '<activity android:name=".DeepActivity" android:exported="true">'
            '<intent-filter><data android:scheme="http" android:host="app.example"/></intent-filter>'
            "</activity></application></manifest>",
        )
        zf.writestr(
            "res/xml/network_security_config.xml",
            '<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>',
        )
        zf.writestr(
            "src/MainActivity.kt",
            'webView.settings.setJavaScriptEnabled(true)\nval trust = TrustAllCerts()\nval k = "AKIA1234567890ABCDEF"',
        )

    findings = analyze_android_artifact(str(apk_path))
    titles = {f["title"] for f in findings}
    assert "Android Build is Debuggable" in titles
    assert "Cleartext HTTP Traffic Permitted" in titles
    assert "Exported Android Component Without Permission" in titles
    assert "Insecure Deep-Link Scheme (http://)" in titles
    assert "Insecure Network Security Configuration" in titles
    assert "Unsafe WebView Configuration" in titles
    assert "Weak Certificate Validation (TrustAll / AllowAllHostnameVerifier)" in titles
    assert "Hardcoded AWS Access Key" in titles


def test_desktop_static_and_sbom(tmp_path):
    manifest = tmp_path / "desktop-manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "update_url": "http://updates.example.com/latest",
                "code_signed": False,
                "dependencies": [{"name": "electron", "version": "28.1.0"}],
            }
        ),
        encoding="utf-8",
    )
    findings = analyze_desktop_package(str(manifest))
    titles = {f["title"] for f in findings}
    assert "Insecure HTTP Update Channel in Desktop App" in titles
    assert "Unsigned Desktop Binary / Installer" in titles
    assert any("electron" in t for t in titles)

    sbom = generate_cyclonedx_sbom(
        "securescan-desktop",
        [{"name": "electron", "version": "28.1.0", "ecosystem": "npm"}],
    )
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["components"][0]["purl"] == "pkg:npm/electron@28.1.0"
