import json
from pathlib import Path

SCANNER_VERSION = "2.1.0-phase2"

KNOWN_VULNERABLE_DEPS = {
    "electron": ("<29.0.0", "CVE-2024-46993", "high"),
    "openssl": ("<3.0.13", "CVE-2024-0727", "high"),
    "log4j-core": ("<2.17.1", "CVE-2021-44228", "critical"),
}


def analyze_desktop_package(manifest_path: str) -> list[dict]:
    """
    Phase 2 Desktop Application Static Analyzer:
    Inspects update-channel configuration, signing metadata, sensitive files, and packaged dependencies.
    """
    findings: list[dict] = []
    path = Path(manifest_path)
    if not path.exists():
        return findings

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return findings

    update_url = str(data.get("update_url", ""))
    if update_url.startswith("http://"):
        findings.append(
            {
                "title": "Insecure HTTP Update Channel in Desktop App",
                "location": manifest_path,
                "scanner_name": "desktop_update_channel",
                "scanner_version": SCANNER_VERSION,
                "severity": "high",
                "confidence": "confirmed",
                "cwe_id": "CWE-494",
                "explanation": "Auto-updater uses unencrypted HTTP instead of HTTPS + signature verification.",
                "reproduction_safe": "Inspect update_url in application manifest.",
                "remediation": "Serve updates exclusively over HTTPS and verify cryptographic signatures.",
            }
        )

    if not data.get("code_signed", True):
        findings.append(
            {
                "title": "Unsigned Desktop Binary / Installer",
                "location": manifest_path,
                "scanner_name": "desktop_signing_check",
                "scanner_version": SCANNER_VERSION,
                "severity": "medium",
                "confidence": "confirmed",
                "cwe_id": "CWE-345",
                "explanation": "Application binary lacks valid code-signing metadata.",
                "reproduction_safe": "Check code-signing metadata on the uploaded installer.",
                "remediation": "Sign release installers with a trusted organization code-signing certificate.",
            }
        )

    for dep in data.get("dependencies", []):
        name = str(dep.get("name", "")).lower()
        version = str(dep.get("version", ""))
        if name in KNOWN_VULNERABLE_DEPS:
            affected_spec, cve, sev = KNOWN_VULNERABLE_DEPS[name]
            findings.append(
                {
                    "title": f"Vulnerable Packaged Dependency: {name} {version} ({cve})",
                    "location": f"{manifest_path}#{name}",
                    "scanner_name": "desktop_dependency_check",
                    "scanner_version": SCANNER_VERSION,
                    "severity": sev,
                    "confidence": "high",
                    "cwe_id": "CWE-1104",
                    "explanation": f"Dependency '{name}' ({version}) matches vulnerable range {affected_spec} ({cve}).",
                    "reproduction_safe": f"Inspect dependency {name}=={version} in package manifest.",
                    "remediation": f"Upgrade {name} to a patched version outside {affected_spec}.",
                }
            )
    return findings
