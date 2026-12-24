import re
import zipfile
from abc import ABC, abstractmethod
from pathlib import Path

SCANNER_VERSION = "2.1.0-phase2"

SECRET_REGEXES = [
    ("Hardcoded AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    (
        "Hardcoded Private Key Header",
        re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    ),
    ("Hardcoded Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    (
        "Hardcoded Bearer/JWT Token",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ),
]

DANGEROUS_PERMISSIONS = [
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.WRITE_EXTERNAL_STORAGE",
]

WEAK_TLS_PATTERNS = [
    (
        "Weak Certificate Validation (TrustAll / AllowAllHostnameVerifier)",
        re.compile(
            r"(TrustAllCerts|AllowAllHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|handler\.proceed\(\))"
        ),
    ),
    (
        "Unsafe WebView Configuration",
        re.compile(
            r"(setJavaScriptEnabled\s*\(\s*true\s*\)|setAllowFileAccess\s*\(\s*true\s*\)|addJavascriptInterface)"
        ),
    ),
    (
        "Insecure Local Storage Pattern (MODE_WORLD_READABLE)",
        re.compile(r"(MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE)"),
    ),
]


class MobileStaticAnalyzer(ABC):
    """Pluggable interface for mobile static analyzers (Android APK/AAB, future iOS IPA)."""

    @abstractmethod
    def analyze(self, artifact_path: str) -> list[dict]:
        raise NotImplementedError


class AndroidStaticAnalyzer(MobileStaticAnalyzer):
    """Static analyzer for Android APK and AAB archives."""

    def analyze(self, artifact_path: str) -> list[dict]:
        findings: list[dict] = []
        path = Path(artifact_path)
        if not path.exists() or not zipfile.is_zipfile(path):
            return findings

        with zipfile.ZipFile(path, "r") as zf:
            for name in zf.namelist():
                if not name.endswith(
                    (".xml", ".json", ".properties", ".java", ".kt", ".js", ".txt")
                ):
                    continue
                content = zf.read(name).decode("utf-8", errors="ignore")

                if "AndroidManifest.xml" in name:
                    if 'android:debuggable="true"' in content:
                        findings.append(
                            self._make_finding(
                                "Android Build is Debuggable",
                                name,
                                "mobile_android_manifest",
                                "high",
                                "confirmed",
                                "CWE-489",
                                "android:debuggable='true' allows attackers to attach debuggers and inspect memory.",
                                "Set android:debuggable='false' for all release builds.",
                            )
                        )
                    if 'android:usesCleartextTraffic="true"' in content:
                        findings.append(
                            self._make_finding(
                                "Cleartext HTTP Traffic Permitted",
                                name,
                                "mobile_android_network",
                                "medium",
                                "confirmed",
                                "CWE-319",
                                "usesCleartextTraffic='true' permits unencrypted HTTP connections.",
                                "Set android:usesCleartextTraffic='false' and enforce HTTPS.",
                            )
                        )
                    if (
                        'android:exported="true"' in content
                        and "android:permission=" not in content
                    ):
                        findings.append(
                            self._make_finding(
                                "Exported Android Component Without Permission",
                                name,
                                "mobile_android_exported",
                                "medium",
                                "high",
                                "CWE-926",
                                "An activity/service/receiver has android:exported='true' without an explicit permission guard.",
                                "Set android:exported='false' or require a signature-level permission.",
                            )
                        )
                    if 'android:scheme="http"' in content:
                        findings.append(
                            self._make_finding(
                                "Insecure Deep-Link Scheme (http://)",
                                name,
                                "mobile_android_deeplink",
                                "medium",
                                "high",
                                "CWE-939",
                                "Deep-link intent filter uses unencrypted http:// scheme instead of verified App Links.",
                                "Use https:// with android:autoVerify='true' for Android App Links.",
                            )
                        )
                    found_perms = [p for p in DANGEROUS_PERMISSIONS if p in content]
                    if found_perms:
                        findings.append(
                            self._make_finding(
                                f"Dangerous Android Permissions Requested ({len(found_perms)})",
                                name,
                                "mobile_android_permissions",
                                "low",
                                "confirmed",
                                "CWE-250",
                                f"Manifest requests sensitive permissions: {', '.join(found_perms)}.",
                                "Follow least privilege and remove any unused dangerous permissions.",
                            )
                        )

                if "network_security_config" in name and (
                    'cleartextTrafficPermitted="true"' in content
                    or 'certificates src="user"' in content
                ):
                    findings.append(
                        self._make_finding(
                            "Insecure Network Security Configuration",
                            name,
                            "mobile_android_nsc",
                            "high",
                            "confirmed",
                            "CWE-295",
                            "network_security_config.xml permits cleartext traffic or trusts user-installed CAs.",
                            "Set cleartextTrafficPermitted='false' and trust only system CAs in release builds.",
                        )
                    )

                for title, rx in WEAK_TLS_PATTERNS:
                    if rx.search(content):
                        findings.append(
                            self._make_finding(
                                title,
                                name,
                                "mobile_android_code_pattern",
                                "high",
                                "high",
                                "CWE-295",
                                f"Detected insecure pattern matching '{title}' in {name}.",
                                "Use platform default TLS verification and secure WebView/storage defaults.",
                            )
                        )

                for title, rx in SECRET_REGEXES:
                    if rx.search(content):
                        findings.append(
                            self._make_finding(
                                title,
                                name,
                                "mobile_secret_scan",
                                "critical",
                                "high",
                                "CWE-798",
                                "A potential hardcoded credential was detected in packaged resources.",
                                "Remove hardcoded secrets and fetch short-lived tokens at runtime.",
                            )
                        )

        return findings

    @staticmethod
    def _make_finding(
        title: str,
        location: str,
        scanner_name: str,
        severity: str,
        confidence: str,
        cwe_id: str,
        explanation: str,
        remediation: str,
    ) -> dict:
        return {
            "title": title,
            "location": location,
            "scanner_name": scanner_name,
            "scanner_version": SCANNER_VERSION,
            "severity": severity,
            "confidence": confidence,
            "cwe_id": cwe_id,
            "owasp_category": "M1/M3/M5-OWASP Mobile Top 10",
            "evidence": {"file": location},
            "explanation": explanation,
            "reproduction_safe": f"Inspect {location} inside the uploaded APK/AAB archive.",
            "remediation": remediation,
            "references": ["https://mas.owasp.org/MASTG/"],
        }


class IOSStaticAnalyzer(MobileStaticAnalyzer):
    """Future iOS IPA static analyzer stub implementing MobileStaticAnalyzer."""

    def analyze(self, artifact_path: str) -> list[dict]:
        return []


def analyze_android_artifact(artifact_path: str) -> list[dict]:
    return AndroidStaticAnalyzer().analyze(artifact_path)
