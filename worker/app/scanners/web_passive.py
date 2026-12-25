import re
from urllib.parse import urljoin

import httpx

SCANNER_VERSION = "1.0.0"

_ENV_LINE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*", re.MULTILINE)
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def _looks_like_sensitive_file(sensitive_path: str, probe: httpx.Response) -> bool:
    if probe.status_code != 200 or not probe.text.strip():
        return False
    content_type = probe.headers.get("content-type", "").lower()
    if "text/html" in content_type:
        return False
    body = probe.text.strip()
    if sensitive_path == "/.git/HEAD":
        return body.startswith("ref:") or bool(_GIT_SHA_RE.match(body))
    if sensitive_path == "/.env":
        return bool(_ENV_LINE_RE.search(body))
    return False


async def run_passive_web_checks(
    client: httpx.AsyncClient, target_uri: str
) -> list[dict]:
    """Perform safe, read-only passive HTTP/TLS/header/cookie/CORS checks."""
    findings: list[dict] = []
    resp = await client.get(target_uri, follow_redirects=False)
    headers = {k.lower(): v for k, v in resp.headers.items()}

    # 1. Missing security headers
    required_headers = {
        "strict-transport-security": (
            "Missing HSTS Header",
            "high",
            "CWE-319",
            "A05:2021-Security Misconfiguration",
        ),
        "content-security-policy": (
            "Missing Content-Security-Policy Header",
            "medium",
            "CWE-693",
            "A05:2021-Security Misconfiguration",
        ),
        "x-content-type-options": (
            "Missing X-Content-Type-Options Header",
            "low",
            "CWE-693",
            "A05:2021-Security Misconfiguration",
        ),
        "x-frame-options": (
            "Missing X-Frame-Options Header",
            "medium",
            "CWE-1021",
            "A05:2021-Security Misconfiguration",
        ),
    }
    for hdr, (title, sev, cwe, owasp) in required_headers.items():
        if hdr not in headers:
            findings.append(
                {
                    "title": title,
                    "location": target_uri,
                    "scanner_name": "web_passive_headers",
                    "scanner_version": SCANNER_VERSION,
                    "severity": sev,
                    "confidence": "confirmed",
                    "exploitability": 3.5,
                    "cwe_id": cwe,
                    "owasp_category": owasp,
                    "evidence": {
                        "missing_header": hdr,
                        "status_code": resp.status_code,
                    },
                    "explanation": f"The HTTP response from {target_uri} does not include the '{hdr}' security header.",
                    "reproduction_safe": f"Send a GET request to {target_uri} and inspect response headers.",
                    "remediation": f"Configure your web server or reverse proxy to send a strict '{hdr}' header.",
                    "references": ["https://owasp.org/www-project-secure-headers/"],
                }
            )

    # 2. Overly permissive CORS
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(
            {
                "title": "Overly Permissive CORS Policy with Credentials",
                "location": target_uri,
                "scanner_name": "web_passive_cors",
                "scanner_version": SCANNER_VERSION,
                "severity": "high",
                "confidence": "confirmed",
                "exploitability": 7.0,
                "cwe_id": "CWE-942",
                "owasp_category": "A01:2021-Broken Access Control",
                "evidence": {
                    "access_control_allow_origin": acao,
                    "access_control_allow_credentials": acac,
                },
                "explanation": "Wildcard CORS combined with Access-Control-Allow-Credentials allows arbitrary origins to read sensitive responses.",
                "reproduction_safe": f"Send an Origin header to {target_uri} and observe Access-Control-Allow-* headers.",
                "remediation": "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                "references": [
                    "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny"
                ],
            }
        )

    # 3. Cookie security attributes
    for raw_cookie in resp.headers.get_list("set-cookie"):
        lower_c = raw_cookie.lower()
        cookie_name = raw_cookie.split("=", 1)[0].strip()
        missing_attrs = []
        if "secure" not in lower_c:
            missing_attrs.append("Secure")
        if "httponly" not in lower_c:
            missing_attrs.append("HttpOnly")
        if "samesite" not in lower_c:
            missing_attrs.append("SameSite")
        if missing_attrs:
            findings.append(
                {
                    "title": f"Cookie '{cookie_name}' Missing Security Attributes",
                    "location": target_uri,
                    "scanner_name": "web_passive_cookies",
                    "scanner_version": SCANNER_VERSION,
                    "severity": "medium",
                    "confidence": "confirmed",
                    "exploitability": 4.5,
                    "cwe_id": "CWE-614",
                    "owasp_category": "A07:2021-Identification and Authentication Failures",
                    "evidence": {
                        "cookie_name": cookie_name,
                        "missing_attributes": missing_attrs,
                    },
                    "explanation": f"Cookie '{cookie_name}' is missing {', '.join(missing_attrs)}.",
                    "reproduction_safe": f"Inspect Set-Cookie headers returned by {target_uri}.",
                    "remediation": "Set Secure, HttpOnly, and SameSite=Lax (or Strict) on all session cookies.",
                    "references": [
                        "https://owasp.org/www-community/controls/SecureCookieAttribute"
                    ],
                }
            )

    # 4. Exposed sensitive files (safe HEAD/GET check with content signature validation)
    for sensitive_path in ["/.env", "/.git/HEAD"]:
        probe_url = urljoin(target_uri.rstrip("/") + "/", sensitive_path.lstrip("/"))
        probe = await client.get(probe_url, follow_redirects=False)
        if _looks_like_sensitive_file(sensitive_path, probe):
            findings.append(
                {
                    "title": f"Exposed Sensitive File ({sensitive_path})",
                    "location": probe_url,
                    "scanner_name": "web_passive_exposure",
                    "scanner_version": SCANNER_VERSION,
                    "severity": "critical",
                    "confidence": "high",
                    "exploitability": 9.0,
                    "cwe_id": "CWE-200",
                    "owasp_category": "A01:2021-Broken Access Control",
                    "evidence": {"url": probe_url, "status_code": probe.status_code},
                    "explanation": f"Sensitive file '{sensitive_path}' is publicly accessible.",
                    "reproduction_safe": f"Request {probe_url} and observe HTTP 200 response.",
                    "remediation": "Remove sensitive files from webroot and block access in web server configuration.",
                    "references": [
                        "https://owasp.org/www-project-web-security-testing-guide/"
                    ],
                }
            )

    return findings
