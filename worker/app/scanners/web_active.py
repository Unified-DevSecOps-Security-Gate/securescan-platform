import asyncio
from urllib.parse import urlencode, urlparse, urlunparse

import httpx

SCANNER_VERSION = "1.0.0"
BENIGN_XSS_MARKER = "securescan_probe_9f3a"


async def run_safe_active_web_checks(
    client: httpx.AsyncClient,
    target_uri: str,
    *,
    max_rps: int = 3,
) -> list[dict]:
    """
    Rate-limited, non-destructive active checks within verified scope.
    Uses benign markers only; never sends destructive or state-altering payloads.
    """
    findings: list[dict] = []
    delay = 1.0 / max(max_rps, 1)

    # 1. Safe reflected input check
    parsed = urlparse(target_uri)
    probe_query = urlencode({"q": BENIGN_XSS_MARKER})
    xss_url = urlunparse(
        (parsed.scheme, parsed.netloc, parsed.path or "/", "", probe_query, "")
    )
    await asyncio.sleep(delay)
    resp = await client.get(xss_url, follow_redirects=False)
    if (
        resp.status_code == 200
        and BENIGN_XSS_MARKER in resp.text
        and "text/html" in resp.headers.get("content-type", "")
    ):
        findings.append(
            {
                "title": "Unencoded Reflected Input (Potential XSS)",
                "location": xss_url,
                "scanner_name": "web_active_reflection",
                "scanner_version": SCANNER_VERSION,
                "severity": "medium",
                "confidence": "medium",
                "exploitability": 6.5,
                "cwe_id": "CWE-79",
                "owasp_category": "A03:2021-Injection",
                "evidence": {
                    "parameter": "q",
                    "marker_reflected": True,
                    "status_code": resp.status_code,
                },
                "explanation": "A benign query parameter marker was reflected verbatim in an HTML response.",
                "reproduction_safe": f"GET {xss_url} and observe the benign marker in the HTML body.",
                "remediation": "Contextually encode all user-supplied input before rendering in HTML and enforce a strict CSP.",
                "references": [
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"
                ],
            }
        )

    # 2. Unsafe open redirect check
    redir_url = urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path or "/",
            "",
            urlencode({"next": "https://example.invalid"}),
            "",
        )
    )
    await asyncio.sleep(delay)
    redir_resp = await client.get(redir_url, follow_redirects=False)
    location_hdr = redir_resp.headers.get("location", "")
    if (
        redir_resp.status_code in {301, 302, 303, 307, 308}
        and "example.invalid" in location_hdr
    ):
        findings.append(
            {
                "title": "Potential Open Redirect",
                "location": redir_url,
                "scanner_name": "web_active_redirect",
                "scanner_version": SCANNER_VERSION,
                "severity": "medium",
                "confidence": "high",
                "exploitability": 6.0,
                "cwe_id": "CWE-601",
                "owasp_category": "A01:2021-Broken Access Control",
                "evidence": {
                    "status_code": redir_resp.status_code,
                    "location_header": location_hdr,
                },
                "explanation": "The application redirected to an unvalidated external domain supplied in the 'next' parameter.",
                "reproduction_safe": f"Send GET {redir_url} without following redirects and inspect the Location header.",
                "remediation": "Validate redirect targets against an explicit allowlist of relative paths or trusted domains.",
                "references": [
                    "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"
                ],
            }
        )

    # 3. Unsafe HTTP TRACE method
    await asyncio.sleep(delay)
    trace_resp = await client.request("TRACE", target_uri, follow_redirects=False)
    if trace_resp.status_code == 200:
        findings.append(
            {
                "title": "HTTP TRACE Method Enabled",
                "location": target_uri,
                "scanner_name": "web_active_methods",
                "scanner_version": SCANNER_VERSION,
                "severity": "low",
                "confidence": "confirmed",
                "exploitability": 3.0,
                "cwe_id": "CWE-693",
                "owasp_category": "A05:2021-Security Misconfiguration",
                "evidence": {"method": "TRACE", "status_code": trace_resp.status_code},
                "explanation": "The server responds 200 OK to HTTP TRACE requests.",
                "reproduction_safe": f"Send an HTTP TRACE request to {target_uri}.",
                "remediation": "Disable HTTP TRACE/TRACK methods on the web server.",
                "references": [
                    "https://owasp.org/www-community/attacks/Cross_Site_Tracing"
                ],
            }
        )

    return findings
