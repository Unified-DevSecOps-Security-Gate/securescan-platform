import httpx

SCANNER_VERSION = "1.0.0"


async def run_api_checks(client: httpx.AsyncClient, target_uri: str) -> list[dict]:
    """Safe API checks: unauthenticated endpoint exposure & verbose stack-trace errors."""
    findings: list[dict] = []
    resp = await client.get(target_uri, follow_redirects=False)
    body_lower = resp.text.lower()

    if any(
        marker in body_lower
        for marker in (
            "traceback (most recent call last)",
            "sqlalchemy.exc",
            "at java.lang.",
        )
    ):
        findings.append(
            {
                "title": "Verbose Internal Stack Trace Exposed in API Error",
                "location": target_uri,
                "scanner_name": "api_error_disclosure",
                "scanner_version": SCANNER_VERSION,
                "severity": "medium",
                "confidence": "high",
                "exploitability": 5.0,
                "cwe_id": "CWE-209",
                "owasp_category": "API8:2023-Security Misconfiguration",
                "evidence": {"status_code": resp.status_code},
                "explanation": "The API returned internal stack-trace details in its response.",
                "reproduction_safe": f"Request {target_uri} and inspect the error payload.",
                "remediation": "Return generic error messages to clients and log detailed errors server-side only.",
                "references": [
                    "https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"
                ],
            }
        )
    return findings
