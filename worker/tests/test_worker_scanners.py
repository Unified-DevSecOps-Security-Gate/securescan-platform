import httpx
import pytest

from app.runner import execute_scan_job


@pytest.mark.asyncio
async def test_worker_passive_and_safe_active_checks():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            return httpx.Response(200, text="DB_PASS=placeholder")
        if "q=securescan_probe_9f3a" in str(request.url):
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<html>securescan_probe_9f3a</html>",
            )
        if "next=https" in str(request.url):
            return httpx.Response(302, headers={"Location": "https://example.invalid"})
        return httpx.Response(200, headers={"Set-Cookie": "sid=abc123"}, text="ok")

    findings = await execute_scan_job(
        {
            "target_uri": "https://app.scan.example",
            "profile": "standard",
            "scope": {"max_rps": 100},
        },
        transport=httpx.MockTransport(handler),
    )
    titles = {f["title"] for f in findings}
    assert "Missing HSTS Header" in titles
    assert "Exposed Sensitive File (/.env)" in titles
    assert "Unencoded Reflected Input (Potential XSS)" in titles
    assert "Potential Open Redirect" in titles
    assert "Cookie 'sid' Missing Security Attributes" in titles


@pytest.mark.asyncio
async def test_worker_spa_fallback_not_flagged_as_exposed_file():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in {"/.env", "/.git/HEAD"}:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                text="<!doctype html><html><body>SPA</body></html>",
            )
        return httpx.Response(200, headers={"Strict-Transport-Security": "max-age=63072000"}, text="ok")

    findings = await execute_scan_job(
        {
            "target_uri": "https://spa.scan.example",
            "profile": "passive",
            "scope": {"max_rps": 100},
        },
        transport=httpx.MockTransport(handler),
    )
    titles = {f["title"] for f in findings}
    assert "Exposed Sensitive File (/.env)" not in titles
    assert "Exposed Sensitive File (/.git/HEAD)" not in titles
