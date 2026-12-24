from urllib.parse import urlparse

import dns.resolver
import httpx

from app.core.ssrf import validate_public_target_url
from app.models.enums import VerificationMethod


def build_verification_target(
    target_uri: str, method: VerificationMethod, token: str
) -> tuple[str, str]:
    parsed = urlparse(target_uri)
    hostname = parsed.hostname or target_uri
    if method == VerificationMethod.DNS_TXT:
        location = f"_securescan.{hostname}"
        instructions = (
            f"Add a DNS TXT record at {location} with value: securescan-verify={token}"
        )
        return location, instructions
    if method == VerificationMethod.HTTP_FILE:
        base = f"{parsed.scheme or 'https'}://{parsed.netloc or hostname}"
        location = f"{base}/.well-known/securescan-verify.txt"
        instructions = f"Host a plain-text file at {location} containing: securescan-verify={token}"
        return location, instructions
    return (
        "authenticated-upload",
        "Asset verified via authenticated organization upload.",
    )


async def verify_dns_txt(
    expected_domain: str, expected_token: str
) -> tuple[bool, dict]:
    expected_value = f"securescan-verify={expected_token}"
    try:
        answers = dns.resolver.resolve(expected_domain, "TXT", lifetime=5.0)
        records = [
            b"".join(rdata.strings).decode("utf-8", errors="ignore")
            for rdata in answers
        ]
        matched = any(expected_value in rec for rec in records)
        return matched, {
            "domain": expected_domain,
            "matched": matched,
            "record_count": len(records),
        }
    except Exception as exc:
        return False, {"domain": expected_domain, "matched": False, "error": str(exc)}


async def verify_http_file(expected_url: str, expected_token: str) -> tuple[bool, dict]:
    expected_value = f"securescan-verify={expected_token}"
    try:
        validate_public_target_url(expected_url, allow_http=False)
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            resp = await client.get(expected_url)
            matched = resp.status_code == 200 and expected_value in resp.text
            return matched, {
                "url": expected_url,
                "status_code": resp.status_code,
                "matched": matched,
            }
    except Exception as exc:
        return False, {"url": expected_url, "matched": False, "error": str(exc)}
