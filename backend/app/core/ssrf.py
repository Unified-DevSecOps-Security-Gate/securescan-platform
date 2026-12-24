import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import urlparse

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
}


class SSRFBlockedError(ValueError):
    """Raised when a target URL or resolved IP violates SSRF safety controls."""


def is_ip_blocked(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_target_url(
    url: str,
    *,
    allow_http: bool = False,
    resolver: Callable[[str], list[str]] | None = None,
) -> tuple[str, list[str]]:
    """
    Validate that a URL uses an allowed scheme, non-internal hostname,
    and resolves exclusively to public, routable IP addresses.
    Returns (normalized_hostname, resolved_ips).
    """
    parsed = urlparse(url.strip())
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if parsed.scheme.lower() not in allowed_schemes:
        raise SSRFBlockedError(f"Scheme '{parsed.scheme}' is not permitted; use HTTPS")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFBlockedError("Target URL must include a valid hostname")

    if (
        hostname in BLOCKED_HOSTNAMES
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        raise SSRFBlockedError(f"Blocked internal/metadata hostname: {hostname}")

    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname)
        if is_ip_blocked(hostname):
            raise SSRFBlockedError(f"Blocked non-public IP address: {hostname}")
        return hostname, [hostname]
    except ValueError:
        pass

    # DNS resolution check
    if resolver is not None:
        ips = resolver(hostname)
    else:
        try:
            infos = socket.getaddrinfo(hostname, None)
            ips = list({info[4][0] for info in infos})
        except socket.gaierror as exc:
            raise SSRFBlockedError(
                f"DNS resolution failed for {hostname}: {exc}"
            ) from exc

    if not ips:
        raise SSRFBlockedError(f"No DNS records resolved for {hostname}")

    for ip in ips:
        if is_ip_blocked(ip):
            raise SSRFBlockedError(
                f"Hostname {hostname} resolved to blocked private/reserved IP {ip}"
            )

    return hostname, ips


def is_url_in_scope(url: str, target_uri: str, scope_config: dict) -> bool:
    """Ensure a crawled or probed URL stays strictly within the verified domain and configured paths."""
    target_parsed = urlparse(target_uri)
    candidate_parsed = urlparse(url)

    if candidate_parsed.scheme.lower() not in {"http", "https"}:
        return False
    if (candidate_parsed.hostname or "").lower() != (
        target_parsed.hostname or ""
    ).lower():
        return False

    path = candidate_parsed.path or "/"
    excluded_paths: list[str] = scope_config.get("excluded_paths", [])
    for ex in excluded_paths:
        if ex and path.startswith(ex):
            return False

    allowed_paths: list[str] = scope_config.get("allowed_paths", [])
    if allowed_paths:
        return any(path.startswith(ap) for ap in allowed_paths)
    return True
