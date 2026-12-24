# Scanner Safety Controls

1. **Mandatory Ownership Verification**: Active scans are blocked unless DNS TXT (`_securescan.<domain>`) or HTTPS `.well-known/securescan-verify.txt` succeeds.
2. **Explicit Authorization**: Customers must confirm scan authorization before the first active scan on an asset.
3. **SSRF Protection**: `app/core/ssrf.py` blocks non-HTTPS schemes, `localhost`, `.local`, `.internal`, cloud metadata (`169.254.169.254`), and any hostname resolving to RFC1918/loopback/link-local/reserved IPs.
4. **Rate & Request Caps**: Each scan snapshots `max_requests` (max 500) and `max_rps` (max 10) into `scope_snapshot`.
5. **Kill Switch**: Setting `KILL_SWITCH_ACTIVE_SCANS=true` immediately halts new active scans across the platform.
6. **Non-Destructive Probes Only**: No DoS, brute-force, or state-mutating payloads are implemented.
