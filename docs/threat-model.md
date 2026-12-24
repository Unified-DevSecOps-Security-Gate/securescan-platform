# Threat Model (STRIDE)

| Threat | Vector | Control |
| :--- | :--- | :--- |
| **Spoofing** | Credential stuffing / session theft | Argon2id password hashing, TOTP MFA, OIDC support, rate limiting. |
| **Tampering** | Altering scan scope or audit history | Immutable `scope_snapshot` on `scan_jobs`; SHA-256 hash-chained `audit_logs` with `/audit-logs/verify-integrity`. |
| **Repudiation** | Denying scan launch or suppression | Every sensitive action (auth, invite, role change, verification, scan launch/cancel, suppression, export) is logged with actor, IP, and timestamp. |
| **Information Disclosure** | Cross-tenant IDOR/BOLA or secret leaks | Mandatory `org_id` scoping on all queries, Fernet encryption for stored scan credentials, `redact_secrets()` on logs/evidence, safe 500 error handler. |
| **Denial of Service** | Flooding targets or API | API sliding-window rate limiter, per-scan `max_requests` & `max_rps`, request timeouts, and global `KILL_SWITCH_ACTIVE_SCANS`. |
| **Elevation / SSRF** | Scanning internal cloud metadata or unverified targets | `validate_public_target_url()` blocks RFC1918, loopback, link-local (`169.254.169.254`), `.internal`, `.local`; active scans blocked without verified ownership + explicit authorization. |
