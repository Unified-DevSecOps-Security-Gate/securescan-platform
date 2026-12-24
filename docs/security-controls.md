# Security Controls (OWASP ASVS Level 2 Baseline)

- **Authentication**: Argon2id (`time_cost=3, memory_cost=65536`), TOTP MFA (`pyotp`), short-lived JWT access tokens, API keys hashed with SHA-256 (`ss_live_*`).
- **Access Control**: Server-side RBAC dependency (`require_org_roles`) on every endpoint; strict `org_id` tenant filtering.
- **Cryptography**: Fernet authenticated encryption for scan credentials and MFA secrets at rest; TLS 1.2+/1.3 in transit.
- **HTTP Security Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`, and `HSTS` on HTTPS.
- **Input & Query Safety**: Pydantic v2 typed schemas on all inputs; SQLAlchemy parameterized queries.
- **Privacy-Safe Logging**: `redact_secrets()` masks tokens, passwords, API keys, and Authorization headers before persistence.
