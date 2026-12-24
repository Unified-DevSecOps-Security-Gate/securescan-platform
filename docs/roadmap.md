# SecureScan Product Roadmap (5 Phases — All Complete)

This project is structured into **5 phases**:

## Phase 1 — MVP Core
- Multi-tenant organizations, Argon2id auth, TOTP MFA, 6-role RBAC, and Service Account API keys
- Tamper-evident SHA-256 hash-chained audit logs with secret redaction
- Website/API asset inventory, DNS TXT & HTTP `.well-known` ownership verification, SSRF guard
- Scan orchestrator, RabbitMQ job queue, and isolated worker (passive + safe active web/API checks)
- Risk prioritization, finding deduplication, triage, time-bound suppression with auto-reopen
- PDF, SARIF v2.1.0, JSON, and CSV exports + CI/CD security gate evaluation
- Next.js + TypeScript + Tailwind dashboard, Docker Compose, Terraform IaC, 16-stage DevSecOps CI/CD

## Phase 2 — Mobile, Desktop, SBOM & Self-Hosted Agent
- Authenticated artifact upload (`POST /api/v1/assets/{id}/artifacts`) with size/magic-byte validation
- Android APK/AAB static analyzer (`worker/app/scanners/mobile_static.py`) with pluggable iOS IPA interface
- Desktop installer/binary static analyzer (`worker/app/scanners/desktop_static.py`)
- CycloneDX 1.5 SBOM generator (`worker/app/scanners/sbom_scanner.py`)
- Outbound-only self-hosted scanner agent for private/internal networks (`worker/app/self_hosted_agent.py`)

## Phase 3 — Source Repo, Container & IaC Scanning + Signed Webhooks
- Source repository secret scanner, Dockerfile root-user check, and Terraform IaC misconfiguration scanner (`worker/app/scanners/repo_container_iac.py`)
- HMAC-SHA256 signed webhook / Slack / Teams notification dispatcher (`backend/app/services/notifications.py`)

## Phase 4 — Enterprise SSO, Scheduled Scans & Data Retention
- OIDC / SAML enterprise SSO login & callback endpoints (`backend/app/api/v1/sso.py`)
- Automated scheduled scan dispatcher & data-retention purge (`backend/app/services/scheduler.py`, `POST /api/v1/orgs/{id}/retention/purge`)

## Phase 5 — Production Hardening: Security, Load & Disaster Recovery
- Security & abuse tests (IDOR/BOLA, SQL injection resistance, global kill switch)
- Concurrent scan-job load test & Disaster-Recovery audit hash-chain integrity verification (`backend/tests/test_phase5_security_load_dr.py`)
