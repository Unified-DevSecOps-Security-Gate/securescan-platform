# Unified DevSecOps Security Gate

> **Powered by SecureScan** — a defensive-by-design, multi-tenant platform for authorized vulnerability discovery, risk-based triage, tamper-evident auditing, and automated CI/CD security gating.

[![DevSecOps Pipeline](https://github.com/Unified-DevSecOps-Security-Gate/securescan-platform/actions/workflows/devsecops-pipeline.yml/badge.svg)](https://github.com/Unified-DevSecOps-Security-Gate/securescan-platform/actions/workflows/devsecops-pipeline.yml)
![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Frontend-Next.js%2016-000000?logo=next.js&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/Containers-Docker%20Compose-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-blue)

---

## Table of Contents

- [Overview](#overview)
- [How It Works](#how-it-works)
- [Where It Fits in a CI/CD Pipeline](#where-it-fits-in-a-cicd-pipeline)
- [Key Features](#key-features)
- [Tech Stack](#tech-stack)
- [Built-In DevSecOps CI/CD Pipeline](#built-in-devsecops-cicd-pipeline)
- [Monorepo Structure](#monorepo-structure)
- [Getting Started](#getting-started)
- [API Overview](#api-overview)
- [Core Security Principles](#core-security-principles)
- [Contributing & Branch Workflow](#contributing--branch-workflow)
- [Documentation](#documentation)
- [License](#license)

---

## Overview

**Unified DevSecOps Security Gate (`securescan-platform`)** separates its **Control Plane** (Next.js dashboard, FastAPI API, PostgreSQL/Redis/RabbitMQ) from **ephemeral, isolated Scanner Workers** (non-root, capability-dropped Python containers).

Teams use it to:
- Verify ownership and authorization before running any active scan against a website or API
- Execute passive, safe active, API, and static artifact scans asynchronously through RabbitMQ
- Deduplicate, risk-score, triage, and suppress findings with automatic expiry reopening
- Export compliance and developer reports in **JSON**, **CSV**, **PDF**, and **SARIF v2.1.0**
- Pass or block deployments automatically in CI/CD via **`POST /api/v1/ci/evaluate`**

---

## How It Works

```mermaid
flowchart LR
    UI["Frontend Dashboard<br/>(Next.js + TypeScript)"] -->|JWT + X-Organization-ID| API["FastAPI Control Plane"]
    CI["CI/CD Pipeline"] -->|X-API-Key| API
    API --> DB[("PostgreSQL / SQLite")]
    API -->|publish securescan.jobs| MQ["RabbitMQ"]
    MQ -->|consume job| W["Isolated Scanner Worker<br/>(non-root, cap_drop: ALL)"]
    W -->|Passive / Safe Active /<br/>API / Static Checks| T["Authorized Target / Artifact"]
    W -->|"POST /scans/:id/results"| API
    API -->|SHA-256 hash chain| DB
```

1. **Authenticate & Scope**: Users sign in with Argon2id + optional TOTP MFA (or OIDC SSO); CI/CD pipelines use SHA-256-hashed Service Account API keys (`ss_live_*`). Every request is scoped to `org_id` and checked against RBAC roles.
2. **Register & Verify Assets**: Websites and APIs require ownership verification via DNS TXT (`_securescan.<host>`) or HTTPS `.well-known/securescan-verify.txt` before active scanning.
3. **Safety-Gated Scan Launch**: `POST /api/v1/scans` enforces the global active-scan kill switch, ownership verification, explicit authorization confirmation, and SSRF validation before enqueueing a persistent job on `securescan.jobs`.
4. **Isolated Execution**: Scanner workers consume one job at a time (`prefetch_count=1`), run the selected checks (`passive`, `standard`, `authenticated`, `api`, `mobile_static`, `deep`), and submit normalized findings back to the control plane.
5. **Deduplication & Risk Scoring**: Findings are fingerprinted with SHA-256 (`asset_id + scanner_name + title + location`), secret-redacted, and scored from `0–100` using severity, confidence, exploitability, internet exposure, asset criticality, and data sensitivity.
6. **Triage, Reporting & Gating**: Findings track `new`, `existing`, `reopened` (expired suppression), and `regressed` states across scans, feeding dashboards, exports, and CI/CD release gates.

---

## Where It Fits in a CI/CD Pipeline

```mermaid
flowchart LR
    Code["1. Commit / PR"] --> Build["2. Build & Tests"]
    Build --> Static["3. Shift-Left Checks<br/>(Gitleaks, Semgrep, Trivy, SBOM)"]
    Static --> Stg["4. Deploy to Staging"]
    Stg --> Scan["5. SecureScan Scans<br/>(Web / API / Artifacts)"]
    Scan --> Gate{"6. CI Security Gate<br/>POST /api/v1/ci/evaluate"}
    Gate -- "PASS" --> Prod["7. Approve & Deploy Prod"]
    Gate -- "FAIL" --> Block["Block Release"]
    Prod --> Mon["8. Scheduled Re-scans<br/>& Audit Trail"]
```

SecureScan complements static/code-quality tools (like **SonarQube**, **Semgrep**, **Gitleaks**, and **Trivy**) by covering **runtime/post-staging vulnerability discovery, artifact analysis, centralized triage, and release gating**.

---

## Key Features

### Identity, Multi-Tenancy & Governance
- **Multi-tenant isolation**: Strict `org_id` scoping on every database query and API handler.
- **6-Role RBAC**: `owner`, `admin`, `security_analyst`, `developer`, `viewer`, and `service_account`.
- **Auth & MFA**: Argon2id password hashing, JWT access tokens, TOTP MFA (`pyotp`) with overwrite protection on active MFA, and OIDC SSO (`code` + `state` verification and `email_verified` linking check).
- **Tamper-evident audit logs**: SHA-256 hash-chained audit trail with automatic secret redaction and integrity verification (`GET /api/v1/audit-logs/verify-integrity`).

### Asset Verification & Safety Controls
- **Ownership verification**: DNS TXT record or HTTPS `.well-known` file challenge.
- **SSRF protection**: Blocks private IPs, `localhost`, cloud metadata (`169.254.169.254`), and `.internal`/`.local` hostnames across asset validation, scan launch, and outbound webhooks (with redirects disabled).
- **Global kill switch**: `KILL_SWITCH_ACTIVE_SCANS` immediately pauses all non-passive scans.

### Scanning & Findings Management
- **Worker scanners (`worker/app/scanners/`)**:
  - Passive web scanner (`web_passive.py`) — security headers, CORS, cookie attributes, signature-verified `/.env` & `/.git/HEAD` exposure
  - Safe active web scanner (`web_active.py`) — rate-limited benign reflection, open redirect, and HTTP `TRACE` checks
  - API scanner (`api_scanner.py`) — verbose error / stack-trace disclosure checks
  - Mobile & desktop static analyzers (`mobile_static.py`, `desktop_static.py`)
  - Standalone modules tested in `worker/tests/`: CycloneDX 1.5 SBOM generator (`sbom_scanner.py`) and repo/Dockerfile/Terraform scanner (`repo_container_iac.py`)
  - Outbound-only self-hosted agent (`self_hosted_agent.py`) for private networks
- **Artifact uploads**: Authenticated upload endpoint (`POST /api/v1/assets/{id}/artifacts`) with 50 MB size limit, magic-byte validation, SHA-256 digest, shared Compose volume, and automatic RabbitMQ dispatch.
- **Lifecycle & suppression**: Time-bound risk acceptance and false-positive suppressions with automatic reopening on expiry, retest requests, comments, and scan comparison (`GET /api/v1/scans/compare`).
- **Reports & CI/CD gates**: JSON, CSV, PDF, and SARIF v2.1.0 exports, plus configurable `CiPolicy` rules (`fail_on_severity`, `fail_on_confidence`, `new_only`) evaluated via `POST /api/v1/ci/evaluate`.
- **Signed webhooks**: HMAC-SHA256 webhook dispatcher (`X-SecureScan-Signature`) for Slack, Teams, and custom webhooks.

---

## Tech Stack

| Layer | Technologies |
|---|---|
| **Frontend** | Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS, `lucide-react` |
| **Backend API** | FastAPI, SQLAlchemy 2 (async), Alembic, Pydantic v2, `argon2-cffi`, PyJWT, `pyotp`, `cryptography` (Fernet), `reportlab`, `httpx`, `dnspython` |
| **Workers** | Python 3.12, `aio-pika`, `httpx`, non-root hardened Docker image (`cap_drop: ALL`) |
| **Data & Messaging** | PostgreSQL 16 (SQLite for lightweight dev/tests), Redis 7, RabbitMQ 3.13, MinIO (optional `storage` profile) |
| **Infrastructure** | Docker Compose, Terraform (AWS KMS, encrypted private S3, encrypted RDS PostgreSQL, worker egress security group) |
| **CI/CD & Security** | GitHub Actions, Ruff, Pytest, Gitleaks, Semgrep, Trivy, `pip-licenses`, Anchore SBOM (CycloneDX) |

---

## Built-In DevSecOps CI/CD Pipeline

Defined in [`.github/workflows/devsecops-pipeline.yml`](.github/workflows/devsecops-pipeline.yml), triggered on pushes to `main`/`develop` and PRs to `main`:

| Stage | Tool / Action | Status |
|---|---|---|
| Lint & unit tests | `ruff` + `pytest` (`backend` & `worker`) | Active (blocking) |
| Secret scanning | `gitleaks` (`v8.24.2`) | Active (blocking) |
| SAST | `semgrep` (`p/owasp-top-ten`, `p/python`, `p/typescript`) | Active |
| Dependency / SCA scanning | `trivy` (`fs`, `CRITICAL,HIGH`) | Active (non-blocking: `exit-code: "0"`) |
| License scanning | `pip-licenses` | Active (non-blocking) |
| Container image scanning | Docker build + `trivy` (`backend` image, `CRITICAL`) | Active (non-blocking: `exit-code: "0"`) |
| IaC scanning | `trivy` (`config` on `infra/terraform`, `CRITICAL,HIGH`) | Active (non-blocking: `exit-code: "0"`) |
| Integration & API security tests | `pytest` (auth/RBAC/audit, SSRF, findings/reports/CI) | Active (blocking) |
| SBOM generation | `anchore/sbom-action` (`cyclonedx-json`) | Active |
| Staging deploy & DAST | Placeholder `echo` step | Planned |
| Artifact signing (Cosign) | Placeholder `echo` step | Planned |
| Production deploy & smoke checks | Placeholder `echo` step | Planned |

---

## Monorepo Structure

```text
securescan-platform/
├── backend/            # FastAPI control plane, SQLAlchemy models, Alembic migrations, tests
│   ├── app/api/v1/     # REST routers (auth, sso, orgs, assets, artifacts, scans, findings, reports, integrations, audit)
│   ├── app/core/       # Config, DB, RBAC deps, middleware, crypto/redaction, SSRF validator
│   ├── app/models/     # ORM models and enums
│   ├── app/schemas/    # Pydantic request/response schemas
│   ├── app/services/   # Audit chain, finding ingest, risk scoring, notifications, scheduler, verification
│   └── tests/          # Milestone & phase 2–5 + security regression test suites
├── worker/             # Isolated RabbitMQ scanner worker & self-hosted agent
│   ├── app/scanners/   # Passive, safe active, API, mobile, desktop, SBOM, repo/IaC scanners
│   └── tests/          # Worker & scanner tests
├── frontend/           # Next.js dashboard (overview, assets, scans, findings, reports, team, integrations, audit, settings, auth)
├── infra/terraform/    # AWS KMS, encrypted S3, encrypted RDS PostgreSQL, worker egress SG
├── docs/               # Architecture, threat model, ASVS L2 controls, API, safety, deployment, runbooks, roadmap
├── .github/workflows/  # GitHub Actions DevSecOps pipeline
├── .gitleaks.toml      # Secret scanner allowlist config
├── docker-compose.yml  # Local multi-service stack
└── .env.example        # Environment variable template
```

---

## Getting Started

### 1. Clone the Repository

```bash
git clone https://github.com/Unified-DevSecOps-Security-Gate/securescan-platform.git
cd securescan-platform
```

### 2. Configure Environment Variables

```bash
cp .env.example .env
```

> **Note:** In non-development environments (`APP_ENV != development|dev|test`), the backend fails fast if default `JWT_SECRET_KEY`/`CSRF_SECRET_KEY` values are kept or if `ENCRYPTION_MASTER_KEY` is missing or not a valid Fernet key.
> Generate a valid Fernet key with:
> ```bash
> python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
> ```
> To enable automatic worker callbacks inside Docker Compose, create a service-account API key (`POST /api/v1/orgs/{id}/api-keys`) and set `WORKER_API_KEY` in `.env`.

### 3. Run with Docker Compose

```bash
docker compose up --build
```

| Service | Local URL |
|---|---|
| Frontend Dashboard | `http://localhost:3000` |
| Backend API & Swagger Docs | `http://localhost:8000/api/v1/docs` |
| Health Check | `http://localhost:8000/health` |
| RabbitMQ Management | `http://localhost:15672` |
| MinIO Console *(with `--profile storage`)* | `http://localhost:9001` |

### 4. Run Tests & Linting Locally

```bash
# Backend
cd backend
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt ruff
ruff check . ../worker
pytest -v

# Worker
cd ../worker
PYTHONPATH=. ../backend/.venv/bin/pytest -v
```

### 5. Seed Demo Data (No Real Credentials)

```bash
cd backend
.venv/bin/python -m app.seed
```

---

## API Overview

Base prefix: **`/api/v1`** (interactive OpenAPI docs at `/api/v1/docs`).

- **Auth headers**: `Authorization: Bearer <jwt>` or `X-API-Key: ss_live_<token>`, plus `X-Organization-ID: <org_id>`.
- **Endpoint groups**:
  - `/auth/*` — Register, login, TOTP MFA setup/verify
  - `/auth/oidc/*` — Enterprise OIDC SSO login URL & verified callback
  - `/orgs/*` — Organizations, member invites, role updates, API keys, security settings, retention purge
  - `/assets/*` — Inventory, DNS/HTTP verification challenges, scan authorization, encrypted credentials, artifact upload
  - `/scans/*` — Launch, list, cancel, compare scans, worker results callback, schedules
  - `/findings/*` — Filtering, triage updates, time-bound suppression, retest requests, comments
  - `/dashboard/metrics` & `/reports/export?fmt=json|csv|sarif|pdf`
  - `/integrations`, `/ci/policies`, `/ci/evaluate`
  - `/audit-logs`, `/audit-logs/verify-integrity`

---

## Core Security Principles

- **Defensive by Design**: Active scanning is strictly blocked until asset ownership is verified and explicit authorization is recorded.
- **No Destructive Payloads**: Only passive inspection and rate-limited, non-destructive probes are permitted.
- **SSRF & Egress Protection**: Blocks private IPs, loopback, metadata services (`169.254.169.254`), and internal hostnames.
- **Least Privilege**: Non-root containers, `no-new-privileges`, `cap_drop: ALL` on scanner workers, and strict RBAC/tenant isolation.
- **Privacy & Integrity**: Automatic secret redaction (`redact_secrets()`) and SHA-256 hash-chained audit logging.

---

## Contributing & Branch Workflow

1. Sync `main`: `git checkout main && git pull origin main`
2. Create a focused branch using a prefix:
   - `feat/<name>` — new feature
   - `fix/<name>` — bug or security fix
   - `ci/<name>` — CI/CD workflow update
   - `docs/<name>` — documentation update
3. Commit with a clear message, push your branch, and open a **Pull Request** into `main`.
4. Ensure all CI checks pass and a teammate reviews before merging.

---

## Documentation

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Security Controls (OWASP ASVS L2)](docs/security-controls.md)
- [API Reference](docs/api.md)
- [Scanner Safety Controls](docs/scanner-safety.md)
- [Deployment Guide](docs/deployment.md)
- [Incident Response Runbook](docs/incident-response.md)
- [Product Roadmap](docs/roadmap.md)

---

## License

This project is licensed under the [MIT License](LICENSE).
