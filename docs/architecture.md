# SecureScan Architecture

## Overview

SecureScan separates the **Control Plane** (Next.js frontend + FastAPI API + PostgreSQL/Redis/RabbitMQ) from **Ephemeral Isolated Scanner Workers** (Docker/Kubernetes containers with restricted egress).

## Components

1. **Frontend (`frontend/`)**: Next.js 14 App Router + TypeScript + Tailwind CSS. Communicates with `/api/v1` using Bearer JWT and `X-Organization-ID` tenant context.
2. **Control Plane (`backend/`)**:
   - Identity & MFA (`argon2-cffi`, `pyjwt`, `pyotp`, OIDC-ready)
   - Organization & RBAC enforcement (`app/core/deps.py`)
   - Asset Inventory & Ownership Verification (`app/services/verification.py`)
   - SSRF & Scope Validator (`app/core/ssrf.py`)
   - Scan Orchestrator & RabbitMQ Publisher (`app/api/v1/scans.py`)
   - Risk Scoring & Finding Deduplication (`app/services/risk_scoring.py`, `app/services/findings_ingest.py`)
   - Tamper-Evident Audit Log (`app/services/audit.py`)
   - Reporting & CI/CD Gates (`app/api/v1/reports.py`, `app/api/v1/integrations.py`)
3. **Scanner Workers (`worker/`)**:
   - Non-root minimal Python containers (`workeruser`) with `cap_drop: ALL` and `no-new-privileges`.
   - Consume jobs from `securescan.jobs`, enforce per-scan request/RPS limits, and submit normalized findings back to the control plane.
