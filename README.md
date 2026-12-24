# Unified-DevSecOps-Security-Gate

**Unified-DevSecOps-Security-Gate** is a defensive-by-design, multi-tenant SaaS platform for authorized vulnerability discovery, triage, and remediation across websites, APIs, mobile applications, desktop applications, and CI/CD pipelines.

## Core Security Principles

- **Defensive by Design**: Active scanning is strictly blocked until asset ownership is verified (DNS TXT or `.well-known` HTTP file) and explicit customer authorization is recorded.
- **No Destructive Payloads**: Only passive inspection and rate-limited, non-destructive probes are permitted.
- **SSRF & Egress Protection**: Private IPs, `localhost`, metadata services (`169.254.169.254`), and `.internal`/`.local` hostnames are blocked.
- **Multi-Tenant Isolation & RBAC**: Every query is scoped by `org_id` with role-based access control (`owner`, `admin`, `security_analyst`, `developer`, `viewer`, `service_account`).
- **Tamper-Evident Audit Logging**: All security-sensitive events are recorded in a SHA-256 hash-chained audit trail with automatic secret redaction.

## Monorepo Structure

```
├── backend/          # FastAPI control plane, SQLAlchemy models, Alembic migrations, tests
├── worker/           # Isolated scanner worker (passive, safe active, API, Phase 2 mobile/desktop)
├── frontend/         # Next.js + TypeScript + Tailwind CSS dashboard
├── infra/terraform/  # AWS KMS, encrypted RDS PostgreSQL, encrypted S3, worker egress SG
├── docs/             # Architecture, threat model, security controls, API, safety, runbooks
├── .github/workflows/# 16-stage DevSecOps CI/CD pipeline
└── docker-compose.yml
```

## Local Development Setup

```bash
cp .env.example .env
docker compose up --build
```

### Running Backend & Worker Tests Locally

```bash
cd backend
.venv/bin/pytest -v

cd ../worker
PYTHONPATH=. ../backend/.venv/bin/pytest -v
```

### Seeding Demo Data (No Real Credentials)

```bash
cd backend
.venv/bin/python -m app.seed
```

## Documentation

- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Security Controls (OWASP ASVS L2)](docs/security-controls.md)
- [API Reference](docs/api.md)
- [Scanner Safety Controls](docs/scanner-safety.md)
- [Deployment Guide](docs/deployment.md)
- [Incident Response Runbook](docs/incident-response.md)
- [Product Roadmap (MVP, Phase 2, Enterprise)](docs/roadmap.md)
