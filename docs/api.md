# SecureScan REST API (`/api/v1`)

Interactive OpenAPI documentation is available at `/api/v1/docs` (schema at `/api/v1/openapi.json`).

## Authentication Headers

- User JWT: `Authorization: Bearer <token>` + `X-Organization-ID: <org_id>`
- Service Account: `X-API-Key: ss_live_<token>` + `X-Organization-ID: <org_id>`

## Endpoint Groups

- `/api/v1/auth/*` — Register, login, MFA setup/verify
- `/api/v1/orgs/*` — Organization management, team invites, role updates, API keys, security settings
- `/api/v1/assets/*` — Asset inventory, DNS/HTTP ownership challenges, scan authorization, encrypted credentials
- `/api/v1/scans/*` — Launch/list/cancel scans, compare scans, worker results callback, schedules
- `/api/v1/findings/*` — Filterable findings, triage updates, time-bound suppression, retest requests, comments
- `/api/v1/dashboard/metrics` & `/api/v1/reports/export?fmt=pdf|sarif|json|csv`
- `/api/v1/integrations` & `/api/v1/ci/evaluate`
- `/api/v1/audit-logs` & `/api/v1/audit-logs/verify-integrity`
