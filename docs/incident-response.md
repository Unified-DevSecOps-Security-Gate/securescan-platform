# Incident Response Runbook

## 1. Suspected Unauthorized Scan or SSRF Attempt
1. Immediately enable the global active-scan kill switch: `KILL_SWITCH_ACTIVE_SCANS=true`.
2. Cancel active jobs via `POST /api/v1/scans/{scan_id}/cancel`.
3. Inspect `GET /api/v1/audit-logs` and verify hash-chain integrity via `GET /api/v1/audit-logs/verify-integrity`.

## 2. Compromised API Key or User Session
1. Revoke the API key in `api_keys` (`revoked_at = now()`) or disable the user (`is_active = false`).
2. Rotate `JWT_SECRET_KEY` and `ENCRYPTION_MASTER_KEY` via KMS/Secrets Manager.

## 3. Disaster Recovery
1. Restore PostgreSQL from encrypted RDS snapshot (`backup_retention_period = 14`).
2. Re-run `alembic upgrade head` and verify audit log hash-chain integrity.
