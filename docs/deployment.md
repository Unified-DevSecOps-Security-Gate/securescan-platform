# Deployment Guide

## Local Development (Docker Compose)

```bash
cp .env.example .env
docker compose up --build -d
```

Services:
- Frontend Dashboard: `http://localhost:3000`
- Backend API & OpenAPI Docs: `http://localhost:8000/api/v1/docs`
- RabbitMQ Management: `http://localhost:15672`
- MinIO Console: `http://localhost:9001`

## Cloud Infrastructure (Terraform)

```bash
cd infra/terraform
terraform init
terraform plan -var="db_username=..." -var="db_password=..."
```

Production deployments must use immutable container image digests, managed KMS keys, and TLS 1.3 ingress.
