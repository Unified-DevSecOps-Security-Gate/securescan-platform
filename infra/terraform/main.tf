terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

resource "aws_kms_key" "securescan" {
  description             = "SecureScan KMS key for RDS, S3, and Secrets Manager (${var.environment})"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_s3_bucket" "artifacts" {
  bucket = "securescan-artifacts-${var.environment}"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.securescan.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_db_instance" "postgres" {
  identifier              = "securescan-pg-${var.environment}"
  engine                  = "postgres"
  engine_version          = "16.4"
  instance_class          = "db.t4g.medium"
  allocated_storage       = 50
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.securescan.arn
  db_name                 = "securescan"
  username                = var.db_username
  password                = var.db_password
  backup_retention_period = 14
  deletion_protection             = var.environment == "production"
  skip_final_snapshot             = var.environment != "production"
  publicly_accessible             = false
  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]
}

resource "aws_security_group" "scanner_worker" {
  name        = "securescan-worker-egress-${var.environment}"
  description = "Restrict scanner workers to dedicated SSRF-filtering egress proxy only; block RFC1918 and IMDS"

  egress {
    description = "HTTPS to SSRF-filtering egress proxy"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.egress_proxy_cidrs
  }

  egress {
    description = "HTTP to SSRF-filtering egress proxy"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = var.egress_proxy_cidrs
  }
}
