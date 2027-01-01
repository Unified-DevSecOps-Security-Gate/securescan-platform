variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "environment" {
  type    = string
  default = "staging"
}

variable "db_username" {
  type      = string
  sensitive = true
}

variable "db_password" {
  type      = string
  sensitive = true
}

variable "egress_proxy_cidrs" {
  description = "Dedicated SSRF-filtered egress proxy CIDRs allowed for scanner workers"
  type        = list(string)
  default     = ["10.0.2.10/32"]
}
