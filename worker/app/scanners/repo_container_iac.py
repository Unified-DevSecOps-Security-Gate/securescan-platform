import re
from pathlib import Path

SCANNER_VERSION = "3.0.0-phase3"

REPO_SECRET_PATTERNS = [
    (
        "Exposed Private Key in Repository",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
    ("Hardcoded GitHub PAT", re.compile(r"ghp_[A-Za-z0-9]{30,}")),
    ("Hardcoded AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
]


def scan_repository_and_iac(root_dir: str) -> list[dict]:
    """
    Phase 3 Scanner: inspects source files, Dockerfiles, and Terraform IaC
    for exposed secrets, insecure container configurations, and misconfigured cloud IaC.
    """
    findings: list[dict] = []
    root = Path(root_dir)
    if not root.exists():
        return findings

    for file_path in root.rglob("*"):
        if not file_path.is_file() or any(
            part in {".git", "node_modules", ".venv"} for part in file_path.parts
        ):
            continue
        rel = str(file_path.relative_to(root))
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        # 1. Secret scanning
        for title, rx in REPO_SECRET_PATTERNS:
            if rx.search(text):
                findings.append(
                    {
                        "title": title,
                        "location": rel,
                        "scanner_name": "repo_secret_scanner",
                        "scanner_version": SCANNER_VERSION,
                        "severity": "critical",
                        "confidence": "confirmed",
                        "cwe_id": "CWE-798",
                        "explanation": f"Potential hardcoded secret detected in {rel}.",
                        "reproduction_safe": f"Inspect {rel} in the repository.",
                        "remediation": "Revoke the exposed credential immediately and move it to a Secret Manager.",
                    }
                )

        # 2. Container / Dockerfile checks
        if file_path.name == "Dockerfile" or file_path.name.endswith(".Dockerfile"):
            if "USER " not in text:
                findings.append(
                    {
                        "title": "Container Image Runs as Root User",
                        "location": rel,
                        "scanner_name": "container_dockerfile_check",
                        "scanner_version": SCANNER_VERSION,
                        "severity": "medium",
                        "confidence": "confirmed",
                        "cwe_id": "CWE-250",
                        "explanation": f"{rel} does not specify a non-root USER instruction.",
                        "reproduction_safe": f"Inspect USER directive in {rel}.",
                        "remediation": "Add a dedicated non-root USER instruction in the Dockerfile.",
                    }
                )

        # 3. Terraform IaC checks
        if file_path.suffix == ".tf":
            if 'cidr_blocks = ["0.0.0.0/0"]' in text and (
                "from_port   = 22" in text or "from_port   = 3389" in text
            ):
                findings.append(
                    {
                        "title": "IaC Security Group Exposes SSH/RDP to 0.0.0.0/0",
                        "location": rel,
                        "scanner_name": "iac_terraform_check",
                        "scanner_version": SCANNER_VERSION,
                        "severity": "high",
                        "confidence": "confirmed",
                        "cwe_id": "CWE-284",
                        "explanation": f"{rel} allows unrestricted ingress on administrative port 22/3389.",
                        "reproduction_safe": f"Inspect ingress rules in {rel}.",
                        "remediation": "Restrict administrative access to private VPN/bastion CIDRs or SSM Session Manager.",
                    }
                )
            if (
                "storage_encrypted     = false" in text
                or "publicly_accessible     = true" in text
            ):
                findings.append(
                    {
                        "title": "Insecure Cloud Database Configuration in Terraform",
                        "location": rel,
                        "scanner_name": "iac_terraform_check",
                        "scanner_version": SCANNER_VERSION,
                        "severity": "high",
                        "confidence": "confirmed",
                        "cwe_id": "CWE-311",
                        "explanation": f"{rel} configures unencrypted storage or public database access.",
                        "reproduction_safe": f"Inspect aws_db_instance attributes in {rel}.",
                        "remediation": "Set storage_encrypted = true and publicly_accessible = false.",
                    }
                )

    return findings
