from app.scanners.repo_container_iac import scan_repository_and_iac


def test_repo_container_and_iac_scanner(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12-slim\nCMD ['python']\n", encoding="utf-8"
    )
    (tmp_path / "main.tf").write_text(
        'resource "aws_security_group" "bad" {\n'
        '  ingress { from_port   = 22\n to_port = 22\n cidr_blocks = ["0.0.0.0/0"] }\n'
        "}\n"
        'resource "aws_db_instance" "db" {\n'
        "  storage_encrypted     = false\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "config.py").write_text(
        'AWS_KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8"
    )

    findings = scan_repository_and_iac(str(tmp_path))
    titles = {f["title"] for f in findings}
    assert "Hardcoded AWS Access Key" in titles
    assert "Container Image Runs as Root User" in titles
    assert "IaC Security Group Exposes SSH/RDP to 0.0.0.0/0" in titles
    assert "Insecure Cloud Database Configuration in Terraform" in titles
