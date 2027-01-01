#!/usr/bin/env python3
"""Dogfood SecureScan's own CI security gate (POST /api/v1/ci/evaluate).

Uses an ephemeral staging instance's real API:
1. Registers a temporary org/owner with a random password.
2. Enables allow_passive_unverified and creates a REPO asset (RFC 2606 .invalid URI
   so any async worker pickup never contacts an external host).
3. Creates a strict CI policy (fail on high/critical with high/confirmed confidence).
4. Issues a 1-day scoped Service Account API key (scans:read, scans:write, ci:evaluate).
5. Using ONLY X-API-Key (service account auth), launches a scan, ingests the real
   OWASP ZAP JSON findings from this CI run, and calls POST /api/v1/ci/evaluate.
6. Verifies the SHA-256 hash-chained audit log integrity via GET /api/v1/audit-logs/verify-integrity.
7. Writes the gate verdict to --output and $GITHUB_STEP_SUMMARY (never printing tokens/keys).
"""

from __future__ import annotations

import argparse
import html
import json
import os
import pathlib
import re
import secrets
import sys
import urllib.error
import urllib.request
from collections import Counter

RISKCODE_TO_SEVERITY = {
    "4": "critical",
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "informational",
}

ZAP_CONFIDENCE_TO_CONFIDENCE = {
    "4": "confirmed",
    "3": "high",
    "2": "medium",
    "1": "low",
    "0": "low",
}

TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")


def strip_html(value: str | None) -> str:
    if not value:
        return ""
    return WS_RE.sub(" ", html.unescape(TAG_RE.sub(" ", value))).strip()


def api_request(
    base_url: str,
    method: str,
    path: str,
    *,
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 15,
) -> dict:
    req_headers = {"Accept": "application/json", **(headers or {})}
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        data=body,
        headers=req_headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"{method} {path} returned HTTP {exc.code}: {detail}") from exc


def convert_zap_report(target_name: str, report_path: pathlib.Path) -> list[dict]:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    findings: list[dict] = []
    for site in data.get("site", []):
        site_url = site.get("@name") or f"http://{target_name}"
        for alert in site.get("alerts", []):
            riskcode = str(alert.get("riskcode", "0"))
            confcode = str(alert.get("confidence", "1"))
            severity = RISKCODE_TO_SEVERITY.get(riskcode, "informational")
            confidence = ZAP_CONFIDENCE_TO_CONFIDENCE.get(confcode, "low")
            instances = alert.get("instances") or []
            location = (
                instances[0].get("uri")
                if instances and isinstance(instances[0], dict) and instances[0].get("uri")
                else site_url
            )
            cwe_raw = str(alert.get("cweid", "")).strip()
            cwe_id = f"CWE-{cwe_raw}" if cwe_raw.isdigit() and int(cwe_raw) > 0 else None
            plugin_id = str(alert.get("pluginid", ""))
            count_raw = str(alert.get("count", "0")).strip()
            count_val = int(count_raw) if count_raw.isdigit() else 0
            findings.append(
                {
                    "title": alert.get("name") or alert.get("alert") or "OWASP ZAP Finding",
                    "location": location,
                    "scanner_name": "owasp_zap_baseline",
                    "scanner_version": str(data.get("@version", "stable")),
                    "severity": severity,
                    "confidence": confidence,
                    "cwe_id": cwe_id,
                    "evidence": {
                        "pluginid": plugin_id,
                        "riskdesc": str(alert.get("riskdesc", "")),
                        "count": count_val,
                        "target": target_name,
                    },
                    "explanation": strip_html(alert.get("desc")),
                    "reproduction_safe": f"Passive DAST alert [{plugin_id}] observed on {location}",
                    "remediation": strip_html(alert.get("solution")),
                }
            )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument(
        "--report",
        action="append",
        required=True,
        help="Target report mapping in name=path format (repeatable).",
    )
    parser.add_argument("--output", default="zap-reports/ci-gate-result.json")
    parser.add_argument("--fail-on-severity", default="high")
    parser.add_argument("--fail-on-confidence", default="high")
    args = parser.parse_args()

    all_findings: list[dict] = []
    loaded_reports: list[str] = []
    for spec in args.report:
        if "=" not in spec:
            raise SystemExit(f"Invalid --report format (expected name=path): {spec}")
        name, raw_path = spec.split("=", 1)
        path = pathlib.Path(raw_path)
        if not path.is_file():
            print(f"::warning::ZAP report missing for {name}: {path}")
            continue
        parsed = convert_zap_report(name, path)
        all_findings.extend(parsed)
        loaded_reports.append(name)

    if not loaded_reports:
        print("::error::No ZAP JSON reports found to evaluate via /api/v1/ci/evaluate.")
        return 1

    # 1. Bootstrap temporary org/owner (random password, never logged).
    ephemeral_pw = f"Ss!{secrets.token_hex(16)}A1"
    reg = api_request(
        args.api_url,
        "POST",
        "/api/v1/auth/register",
        payload={
            "email": f"ci-dogfood-{secrets.token_hex(4)}@securescan.example",
            "full_name": "SecureScan CI Dogfood",
            "password": ephemeral_pw,
            "organization_name": "SecureScan CI Self-Gate",
        },
    )
    owner_headers = {
        "Authorization": f"Bearer {reg['access_token']}",
        "X-Organization-ID": reg["org_id"],
    }
    org_id = reg["org_id"]

    # 2. Allow passive scans on unverified ephemeral CI asset & register REPO asset.
    api_request(
        args.api_url,
        "PATCH",
        f"/api/v1/orgs/{org_id}/security-settings",
        payload={"allow_passive_unverified": True},
        headers=owner_headers,
    )
    asset = api_request(
        args.api_url,
        "POST",
        "/api/v1/assets",
        payload={
            "name": "securescan-platform (CI DAST self-gate)",
            "asset_type": "repo",
            "target_uri": "https://example.invalid/securescan-platform",
            "criticality": "high",
            "internet_exposed": True,
            "data_sensitivity": "internal",
        },
        headers=owner_headers,
    )

    # 3. Create strict CI gate policy.
    policy = api_request(
        args.api_url,
        "POST",
        "/api/v1/ci/policies",
        payload={
            "name": "SecureScan PR Self-Gate",
            "fail_on_severity": args.fail_on_severity,
            "fail_on_confidence": args.fail_on_confidence,
            "new_only": True,
        },
        headers=owner_headers,
    )

    # 4. Issue a 1-day scoped Service Account API key.
    api_key_resp = api_request(
        args.api_url,
        "POST",
        f"/api/v1/orgs/{org_id}/api-keys",
        payload={
            "name": "github-actions-self-gate",
            "scopes": ["scans:read", "scans:write", "ci:evaluate"],
            "expires_in_days": 1,
        },
        headers=owner_headers,
    )
    service_headers = {"X-API-Key": api_key_resp["raw_key"]}

    # 5. Execute scan launch, real finding ingestion, and gate evaluation strictly as SERVICE_ACCOUNT.
    scan = api_request(
        args.api_url,
        "POST",
        "/api/v1/scans",
        payload={
            "asset_id": asset["id"],
            "profile": "passive",
            "confirm_authorization": False,
        },
        headers=service_headers,
    )
    scan_done = api_request(
        args.api_url,
        "POST",
        f"/api/v1/scans/{scan['id']}/results",
        payload={
            "worker_id": "github-actions-owasp-zap",
            "status": "completed",
            "findings": all_findings,
        },
        headers=service_headers,
    )
    gate = api_request(
        args.api_url,
        "POST",
        "/api/v1/ci/evaluate",
        payload={"scan_job_id": scan["id"], "policy_id": policy["id"]},
        headers=service_headers,
    )

    # 6. Verify tamper-evident SHA-256 audit log chain across the full self-gate workflow.
    audit_check = api_request(
        args.api_url,
        "GET",
        "/api/v1/audit-logs/verify-integrity",
        headers=owner_headers,
    )

    severity_counts = dict(Counter(f["severity"] for f in all_findings))
    result = {
        "passed": bool(gate.get("passed", False)),
        "blocking_findings": gate.get("blocking_findings", []),
        "policy": {
            "id": policy["id"],
            "fail_on_severity": args.fail_on_severity,
            "fail_on_confidence": args.fail_on_confidence,
            "new_only": True,
        },
        "service_account": {
            "key_prefix": api_key_resp["key_prefix"],
            "scopes": api_key_resp["scopes"],
            "expires_in_days": 1,
        },
        "reports_evaluated": loaded_reports,
        "findings_ingested": len(all_findings),
        "findings_by_severity": severity_counts,
        "scan_job_id": scan["id"],
        "scan_stats": scan_done.get("stats", {}),
        "audit_chain_valid": bool(audit_check.get("chain_valid", False)),
        "audit_entries_checked": audit_check.get("entries_checked", 0),
    }

    output_path = pathlib.Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    summary_lines = [
        "",
        "## SecureScan Self-Gating Dogfood (`POST /api/v1/ci/evaluate`)",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Service Account Key | `{result['service_account']['key_prefix']}...` (`{', '.join(result['service_account']['scopes'])}`, 1d TTL) |",
        f"| CI Policy | `severity >= {args.fail_on_severity}`, `confidence >= {args.fail_on_confidence}`, `new_only=true` |",
        f"| Reports Evaluated | `{', '.join(loaded_reports)}` |",
        f"| Real ZAP Findings Ingested | `{result['findings_ingested']}` (`{json.dumps(severity_counts)}`) |",
        f"| Gate Verdict | `{'PASS' if result['passed'] else 'FAIL'}` (`{len(result['blocking_findings'])}` blocking) |",
        f"| Audit Hash Chain | `{'VALID' if result['audit_chain_valid'] else 'INVALID'}` (`{result['audit_entries_checked']}` entries checked) |",
        "",
    ]
    if result["blocking_findings"]:
        summary_lines.append("### Blocking Findings")
        for bf in result["blocking_findings"]:
            summary_lines.append(
                f"- `{bf.get('id', '')}` **{bf.get('severity', '').upper()}**: {bf.get('title', '')}"
            )
        summary_lines.append("")

    summary_text = "\n".join(summary_lines)
    print(summary_text)
    step_summary = os.getenv("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(summary_text + "\n")

    if not result["audit_chain_valid"]:
        print("::error::Audit log SHA-256 hash chain integrity check failed.")
        return 1

    if not result["passed"]:
        print(
            f"::error title=SecureScan Self-Gate FAIL::{len(result['blocking_findings'])} blocking finding(s) matched CI policy."
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
