"""
Phase 2 Self-Hosted Scanner Agent (Outbound-Only Poll)

Customers deploy this agent inside private/internal networks so the SecureScan
cloud control plane can dispatch approved internal scan jobs without exposing
the customer's private network to other tenants or inbound firewall rules.
"""

import asyncio
import os
import socket

import httpx

from app.runner import execute_scan_job

CONTROL_PLANE_URL = os.getenv(
    "SECURESCAN_CONTROL_PLANE_URL", "https://api.securescan.example/api/v1"
)
AGENT_API_KEY = os.getenv("SECURESCAN_AGENT_API_KEY", "")
AGENT_ORG_ID = os.getenv("SECURESCAN_ORG_ID", "")


async def poll_and_execute_once(client: httpx.AsyncClient) -> int:
    """Poll queued scans for this org and execute them locally inside the private network."""
    if not AGENT_API_KEY or not AGENT_ORG_ID:
        return 0

    headers = {"X-API-Key": AGENT_API_KEY, "X-Organization-ID": AGENT_ORG_ID}
    resp = await client.get(f"{CONTROL_PLANE_URL}/scans", headers=headers, timeout=10.0)
    if resp.status_code != 200:
        return 0

    processed = 0
    agent_id = f"self-hosted-{socket.gethostname()}"
    for job in resp.json():
        if job.get("status") != "queued":
            continue
        asset_resp = await client.get(
            f"{CONTROL_PLANE_URL}/assets/{job['asset_id']}",
            headers=headers,
            timeout=10.0,
        )
        if asset_resp.status_code != 200:
            continue
        asset = asset_resp.json()
        findings = await execute_scan_job(
            {
                "scan_id": job["id"],
                "org_id": AGENT_ORG_ID,
                "target_uri": asset["target_uri"],
                "profile": job["profile"],
                "scope": job.get("scope_snapshot", {}),
            }
        )
        await client.post(
            f"{CONTROL_PLANE_URL}/scans/{job['id']}/results",
            headers=headers,
            json={"worker_id": agent_id, "status": "completed", "findings": findings},
            timeout=15.0,
        )
        processed += 1
    return processed


async def run_agent_loop() -> None:
    async with httpx.AsyncClient() as client:
        while True:
            try:
                await poll_and_execute_once(client)
            except Exception:
                pass
            await asyncio.sleep(15)
