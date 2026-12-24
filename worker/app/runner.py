import asyncio
import json
import os
import socket

import httpx

from app.scanners.api_scanner import run_api_checks
from app.scanners.desktop_static import analyze_desktop_package
from app.scanners.mobile_static import analyze_android_artifact
from app.scanners.web_active import run_safe_active_web_checks
from app.scanners.web_passive import run_passive_web_checks

RABBITMQ_URL = os.getenv(
    "RABBITMQ_URL", "amqp://securescan:securescan_dev_pw@rabbitmq:5672/"
)
API_BASE_URL = os.getenv("API_BASE_URL", "http://backend:8000")
WORKER_API_KEY = os.getenv("WORKER_API_KEY", "")


async def execute_scan_job(
    job_payload: dict, transport: httpx.AsyncBaseTransport | None = None
) -> list[dict]:
    """Run passive, safe active, API, or Phase 2 mobile/desktop static checks for a validated scan job."""
    target_uri = job_payload["target_uri"]
    profile = job_payload.get("profile", "passive")
    scope = job_payload.get("scope", {})
    max_rps = int(scope.get("max_rps", 3))
    artifact_path = scope.get("artifact_path")

    if profile == "mobile_static" and artifact_path:
        return analyze_android_artifact(artifact_path)

    if artifact_path and str(artifact_path).endswith(".json"):
        return analyze_desktop_package(artifact_path)

    findings: list[dict] = []
    client_kwargs = {"timeout": 10.0}
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        findings.extend(await run_passive_web_checks(client, target_uri))
        if profile in {"standard", "authenticated", "deep"}:
            findings.extend(
                await run_safe_active_web_checks(client, target_uri, max_rps=max_rps)
            )
        if profile in {"api", "standard", "deep"}:
            findings.extend(await run_api_checks(client, target_uri))
    return findings


async def main() -> None:
    import aio_pika

    worker_id = f"worker-{socket.gethostname()}"
    connection = await aio_pika.connect_robust(RABBITMQ_URL)
    async with connection:
        channel = await connection.channel()
        await channel.set_qos(prefetch_count=1)
        queue = await channel.declare_queue("securescan.jobs", durable=True)

        async with queue.iterator() as queue_iter:
            async for message in queue_iter:
                async with message.process():
                    payload = json.loads(message.body.decode("utf-8"))
                    try:
                        findings = await execute_scan_job(payload)
                        status = "completed"
                        err = None
                    except Exception as exc:
                        findings = []
                        status = "failed"
                        err = str(exc)[:400]

                    if WORKER_API_KEY:
                        async with httpx.AsyncClient(timeout=10.0) as cb:
                            await cb.post(
                                f"{API_BASE_URL}/api/v1/scans/{payload['scan_id']}/results",
                                headers={
                                    "X-API-Key": WORKER_API_KEY,
                                    "X-Organization-ID": payload["org_id"],
                                },
                                json={
                                    "worker_id": worker_id,
                                    "status": status,
                                    "error_message": err,
                                    "findings": findings,
                                },
                            )


if __name__ == "__main__":
    asyncio.run(main())
