"""Run the plugin's own ``trivy_image_scan`` workflow against a worker.

``python scripts/check_scan.py --address localhost:7233``, with the worker polling
``--task-queue`` and allowed to scan ``ALLOWED_REGISTRY`` alone.
"""

import argparse
import asyncio
import sys
import uuid

from seizu_trivy_worker_plugin.payloads import STATUS_COMPLETED_WITH_ERRORS, TrivyScanInput
from seizu_trivy_worker_plugin.workflows import WORKFLOWS, TrivyImageScanWorkflow
from temporalio.client import Client
from temporalio.worker import Worker

ALLOWED_REGISTRY = "public.ecr.aws/docker"
# Alpine 3.18, which gets no more updates.
DIGEST = "sha256:fd032399cd767f310a1d1274e81cab9f0fd8a49b3589eba2c3420228cd45b6a7"
IMAGE = f"{ALLOWED_REGISTRY}/library/alpine@{DIGEST}"
REPORT = f"{DIGEST.replace(':', '-')}.json"
# The same release for every platform.
INDEX = f"{ALLOWED_REGISTRY}/library/alpine@sha256:de0eb0b3f2a47ba1eb89389859a9bd88b28e82f5826b6969ad604979713c2d4f"

_IMAGES = [
    f"{ALLOWED_REGISTRY}/library/missing-image:1",
    f"ghcr.io/acme/app@{DIGEST}",
    # Starts with an allowed name, on another host.
    f"public.ecr.aws.example.com/docker/library/alpine@{DIGEST}",
    "--server=http://example.com",
    INDEX,
    IMAGE,
]


async def check(client: Client, task_queue: str) -> list[str]:
    """What the worker got wrong; empty when nothing."""
    seizu_queue = f"seizu-{uuid.uuid4()}"
    async with Worker(client, task_queue=seizu_queue, workflows=WORKFLOWS):
        result = await client.execute_workflow(
            TrivyImageScanWorkflow.run,
            TrivyScanInput(
                scheduled_query_id="check",
                images=_IMAGES,
                activity_task_queue=task_queue,
                scan_timeout_seconds=120,
                queue_wait_seconds=30,
                retry_attempts=1,
            ),
            id=f"check-{uuid.uuid4()}",
            task_queue=seizu_queue,
        )
    by_name = {image.image: image for image in result.images}
    missing, other, lookalike, option, index, scanned = (by_name[image] for image in _IMAGES)
    checks = {
        "a scan with failed images completes with errors": result.status == STATUS_COMPLETED_WITH_ERRORS,
        "reports an image that does not exist": missing.status == "failed" and "Trivy exited 1" in missing.error,
        "refuses a registry that is not allowed": (other.status, "TRIVY_ALLOWED_REGISTRIES" in other.error)
        == ("refused", True),
        "refuses a host that only looks allowed": "TRIVY_ALLOWED_REGISTRIES" in lookalike.error,
        "refuses an option in place of an image": "not a container image reference" in option.error,
        "refuses a multi-platform index": (index.status, "multi-platform" in index.error) == ("refused", True),
        "scans an image after failures": scanned.status == "completed",
        "names the image's digest and report": (scanned.digest, scanned.report) == (DIGEST, REPORT),
    }
    for name, passed in checks.items():
        print("ok  " if passed else "FAIL", name)
    failures = [name for name, passed in checks.items() if not passed]
    if failures:
        print(result)
    return failures


async def _main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", required=True)
    parser.add_argument("--task-queue", default="seizu-trivy")
    args = parser.parse_args()
    async with asyncio.timeout(240):
        return 1 if await check(await Client.connect(args.address), args.task_queue) else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(_main()))
