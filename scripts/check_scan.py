"""Run the plugin's own ``trivy_image_scan`` workflow against a worker.

``python scripts/check_scan.py --address localhost:7233``, with the worker polling
``--task-queue`` and allowed to scan ``ALLOWED_REGISTRY`` alone.
"""

import argparse
import asyncio
import sys
import uuid
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from seizu_trivy_worker_plugin.payloads import (
    DELETE_OLD_RECORDS_ACTIVITY,
    FIND_RECENT_SCANS_ACTIVITY,
    IMAGE_COMPLETED,
    IMAGE_SKIPPED,
    RECORD_ATTEMPT_ACTIVITY,
    STATUS_COMPLETED_WITH_ERRORS,
    TrivyImageScanResult,
    TrivyRecentScansInput,
    TrivyRecentScansResult,
    TrivyRecordAttemptInput,
    TrivyScanInput,
    TrivyScanResult,
)
from seizu_trivy_worker_plugin.workflows import WORKFLOWS, TrivyImageScanWorkflow
from temporalio import activity
from temporalio.client import Client
from temporalio.worker import Worker

ALLOWED_REGISTRY = "public.ecr.aws/docker"
# Alpine 3.18, which gets no more updates.
DIGEST = "sha256:fd032399cd767f310a1d1274e81cab9f0fd8a49b3589eba2c3420228cd45b6a7"
IMAGE = f"{ALLOWED_REGISTRY}/library/alpine@{DIGEST}"
REPORT = f"{DIGEST.replace(':', '-')}.json"
# The same release for every platform, of which the image above is linux/amd64's.
INDEX = f"{ALLOWED_REGISTRY}/library/alpine@sha256:de0eb0b3f2a47ba1eb89389859a9bd88b28e82f5826b6969ad604979713c2d4f"
ARM_DIGEST = "sha256:8e37848f7b78cc19b37c74c616d919d8e50eb72f74dbc5f2c1f400debc97fae6"

_IMAGES = [
    f"{ALLOWED_REGISTRY}/library/missing-image:1",
    f"ghcr.io/acme/app@{DIGEST}",
    # Starts with an allowed name, on another host.
    f"public.ecr.aws.example.com/docker/library/alpine@{DIGEST}",
    "--server=http://example.com",
    IMAGE,
]
_PLATFORMS = ["linux/amd64", "linux/arm64", "linux/mips64le"]


class _Records:
    """In place of Seizu's database: a digest that was completed is recent, and has an SBOM."""

    def __init__(self) -> None:
        self.completed: dict[str, TrivyImageScanResult] = {}

    @activity.defn(name=FIND_RECENT_SCANS_ACTIVITY)
    async def find(self, request: TrivyRecentScansInput) -> TrivyRecentScansResult:
        known = [image for image in request.images if image.rpartition("@")[2] in self.completed]
        if not request.max_age_seconds:
            return TrivyRecentScansResult(use_sbom=known)
        return TrivyRecentScansResult(
            skipped=[
                replace(self.completed[image.rpartition("@")[2]], image=image, status=IMAGE_SKIPPED) for image in known
            ]
        )

    @activity.defn(name=RECORD_ATTEMPT_ACTIVITY)
    async def record(self, attempt: TrivyRecordAttemptInput) -> None:
        if attempt.result.status == IMAGE_COMPLETED:
            self.completed[attempt.result.digest] = attempt.result

    @activity.defn(name=DELETE_OLD_RECORDS_ACTIVITY)
    async def delete(self) -> None:
        pass


async def check(client: Client, task_queue: str) -> list[str]:
    """What the worker got wrong; empty when nothing."""
    seizu_queue = f"seizu-{uuid.uuid4()}"
    records = _Records()

    async def scan(
        images: list[str], rescan_after_seconds: int = 0, platforms: list[str] | None = None
    ) -> TrivyScanResult:
        return await client.execute_workflow(
            TrivyImageScanWorkflow.run,
            TrivyScanInput(
                scheduled_query_id="check",
                images=images,
                platforms=platforms or [],
                activity_task_queue=task_queue,
                scan_timeout_seconds=120,
                queue_wait_seconds=30,
                retry_attempts=1,
                full_scan_after_seconds=3600,
                rescan_after_seconds=rescan_after_seconds,
            ),
            id=f"check-{uuid.uuid4()}",
            task_queue=seizu_queue,
        )

    activities: list[Callable[..., Any]] = [records.find, records.record, records.delete]
    async with Worker(client, task_queue=seizu_queue, workflows=WORKFLOWS, activities=activities):
        result = await scan(_IMAGES)
        index = await scan([INDEX] * 3, platforms=_PLATFORMS)
        (again,) = (await scan([IMAGE])).images
        # Without a platform: the worker's default.
        (default,) = (await scan([INDEX], 3600)).images
        # The same digest, in a registry that is not allowed.
        recent = {image.image: image for image in (await scan([IMAGE, _IMAGES[1]], 3600)).images}
    by_name = {image.image: image for image in result.images}
    by_status = {image.platform: image for image in index.images}
    amd64, arm64, mips = (by_status.get(platform) for platform in ("linux/amd64", "linux/arm64", "linux/mips64le"))
    missing, other, lookalike, option, scanned = (by_name[image] for image in _IMAGES)
    checks = {
        "a scan with failed images completes with errors": result.status == STATUS_COMPLETED_WITH_ERRORS,
        "reports an image that does not exist": missing.status == "failed" and "could not look up" in missing.error,
        "refuses a registry that is not allowed": (other.status, "TRIVY_ALLOWED_REGISTRIES" in other.error)
        == ("refused", True),
        "refuses a host that only looks allowed": "TRIVY_ALLOWED_REGISTRIES" in lookalike.error,
        "refuses an option in place of an image": "not a container image reference" in option.error,
        "scans the image of the platform asked for": arm64 is not None
        and (arm64.image, arm64.status, arm64.digest) == (INDEX, "completed", ARM_DIGEST),
        "uses the SBOM of an index's image": amd64 is not None and (amd64.digest, amd64.from_sbom) == (DIGEST, True),
        "refuses a platform the index does not have": mips is not None
        and (mips.status, "It has: linux/amd64" in mips.error) == ("refused", True),
        "skips an index while its image's scan is recent": (default.image, default.status, default.digest)
        == (INDEX, "skipped", DIGEST),
        "scans an image after failures": scanned.status == "completed",
        "names the image's digest and report": (scanned.digest, scanned.report) == (DIGEST, REPORT),
        "scans it in full the first time": not scanned.from_sbom,
        "scans it again from its SBOM": (again.status, again.from_sbom) == ("completed", True),
        "skips it while its scan is recent": recent[IMAGE].status == "skipped",
        "shows no findings for a registry that is not allowed": (
            recent[_IMAGES[1]].status,
            recent[_IMAGES[1]].vulnerabilities,
        )
        == ("refused", {}),
        "finds the same from the SBOM": again.vulnerabilities == scanned.vulnerabilities,
    }
    for name, passed in checks.items():
        print("ok  " if passed else "FAIL", name)
    failures = [name for name, passed in checks.items() if not passed]
    if failures:
        print(result, index, again, default)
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
