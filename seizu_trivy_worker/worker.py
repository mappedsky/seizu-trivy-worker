"""The Temporal activity worker: ``python -m seizu_trivy_worker.worker``.

Registers three activities. The workflow that calls them belongs to
seizu-trivy-worker-plugin and runs in Seizu's own Temporal worker. README.md lists
the environment variables.
"""

import asyncio
import json
import logging
import os

from seizu_trivy_worker import __version__, runtime
from seizu_trivy_worker.activities import TrivyActivities
from seizu_trivy_worker.reports import open_store
from seizu_trivy_worker.settings import Settings

logger = logging.getLogger(__name__)

# Trivy locks its cache, so scans sharing one would wait for each other.
MAX_CONCURRENT_SCANS = 1


async def _run_worker() -> None:
    try:
        settings = Settings.from_env(os.environ)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    try:
        reports = open_store(settings.results_location, settings.results_bucket_owner)
    except ValueError as exc:
        raise SystemExit(f"TRIVY_RESULTS_LOCATION or TRIVY_RESULTS_S3_BUCKET_OWNER: {exc}") from None
    sbom_location = settings.sbom_location or settings.results_location
    try:
        owner = "" if sbom_location.startswith("/") else settings.results_bucket_owner
        sboms = open_store(sbom_location, owner, "SBOM")
    except ValueError as exc:
        raise SystemExit(f"TRIVY_SBOM_LOCATION: {exc}") from None
    trivy = TrivyActivities(settings, reports, sboms)
    await runtime.serve(
        address=settings.temporal_address,
        namespace=settings.temporal_namespace,
        task_queue=settings.task_queue,
        activities=[trivy.scan_image, trivy.authorize_images, trivy.resolve_images],
        max_concurrent_activities=MAX_CONCURRENT_SCANS,
        started_message=(
            f"Trivy worker started: version={__version__} results={reports} sboms={sboms}"
            f" allowed_registries={settings.allowed_registries}"
        ),
    )


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        event = {
            "asctime": self.formatTime(record),
            "levelname": record.levelname,
            "name": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            event["exc_info"] = self.formatException(record.exc_info)
        if record.stack_info:
            event["stack_info"] = self.formatStack(record.stack_info)
        return json.dumps(event)


def main() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(_JsonFormatter())
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), handlers=[handler])
    try:
        asyncio.run(_run_worker())
    except Exception:
        logger.exception("Trivy worker stopped unexpectedly")
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
