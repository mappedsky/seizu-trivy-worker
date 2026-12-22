"""The Temporal activity worker: ``python -m seizu_trivy_worker.worker``.

Registers one activity. The workflow that calls it belongs to
seizu-trivy-worker-plugin and runs in Seizu's own Temporal worker. README.md lists
the environment variables.
"""

import asyncio
import logging
import os

from seizu_trivy_worker import __version__, runtime
from seizu_trivy_worker.activities import TrivyActivities
from seizu_trivy_worker.reports import open_store
from seizu_trivy_worker.settings import Settings

# Trivy locks its cache, so scans sharing one would wait for each other.
MAX_CONCURRENT_SCANS = 1


async def _run_worker() -> None:
    try:
        settings = Settings.from_env(os.environ)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    try:
        store = open_store(settings.results_location, settings.results_bucket_owner)
    except ValueError as exc:
        raise SystemExit(f"TRIVY_RESULTS_LOCATION or TRIVY_RESULTS_S3_BUCKET_OWNER: {exc}") from None
    await runtime.serve(
        address=settings.temporal_address,
        namespace=settings.temporal_namespace,
        task_queue=settings.task_queue,
        activities=[TrivyActivities(settings, store).scan_image],
        max_concurrent_activities=MAX_CONCURRENT_SCANS,
        started_message=(
            f"Trivy worker started: version={__version__} results={store}"
            f" allowed_registries={settings.allowed_registries}"
        ),
    )


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    asyncio.run(_run_worker())


if __name__ == "__main__":
    main()
