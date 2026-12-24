"""Seizu's workflow, from the plugin, against this worker's activity."""

import json
import pathlib

import check_scan
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from seizu_trivy_worker.activities import TrivyActivities
from seizu_trivy_worker.images import AllowedRegistries
from seizu_trivy_worker.reports import open_store
from seizu_trivy_worker.settings import Settings

_SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "scripts"


async def test_the_plugins_workflow_runs_on_this_worker(tmp_path):
    settings = Settings(
        allowed_registries=AllowedRegistries.parse(check_scan.ALLOWED_REGISTRY),
        results_location=str(tmp_path),
        trivy_bin=str(_SCRIPTS / "trivy_stub.sh"),
        krane_bin=str(_SCRIPTS / "krane_stub.sh"),
        cache_dir=str(tmp_path / "cache"),
    )
    store = open_store(settings.results_location)
    activities = TrivyActivities(settings, store, store)
    async with await WorkflowEnvironment.start_local() as env:
        async with Worker(
            env.client,
            task_queue="trivy",
            activities=[activities.scan_image, activities.authorize_images, activities.resolve_images],
        ):
            assert await check_scan.check(env.client, "trivy") == []
    assert json.loads((tmp_path / check_scan.REPORT).read_text())["ArtifactType"] == "container_image"
