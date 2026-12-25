"""Image pinning and worker settings shared with the plugin."""

import pathlib
import re

from seizu_trivy_worker_plugin.payloads import TrivyScanInput

from seizu_trivy_worker.settings import Settings

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_DOCKERFILE = (_ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_every_image_is_pinned_by_digest():
    images = re.findall(r"^(?:FROM|# syntax=)\s*(\S+)", _DOCKERFILE, re.MULTILINE)
    assert images
    assert all(re.search(r"@sha256:[0-9a-f]{64}$", image) for image in images)


def test_both_sides_poll_the_same_queue_by_default():
    assert Settings.task_queue == TrivyScanInput(scheduled_query_id="").activity_task_queue
