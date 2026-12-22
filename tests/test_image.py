"""What the Dockerfile, the package versions and the plugin must agree on."""

import pathlib
import re
import tomllib

from seizu_trivy_worker_plugin.payloads import TrivyScanInput

from seizu_trivy_worker import __version__
from seizu_trivy_worker.settings import Settings

_ROOT = pathlib.Path(__file__).resolve().parents[1]
_DOCKERFILE = (_ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_the_version_starts_with_the_images_trivy():
    pyproject = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__
    assert re.fullmatch(r"\d+\.\d+\.\d+(\.\d+)?", __version__)
    trivy = ".".join(__version__.split(".")[:3])
    assert f"FROM ghcr.io/aquasecurity/trivy:{trivy}@sha256:" in _DOCKERFILE


def test_every_image_is_pinned_by_digest():
    images = re.findall(r"^(?:FROM|# syntax=)\s*(\S+)", _DOCKERFILE, re.MULTILINE)
    assert images
    assert all(re.search(r"@sha256:[0-9a-f]{64}$", image) for image in images)


def test_both_sides_poll_the_same_queue_by_default():
    assert Settings.task_queue == TrivyScanInput(scheduled_query_id="").activity_task_queue
