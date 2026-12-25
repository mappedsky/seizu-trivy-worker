import asyncio
import json
import logging
from unittest.mock import AsyncMock, MagicMock

import pytest

from seizu_trivy_worker import runtime, worker
from seizu_trivy_worker.settings import Settings, size_bytes

_UNREACHABLE = RuntimeError("Failed client connect: dns error")
_REQUIRED = {"TRIVY_ALLOWED_REGISTRIES": "ghcr.io", "TRIVY_RESULTS_LOCATION": "/reports"}


def test_main_emits_single_line_json_for_worker_errors(monkeypatch, capsys):
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setattr(root, "level", root.level)
    monkeypatch.setenv("LOG_LEVEL", "WARNING")

    async def fail():
        logger = logging.getLogger("fixture")
        logger.info("below the configured level")
        logger.warning("first line\nsecond line")
        raise RuntimeError("worker failure")

    monkeypatch.setattr(worker, "_run_worker", fail)
    with pytest.raises(SystemExit) as caught:
        worker.main()

    assert caught.value.code == 1
    warning, error = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert (warning["name"], warning["levelname"], warning["message"]) == (
        "fixture",
        "WARNING",
        "first line\nsecond line",
    )
    assert error["levelname"] == "ERROR"
    assert "Traceback (most recent call last):\n" in error["exc_info"]
    assert error["exc_info"].endswith("RuntimeError: worker failure")


async def test_connect_retries_until_temporal_answers(monkeypatch):
    monkeypatch.setattr(runtime, "CONNECT_INITIAL_DELAY_SECONDS", 0.001)
    client = MagicMock()
    connect = AsyncMock(side_effect=[_UNREACHABLE, _UNREACHABLE, client])
    monkeypatch.setattr(runtime.Client, "connect", connect)
    assert await runtime._connect("temporal:7233", "default", asyncio.Event()) is client
    assert connect.await_count == 3


async def test_connect_gives_up_when_shutdown_is_requested(monkeypatch):
    connect = AsyncMock(side_effect=_UNREACHABLE)
    monkeypatch.setattr(runtime.Client, "connect", connect)
    shutdown = asyncio.Event()
    shutdown.set()
    assert await runtime._connect("temporal:7233", "default", shutdown) is None
    connect.assert_awaited_once()


async def test_shutdown_does_not_wait_for_a_stalled_connection(monkeypatch):
    canceled = asyncio.Event()

    async def stall(*_args: object, **_kwargs: object) -> None:
        try:
            await asyncio.sleep(30)
        finally:
            canceled.set()

    monkeypatch.setattr(runtime.Client, "connect", stall)
    shutdown = asyncio.Event()
    asyncio.get_running_loop().call_later(0.05, shutdown.set)
    async with asyncio.timeout(5):
        assert await runtime._connect("temporal:7233", "default", shutdown) is None
    assert canceled.is_set()


async def test_nothing_is_polled_when_shutdown_precedes_temporal(monkeypatch):
    monkeypatch.setattr(runtime, "_install_shutdown_handlers", lambda event: None)
    monkeypatch.setattr(runtime, "_connect", AsyncMock(return_value=None))
    worker_cls = MagicMock()
    monkeypatch.setattr(runtime, "Worker", worker_cls)
    await runtime.serve(
        address="a", namespace="n", task_queue="q", activities=[], max_concurrent_activities=1, started_message=""
    )
    worker_cls.assert_not_called()


@pytest.mark.parametrize("missing", sorted(_REQUIRED))
async def test_it_does_not_start_without_registries_and_a_location(monkeypatch, missing):
    for name, value in _REQUIRED.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv(missing, " ")
    serve = AsyncMock()
    monkeypatch.setattr(worker.runtime, "serve", serve)
    with pytest.raises(SystemExit, match=missing):
        await worker._run_worker()
    serve.assert_not_awaited()


@pytest.mark.parametrize("name", ["TRIVY_ALLOWED_REGISTRIES", "TRIVY_DB_REPOSITORY", "TRIVY_JAVA_DB_REPOSITORY"])
def test_a_registry_trivy_may_reach_without_tls_is_not_accepted(name):
    with pytest.raises(ValueError, match=f"{name}.*10.1.2.3:5000.*HTTP"):
        Settings.from_env({**_REQUIRED, name: "ghcr.io/acme/db,10.1.2.3:5000/db"})


async def test_a_bad_location_stops_startup(monkeypatch):
    for name, value in _REQUIRED.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("TRIVY_RESULTS_LOCATION", "gs://reports")
    with pytest.raises(SystemExit, match="TRIVY_RESULTS_LOCATION"):
        await worker._run_worker()


@pytest.mark.parametrize("name", ["TRIVY_MAX_IMAGE_SIZE", "TRIVY_MAX_REPORT_SIZE"])
@pytest.mark.parametrize("value", ["0", "0GB", "10", "10G", "-1GB", "1.5GB", "10GB --server=x"])
def test_a_bad_size_stops_startup(name, value):
    with pytest.raises(ValueError, match=name):
        Settings.from_env({**_REQUIRED, name: value})


def test_sizes_use_trivys_units():
    settings = Settings.from_env({**_REQUIRED, "TRIVY_MAX_IMAGE_SIZE": "2GB"})
    assert (settings.max_image_size, size_bytes(settings.max_image_size)) == ("2GB", 2_000_000_000)
    assert settings.max_report_size == "100MB"


def test_empty_settings_mean_their_defaults():
    settings = Settings.from_env({**_REQUIRED, "TRIVY_TASK_QUEUE": "", "TEMPORAL_ADDRESS": "t:1"})
    assert (settings.task_queue, settings.temporal_address, settings.trivy_bin) == ("seizu-trivy", "t:1", "trivy")


async def _locations(monkeypatch, **env: str) -> str:
    for name, value in {**_REQUIRED, **env}.items():
        monkeypatch.setenv(name, value)
    serve = AsyncMock()
    monkeypatch.setattr(worker.runtime, "serve", serve)
    await worker._run_worker()
    return serve.await_args.kwargs["started_message"]


async def test_sboms_go_beside_the_reports_unless_they_have_a_location(monkeypatch):
    assert "results=/reports sboms=/reports " in await _locations(monkeypatch)
    assert "results=/reports sboms=/sboms " in await _locations(monkeypatch, TRIVY_SBOM_LOCATION="/sboms")
    # The bucket's owner is only for S3.
    s3 = {"TRIVY_RESULTS_LOCATION": "s3://reports/trivy", "TRIVY_RESULTS_S3_BUCKET_OWNER": "123456789012"}
    message = await _locations(monkeypatch, TRIVY_SBOM_LOCATION="/sboms", **s3)
    assert "results=s3://reports/trivy sboms=/sboms " in message


@pytest.mark.parametrize("location", ["s3://sboms/a", "S3://sboms/a"])
async def test_the_bucket_of_sboms_must_have_the_same_owner(monkeypatch, location):
    opened = []
    real = worker.open_store
    monkeypatch.setattr(worker, "open_store", lambda *args: opened.append(args) or real(*args))
    s3 = {"TRIVY_RESULTS_LOCATION": "s3://reports/trivy", "TRIVY_RESULTS_S3_BUCKET_OWNER": "123456789012"}
    await _locations(monkeypatch, TRIVY_SBOM_LOCATION=location, **s3)
    assert opened[1][:2] == (location, "123456789012")


async def test_a_bad_sbom_location_stops_startup(monkeypatch):
    with pytest.raises(SystemExit, match="TRIVY_SBOM_LOCATION"):
        await _locations(monkeypatch, TRIVY_SBOM_LOCATION="gs://sboms")


def test_the_default_platform_is_checked_at_startup():
    assert str(Settings.from_env(_REQUIRED).default_platform) == "linux/amd64"
    arm = Settings.from_env({**_REQUIRED, "TRIVY_DEFAULT_PLATFORM": "linux/arm64/v8"})
    assert str(arm.default_platform) == "linux/arm64/v8"
    with pytest.raises(ValueError, match="TRIVY_DEFAULT_PLATFORM"):
        Settings.from_env({**_REQUIRED, "TRIVY_DEFAULT_PLATFORM": "arm64"})
