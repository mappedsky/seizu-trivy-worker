import asyncio
import json
import pathlib
import stat
import sys
import time

import pytest
from seizu_trivy_worker_plugin.payloads import TrivyImageScanInput
from temporalio.exceptions import ApplicationError
from temporalio.testing import ActivityEnvironment

from seizu_trivy_worker import process
from seizu_trivy_worker.activities import TrivyActivities
from seizu_trivy_worker.images import AllowedRegistries
from seizu_trivy_worker.reports import DirectoryStore
from seizu_trivy_worker.settings import Settings

DIGEST = "sha256:" + "a" * 64
IMAGE = f"ghcr.io/acme/app@{DIGEST}"
_FIND_OUTPUT = 'for a in "$@"; do case "$a" in --output=*) out="${a#--output=}";; esac; done; '


class Harness:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self.reports = root / "reports"

    async def scan(self, body: str, image: str = IMAGE, timeout: int = 20, **settings: str):
        stub = self.root / "trivy-stub"
        stub.write_text(f"#!/bin/sh\n{_FIND_OUTPUT}\n{body}\n")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        config = Settings(
            allowed_registries=AllowedRegistries.parse("ghcr.io/acme"),
            results_location=str(self.reports),
            trivy_bin=str(stub),
            **{"cache_dir": str(self.root / "cache"), **settings},
        )
        activities = TrivyActivities(config, DirectoryStore(str(self.reports)))
        return await ActivityEnvironment().run(
            activities.scan_image, TrivyImageScanInput(image=image, timeout_seconds=timeout)
        )

    def saved(self) -> list[pathlib.Path]:
        return [path for path in self.reports.rglob("*") if path.is_file()]


@pytest.fixture
def harness(tmp_path) -> Harness:
    return Harness(tmp_path)


def _write(report: object) -> str:
    return f"cat >\"$out\" <<'EOF'\n{json.dumps(report)}\nEOF"


def _report(digest: str = DIGEST, **extra: object) -> dict[str, object]:
    return {"Metadata": {"RepoDigests": [f"ghcr.io/acme/app@{digest}"]}, **extra}


async def test_a_scan_saves_trivys_report_unchanged(harness):
    report = _report(
        Results=[{"Vulnerabilities": [{"Severity": "HIGH"}, {"Severity": "LOW"}]}, {"Vulnerabilities": None}]
    )
    result = await harness.scan(_write(report))
    assert (result.status, result.image, result.digest) == ("completed", IMAGE, DIGEST)
    assert result.vulnerabilities == {"HIGH": 1, "LOW": 1}
    (saved,) = harness.saved()
    assert saved == harness.reports / result.report
    assert json.loads(saved.read_text()) == report


async def test_a_tag_is_saved_under_the_digest_it_resolved_to(harness):
    result = await harness.scan(_write(_report()), image="ghcr.io/acme/app:v1")
    assert result.digest == DIGEST
    assert result.report == f"sha256-{'a' * 64}.json"


async def test_a_mirrored_image_has_one_report_which_the_last_scan_replaces(harness):
    await harness.scan(_write(_report(Results=[{"Vulnerabilities": [{"Severity": "HIGH"}]}])))
    fixed = {"Metadata": {"RepoDigests": [f"ghcr.io/acme/mirror@{DIGEST}"]}, "Results": []}
    await harness.scan(_write(fixed), image=f"ghcr.io/acme/mirror@{DIGEST}")
    (saved,) = harness.saved()
    assert json.loads(saved.read_text()) == fixed


async def test_a_report_for_another_digest_is_not_saved(harness):
    with pytest.raises(ApplicationError, match="another digest"):
        await harness.scan(_write(_report("sha256:" + "b" * 64)))
    assert harness.saved() == []


@pytest.mark.parametrize(
    ("message", "reason"),
    [
        ("remote error: no child with platform 0123/none in index ghcr.io/acme/app:v1", "multi-platform"),
        ("compressed image size 3.42GB exceeds maximum allowed size 2GB", "3.42GB.*TRIVY_MAX_IMAGE_SIZE"),
    ],
)
async def test_an_image_trivy_would_never_scan_is_refused(harness, message, reason):
    with pytest.raises(ApplicationError, match=reason) as excinfo:
        await harness.scan(f'printf "FATAL\\tError\\t{message}\\n" >&2; exit 1')
    assert (excinfo.value.type, excinfo.value.non_retryable) == ("TrivyImageRefused", True)


async def test_a_report_over_the_limit_is_refused_unread(harness):
    with pytest.raises(ApplicationError, match="is 2MB, and the limit is 1MB.*TRIVY_MAX_REPORT_SIZE") as excinfo:
        await harness.scan('head -c 2000000 /dev/zero >"$out"', max_report_size="1MB")
    assert excinfo.value.type == "TrivyImageRefused"
    assert harness.saved() == []


async def test_the_command_is_built_here(harness):
    log = harness.root / "argv"
    await harness.scan(f'printf "%s\\n" "$@" >{log}; {_write(_report())}', db_repository="mirror.example.com/db")
    argv = log.read_text().splitlines()
    assert argv[0] == "image"
    assert argv[-2:] == ["--", IMAGE]
    # Files in the working directory or the image can't configure it.
    assert {"--config=", "--ignorefile=", "--image-src=remote", "--timeout=20s"} <= set(argv)
    assert {f"--cache-dir={harness.root / 'cache'}", "--max-image-size=10GB"} <= set(argv)
    assert "--db-repository=mirror.example.com/db" in argv
    assert not [flag for flag in argv if flag.startswith("--java-db-repository")]


async def _options(harness: Harness, name: str, **scan: str) -> list[str]:
    """The values a scan gives one of Trivy's options."""
    log = harness.root / "argv"
    await harness.scan(f'printf "%s\\n" "$@" >{log}; {_write(_report())}', **scan)
    return [line.partition("=")[2] for line in log.read_text().splitlines() if line.startswith(f"--{name}=")]


async def test_an_index_cannot_know_the_platform_trivy_is_asked_for(harness):
    (first,), (second,) = [await _options(harness, "platform") for _ in range(2)]
    assert first != second
    # With no system, or "*", Trivy takes the first one the index has.
    assert len(first.partition("/")[0]) == 32


async def test_a_digest_within_the_size_limit_is_not_measured_again(harness):
    assert await _options(harness, "max-image-size", max_image_size="2GB") == ["2GB"]
    assert await _options(harness, "max-image-size", max_image_size="2GB") == []
    assert await _options(harness, "max-image-size", max_image_size="3GB") == []
    # It passed 2GB, which says nothing about 1GB.
    assert await _options(harness, "max-image-size", max_image_size="1GB") == ["1GB"]


async def test_a_tag_is_always_measured(harness):
    for _ in range(2):
        assert await _options(harness, "max-image-size", image="ghcr.io/acme/app:v1") == ["10GB"]


async def test_an_image_that_was_not_accepted_is_measured_again(harness):
    with pytest.raises(ApplicationError):
        await harness.scan("exit 1")
    with pytest.raises(ApplicationError):
        await harness.scan(_write(_report("sha256:" + "b" * 64)))
    assert await _options(harness, "max-image-size") == ["10GB"]


async def test_a_scan_needs_no_record_of_the_size(harness):
    (harness.root / "cache").write_text("a file, not a directory")
    for _ in range(2):
        assert await _options(harness, "max-image-size") == ["10GB"]


@pytest.mark.parametrize("image", ["quay.io/acme/app", "ghcr.io/other/app", "--server=http://example.com", "nginx"])
async def test_a_refused_image_never_starts_trivy(harness, image):
    marker = harness.root / "ran"
    with pytest.raises(ApplicationError) as excinfo:
        await harness.scan(f"touch {marker}", image=image)
    assert (excinfo.value.type, excinfo.value.non_retryable) == ("TrivyImageRefused", True)
    assert not marker.exists()


async def test_trivy_gets_registry_credentials_and_nothing_else(harness, monkeypatch):
    log = harness.root / "env"
    monkeypatch.setenv("AWS_ROLE_ARN", "role")
    monkeypatch.setenv("DOCKER_CONFIG", "/docker")
    for name in ("TRIVY_USERNAME", "TRIVY_INSECURE", "TRIVY_RESULTS_LOCATION", "AWS_ENDPOINT_URL_S3", "OTHER_SECRET"):
        monkeypatch.setenv(name, "must-not-leak")
    await harness.scan(f"env >{log}; {_write(_report())}")
    text = log.read_text()
    assert "AWS_ROLE_ARN=role" in text
    assert "DOCKER_CONFIG=/docker" in text
    assert "must-not-leak" not in text


async def test_trivys_own_error_is_reported(harness):
    with pytest.raises(ApplicationError) as excinfo:
        await harness.scan('echo "INFO noise"; printf "FATAL\\tunable to find the image\\n" >&2; exit 1')
    assert excinfo.value.type == "TrivyScanFailed"
    assert not excinfo.value.non_retryable
    assert str(excinfo.value).endswith("Trivy exited 1: unable to find the image")
    assert harness.saved() == []


@pytest.mark.parametrize(
    "body",
    [
        "true",
        'echo "not json" >"$out"',
        'echo "[]" >"$out"',
        'echo "{}" >"$out"',
        _write({"Metadata": {"RepoDigests": []}}),
        _write({"Metadata": {"RepoDigests": ["ghcr.io/acme/app@../../escape"]}}),
    ],
)
async def test_an_unusable_report_is_a_failure_and_is_not_saved(harness, body):
    with pytest.raises(ApplicationError) as excinfo:
        await harness.scan(body)
    assert excinfo.value.type == "TrivyScanFailed"
    assert harness.saved() == []


async def test_a_report_that_cannot_be_saved_has_its_own_error(harness):
    harness.reports.write_text("a file, not a directory")
    with pytest.raises(ApplicationError) as excinfo:
        await harness.scan(_write(_report()))
    assert excinfo.value.type == "TrivyReportNotSaved"


async def test_a_scan_past_its_limit_is_stopped_with_its_children(harness, monkeypatch):
    monkeypatch.setattr("seizu_trivy_worker.activities._TIMEOUT_GRACE_SECONDS", 0)
    late = harness.root / "late"
    started = time.monotonic()
    with pytest.raises(ApplicationError, match="did not finish within 1s"):
        await harness.scan(f"(sleep 3; touch {late}) & sleep 30", timeout=1)
    assert time.monotonic() - started < 10
    await asyncio.sleep(2.5)
    assert not late.exists()


async def test_a_canceled_command_is_stopped(tmp_path):
    marker = tmp_path / "late"
    task = asyncio.create_task(
        process.run(
            ["/bin/sh", "-c", f"sleep 1; touch {marker}"],
            env={"PATH": "/usr/bin:/bin"},
            cwd=str(tmp_path),
            timeout_seconds=30,
            label="test",
        )
    )
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(1.2)
    assert not marker.exists()


async def test_a_child_that_keeps_the_output_open_does_not_outlast_the_limit(tmp_path):
    late = tmp_path / "late"
    started = time.monotonic()
    result = await process.run(
        ["/bin/sh", "-c", f"(sleep 4; touch {late}) & echo done"],
        env={"PATH": "/usr/bin:/bin"},
        cwd=str(tmp_path),
        timeout_seconds=1,
        label="test",
    )
    assert (result.timed_out, result.output_tail) == (True, "done\n")
    assert time.monotonic() - started < 3
    await asyncio.sleep(3.5)
    assert not late.exists()


async def test_a_child_out_of_reach_does_not_outlast_the_limit(tmp_path):
    """One in a session of its own survives the stop, and still holds the output."""
    started = time.monotonic()
    result = await process.run(
        [sys.executable, "-c", "import subprocess; subprocess.Popen(['sleep', '8'], start_new_session=True)"],
        env={"PATH": "/usr/bin:/bin"},
        cwd=str(tmp_path),
        timeout_seconds=1,
        label="test",
    )
    assert result.timed_out
    assert time.monotonic() - started < 6
