import asyncio
import json
import pathlib
import stat
import sys
import threading
import time
from datetime import datetime

import pytest
from seizu_trivy_worker_plugin.payloads import TrivyAuthorizeImagesInput, TrivyImageScanInput
from temporalio.exceptions import ApplicationError
from temporalio.testing import ActivityEnvironment

from seizu_trivy_worker import activities as activities_module
from seizu_trivy_worker import process
from seizu_trivy_worker.activities import TrivyActivities, _TrivyRun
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
        self.sboms = root / "sboms"

    async def scan(
        self,
        body: str,
        image: str = IMAGE,
        timeout: int = 60,
        *,
        packages: str = "",
        use_sbom: bool = False,
        **settings: str,
    ):
        """Scan with a stub: ``packages`` for `trivy image`, ``body`` for `trivy sbom`."""
        stub = self.root / "trivy-stub"
        stub.write_text(
            f"#!/bin/sh\n{_FIND_OUTPUT}\necho $1 >>{self.root}/commands\n"
            f'if [ "$1" = image ]; then\n{packages or _write(_sbom())}\nelse\n{body or ":"}\nfi\n'
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        config = Settings(
            allowed_registries=AllowedRegistries.parse("ghcr.io/acme"),
            results_location=str(self.reports),
            trivy_bin=str(stub),
            **{"cache_dir": str(self.root / "cache"), **settings},
        )
        activities = TrivyActivities(config, DirectoryStore(str(self.reports)), DirectoryStore(str(self.sboms), "SBOM"))
        return await ActivityEnvironment().run(
            activities.scan_image, TrivyImageScanInput(image=image, timeout_seconds=timeout, use_sbom=use_sbom)
        )

    def commands(self) -> list[str]:
        """Trivy's commands since the last call."""
        log = self.root / "commands"
        commands = log.read_text().split() if log.exists() else []
        log.unlink(missing_ok=True)
        return commands

    def saved(self) -> list[pathlib.Path]:
        return [path for path in self.reports.rglob("*") if path.is_file()]


@pytest.fixture
def harness(tmp_path) -> Harness:
    return Harness(tmp_path)


def _write(report: object) -> str:
    return f"cat >\"$out\" <<'EOF'\n{json.dumps(report)}\nEOF"


def _sbom(digest: str = DIGEST) -> dict[str, object]:
    properties = [{"name": "aquasecurity:trivy:RepoDigest", "value": f"ghcr.io/acme/app@{digest}"}]
    return {"bomFormat": "CycloneDX", "metadata": {"component": {"properties": properties}}}


def _report(digest: str = DIGEST, **extra: object) -> dict[str, object]:
    return {"Metadata": {"RepoDigests": [f"ghcr.io/acme/app@{digest}"]}, **extra}


async def test_a_full_scan_saves_the_sbom_and_a_report_that_reads_as_the_images(harness):
    found = [{"Severity": "HIGH"}, {"Severity": "LOW"}]
    # As `trivy sbom` writes it, with the path of the SBOM.
    body = f"""for a in "$@"; do last="$a"; done; cat >"$out" <<EOF
{{"ArtifactName": "$last", "ArtifactType": "cyclonedx", "Metadata": {json.dumps(_report()["Metadata"])},
 "Results": [{{"Target": "$last (alpine 3.18)", "Vulnerabilities": {json.dumps(found)}}}, {{"Vulnerabilities": null}}]}}
EOF"""
    result = await harness.scan(body)
    report = _report(
        ArtifactName=IMAGE,
        ArtifactType="container_image",
        Results=[{"Target": f"{IMAGE} (alpine 3.18)", "Vulnerabilities": found}, {"Vulnerabilities": None}],
    )
    assert harness.commands() == ["image", "sbom"]
    assert (result.from_sbom, result.sbom_saved) == (False, True)
    assert datetime.fromisoformat(result.scanned_at).tzinfo is not None
    assert json.loads((harness.sboms / f"sha256-{'a' * 64}.cdx").read_text()) == _sbom()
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
    assert json.loads(saved.read_text())["Metadata"] == fixed["Metadata"]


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
        await harness.scan("", packages=f'printf "FATAL\\tError\\t{message}\\n" >&2; exit 1')
    assert (excinfo.value.type, excinfo.value.non_retryable) == ("TrivyImageRefused", True)


async def test_a_report_over_the_limit_is_refused_unread(harness):
    with pytest.raises(ApplicationError, match="is 2MB, and the limit is 1MB.*TRIVY_MAX_REPORT_SIZE") as excinfo:
        await harness.scan('head -c 2000000 /dev/zero >"$out"', max_report_size="1MB")
    assert excinfo.value.type == "TrivyImageRefused"
    assert harness.saved() == []


async def test_the_command_is_built_here(harness):
    log = harness.root / "argv"
    save = f'printf "%s\\n" "$@" >{log}.$1'
    await harness.scan(
        f"{save}; {_write(_report())}", packages=f"{save}; {_write(_sbom())}", db_repository="mirror.example.com/db"
    )
    argv = (harness.root / "argv.sbom").read_text().splitlines()
    assert argv[0] == "sbom"
    assert argv[-1].endswith("/image.cdx")
    assert {"--config=", "--ignorefile=", "--scanners=vuln", "--list-all-pkgs", "--format=json"} <= set(argv)
    assert "--db-repository=mirror.example.com/db" in argv
    argv = (harness.root / "argv.image").read_text().splitlines()
    assert argv[0] == "image"
    assert argv[-2:] == ["--", IMAGE]
    # Files in the working directory or the image can't configure it.
    assert {"--config=", "--ignorefile=", "--image-src=remote", "--timeout=60s"} <= set(argv)
    assert {f"--cache-dir={harness.root / 'cache'}", "--max-image-size=10GB"} <= set(argv)
    assert "--db-repository=mirror.example.com/db" in argv
    assert not [flag for flag in argv if flag.startswith("--java-db-repository")]


async def _options(harness: Harness, name: str, **scan: str) -> list[str]:
    """The values a scan gives one of Trivy's options."""
    log = harness.root / "argv"
    await harness.scan(_write(_report()), packages=f'printf "%s\\n" "$@" >{log}; {_write(_sbom())}', **scan)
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
        await harness.scan("", packages="exit 1")
    with pytest.raises(ApplicationError, match="another digest"):
        await harness.scan("", packages=_write(_sbom("sha256:" + "b" * 64)))
    assert await _options(harness, "max-image-size") == ["10GB"]


async def test_a_scan_needs_no_record_of_the_size(harness):
    (harness.root / "cache").write_text("a file, not a directory")
    for _ in range(2):
        assert await _options(harness, "max-image-size") == ["10GB"]


@pytest.mark.parametrize("image", ["quay.io/acme/app", "ghcr.io/other/app", "--server=http://example.com", "nginx"])
async def test_a_refused_image_never_starts_trivy(harness, image):
    marker = harness.root / "ran"
    with pytest.raises(ApplicationError) as excinfo:
        await harness.scan("", packages=f"touch {marker}", image=image)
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
    assert excinfo.value.details == ("scan_failed",)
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


@pytest.mark.parametrize("packages", ["true", 'echo "{}" >"$out"', 'echo "[]" >"$out"', _write(_sbom("../../escape"))])
async def test_an_unusable_sbom_is_a_failure_and_is_not_saved(harness, packages):
    with pytest.raises(ApplicationError) as excinfo:
        await harness.scan(_write(_report()), packages=packages)
    assert excinfo.value.type == "TrivyScanFailed"
    assert not harness.sboms.exists()


async def test_a_later_scan_can_use_the_saved_sbom_alone(harness):
    await harness.scan(_write(_report()))
    assert harness.commands() == ["image", "sbom"]
    found = _report(Results=[{"Vulnerabilities": [{"Severity": "CRITICAL"}]}])
    result = await harness.scan(_write(found), use_sbom=True)
    assert harness.commands() == ["sbom"]
    assert (result.from_sbom, result.vulnerabilities) == (True, {"CRITICAL": 1})
    (saved,) = harness.saved()
    assert json.loads(saved.read_text())["Results"] == found["Results"]


@pytest.mark.parametrize(
    "content", [None, "", '{"bomFormat": "Cyc', json.dumps(_sbom("sha256:" + "b" * 64)), " " * 1_000_001]
)
async def test_without_a_usable_sbom_the_scan_is_full(harness, content):
    harness.sboms.mkdir()
    saved = harness.sboms / f"sha256-{'a' * 64}.cdx"
    if content is not None:
        saved.write_text(content)
    result = await harness.scan(_write(_report()), use_sbom=True, max_report_size="1MB")
    assert harness.commands() == ["image", "sbom"]
    assert result.from_sbom is False
    assert json.loads(saved.read_text()) == _sbom()


async def test_a_tag_never_uses_an_sbom(harness):
    await harness.scan(_write(_report()))
    harness.commands()
    result = await harness.scan(_write(_report()), image="ghcr.io/acme/app:v1", use_sbom=True)
    assert (harness.commands(), result.from_sbom) == (["image", "sbom"], False)


async def test_a_registry_no_longer_allowed_is_refused_despite_its_sbom(harness):
    await harness.scan(_write(_report()))
    harness.commands()
    with pytest.raises(ApplicationError) as excinfo:
        await harness.scan(_write(_report()), image=f"quay.io/acme/app@{DIGEST}", use_sbom=True)
    assert (excinfo.value.type, harness.commands()) == ("TrivyImageRefused", [])


async def test_both_steps_share_the_time_limit(harness, monkeypatch):
    monkeypatch.setattr("seizu_trivy_worker.activities._TIMEOUT_GRACE_SECONDS", 0)
    started = time.monotonic()
    with pytest.raises(ApplicationError, match="did not finish within 3s"):
        await harness.scan("sleep 30", packages=f"sleep 2; {_write(_sbom())}", timeout=3)
    assert time.monotonic() - started < 6


async def test_a_saved_sbom_that_trivy_rejects_leads_to_a_full_scan(harness):
    await harness.scan(_write(_report()))
    harness.commands()
    # Only the saved one, which is under another name.
    body = f"""for a in "$@"; do last="$a"; done
case "$last" in */saved.cdx) echo partial >"$out"; printf 'FATAL\\tbad SBOM\\n' >&2; exit 1;; esac
{_write(_report())}"""
    result = await harness.scan(body, use_sbom=True)
    assert harness.commands() == ["sbom", "image", "sbom"]
    assert (result.status, result.from_sbom, result.sbom_saved) == ("completed", False, True)


async def test_a_deeply_nested_sbom_leads_to_a_full_scan(harness):
    harness.sboms.mkdir()
    (harness.sboms / f"sha256-{'a' * 64}.cdx").write_text("[" * 500_000)
    result = await harness.scan(_write(_report()), use_sbom=True)
    assert (result.status, result.from_sbom) == ("completed", False)


async def test_no_trouble_with_the_store_of_sboms_fails_a_scan(harness, monkeypatch):
    # Such as an error of a library below boto3, or a thread that cannot be started.
    def broken(*args):
        raise RuntimeError("unexpected")

    real = DirectoryStore.save
    monkeypatch.setattr(DirectoryStore, "load", broken)
    monkeypatch.setattr(
        DirectoryStore, "save", lambda self, name, path: (broken if name.endswith(".cdx") else real)(self, name, path)
    )
    result = await harness.scan(_write(_report()), use_sbom=True)
    assert (result.status, result.from_sbom, result.sbom_saved) == ("completed", False, False)
    assert harness.saved()


async def test_a_report_over_the_limit_once_rewritten_is_refused(harness):
    # Two bytes for each character as Trivy writes it, and six as JSON escapes.
    report = json.dumps(_report(Title="é" * 300_000), ensure_ascii=False)
    with pytest.raises(ApplicationError, match="is 2MB, and the limit is 1MB") as excinfo:
        await harness.scan(f"cat >\"$out\" <<'EOF'\n{report}\nEOF", max_report_size="1MB")
    assert excinfo.value.type == "TrivyImageRefused"
    assert harness.saved() == []


async def test_the_report_is_saved_when_the_sbom_cannot_be(harness):
    harness.sboms.write_text("a file, not a directory")
    result = await harness.scan(_write(_report()))
    assert (result.status, result.sbom_saved) == ("completed", False)
    assert harness.saved() == [harness.reports / result.report]


async def test_a_store_of_sboms_that_does_not_answer_is_done_without(harness, monkeypatch):
    monkeypatch.setattr("seizu_trivy_worker.activities._SBOM_LOAD_SECONDS", 0.2)
    monkeypatch.setattr("seizu_trivy_worker.activities._SBOM_SAVE_SECONDS", 0.2)
    # Only the SBOMs' store, whose files end in .cdx.
    for method in ("load", "save"):
        real = getattr(DirectoryStore, method)

        def slow(self, name, *args, real=real):
            if name.endswith(".cdx"):
                time.sleep(1)
            return real(self, name, *args)

        monkeypatch.setattr(DirectoryStore, method, slow)
    result = await harness.scan(_write(_report()), use_sbom=True)
    assert (result.status, result.from_sbom, result.sbom_saved) == ("completed", False, False)
    assert harness.saved()


@pytest.mark.parametrize("hangs", ["load", "_read_sbom", "trivy", "_finish_report"])
async def test_a_saved_sbom_takes_half_the_time_at_most(harness, monkeypatch, hangs):
    # In proportion to a limit of a minute.
    monkeypatch.setattr(process, "_TERMINATE_GRACE_SECONDS", 1.0)
    monkeypatch.setattr(process, "_DRAIN_GRACE_SECONDS", 0.1)
    monkeypatch.setattr(process, "STOP_SECONDS", 1.1)
    await harness.scan(_write(_report()))
    late = threading.Event()
    if hangs == "load":
        monkeypatch.setattr(DirectoryStore, "load", lambda *args: time.sleep(8))
    elif hangs != "trivy":
        real = getattr(activities_module, hangs)

        def slow(path, *args):
            if path.name.startswith("saved."):
                time.sleep(3)
                # Too late, and only to its own file.
                path.write_text("late")
                late.set()
                return ("", {})
            return real(path, *args)

        monkeypatch.setattr(activities_module, hangs, slow)
    log = harness.root / "full-scan-at"
    # Ignores SIGTERM, so that stopping it takes all of its time.
    stuck = 'case "$last" in */saved.cdx) trap "" TERM; while :; do sleep 0.1; done;; esac'
    full = _report(Results=[{"Vulnerabilities": [{"Severity": "LOW"}]}])
    # The full scan is still under way when the late call writes.
    body = f"""for a in "$@"; do last="$a"; done
{stuck if hangs == "trivy" else ":"}
case "$last" in */image.cdx) sleep 2;; esac; {_write(full)}"""
    started = time.time()
    result = await harness.scan(body, packages=f"date +%s.%N >{log}; {_write(_sbom())}", use_sbom=True, timeout=6)
    assert (result.status, result.from_sbom, result.vulnerabilities) == ("completed", False, {"LOW": 1})
    # Half the time, less what stopping Trivy could take when it is not running.
    assert float(log.read_text()) - started < (3.5 if hangs == "trivy" else 2.6)
    assert late.is_set() == hangs.startswith("_")
    (saved,) = harness.saved()
    assert json.loads(saved.read_text())["Results"] == full["Results"]


async def test_a_scan_too_short_to_stop_trivy_twice_is_full_at_once(harness):
    await harness.scan(_write(_report()))
    harness.commands()
    result = await harness.scan(_write(_report()), use_sbom=True, timeout=20)
    assert (harness.commands(), result.from_sbom) == (["image", "sbom"], False)


async def test_no_command_starts_after_the_time_limit(tmp_path):
    run = _TrivyRun(tmp_path, "", time.monotonic() - 1, 5)
    with pytest.raises(ApplicationError, match="did not finish within 5s"):
        await run(["touch", str(tmp_path / "ran")])
    assert not (tmp_path / "ran").exists()


async def test_images_are_authorized_as_a_scan_would(harness):
    activities = TrivyActivities(
        Settings(allowed_registries=AllowedRegistries.parse("ghcr.io/acme"), results_location=str(harness.reports)),
        DirectoryStore(str(harness.reports)),
        DirectoryStore(str(harness.sboms)),
    )
    refused = [f"quay.io/acme/app@{DIGEST}", f"ghcr.io/other/app@{DIGEST}", f"--server=x@{DIGEST}"]
    result = await ActivityEnvironment().run(
        activities.authorize_images, TrivyAuthorizeImagesInput(images=[IMAGE, *refused])
    )
    assert result.allowed == [IMAGE]
    assert list(result.refused) == refused
    assert "TRIVY_ALLOWED_REGISTRIES" in result.refused[refused[0]]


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


@pytest.mark.parametrize(
    ("scan", "reason"),
    [
        ({"image": "ghcr.io/other/app:1"}, "registry_not_allowed"),
        ({"image": "--server=x"}, "invalid_reference"),
        ({"packages": 'echo "FATAL exceeds maximum allowed size 2GB" >&2; exit 1'}, "image_too_large"),
        ({"packages": 'echo "FATAL no child with platform 01/none in index" >&2; exit 1'}, "platform_not_available"),
        ({"packages": 'head -c 1000001 /dev/zero >"$out"', "max_report_size": "1MB"}, "report_too_large"),
        # As Trivy does at its own time limit.
        ({"packages": 'sleep 1.2; echo "FATAL context deadline exceeded" >&2; exit 1', "timeout": 1}, "timed_out"),
        ({"packages": "exec sleep 30", "timeout": 1}, "timed_out"),
    ],
)
async def test_an_error_says_why_as_a_code(harness, monkeypatch, scan, reason):
    monkeypatch.setattr(activities_module, "_TIMEOUT_GRACE_SECONDS", 1)
    with pytest.raises(ApplicationError) as excinfo:
        await harness.scan("", **scan)
    assert excinfo.value.details == (reason,)
