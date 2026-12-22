"""The Temporal activity that scans one image.

Security posture: a payload names an image and a time limit, and nothing else is
taken from it. The image is parsed and checked against the operator's registries
here, whatever Seizu did before; the command is built here from constants, run from
an argument list without a shell, and given only the variables it needs.

What Trivy reads is untrusted too. It runs in an empty directory of its own, with its
configuration files turned off, so nothing it unpacks can configure it.
"""

import asyncio
import collections
import contextlib
import json
import logging
import os
import pathlib
import secrets
import tempfile
from collections.abc import AsyncIterator
from typing import Any

from seizu_trivy_worker_plugin.payloads import (
    IMAGE_REFUSED,
    REPORT_NOT_SAVED,
    SCAN_FAILED,
    SCAN_IMAGE_ACTIVITY,
    TrivyImageScanInput,
    TrivyImageScanResult,
)
from temporalio import activity
from temporalio.exceptions import ApplicationError

from seizu_trivy_worker import process
from seizu_trivy_worker.images import ImageReference, ImageRefusedError, is_digest, parse_image
from seizu_trivy_worker.reports import ReportNotSavedError, ReportStore, report_name
from seizu_trivy_worker.settings import Settings, size_bytes
from seizu_trivy_worker.sizes import CheckedSizes

logger = logging.getLogger(__name__)

# Trivy's whole environment: how to reach registries and sign in to them. Its own
# TRIVY_* variables are options, so they are never passed on. TRIVY_USERNAME and
# TRIVY_PASSWORD would be sent to every registry.
_PASSED_ENV = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    # Registries with a username and password.
    "DOCKER_CONFIG",
    # Amazon ECR.
    "AWS_PROFILE",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_EC2_METADATA_DISABLED",
    "AWS_EC2_METADATA_SERVICE_ENDPOINT",
    # Google Artifact Registry.
    "GOOGLE_APPLICATION_CREDENTIALS",
    # Azure Container Registry.
    "AZURE_CLIENT_ID",
    "AZURE_TENANT_ID",
    "AZURE_CLIENT_SECRET",
    "AZURE_FEDERATED_TOKEN_FILE",
    "AZURE_AUTHORITY_HOST",
)
_HEARTBEAT_INTERVAL_SECONDS = 30.0
# Trivy stops itself at the time limit; this is how much longer it is given to.
_TIMEOUT_GRACE_SECONDS = 15
_MAX_TIMEOUT_SECONDS = 24 * 60 * 60
_FAILURE_EXCERPT_MAX_CHARS = 2048
_INDEX_ERROR = "no child with platform "
_SIZE_ERROR = "exceeds maximum allowed size"


def _no_platform() -> str:
    """A platform that no index has.

    Trivy ignores it for the image of one platform, and fails on a multi-platform index,
    which it would otherwise scan one platform of and report under the index's digest.
    Cartography matches findings to the image of one platform. An index names its own
    platforms, so this must be impossible to guess: never a constant.
    """
    return f"{secrets.token_hex(16)}/none"


def _failure_excerpt(output: str) -> str:
    """Trivy's own error, or the end of its output when it gave none."""
    _, marker, message = output.rpartition("FATAL")
    return message.strip()[:_FAILURE_EXCERPT_MAX_CHARS] if marker else output.strip()[-_FAILURE_EXCERPT_MAX_CHARS:]


def _refused(message: str) -> ApplicationError:
    return ApplicationError(message, type=IMAGE_REFUSED, non_retryable=True)


def _failure(exit_code: int, output: str) -> ApplicationError:
    """The error for a scan Trivy gave up on: refused if it would do so every time."""
    excerpt = _failure_excerpt(output)
    if _INDEX_ERROR in excerpt:
        return _refused(
            "this is a multi-platform image. Name the image of one platform by its digest, which is what"
            " cartography attaches findings to"
        )
    if _SIZE_ERROR in excerpt:
        return _refused(f"{excerpt}. The Trivy worker's operator sets the limit in TRIVY_MAX_IMAGE_SIZE")
    return ApplicationError(f"Trivy exited {exit_code}: {excerpt}", type=SCAN_FAILED)


def _read_report(path: pathlib.Path, max_size: str) -> tuple[str, dict[str, int]]:
    """The digest the report is for, and its vulnerabilities by severity."""
    try:
        size = path.stat().st_size
        if size > size_bytes(max_size):
            raise _refused(
                f"Trivy's report is {size / 10**6:.0f}MB, and the limit is {max_size}. The Trivy worker's operator"
                " sets it in TRIVY_MAX_REPORT_SIZE"
            )
        report: Any = json.loads(path.read_bytes())
        repo_digests = report["Metadata"]["RepoDigests"]
        digest = repo_digests[0].rpartition("@")[2]
        severities = collections.Counter(
            str(vulnerability["Severity"])
            for result in report.get("Results") or []
            for vulnerability in result.get("Vulnerabilities") or []
        )
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        raise ApplicationError(f"Trivy wrote no usable report ({type(exc).__name__})", type=SCAN_FAILED) from exc
    if not is_digest(digest):
        raise ApplicationError("Trivy's report does not name the image's digest", type=SCAN_FAILED)
    return digest, dict(severities)


@contextlib.asynccontextmanager
async def _heartbeats() -> AsyncIterator[None]:
    """Time-based, not output-based: Trivy is silent while it downloads layers."""

    async def _beat() -> None:
        while True:
            activity.heartbeat()
            await asyncio.sleep(_HEARTBEAT_INTERVAL_SECONDS)

    task = asyncio.create_task(_beat())
    try:
        yield
    finally:
        task.cancel()


class TrivyActivities:
    def __init__(self, settings: Settings, store: ReportStore) -> None:
        self._settings = settings
        self._store = store
        self._max_image_bytes = size_bytes(settings.max_image_size)
        self._checked_sizes = CheckedSizes(settings.cache_dir)

    def _argv(
        self, image: ImageReference, output: pathlib.Path, timeout_seconds: int, *, check_size: bool
    ) -> list[str]:
        argv = [
            self._settings.trivy_bin,
            "image",
            "--config=",
            "--ignorefile=",
            f"--cache-dir={self._settings.cache_dir}",
            # Straight from the registry, without a container runtime.
            "--image-src=remote",
            f"--platform={_no_platform()}",
            "--scanners=vuln",
            "--list-all-pkgs",
            "--offline-scan",
            "--format=json",
            f"--output={output}",
            f"--timeout={timeout_seconds}s",
            "--no-progress",
            "--disable-telemetry",
            "--skip-version-check",
        ]
        if check_size:
            argv.append(f"--max-image-size={self._settings.max_image_size}")
        if self._settings.db_repository:
            argv.append(f"--db-repository={self._settings.db_repository}")
        if self._settings.java_db_repository:
            argv.append(f"--java-db-repository={self._settings.java_db_repository}")
        return [*argv, "--", str(image)]

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scan_image(self, scan: TrivyImageScanInput) -> TrivyImageScanResult:
        try:
            image = parse_image(scan.image)
            self._settings.allowed_registries.check(image)
        except ImageRefusedError as exc:
            logger.warning("Refused an image: %s", exc)
            raise _refused(str(exc)) from None
        timeout_seconds = min(max(1, scan.timeout_seconds), _MAX_TIMEOUT_SECONDS)
        async with _heartbeats():
            # Also Trivy's temporary directory, so that a stopped scan leaves nothing.
            with tempfile.TemporaryDirectory(prefix="trivy-scan-", ignore_cleanup_errors=True) as work:
                return await self._scan(scan, image, pathlib.Path(work), timeout_seconds)

    async def _scan(
        self, scan: TrivyImageScanInput, image: ImageReference, work: pathlib.Path, timeout_seconds: int
    ) -> TrivyImageScanResult:
        info = activity.info()
        context = f"image={image} workflow={info.workflow_id} attempt={info.attempt}"
        logger.info("Starting Trivy scan: %s timeout=%ss", context, timeout_seconds, extra={"type": "AUDIT"})
        temporary = work / "tmp"
        temporary.mkdir()
        output = work / "report.json"
        env = {name: value for name in _PASSED_ENV if (value := os.environ.get(name))}
        # Only a digest always names the same image. A tag can move to a larger one.
        pinned = is_digest(image.version)
        check_size = not (pinned and self._checked_sizes.within(image.version, self._max_image_bytes))
        outcome = await process.run(
            self._argv(image, output, timeout_seconds, check_size=check_size),
            env={**env, "TMPDIR": str(temporary)},
            cwd=str(temporary),
            timeout_seconds=timeout_seconds + _TIMEOUT_GRACE_SECONDS,
            label="trivy",
        )
        if outcome.timed_out:
            logger.error("Trivy scan timed out: %s", context, extra={"type": "AUDIT"})
            raise ApplicationError(f"Trivy did not finish within {timeout_seconds}s", type=SCAN_FAILED)
        if outcome.exit_code != 0:
            logger.error("Trivy scan failed: %s exit_code=%s", context, outcome.exit_code, extra={"type": "AUDIT"})
            raise _failure(outcome.exit_code, outcome.output_tail)
        digest, vulnerabilities = await asyncio.to_thread(_read_report, output, self._settings.max_report_size)
        # The report replaces every other one for its digest, so it must be for this image.
        if pinned and digest != image.version:
            raise ApplicationError("Trivy's report is for another digest than the image's", type=SCAN_FAILED)
        if pinned and check_size:
            self._checked_sizes.add(digest, self._max_image_bytes)
        name = report_name(digest)
        try:
            await asyncio.to_thread(self._store.save, name, output)
        except ReportNotSavedError as exc:
            logger.exception("Could not save a report: %s report=%s location=%s", context, name, self._store)
            raise ApplicationError(str(exc), type=REPORT_NOT_SAVED) from exc
        logger.info(
            "Trivy scan completed: %s report=%s duration=%.1fs",
            context,
            name,
            outcome.duration_seconds,
            extra={"type": "AUDIT"},
        )
        return TrivyImageScanResult(
            image=scan.image,
            status="completed",
            digest=digest,
            report=name,
            vulnerabilities=vulnerabilities,
            duration_seconds=round(outcome.duration_seconds, 1),
        )
