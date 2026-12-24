"""The Temporal activities: look up which images names stand for, scan one image, and say
which images may be scanned.

Security posture: a payload names an image, a platform, a time limit and whether a saved SBOM
will do, and nothing else is taken from it. The image is parsed and checked against the operator's registries
here, whatever Seizu did before; the command is built here from constants, run from
an argument list without a shell, and given only the variables it needs.

What Trivy reads is untrusted too. It runs in an empty directory of its own, with its
configuration files turned off, so nothing it unpacks can configure it.

A full scan has two steps: list the image's packages in an SBOM, then match that with
the vulnerability database. The SBOM is saved, so a later scan of the same digest can
be the second step alone, without the registry.

An image is scanned by the digest of one platform's image, which is what cartography
attaches findings to. Trivy would report on a multi-platform index under the index's own.
"""

import asyncio
import collections
import contextlib
import json
import logging
import math
import os
import pathlib
import secrets
import tempfile
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from seizu_trivy_worker_plugin.payloads import (
    AUTHORIZE_IMAGES_ACTIVITY,
    IMAGE_REFUSED,
    REPORT_NOT_SAVED,
    RESOLVE_IMAGES_ACTIVITY,
    SCAN_FAILED,
    SCAN_IMAGE_ACTIVITY,
    ScanReason,
    TrivyAuthorizeImagesInput,
    TrivyAuthorizeImagesResult,
    TrivyImageScanInput,
    TrivyImageScanResult,
    TrivyResolvedImage,
    TrivyResolveImagesInput,
    TrivyResolveImagesResult,
)
from temporalio import activity
from temporalio.exceptions import ApplicationError

from seizu_trivy_worker import process
from seizu_trivy_worker.blocking import BlockingCalls
from seizu_trivy_worker.images import ImageReference, ImageRefusedError, is_digest, parse_image
from seizu_trivy_worker.platforms import choose, requested_platform
from seizu_trivy_worker.registry import LookupFailedError, Registry
from seizu_trivy_worker.reports import FileNotSavedError, FileStore, report_name, sbom_name
from seizu_trivy_worker.settings import Settings, size_bytes
from seizu_trivy_worker.sizes import CheckedSizes

logger = logging.getLogger(__name__)

# Trivy's and krane's whole environment: how to reach registries and sign in to them. Its own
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
# The most to wait for where SBOMs are kept, which a scan can do without. Saving must fit
# in the time the workflow allows after the scan's own limit.
_SBOM_LOAD_SECONDS = 60
_SBOM_SAVE_SECONDS = 30
# Calls to the SBOMs' store that may be under way, those given up on included, and the
# same for parsing.
_MAX_SBOM_CALLS = 2
_MAX_TIMEOUT_SECONDS = 24 * 60 * 60
# Images looked up at once.
_PARALLEL_LOOKUPS = 4
_FAILURE_EXCERPT_MAX_CHARS = 2048
_INDEX_ERROR = "no child with platform "
_SIZE_ERROR = "exceeds maximum allowed size"
# Where Trivy's SBOM names the image it is of.
_SBOM_DIGEST_PROPERTY = "aquasecurity:trivy:RepoDigest"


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


def _registry_env() -> dict[str, str]:
    return {name: value for name in _PASSED_ENV if (value := os.environ.get(name))}


def _refused(message: str, reason: ScanReason) -> ApplicationError:
    return ApplicationError(message, reason, type=IMAGE_REFUSED, non_retryable=True)


def _failure(exit_code: int, output: str, reason: ScanReason = ScanReason.SCAN_FAILED) -> ApplicationError:
    """The error for a scan Trivy gave up on: refused if it would do so every time."""
    excerpt = _failure_excerpt(output)
    if _INDEX_ERROR in excerpt:
        return _refused(
            "this is a multi-platform image, and this version of Seizu does not choose a platform. Upgrade it, or"
            " name the image of one platform by its digest",
            ScanReason.PLATFORM_NOT_AVAILABLE,
        )
    if _SIZE_ERROR in excerpt:
        return _refused(
            f"{excerpt}. The Trivy worker's operator sets the limit in TRIVY_MAX_IMAGE_SIZE", ScanReason.IMAGE_TOO_LARGE
        )
    return ApplicationError(f"Trivy exited {exit_code}: {excerpt}", reason, type=SCAN_FAILED)


def _digest(repo_digest: str) -> str:
    digest = repo_digest.rpartition("@")[2]
    if not is_digest(digest):
        raise ValueError("no digest")
    return digest


def _read_sbom(path: pathlib.Path) -> str:
    """The digest of the image a whole SBOM of Trivy's describes. Raises ``ValueError`` for any other file."""
    try:
        sbom: Any = json.loads(path.read_bytes())
        properties = sbom["metadata"]["component"]["properties"]
        if sbom["bomFormat"] != "CycloneDX":
            raise ValueError("not CycloneDX")
        return _digest(next(item["value"] for item in properties if item["name"] == _SBOM_DIGEST_PROPERTY))
    except (OSError, KeyError, TypeError, AttributeError, StopIteration, RecursionError) as exc:
        raise ValueError(type(exc).__name__) from exc


def _check_size(path: pathlib.Path, max_size: str, what: str) -> None:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ApplicationError(f"Trivy wrote no {what}", type=SCAN_FAILED) from exc
    if size > size_bytes(max_size):
        raise _refused(
            f"Trivy's {what} is {size / 10**6:.0f}MB, and the limit is {max_size}. The Trivy worker's operator"
            " sets it in TRIVY_MAX_REPORT_SIZE",
            ScanReason.REPORT_TOO_LARGE,
        )


def _finish_report(path: pathlib.Path, sbom: pathlib.Path, image: ImageReference) -> tuple[str, dict[str, int]]:
    """Make the report of an SBOM read as one of its image, where Trivy names the SBOM's file.

    Returns the image's digest, and its vulnerabilities by severity.
    """
    try:
        report: Any = json.loads(path.read_bytes())
        digest = _digest(report["Metadata"]["RepoDigests"][0])
        severities: collections.Counter[str] = collections.Counter()
        for result in report.get("Results") or []:
            severities.update(str(found["Severity"]) for found in result.get("Vulnerabilities") or [])
            if "Target" in result:
                result["Target"] = result["Target"].replace(str(sbom), str(image))
        report["ArtifactName"] = str(image)
        report["ArtifactType"] = "container_image"
        path.write_text(json.dumps(report), encoding="utf-8")
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError) as exc:
        raise ApplicationError(f"Trivy wrote no usable report ({type(exc).__name__})", type=SCAN_FAILED) from exc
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


class _TrivyRun:
    """Runs Trivy commands that share a time limit.

    Trivy stops itself at ``deadline``, and is stopped ``grace`` seconds later.
    """

    def __init__(
        self, work: pathlib.Path, context: str, deadline: float, timeout_seconds: int, grace: float | None = None
    ) -> None:
        self._temporary = work / "tmp"
        self._temporary.mkdir(exist_ok=True)
        self._context = context
        self._deadline = deadline
        self._timeout_seconds = timeout_seconds
        self._grace = _TIMEOUT_GRACE_SECONDS if grace is None else grace
        self._env = _registry_env()

    @property
    def remaining(self) -> float:
        return max(0.0, self._deadline - time.monotonic())

    @property
    def timeout(self) -> str:
        """Trivy's option for the time that is left."""
        return f"--timeout={max(1, math.ceil(self.remaining))}s"

    def _timed_out(self) -> ApplicationError:
        logger.error("Trivy scan timed out: %s", self._context, extra={"type": "AUDIT"})
        return ApplicationError(
            f"Trivy did not finish within {self._timeout_seconds}s", ScanReason.TIMED_OUT, type=SCAN_FAILED
        )

    async def __call__(self, argv: list[str]) -> None:
        if not self.remaining:
            raise self._timed_out()
        outcome = await process.run(
            argv,
            env={**self._env, "TMPDIR": str(self._temporary)},
            cwd=str(self._temporary),
            timeout_seconds=self.remaining + self._grace,
            label="trivy",
        )
        if outcome.timed_out:
            raise self._timed_out()
        if outcome.exit_code != 0:
            logger.error(
                "Trivy scan failed: %s exit_code=%s", self._context, outcome.exit_code, extra={"type": "AUDIT"}
            )
            # Trivy usually stops itself at the deadline, as an error like any other.
            reason = ScanReason.SCAN_FAILED if self.remaining else ScanReason.TIMED_OUT
            raise _failure(outcome.exit_code, outcome.output_tail, reason)


class TrivyActivities:
    def __init__(self, settings: Settings, reports: FileStore, sboms: FileStore) -> None:
        self._settings = settings
        self._reports = reports
        self._sboms = sboms
        self._sbom_calls = BlockingCalls(_MAX_SBOM_CALLS)
        # Parsing what a saved SBOM led to, apart from the calls to its store.
        self._file_calls = BlockingCalls(_MAX_SBOM_CALLS)
        self._max_image_bytes = size_bytes(settings.max_image_size)
        self._checked_sizes = CheckedSizes(settings.cache_dir)
        self._registry = Registry(settings.krane_bin, settings.cache_dir, _registry_env())

    def _argv(self, command: str, output: pathlib.Path, options: list[str], target: str) -> list[str]:
        argv = [
            self._settings.trivy_bin,
            command,
            "--config=",
            "--ignorefile=",
            f"--cache-dir={self._settings.cache_dir}",
            "--offline-scan",
            f"--output={output}",
            "--no-progress",
            "--disable-telemetry",
            "--skip-version-check",
            *options,
        ]
        if self._settings.db_repository:
            argv.append(f"--db-repository={self._settings.db_repository}")
        if self._settings.java_db_repository:
            argv.append(f"--java-db-repository={self._settings.java_db_repository}")
        return [*argv, "--", target]

    def _authorize(self, name: str) -> ImageReference:
        """The image, if this worker may scan it. Raises :class:`ImageRefusedError`."""
        try:
            image = parse_image(name)
            self._settings.allowed_registries.check(image)
        except ImageRefusedError as exc:
            logger.warning("Refused an image: %s", exc)
            raise
        return image

    @activity.defn(name=AUTHORIZE_IMAGES_ACTIVITY)
    async def authorize_images(self, request: TrivyAuthorizeImagesInput) -> TrivyAuthorizeImagesResult:
        """Which images a scan would refuse, for findings that are used without one."""
        result = TrivyAuthorizeImagesResult()
        for name in request.images:
            try:
                self._authorize(name)
                result.allowed.append(name)
            except ImageRefusedError as exc:
                result.refused[name] = str(exc)
                result.reasons[name] = exc.reason
        return result

    async def _resolve(self, name: str, platform: str) -> TrivyResolvedImage:
        digest = ""
        try:
            # Before the registry is asked anything.
            image = self._authorize(name)
            wanted = requested_platform(platform)
            digest = await self._registry.digest(image)
            pinned = replace(image, version=digest)
            images = await self._registry.platform_images(pinned)
            if images is None:
                return TrivyResolvedImage(image=str(pinned), digest=digest)
            chosen = choose(images, wanted, self._settings.default_platform)
        except (ImageRefusedError, LookupFailedError) as exc:
            logger.warning("Could not choose what to scan of %.300s: %s", name, exc)
            refused = isinstance(exc, ImageRefusedError)
            reason = exc.reason if isinstance(exc, ImageRefusedError) else ScanReason.LOOKUP_FAILED
            return TrivyResolvedImage(digest=digest, error=str(exc), refused=refused, reason=reason)
        return TrivyResolvedImage(
            image=str(replace(image, version=chosen.digest)), digest=chosen.digest, platform=str(chosen.platform)
        )

    @activity.defn(name=RESOLVE_IMAGES_ACTIVITY)
    async def resolve_images(self, request: TrivyResolveImagesInput) -> TrivyResolveImagesResult:
        """The image of one platform that each name stands for, by digest, if this worker may scan it."""
        timeout_seconds = min(max(1, request.timeout_seconds), _MAX_TIMEOUT_SECONDS)
        late = TrivyResolvedImage(
            error=f"looking up this scan's images took more than {timeout_seconds}s", reason=ScanReason.LOOKUP_FAILED
        )
        # Not the fault of these: Seizu asks for them again.
        answers = [replace(late, not_reached=True)] * len(request.images)
        remaining = iter(list(enumerate(zip(request.images, request.platforms, strict=True))))

        async def resolve_remaining() -> None:
            for index, (name, platform) in remaining:
                answers[index] = late
                answers[index] = await self._resolve(name, platform)

        async with _heartbeats():
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(timeout_seconds), asyncio.TaskGroup() as tasks:
                    for _ in range(_PARALLEL_LOOKUPS):
                        tasks.create_task(resolve_remaining())
        return TrivyResolveImagesResult(answers)

    @activity.defn(name=SCAN_IMAGE_ACTIVITY)
    async def scan_image(self, scan: TrivyImageScanInput) -> TrivyImageScanResult:
        try:
            image = self._authorize(scan.image)
        except ImageRefusedError as exc:
            raise _refused(str(exc), exc.reason) from None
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
        started = time.monotonic()
        # Only a digest always names the same image. A tag can move to another one.
        pinned = image.version if is_digest(image.version) else ""
        # Everything done with a saved SBOM, stopping Trivy included, takes half the time at
        # most, which leaves the rest for a full scan.
        limit = timeout_seconds / 2 - process.STOP_SECONDS
        vulnerabilities: dict[str, int] | None = None
        if scan.use_sbom and pinned and limit >= 1:
            # Files of its own, which what is left of it may still write to.
            report = work / "saved.json"
            run = _TrivyRun(work, context, started + limit, math.ceil(limit), grace=0)
            vulnerabilities = await self._match_saved_sbom(run, image, pinned, work / "saved.cdx", report)
        from_sbom = vulnerabilities is not None
        digest = pinned
        sbom = work / "image.cdx"
        if vulnerabilities is None:
            report = work / "report.json"
            run = _TrivyRun(work, context, started + timeout_seconds, timeout_seconds)
            digest = await self._create_sbom(run, image, pinned, sbom)
            vulnerabilities = await self._match(run, image, digest, sbom, report, asyncio.to_thread)
        name = report_name(digest)
        try:
            await asyncio.to_thread(self._reports.save, name, report)
        except FileNotSavedError as exc:
            logger.exception("Could not save a report: %s name=%s location=%s", context, name, self._reports)
            raise ApplicationError(str(exc), type=REPORT_NOT_SAVED) from exc
        scanned_at = datetime.now(UTC).isoformat()
        sbom_saved = not from_sbom and await self._save_sbom(digest, sbom, context)
        duration = time.monotonic() - started
        logger.info(
            "Trivy scan completed: %s report=%s from_sbom=%s duration=%.1fs",
            context,
            name,
            from_sbom,
            duration,
            extra={"type": "AUDIT"},
        )
        return TrivyImageScanResult(
            image=scan.image,
            status="completed",
            digest=digest,
            report=name,
            vulnerabilities=vulnerabilities,
            duration_seconds=round(duration, 1),
            from_sbom=from_sbom,
            sbom_saved=sbom_saved,
            scanned_at=scanned_at,
        )

    async def _match(
        self,
        run: _TrivyRun,
        image: ImageReference,
        digest: str,
        sbom: pathlib.Path,
        report: pathlib.Path,
        in_thread: Callable[..., Awaitable[Any]],
    ) -> dict[str, int]:
        """Write the image's report from its SBOM. Returns its vulnerabilities by severity.

        ``in_thread`` runs a blocking call with its arguments.

        Also for a full scan: the report of an SBOM names some packages' versions differently
        from that of an image, and the graph should see one of the two.
        """
        await run(
            self._argv("sbom", report, ["--scanners=vuln", "--list-all-pkgs", "--format=json", run.timeout], str(sbom))
        )
        await in_thread(_check_size, report, self._settings.max_report_size, "report")
        reported, vulnerabilities = await in_thread(_finish_report, report, sbom, image)
        # Again, as written for cartography: it can be larger than Trivy's.
        await in_thread(_check_size, report, self._settings.max_report_size, "report")
        # The report replaces every other one for its digest, so it must be for this image.
        if reported != digest:
            raise ApplicationError("Trivy's report is for another digest than the image's", type=SCAN_FAILED)
        return dict(vulnerabilities)

    async def _match_saved_sbom(
        self, run: _TrivyRun, image: ImageReference, digest: str, sbom: pathlib.Path, report: pathlib.Path
    ) -> dict[str, int] | None:
        """As ``_match``, from the image's saved SBOM. None when that needs a full scan instead.

        Ends by the run's deadline, but for stopping Trivy. A call that is still running then
        can go on writing to ``sbom`` and ``report``.
        """
        max_bytes = size_bytes(self._settings.max_report_size)

        async def in_thread(call: Callable[..., Any], *args: Any) -> Any:
            return await self._file_calls.run(run.remaining, call, *args)

        try:
            async with asyncio.timeout(run.remaining):
                if not await self._sbom_calls.run(
                    _SBOM_LOAD_SECONDS, self._sboms.load, sbom_name(digest), sbom, max_bytes
                ):
                    return None
                if await in_thread(_read_sbom, sbom) != digest:
                    raise ValueError("it is for another image")
                return await self._match(run, image, digest, sbom, report, in_thread)
        except TimeoutError as exc:
            problem = str(exc) or "it took more than its share of the scan's time"
        except Exception as exc:  # noqa: BLE001 (whatever is wrong with it, a full scan does without it)
            problem = str(exc) or type(exc).__name__
        logger.warning("Scanning %s in full, as its saved SBOM is unusable: %s", digest, problem)
        return None

    async def _save_sbom(self, digest: str, sbom: pathlib.Path, context: str) -> bool:
        """Keep the SBOM for later scans. False, and logged, when it could not be saved in time."""
        name = sbom_name(digest)
        try:
            await self._sbom_calls.run(_SBOM_SAVE_SECONDS, self._sboms.save, name, sbom)
        except Exception as exc:  # noqa: BLE001 (the report is saved, so the scan has succeeded)
            # After a timeout, the call may still finish.
            logger.error(
                "Could not save an SBOM in time, so the next scan may be a full one: %s name=%s location=%s: %s",
                context,
                name,
                self._sboms,
                exc,
            )
            return False
        return True

    async def _create_sbom(self, run: _TrivyRun, image: ImageReference, pinned: str, sbom: pathlib.Path) -> str:
        """List the image's packages, from its registry. Returns its digest."""
        check_size = not (pinned and self._checked_sizes.within(pinned, self._max_image_bytes))
        options = [
            # Straight from the registry, without a container runtime.
            "--image-src=remote",
            f"--platform={_no_platform()}",
            "--format=cyclonedx",
            run.timeout,
        ]
        if check_size:
            options.append(f"--max-image-size={self._settings.max_image_size}")
        await run(self._argv("image", sbom, options, str(image)))
        await asyncio.to_thread(_check_size, sbom, self._settings.max_report_size, "SBOM")
        try:
            digest = await asyncio.to_thread(_read_sbom, sbom)
        except ValueError as exc:
            raise ApplicationError(f"Trivy wrote no usable SBOM ({exc})", type=SCAN_FAILED) from exc
        if pinned and digest != pinned:
            raise ApplicationError("Trivy's SBOM is for another digest than the image's", type=SCAN_FAILED)
        if pinned and check_size:
            self._checked_sizes.add(digest, self._max_image_bytes)
        return digest
