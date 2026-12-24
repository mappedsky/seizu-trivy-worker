"""Asks a registry which image a name stands for, with krane.

krane is built on the registry library Trivy uses, and signs in to registries the same
ways, except to Azure's (`azure_registry.py`). A manifest is checked here against the digest
it was asked for by: for an old type, krane believes the registry.

What a digest stands for never changes, so it is remembered, and a scan that comes round
again asks only where its tags point. Registries limit how often a manifest is downloaded.
"""

import base64
import hashlib
import json
import logging
import os
import pathlib
import tempfile
import uuid
from collections import deque
from collections.abc import Mapping
from dataclasses import asdict, replace
from typing import Any

from seizu_trivy_worker_plugin.payloads import ScanReason

from seizu_trivy_worker import process
from seizu_trivy_worker.azure_registry import AzureSignIn
from seizu_trivy_worker.images import ImageReference, ImageRefusedError, is_digest
from seizu_trivy_worker.platforms import Platform, PlatformImage, choose, read_index

logger = logging.getLogger(__name__)

_LOOKUP_SECONDS = 60.0
# Above the 4 MB that registries are expected to accept.
_MAX_MANIFEST_BYTES = 8 * 10**6
_ERROR_MAX_CHARS = 1024
# Indexes in an index: how many are read, and how deep. Each is a request to the registry.
_MAX_NESTED = 16
_MAX_DEPTH = 3


class LookupFailedError(RuntimeError):
    """The registry gave no usable answer, and may give one later. Its text is shown to users."""


def _nests_too_much() -> ImageRefusedError:
    return ImageRefusedError(
        f"this multi-platform image holds more than {_MAX_NESTED} others, or nests them more than {_MAX_DEPTH} deep,"
        " which is not supported. Name the image of one platform by its digest",
        ScanReason.PLATFORM_NOT_AVAILABLE,
    )


def _platform_image(item: Any) -> PlatformImage:
    return PlatformImage(item["digest"], Platform(**item["platform"]))


class _KnownDigests:
    """A small file for each digest, kept with Trivy's cache: what `read_index` found."""

    def __init__(self, cache_dir: str) -> None:
        self._directory = pathlib.Path(cache_dir) / "seizu-indexes"

    def _path(self, digest: str) -> pathlib.Path:
        return self._directory / f"{digest.replace(':', '-')}.json"

    def get(self, digest: str) -> tuple[list[PlatformImage | str] | None] | None:
        """What the digest's manifest lists, in a tuple. None if that is not known."""
        try:
            content = json.loads(self._path(digest).read_bytes())
            if content is None:
                return (None,)
            return ([item if isinstance(item, str) else _platform_image(item) for item in content],)
        except OSError, ValueError, KeyError, TypeError:
            return None

    def add(self, digest: str, listed: list[PlatformImage | str] | None) -> None:
        partial = self._directory / f".{uuid.uuid4().hex}.partial"
        try:
            self._directory.mkdir(parents=True, exist_ok=True)
            try:
                items = None if listed is None else [item if isinstance(item, str) else asdict(item) for item in listed]
                partial.write_text(json.dumps(items))
                os.replace(partial, self._path(digest))
            finally:
                partial.unlink(missing_ok=True)
        except OSError as exc:
            # The next scan only asks again.
            logger.warning("Could not remember what %s stands for: %s", digest, exc)


class Registry:
    def __init__(self, krane_bin: str, cache_dir: str, env: Mapping[str, str]) -> None:
        self._krane_bin = krane_bin
        self._env = env
        self._known = _KnownDigests(cache_dir)
        self._azure = AzureSignIn()

    async def _krane(self, command: str, image: ImageReference) -> bytes:
        if credentials := await self._azure.credentials(image.registry):
            try:
                return await self._run(command, image, credentials)
            except LookupFailedError as exc:
                # As Trivy does, try what else there is.
                logger.info("Looking up %s again without the Azure identity: %s", image, exc)
        return await self._run(command, image)

    async def _run(self, command: str, image: ImageReference, credentials: tuple[str, str] | None = None) -> bytes:
        try:
            return await self._output(command, image, credentials)
        except OSError as exc:
            # Such as a full disk. The reason without the path, which is this worker's own.
            logger.error("Could not run krane for %s: %s", image, exc)
            raise LookupFailedError(f"the Trivy worker could not run the lookup: {exc.strerror or exc}") from exc

    async def _output(self, command: str, image: ImageReference, credentials: tuple[str, str] | None) -> bytes:
        with tempfile.TemporaryDirectory(prefix="krane-", ignore_cleanup_errors=True) as work:
            output = pathlib.Path(work) / "output"
            env = {**self._env, "TMPDIR": work}
            if credentials:
                auth = base64.b64encode(":".join(credentials).encode()).decode()
                (pathlib.Path(work) / "config.json").write_text(json.dumps({"auths": {image.registry: {"auth": auth}}}))
                env["DOCKER_CONFIG"] = work
            outcome = await process.run(
                [self._krane_bin, command, "--", str(image)],
                env=env,
                cwd=work,
                timeout_seconds=_LOOKUP_SECONDS,
                label="krane",
                stdout=output,
            )
            if outcome.timed_out:
                raise LookupFailedError(f"the registry did not answer within {_LOOKUP_SECONDS:.0f}s")
            if outcome.exit_code != 0:
                _, marker, message = outcome.output_tail.rpartition("Error: ")
                reason = (message if marker else outcome.output_tail).strip()
                raise LookupFailedError(f"could not look up the image: {reason[:_ERROR_MAX_CHARS]}")
            if output.stat().st_size > _MAX_MANIFEST_BYTES:
                raise LookupFailedError("the image's manifest is too large")
            return output.read_bytes()

    async def digest(self, image: ImageReference) -> str:
        """The digest of what the name stands for, now: an index or the image of one platform."""
        if is_digest(image.version):
            return image.version
        digest = (await self._krane("digest", image)).decode("utf-8", errors="replace").strip()
        if not is_digest(digest):
            raise LookupFailedError("the registry gave no usable digest")
        return digest

    async def platform_image(
        self, image: ImageReference, wanted: Platform | None, default: Platform
    ) -> PlatformImage | None:
        """The image to scan of the index that ``image`` names by digest. None if it is one platform's image itself.

        Reads the indexes it lists as they come, up to the platform's image. One that cannot be
        read matters only if the image is not found elsewhere.
        """
        listed = await self._listed(image)
        if listed is None:
            return None
        images: list[PlatformImage] = []
        unread: Exception | None = None
        seen = {image.version}
        platform = (wanted or default).listed()
        entries = deque((entry, 1) for entry in listed)
        while entries:
            entry, depth = entries.popleft()
            if isinstance(entry, PlatformImage):
                images.append(entry)
                if entry.platform == platform:
                    break
            elif entry not in seen:
                if depth > _MAX_DEPTH or len(seen) > _MAX_NESTED:
                    unread = unread or _nests_too_much()
                    continue
                seen.add(entry)
                try:
                    nested = await self._listed(replace(image, version=entry))
                except LookupFailedError as exc:
                    # Before a refusal: it may work later.
                    unread = exc
                    continue
                if nested is None:
                    unread = LookupFailedError("the image's index lists an image as another index")
                    continue
                entries.extendleft((inner, depth + 1) for inner in reversed(nested))
        return choose(images, wanted, default, unread)

    async def _listed(self, image: ImageReference) -> list[PlatformImage | str] | None:
        """What `read_index` finds in the manifest that ``image`` names by digest."""
        if known := self._known.get(image.version):
            return known[0]
        manifest = await self._krane("manifest", image)
        if f"sha256:{hashlib.sha256(manifest).hexdigest()}" != image.version:
            raise LookupFailedError("the registry's manifest does not match its digest, or is of a type too old")
        try:
            listed = read_index(manifest)
        except ValueError as exc:
            raise LookupFailedError(f"the image's manifest is not usable ({exc})") from exc
        self._known.add(image.version, listed)
        return listed
