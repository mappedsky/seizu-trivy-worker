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
from collections.abc import Mapping
from dataclasses import asdict, replace

from seizu_trivy_worker_plugin.payloads import ScanReason

from seizu_trivy_worker import process
from seizu_trivy_worker.azure_registry import AzureSignIn
from seizu_trivy_worker.images import ImageReference, ImageRefusedError, is_digest
from seizu_trivy_worker.platforms import Index, Platform, PlatformImage, read_index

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


class _KnownDigests:
    """A small file for each digest, kept with Trivy's cache: what `read_index` found."""

    def __init__(self, cache_dir: str) -> None:
        self._directory = pathlib.Path(cache_dir) / "seizu-indexes"

    def _path(self, digest: str) -> pathlib.Path:
        return self._directory / f"{digest.replace(':', '-')}.json"

    def get(self, digest: str) -> tuple[list[PlatformImage] | None] | None:
        """What the digest stands for, in a tuple. None if that is not known."""
        try:
            content = json.loads(self._path(digest).read_bytes())
            if content is None:
                return (None,)
            return ([PlatformImage(item["digest"], Platform(**item["platform"])) for item in content],)
        except OSError, ValueError, KeyError, TypeError:
            return None

    def add(self, digest: str, images: list[PlatformImage] | None) -> None:
        partial = self._directory / f".{uuid.uuid4().hex}.partial"
        try:
            self._directory.mkdir(parents=True, exist_ok=True)
            try:
                partial.write_text(json.dumps(None if images is None else [asdict(image) for image in images]))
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

    async def platform_images(self, image: ImageReference) -> list[PlatformImage] | None:
        """The images in the index that ``image`` names by digest. None if it is the image of one platform."""
        if known := self._known.get(image.version):
            return known[0]
        index = await self._index(image)
        images = None if index is None else index.images + await self._nested_images(image, index.nested)
        self._known.add(image.version, images)
        return images

    async def _index(self, image: ImageReference) -> Index | None:
        manifest = await self._krane("manifest", image)
        if f"sha256:{hashlib.sha256(manifest).hexdigest()}" != image.version:
            raise LookupFailedError("the registry's manifest does not match its digest, or is of a type too old")
        try:
            return read_index(manifest)
        except ValueError as exc:
            raise LookupFailedError(f"the image's manifest is not usable ({exc})") from exc

    async def _nested_images(self, image: ImageReference, digests: list[str]) -> list[PlatformImage]:
        """The images in the indexes that an index lists. Raises :class:`ImageRefusedError` if there are too many."""
        images: list[PlatformImage] = []
        seen: set[str] = set()
        depth = 0
        while level := [digest for digest in dict.fromkeys(digests) if digest not in seen]:
            depth += 1
            seen.update(level)
            if depth > _MAX_DEPTH or len(seen) > _MAX_NESTED:
                raise ImageRefusedError(
                    f"this multi-platform image holds more than {_MAX_NESTED} others, or nests them more than"
                    f" {_MAX_DEPTH} deep, which is not supported. Name the image of one platform by its digest",
                    ScanReason.PLATFORM_NOT_AVAILABLE,
                )
            digests = []
            for digest in level:
                if index := await self._index(replace(image, version=digest)):
                    images += index.images
                    digests += index.nested
        return images
