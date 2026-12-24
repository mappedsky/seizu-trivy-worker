"""Which image of a multi-platform index to scan.

An index lists the image of each platform by digest. It comes from a registry, so nothing
in it is trusted: a digest is checked before use, and the image is then fetched by it.
"""

import json
import re
from dataclasses import dataclass
from typing import Any

from seizu_trivy_worker_plugin.payloads import ScanReason

from seizu_trivy_worker.images import ImageRefusedError, is_digest

_PART = r"[a-z0-9][a-z0-9_.-]{0,31}"
_PLATFORM = re.compile(rf"({_PART})/({_PART})(?:/({_PART}))?")
_INDEX_TYPES = frozenset(
    {"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"}
)
_IMAGE_TYPES = frozenset(
    {"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"}
)
# What an image can be without its variant.
_DEFAULT_VARIANTS = {"arm64": "v8", "amd64": "v1"}
_UNKNOWN = "unknown"
_MAX_LISTED = 20


@dataclass(frozen=True)
class Platform:
    os: str
    architecture: str
    variant: str = ""

    def __str__(self) -> str:
        return "/".join(part for part in (self.os, self.architecture, self.variant) if part)


@dataclass(frozen=True)
class PlatformImage:
    """The image of one platform in an index."""

    digest: str
    platform: Platform


def parse_platform(value: str) -> Platform:
    """Read a platform such as ``linux/arm64`` or ``linux/arm/v7``. Raises ``ValueError``."""
    match = _PLATFORM.fullmatch(value)
    if not match:
        raise ValueError(f"{value[:100]!r} is not a platform. Name one as os/architecture, such as linux/arm64")
    platform = Platform(match[1], match[2], match[3] or "")
    # The same platform, which an index may name either way.
    if platform.variant == _DEFAULT_VARIANTS.get(platform.architecture):
        return Platform(platform.os, platform.architecture)
    return platform


def requested_platform(value: str) -> Platform | None:
    """The platform a scan asks for. None if it does not say, or the graph did not know a part of it.

    Raises :class:`ImageRefusedError`.
    """
    if not value or _UNKNOWN in value.split("/"):
        return None
    try:
        return parse_platform(value)
    except ValueError as exc:
        raise ImageRefusedError(str(exc), ScanReason.INVALID_REFERENCE) from None


def _nested_index(entry: Any) -> str | None:
    """The digest of an entry that is an index itself."""
    digest = str(entry.get("digest"))
    return digest if entry.get("mediaType") in _INDEX_TYPES and is_digest(digest) else None


def _platform_image(entry: Any) -> PlatformImage | None:
    """An entry of an index. None unless it is the image of a platform, such as for a build attestation."""
    if entry.get("mediaType") not in _IMAGE_TYPES or not is_digest(str(entry.get("digest"))):
        return None
    described = entry.get("platform") or {}
    parts = [described.get("os"), described.get("architecture"), described.get("variant")]
    if _UNKNOWN in parts:
        return None
    try:
        return PlatformImage(entry["digest"], parse_platform("/".join(str(part) for part in parts if part)))
    except ValueError:
        return None


def read_index(manifest: bytes) -> list[PlatformImage | str] | None:
    """What an index lists, in its order: images, and the digests of other indexes. None if it is an image itself.

    Raises ``ValueError`` if it is neither.
    """
    try:
        content: Any = json.loads(manifest)
        # Optional in an OCI index.
        if content.get("mediaType") in _INDEX_TYPES or ("manifests" in content and "mediaType" not in content):
            entries = content["manifests"]
            return [listed for entry in entries if (listed := _nested_index(entry) or _platform_image(entry))]
        if "manifests" in content:
            raise ValueError("an index of an unknown type")
    except (KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ValueError(type(exc).__name__) from exc
    return None


def choose(
    images: list[PlatformImage], wanted: Platform | None, default: Platform, unread: Exception | None = None
) -> PlatformImage:
    """The image to scan of those in an index. Raises :class:`ImageRefusedError` if there is none.

    When no platform is asked for, the default one's, or the only one. ``unread`` is why the
    index may hold others: raised instead, unless the platform is among ``images``.
    """
    platform = wanted or default
    same = [
        image
        for image in images
        if (image.platform.os, image.platform.architecture) == (platform.os, platform.architecture)
    ]
    exact = [image for image in same if image.platform.variant == platform.variant]
    # Without a variant any will do, such as the arm/v7 image of a cluster known to be arm.
    if found := exact or ([] if platform.variant else same):
        return found[0]
    if unread:
        raise unread
    if wanted is None and len(images) == 1:
        return images[0]
    names = list(dict.fromkeys(str(image.platform) for image in images))
    listed = ", ".join(names[:_MAX_LISTED]) + (", …" if len(names) > _MAX_LISTED else "")
    reason = (
        f"this multi-platform image has none for {wanted}"
        if wanted
        else f"this multi-platform image has none for {default}, the Trivy worker's TRIVY_DEFAULT_PLATFORM, and the"
        " scan names no other"
    )
    raise ImageRefusedError(f"{reason}. It has: {listed or 'no platform'}", ScanReason.PLATFORM_NOT_AVAILABLE)
