"""Image references, and which of them this worker may scan.

Scanning an image sends this worker's credentials to the registry it names, and
connects to whatever host that is. References come from a graph query, so only images
in registries the operator listed are scanned.

This does not limit where Trivy connects: a listed registry names the hosts that sign
Trivy in and serve layers. Only the network can limit those (README.md).
"""

import ipaddress
import re
from dataclasses import dataclass

from seizu_trivy_worker_plugin.payloads import ScanReason

_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[0-9]{1,5})?")
_REPOSITORY = re.compile(r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*")
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_MAX_NAME_CHARS = 255
_DOCKER_HUB = "docker.io"
_DOCKER_HUB_ALIASES = frozenset({"index.docker.io", "registry-1.docker.io"})


class ImageRefusedError(ValueError):
    """The image may not be scanned. Its text is shown to users."""

    def __init__(self, message: str, reason: ScanReason) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class ImageReference:
    """A checked reference that always names its registry."""

    registry: str
    repository: str
    # A tag or a digest. With both, the digest decides and the tag is dropped.
    version: str

    def __str__(self) -> str:
        separator = "@" if is_digest(self.version) else ":"
        return f"{self.registry}/{self.repository}{separator}{self.version}"


def is_digest(value: str) -> bool:
    return _DIGEST.fullmatch(value) is not None


def may_use_http(host: str) -> bool:
    """Whether Trivy falls back to plain HTTP for a registry, sending credentials with it.

    Its registry library does so for local names and private addresses, with no option to
    turn it off.
    """
    name = host.partition(":")[0]
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name).is_private
    except ValueError:
        return False


def require_https(host: str) -> None:
    """Raise ``ValueError`` if Trivy may reach the registry without TLS."""
    if may_use_http(host):
        raise ValueError(
            f"{host} is a local name or a private address, for which Trivy falls back to plain HTTP and"
            " sends credentials with it. Use a DNS name with a certificate"
        )


def _split_registry(name: str) -> tuple[str, str]:
    """The registry and repository, as Docker reads a name that may omit the first."""
    first, slash, rest = name.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        return (_DOCKER_HUB if first in _DOCKER_HUB_ALIASES else first), rest
    return _DOCKER_HUB, name


def parse_image(value: str) -> ImageReference:
    """Read a reference such as ``registry.example.com/app@sha256:…``.

    Raises :class:`ImageRefusedError` if it is not one.
    """
    refused = ImageRefusedError(f"{value[:200]!r} is not a container image reference", ScanReason.INVALID_REFERENCE)
    name, at, digest = value.partition("@")
    if at and not is_digest(digest):
        raise refused
    tag = "latest"
    head, colon, tail = name.rpartition(":")
    # A colon before a slash belongs to the registry's port.
    if colon and "/" not in tail:
        name, tag = head, tail
        if not _TAG.fullmatch(tag):
            raise refused
    registry, repository = _split_registry(name)
    if registry == _DOCKER_HUB and "/" not in repository:
        repository = f"library/{repository}"
    if len(name) > _MAX_NAME_CHARS or not _HOST.fullmatch(registry) or not _REPOSITORY.fullmatch(repository):
        raise refused
    return ImageReference(registry=registry, repository=repository, version=digest or tag)


@dataclass(frozen=True)
class AllowedRegistries:
    """The registries, or parts of them, whose images may be scanned."""

    # (registry, repository prefix); an empty prefix is the whole registry.
    entries: tuple[tuple[str, str], ...]

    @classmethod
    def parse(cls, value: str) -> AllowedRegistries:
        """Read a comma-separated list of ``host[:port][/repository/prefix]``."""
        entries: list[tuple[str, str]] = []
        for item in (part.strip().rstrip("/") for part in value.split(",")):
            if not item:
                continue
            host, _, prefix = item.partition("/")
            if not _HOST.fullmatch(host) or (prefix and not _REPOSITORY.fullmatch(prefix)):
                raise ValueError(
                    f"{item!r} is not a registry. Name each as host[:port], optionally with the start of a"
                    " repository name, without a scheme or a wildcard"
                )
            require_https(host)
            entries.append((_DOCKER_HUB if host in _DOCKER_HUB_ALIASES else host, prefix))
        if not entries:
            raise ValueError("at least one registry must be listed")
        return cls(tuple(dict.fromkeys(entries)))

    def check(self, image: ImageReference) -> None:
        """Raise :class:`ImageRefusedError` unless ``image`` is in a listed registry."""
        for registry, prefix in self.entries:
            if image.registry == registry and (not prefix or f"{image.repository}/".startswith(f"{prefix}/")):
                return
        raise ImageRefusedError(
            f"{image.registry}/{image.repository} is not in a registry this Trivy worker may scan."
            " Its operator lists them in TRIVY_ALLOWED_REGISTRIES",
            ScanReason.REGISTRY_NOT_ALLOWED,
        )

    def __str__(self) -> str:
        return ",".join(f"{registry}/{prefix}" if prefix else registry for registry, prefix in self.entries)
