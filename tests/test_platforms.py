import json

import pytest

from seizu_trivy_worker.images import ImageRefusedError
from seizu_trivy_worker.platforms import (
    Platform,
    PlatformImage,
    choose,
    parse_platform,
    read_index,
    requested_platform,
)

_IMAGE = "application/vnd.oci.image.manifest.v1+json"
_INDEX = "application/vnd.oci.image.index.v1+json"
AMD64 = Platform("linux", "amd64")


def _digest(name: str) -> str:
    return "sha256:" + name.encode().hex().ljust(64, "0")


def _entry(name: str, **extra: object) -> dict[str, object]:
    platform = dict(zip(("os", "architecture", "variant"), name.split("/"), strict=False))
    return {"mediaType": _IMAGE, "digest": _digest(name), "platform": platform, **extra}


def _index(*entries: dict[str, object], **extra: object) -> bytes:
    return json.dumps({"mediaType": _INDEX, "manifests": entries, **extra}).encode()


def _images(*names: str) -> list[PlatformImage]:
    listed = read_index(_index(*(_entry(name) for name in names)))
    assert listed is not None
    return [image for image in listed if isinstance(image, PlatformImage)]


def test_an_index_gives_only_the_images_of_platforms_and_other_indexes():
    index = read_index(
        _index(
            _entry("linux/riscv64", mediaType=_INDEX),
            _entry("linux/amd64"),
            # A build attestation.
            _entry("unknown/unknown"),
            _entry("linux/arm64", mediaType=_INDEX),
            _entry("linux/arm64", mediaType=_INDEX, digest="sha256:../../etc"),
            _entry("linux/arm", digest="sha256:../../etc"),
            _entry("linux/arm", digest=None),
            _entry("linux/s390x", platform=None),
            _entry("linux/--insecure"),
        )
    )
    assert index == [_digest("linux/riscv64"), PlatformImage(_digest("linux/amd64"), AMD64), _digest("linux/arm64")]


@pytest.mark.parametrize("media_type", [None, "application/vnd.docker.distribution.manifest.list.v2+json"])
def test_docker_lists_and_indexes_without_a_type_are_indexes(media_type):
    content = {"manifests": [_entry("linux/amd64")], **({"mediaType": media_type} if media_type else {})}
    assert read_index(json.dumps(content).encode()) == [PlatformImage(_digest("linux/amd64"), AMD64)]


def test_the_image_of_one_platform_is_no_index():
    assert read_index(json.dumps({"mediaType": _IMAGE, "layers": []}).encode()) is None
    assert read_index(json.dumps({"schemaVersion": 1, "fsLayers": []}).encode()) is None


@pytest.mark.parametrize(
    "manifest",
    [
        b"",
        b"<html>",
        b"[]",
        b"null",
        b"{}",
        b'{"manifests": 1}',
        b'{"manifests": {}}',
        b'{"manifests": [1]}',
        b"[" * 100_000,
    ],
)
def test_what_is_neither_is_an_error(manifest):
    with pytest.raises(ValueError):
        read_index(manifest)


@pytest.mark.parametrize(
    ("wanted", "expected"),
    [
        ("linux/amd64", "linux/amd64"),
        ("linux/arm64", "linux/arm64/v8"),
        ("linux/arm64/v8", "linux/arm64/v8"),
        ("linux/arm/v7", "linux/arm/v7"),
        # Any variant, when it is not known.
        ("linux/arm", "linux/arm/v6"),
        ("windows/amd64", "windows/amd64"),
        ("", "linux/amd64"),
    ],
)
def test_the_image_of_the_platform_is_chosen(wanted, expected):
    images = _images("linux/amd64/v3", "linux/amd64", "linux/arm/v6", "linux/arm/v7", "linux/arm64/v8", "windows/amd64")
    assert choose(images, requested_platform(wanted, AMD64), AMD64).digest == _digest(expected)


def test_the_only_platform_is_scanned_unless_another_was_asked_for():
    images = _images("linux/arm64")
    assert choose(images, None, AMD64) == images[0]
    with pytest.raises(ImageRefusedError, match="none for linux/amd64. It has: linux/arm64$"):
        choose(images, AMD64, AMD64)


def test_a_missing_platform_is_refused_with_those_there_are():
    images = _images("linux/arm/v7", "linux/arm64")
    with pytest.raises(ImageRefusedError, match="none for linux/arm/v6. It has: linux/arm/v7, linux/arm64"):
        choose(images, Platform("linux", "arm", "v6"), AMD64)
    with pytest.raises(ImageRefusedError, match="TRIVY_DEFAULT_PLATFORM.*linux/arm/v7, linux/arm64"):
        choose(images, None, AMD64)
    with pytest.raises(ImageRefusedError, match="no platform"):
        choose([], None, AMD64)


def test_a_variant_that_was_asked_for_is_not_replaced_by_another():
    with pytest.raises(ImageRefusedError, match="none for linux/amd64/v1. It has: linux/amd64/v3"):
        choose(_images("linux/amd64/v3"), requested_platform("linux/amd64/v1", AMD64), AMD64)
    (image,) = _images("linux/arm64")
    assert choose([image], requested_platform("linux/arm64/v8", AMD64), AMD64) == image


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", None),
        ("unknown/unknown", None),
        ("linux/unknown", None),
        ("unknown/arm64", "linux/arm64"),
        ("unknown/amd64", "linux/amd64"),
        ("windows/unknown", "windows/amd64"),
        ("linux/arm/unknown", "linux/arm"),
    ],
)
def test_what_the_graph_does_not_know_of_a_platform_is_left_to_the_worker(value, expected):
    platform = requested_platform(value, AMD64)
    assert (platform and str(platform)) == expected


@pytest.mark.parametrize(
    "value", ["linux", "linux/", "/amd64", "Linux/amd64", "linux/amd64/v1/x", "--os/amd64", "a b/c"]
)
def test_a_malformed_platform_is_refused(value):
    with pytest.raises(ValueError):
        parse_platform(value)
    with pytest.raises(ImageRefusedError, match="is not a platform"):
        requested_platform(value, AMD64)
