"""Looking up images, against a stub of krane."""

import json
import pathlib
import stat

import pytest
from seizu_trivy_worker_plugin.payloads import TrivyResolvedImage, TrivyResolveImagesInput
from temporalio.testing import ActivityEnvironment

from seizu_trivy_worker import registry
from seizu_trivy_worker.activities import TrivyActivities
from seizu_trivy_worker.images import AllowedRegistries
from seizu_trivy_worker.reports import DirectoryStore
from seizu_trivy_worker.settings import Settings

INDEX, AMD64, ARM64 = ("sha256:" + letter * 64 for letter in "abc")
_MANIFEST = json.dumps(
    {
        # More than the end of the output that is kept for errors.
        "annotations": {"padding": "x" * 50_000},
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": digest,
                "platform": {"os": "linux", "architecture": architecture},
            }
            for digest, architecture in ((AMD64, "amd64"), (ARM64, "arm64"))
        ],
    }
)


class Krane:
    def __init__(self, root: pathlib.Path) -> None:
        self._root = root

    async def resolve(self, *images: tuple[str, str], body: str = "", timeout: int = 30) -> list[TrivyResolvedImage]:
        (self._root / "manifest").write_text(_MANIFEST)
        stub = self._root / "krane"
        stub.write_text(
            f'#!/bin/sh\necho "$@" >>{self._root}/calls\nenv >{self._root}/env\n'
            + (
                body
                or f"echo 'a warning' >&2\nif [ $1 = digest ]; then echo {INDEX}; else cat {self._root}/manifest; fi"
            )
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        settings = Settings(
            allowed_registries=AllowedRegistries.parse("ghcr.io/acme"),
            results_location=str(self._root),
            krane_bin=str(stub),
            cache_dir=str(self._root / "cache"),
        )
        store = DirectoryStore(str(self._root))
        request = TrivyResolveImagesInput([name for name, _ in images], [platform for _, platform in images], timeout)
        activities = TrivyActivities(settings, store, store)
        return (await ActivityEnvironment().run(activities.resolve_images, request)).images

    def calls(self) -> list[str]:
        log = self._root / "calls"
        calls = log.read_text().splitlines() if log.exists() else []
        log.unlink(missing_ok=True)
        return calls


@pytest.fixture
def krane(tmp_path) -> Krane:
    return Krane(tmp_path)


async def test_a_name_becomes_the_digest_of_its_platforms_image(krane):
    answers = await krane.resolve(("ghcr.io/acme/app:1", ""), ("ghcr.io/acme/app:1", "linux/arm64"))
    assert answers == [
        TrivyResolvedImage(image=f"ghcr.io/acme/app@{AMD64}", digest=AMD64, platform="linux/amd64"),
        TrivyResolvedImage(image=f"ghcr.io/acme/app@{ARM64}", digest=ARM64, platform="linux/arm64"),
    ]


async def test_what_a_digest_stands_for_is_asked_once(krane):
    await krane.resolve(("ghcr.io/acme/app:1", ""))
    assert krane.calls() == ["digest -- ghcr.io/acme/app:1", f"manifest -- ghcr.io/acme/app@{INDEX}"]
    (again,) = await krane.resolve(("ghcr.io/acme/app:1", "linux/arm64"))
    assert (again.digest, krane.calls()) == (ARM64, ["digest -- ghcr.io/acme/app:1"])
    await krane.resolve((f"ghcr.io/acme/app@{INDEX}", ""))
    assert krane.calls() == []


async def test_the_image_of_one_platform_keeps_its_digest(krane):
    for _ in range(2):
        (answer,) = await krane.resolve((f"ghcr.io/acme/app@{AMD64}", "linux/arm64"), body="echo '{\"layers\": []}'")
        assert answer == TrivyResolvedImage(image=f"ghcr.io/acme/app@{AMD64}", digest=AMD64)
    assert len(krane.calls()) == 1


async def test_no_registry_is_asked_about_an_image_that_is_not_allowed(krane):
    answers = await krane.resolve(
        ("ghcr.io/other/app:1", ""), ("--insecure", ""), ("ghcr.io/acme/app:1", "not a platform")
    )
    assert [(answer.image, answer.refused) for answer in answers] == [("", True)] * 3
    assert "TRIVY_ALLOWED_REGISTRIES" in answers[0].error
    assert [answer.reason for answer in answers] == ["registry_not_allowed", "invalid_reference", "invalid_reference"]
    assert krane.calls() == []


async def test_a_missing_platform_is_refused_with_the_digest_it_was_missing_from(krane):
    (answer,) = await krane.resolve(("ghcr.io/acme/app:1", "linux/s390x"))
    assert (answer.image, answer.digest, answer.refused) == ("", INDEX, True)
    assert answer.reason == "platform_not_available"
    assert "It has: linux/amd64, linux/arm64" in answer.error


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("echo 'log' >&2; echo 'Error: GET https://ghcr.io: DENIED' >&2; exit 1", "look up the image: GET.*DENIED$"),
        ("echo no-digest", "no usable digest"),
        (f"if [ $1 = digest ]; then echo {INDEX}; else echo '<html>'; fi", "manifest is not usable"),
    ],
)
async def test_an_answer_that_is_not_usable_can_be_tried_again(krane, body, reason):
    (answer,) = await krane.resolve(("ghcr.io/acme/app:1", ""), body=body)
    assert (answer.image, answer.refused, answer.reason) == ("", False, "lookup_failed")
    with pytest.raises(AssertionError, match=reason):
        raise AssertionError(answer.error)


async def test_every_image_has_an_answer_when_time_runs_out(krane):
    body = f'case "$*" in *slow*) sleep 30;; esac; if [ $1 = digest ]; then echo {AMD64}; else echo "{{}}"; fi'
    images = [("ghcr.io/acme/app:1", ""), *((f"ghcr.io/acme/slow:{number}", "") for number in range(6))]
    answers = await krane.resolve(*images, body=body, timeout=2)
    assert answers[0].digest == AMD64
    assert all("more than 2s" in answer.error and not answer.refused for answer in answers[1:])


async def test_one_registry_that_does_not_answer_fails_its_image_alone(krane, monkeypatch):
    monkeypatch.setattr(registry, "_LOOKUP_SECONDS", 0.5)
    body = f'case "$*" in *slow*) sleep 30;; esac; if [ $1 = digest ]; then echo {AMD64}; else echo "{{}}"; fi'
    slow, fast = await krane.resolve(("ghcr.io/acme/slow:1", ""), ("ghcr.io/acme/app:1", ""), body=body)
    assert "did not answer" in slow.error and fast.digest == AMD64


async def test_krane_gets_only_what_it_needs(krane, monkeypatch, tmp_path):
    monkeypatch.setenv("TRIVY_PASSWORD", "secret")
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    monkeypatch.setenv("DOCKER_CONFIG", "/etc/trivy/docker")
    await krane.resolve(("ghcr.io/acme/app:1", ""))
    environment = (tmp_path / "env").read_text()
    assert "DOCKER_CONFIG=/etc/trivy/docker" in environment and "secret" not in environment
