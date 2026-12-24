"""Looking up images, against a stub of krane."""

import base64
import errno
import hashlib
import json
import pathlib
import stat

import pytest
from seizu_trivy_worker_plugin.payloads import TrivyResolvedImage, TrivyResolveImagesInput
from temporalio.testing import ActivityEnvironment

from seizu_trivy_worker import azure_registry, registry
from seizu_trivy_worker.activities import TrivyActivities
from seizu_trivy_worker.images import AllowedRegistries
from seizu_trivy_worker.reports import DirectoryStore
from seizu_trivy_worker.settings import Settings


def _digest(content: str) -> str:
    return f"sha256:{hashlib.sha256(content.encode()).hexdigest()}"


_IMAGE = '{"layers": []}'
_SHOW_IMAGE = f"printf %s '{_IMAGE}'"
_OCI_INDEX = "application/vnd.oci.image.index.v1+json"
AMD64, ARM64 = _digest(_IMAGE), "sha256:" + "c" * 64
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
INDEX = _digest(_MANIFEST)


def _index(*images: tuple[str, str], nested: tuple[str, ...] = ()) -> str:
    entries = [
        {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": digest,
            "platform": {"os": "linux", "architecture": architecture},
        }
        for digest, architecture in images
    ]
    entries += [{"mediaType": _OCI_INDEX, "digest": digest} for digest in nested]
    return json.dumps({"mediaType": _OCI_INDEX, "manifests": entries})


class Krane:
    def __init__(self, root: pathlib.Path) -> None:
        self._root = root

    async def resolve(
        self, *images: tuple[str, str], body: str = "", timeout: int = 30, allowed: str = "ghcr.io/acme"
    ) -> list[TrivyResolvedImage]:
        self.serve(_MANIFEST, _IMAGE)
        stub = self._root / "krane"
        stub.write_text(
            f'#!/bin/sh\necho "$@" >>{self._root}/calls\nenv >{self._root}/env\n'
            + (
                body
                or f"echo 'a warning' >&2\nif [ $1 = digest ]; then echo {INDEX}; else cat {self._root}/${{3#*@}}; fi"
            )
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        settings = Settings(
            allowed_registries=AllowedRegistries.parse(allowed),
            results_location=str(self._root),
            krane_bin=str(stub),
            cache_dir=str(self._root / "cache"),
        )
        store = DirectoryStore(str(self._root))
        request = TrivyResolveImagesInput([name for name, _ in images], [platform for _, platform in images], timeout)
        activities = TrivyActivities(settings, store, store)
        return (await ActivityEnvironment().run(activities.resolve_images, request)).images

    def serve(self, *manifests: str) -> None:
        for manifest in manifests:
            (self._root / _digest(manifest)).write_text(manifest)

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
        (answer,) = await krane.resolve((f"ghcr.io/acme/app@{AMD64}", "linux/arm64"), body=f"printf %s '{_IMAGE}'")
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
        (f"if [ $1 = digest ]; then echo {_digest('<html>')}; else printf '<html>'; fi", "manifest is not usable"),
        # krane believes the registry about a signed manifest of schema 1.
        (f"if [ $1 = digest ]; then echo {INDEX}; else echo '{{}}'; fi", "does not match its digest"),
    ],
)
async def test_an_answer_that_is_not_usable_can_be_tried_again(krane, body, reason):
    (answer,) = await krane.resolve(("ghcr.io/acme/app:1", ""), body=body)
    assert (answer.image, answer.refused, answer.reason) == ("", False, "lookup_failed")
    with pytest.raises(AssertionError, match=reason):
        raise AssertionError(answer.error)


async def test_every_image_has_an_answer_when_time_runs_out(krane):
    body = (
        f"case \"$*\" in *slow*) sleep 30;; esac; if [ $1 = digest ]; then echo {AMD64}; else printf %s '{_IMAGE}'; fi"
    )
    images = [("ghcr.io/acme/app:1", ""), *((f"ghcr.io/acme/slow:{number}", "") for number in range(6))]
    answers = await krane.resolve(*images, body=body, timeout=2)
    assert answers[0].digest == AMD64
    assert all("more than 2s" in answer.error and not answer.refused for answer in answers[1:])
    # Four at once: those it had begun with, and those it never got to.
    assert [answer.not_reached for answer in answers] == [False] * 5 + [True] * 2


async def test_one_registry_that_does_not_answer_fails_its_image_alone(krane, monkeypatch):
    monkeypatch.setattr(registry, "_LOOKUP_SECONDS", 0.5)
    body = (
        f"case \"$*\" in *slow*) sleep 30;; esac; if [ $1 = digest ]; then echo {AMD64}; else printf %s '{_IMAGE}'; fi"
    )
    slow, fast = await krane.resolve(("ghcr.io/acme/slow:1", ""), ("ghcr.io/acme/app:1", ""), body=body)
    assert "did not answer" in slow.error and fast.digest == AMD64


async def test_a_lookup_this_worker_has_no_room_for_fails_its_image_alone(krane, monkeypatch):
    run = registry.process.run

    async def full(argv, **options):
        if "ghcr.io/acme/full:1" in argv:
            raise OSError(errno.ENOSPC, "No space left on device", "/work/krane-1")
        return await run(argv, **options)

    monkeypatch.setattr(registry.process, "run", full)
    failed, fine = await krane.resolve(("ghcr.io/acme/full:1", ""), ("ghcr.io/acme/app:1", ""))
    assert (failed.reason, fine.digest) == ("lookup_failed", AMD64)
    assert "No space left" in failed.error and "/work" not in failed.error


async def test_krane_gets_only_what_it_needs(krane, monkeypatch, tmp_path):
    monkeypatch.setenv("TRIVY_PASSWORD", "secret")
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    monkeypatch.setenv("DOCKER_CONFIG", "/etc/trivy/docker")
    await krane.resolve(("ghcr.io/acme/app:1", ""))
    environment = (tmp_path / "env").read_text()
    assert "DOCKER_CONFIG=/etc/trivy/docker" in environment and "secret" not in environment


async def test_a_manifest_that_is_not_its_digests_is_not_remembered(krane):
    other = _index((ARM64, "amd64"))
    name = f"ghcr.io/acme/app@{INDEX}"
    (answer,) = await krane.resolve((name, ""), body=f"printf %s '{other}'")
    assert (answer.image, answer.reason) == ("", "lookup_failed")
    (answer,) = await krane.resolve((name, ""))
    assert answer.digest == AMD64


async def test_the_indexes_in_an_index_are_searched_too(krane):
    inner = _index((ARM64, "arm64"))
    middle = _index(nested=(_digest(inner),))
    outer = _index((AMD64, "amd64"), nested=(_digest(middle), _digest(inner)))
    krane.serve(inner, middle, outer)
    name = f"ghcr.io/acme/app@{_digest(outer)}"
    answers = await krane.resolve((name, "linux/arm64"), (name, "linux/s390x"))
    assert (answers[0].digest, answers[0].platform) == (ARM64, "linux/arm64")
    assert "It has: linux/amd64, linux/arm64" in answers[1].error
    krane.calls()
    await krane.resolve((name, "linux/arm64"))
    assert krane.calls() == []


async def test_a_nested_index_that_cannot_be_read_is_not_a_missing_platform(krane):
    outer = _index((AMD64, "amd64"), nested=("sha256:" + "d" * 64,))
    krane.serve(outer)
    name = f"ghcr.io/acme/app@{_digest(outer)}"
    (answer,) = await krane.resolve((name, "linux/arm64"))
    assert (answer.refused, answer.reason) == (False, "lookup_failed")


async def test_an_image_listed_as_an_index_is_not_a_missing_platform(krane):
    outer = _index((ARM64, "arm64"), nested=(AMD64,))
    krane.serve(outer)
    name = f"ghcr.io/acme/app@{_digest(outer)}"
    lacking, found = await krane.resolve((name, "linux/s390x"), (name, "linux/arm64"))
    assert (lacking.refused, lacking.reason, found.digest) == (False, "lookup_failed", ARM64)


@pytest.mark.parametrize("nested_first", [True, False])
async def test_a_nested_index_that_cannot_be_read_does_not_hide_a_platform_listed_elsewhere(krane, nested_first):
    content = json.loads(_index((AMD64, "amd64"), nested=("sha256:" + "d" * 64,)))
    if nested_first:
        content["manifests"].reverse()
    outer = json.dumps(content)
    krane.serve(outer)
    (answer,) = await krane.resolve((f"ghcr.io/acme/app@{_digest(outer)}", "linux/amd64"))
    assert (answer.digest, answer.error) == (AMD64, "")
    # Read only on the way to the platform.
    assert len(krane.calls()) == (2 if nested_first else 1)


async def test_the_only_image_is_not_taken_while_an_index_beside_it_cannot_be_read(krane):
    outer = _index((ARM64, "arm64"), nested=("sha256:" + "d" * 64,))
    krane.serve(outer)
    (answer,) = await krane.resolve((f"ghcr.io/acme/app@{_digest(outer)}", ""))
    assert (answer.image, answer.reason) == ("", "lookup_failed")


async def test_the_first_image_of_a_platform_is_chosen_in_the_order_of_the_index(krane):
    inner = _index((ARM64, "amd64"))
    content = json.loads(_index((AMD64, "amd64"), nested=(_digest(inner),)))
    content["manifests"].reverse()
    outer = json.dumps(content)
    krane.serve(inner, outer)
    (answer,) = await krane.resolve((f"ghcr.io/acme/app@{_digest(outer)}", "linux/amd64"))
    assert answer.digest == ARM64


@pytest.mark.parametrize("wide", [True, False])
async def test_indexes_that_nest_too_much_are_refused(krane, wide):
    if wide:
        inner = [_index((ARM64, f"arch{number}")) for number in range(17)]
        krane.serve(*inner)
        outer = _index(nested=tuple(map(_digest, inner)))
    else:
        outer = _index((AMD64, "amd64"))
        for _ in range(4):
            krane.serve(outer)
            outer = _index(nested=(_digest(outer),))
    krane.serve(outer)
    (answer,) = await krane.resolve((f"ghcr.io/acme/app@{_digest(outer)}", ""))
    assert (answer.refused, answer.reason, "not supported" in answer.error) == (True, "platform_not_available", True)


async def test_an_azure_registry_gets_the_token_trivy_would_use(krane, monkeypatch, tmp_path):
    monkeypatch.setenv("AZURE_TENANT_ID", "tenant")
    monkeypatch.setenv("DOCKER_CONFIG", "/etc/trivy/docker")
    signed_in = []

    def sign_in(host, authority, tenant):
        signed_in.append((host, tenant))
        return "user", "acr-token"

    monkeypatch.setattr(azure_registry, "_sign_in", sign_in)
    seen = tmp_path / "configs"
    seen.mkdir()
    body = (
        f'cp "$DOCKER_CONFIG/config.json" {seen}/$$\n'
        f"if [ $1 = digest ]; then echo {AMD64}; else printf %s '{_IMAGE}'; fi"
    )
    images = [("acme.azurecr.io/app:1", ""), ("acme.azurecr.io/app:2", "")]
    answers = await krane.resolve(*images, body=body, allowed="acme.azurecr.io")
    assert [answer.digest for answer in answers] == [AMD64] * 2
    assert signed_in == [("acme.azurecr.io", "tenant")]
    auth = base64.b64encode(b"user:acr-token").decode()
    assert {path.read_text() for path in seen.iterdir()} == {json.dumps({"auths": {"acme.azurecr.io": {"auth": auth}}})}


async def test_an_azure_registry_that_refuses_the_identity_is_asked_with_other_credentials(krane, monkeypatch):
    monkeypatch.setenv("AZURE_TENANT_ID", "tenant")
    monkeypatch.setenv("DOCKER_CONFIG", "/etc/trivy/docker")
    monkeypatch.setattr(azure_registry, "_sign_in", lambda *_: ("user", "no-access"))
    body = (
        "[ $DOCKER_CONFIG = /etc/trivy/docker ] || { echo 'Error: DENIED' >&2; exit 1; }\n"
        f"if [ $1 = digest ]; then echo {AMD64}; else printf %s '{_IMAGE}'; fi"
    )
    (answer,) = await krane.resolve(("acme.azurecr.io/app:1", ""), body=body, allowed="acme.azurecr.io")
    assert answer.digest == AMD64
