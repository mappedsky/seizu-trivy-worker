"""Signing in to Azure Container Registry, against a stub of it."""

import asyncio
import io
import json
import threading
import urllib.error
import urllib.parse
from types import SimpleNamespace

import pytest
from azure.core.exceptions import ClientAuthenticationError

from seizu_trivy_worker import azure_registry
from seizu_trivy_worker.azure_registry import AzureSignIn

HOST = "acme.azurecr.io"


class Azure:
    def __init__(self) -> None:
        self.answer: bytes | Exception = json.dumps({"refresh_token": "registry-token"}).encode()
        self.scopes: list[str] = []
        self.authorities: list[str] = []
        self.requests: list[tuple[str, dict[str, str]]] = []
        self.identity_error: Exception | None = None

    def credential(self, *, authority: str, **_: object) -> Azure:
        self.authorities.append(authority)
        return self

    def __enter__(self) -> Azure:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def get_token(self, scope: str) -> SimpleNamespace:
        self.scopes.append(scope)
        if self.identity_error:
            raise self.identity_error
        return SimpleNamespace(token="aad-token")

    def open(self, request, timeout):
        self.requests.append((request.full_url, dict(urllib.parse.parse_qsl(request.data.decode()))))
        if isinstance(self.answer, Exception):
            raise self.answer
        return io.BytesIO(self.answer)


@pytest.fixture
def azure(monkeypatch) -> Azure:
    stub = Azure()
    monkeypatch.setenv("AZURE_TENANT_ID", "tenant")
    monkeypatch.setattr(azure_registry, "DefaultAzureCredential", stub.credential)
    monkeypatch.setattr(azure_registry.urllib.request, "build_opener", lambda *_: stub)
    return stub


async def test_the_token_is_for_registries_and_not_for_managing_azure(azure):
    sign_in = AzureSignIn()
    for _ in range(2):
        assert await sign_in.credentials(HOST) == ("00000000-0000-0000-0000-000000000000", "registry-token")
    assert azure.scopes == ["https://containerregistry.azure.net/.default"]
    assert azure.authorities == ["login.microsoftonline.com"]
    form = {"grant_type": "access_token", "service": HOST, "tenant": "tenant", "access_token": "aad-token"}
    assert azure.requests == [(f"https://{HOST}/oauth2/exchange", form)]


async def test_china_has_its_own_sign_in(azure):
    assert await AzureSignIn().credentials("acme.azurecr.cn")
    assert azure.authorities == ["login.chinacloudapi.cn"]


@pytest.mark.parametrize("host", ["ghcr.io", "azurecr.io", "acme.azurecr.io.example.com", "acme.azurecr.io:8443"])
async def test_no_other_host_gets_a_token(azure, host):
    assert await AzureSignIn().credentials(host) is None
    assert azure.scopes == []


async def test_a_worker_without_an_azure_identity_does_not_look_for_one(azure, monkeypatch):
    monkeypatch.delenv("AZURE_TENANT_ID")
    assert await AzureSignIn().credentials(HOST) is None
    assert azure.scopes == []


@pytest.mark.parametrize(
    "answer", [b"<html>", b"[]", b"{}", b'{"refresh_token": 1}', urllib.error.URLError("refused"), TimeoutError()]
)
async def test_a_registry_that_gives_no_token_is_not_asked_for_each_image(azure, answer):
    azure.answer = answer
    sign_in = AzureSignIn()
    assert [await sign_in.credentials(HOST) for _ in range(3)] == [None] * 3
    assert len(azure.requests) == 1


async def test_an_identity_azure_does_not_know_is_no_error(azure):
    azure.identity_error = ClientAuthenticationError("unknown client")
    assert await AzureSignIn().credentials(HOST) is None
    assert azure.requests == []


@pytest.fixture
def slow(azure, monkeypatch):
    """A sign-in that waits to be let go. Has how many began."""
    state = SimpleNamespace(begun=0, go=threading.Event())

    def sign_in(*_: object) -> tuple[str, str]:
        state.begun += 1
        assert state.go.wait(10)
        return "user", "token"

    monkeypatch.setattr(azure_registry, "_sign_in", sign_in)
    yield state
    state.go.set()


async def test_a_sign_in_outlives_a_caller_that_is_cancelled_and_is_shared(slow):
    sign_in = AzureSignIn()
    first = asyncio.create_task(sign_in.credentials(HOST))
    await asyncio.sleep(0.05)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    others = [asyncio.create_task(sign_in.credentials(HOST)) for _ in range(3)]
    await asyncio.sleep(0.05)
    assert slow.begun == 1
    slow.go.set()
    assert await asyncio.gather(*others) == [("user", "token")] * 3
    assert await sign_in.credentials(HOST) == ("user", "token")
    assert slow.begun == 1


async def test_a_sign_in_that_takes_too_long_is_not_started_again_beside_itself(slow, monkeypatch):
    monkeypatch.setattr(azure_registry, "_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(azure_registry, "_FAILURE_KEPT_SECONDS", 0.0)
    sign_in = AzureSignIn()
    assert [await sign_in.credentials(HOST) for _ in range(3)] == [None] * 3
    assert slow.begun == 1
    slow.go.set()
    # Used once it does end.
    async with asyncio.timeout(5):
        while await sign_in.credentials(HOST) is None:
            await asyncio.sleep(0.01)
    assert slow.begun == 1


async def test_only_a_few_sign_ins_go_on_at_once(slow, monkeypatch):
    monkeypatch.setattr(azure_registry, "_WAIT_SECONDS", 0.05)
    sign_in = AzureSignIn()
    hosts = [f"acme{number}.azurecr.io" for number in range(6)]
    assert await asyncio.gather(*(sign_in.credentials(host) for host in hosts)) == [None] * 6
    assert slow.begun == 4
