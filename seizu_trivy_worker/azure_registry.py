"""Signs in to Azure Container Registry as Trivy does, for krane.

krane's own sign-in uses a token for Azure's management API, which a registry can be set
to refuse. This one is for registries, which every registry accepts.
"""

import asyncio
import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from azure.core.exceptions import AzureError
from azure.identity import AzureAuthorityHosts, DefaultAzureCredential

from seizu_trivy_worker.blocking import BlockingCalls

logger = logging.getLogger(__name__)

# The registries Trivy signs in to, and where their identities come from.
_AUTHORITIES = {
    ".azurecr.io": AzureAuthorityHosts.AZURE_PUBLIC_CLOUD,
    ".azurecr.cn": AzureAuthorityHosts.AZURE_CHINA,
}
_SCOPE = "https://containerregistry.azure.net/.default"
# What a registry expects with a refresh token as the password.
_USERNAME = "00000000-0000-0000-0000-000000000000"
_TIMEOUT_SECONDS = 30.0
_MAX_ANSWER_BYTES = 10**6
# For both requests, before a lookup goes on without.
_WAIT_SECONDS = 45.0
# Registries signed in to at once.
_MAX_SIGN_INS = 4
# A registry's refresh token is good for three hours.
_KEPT_SECONDS = 3600.0
# So that one scan does not ask again for each of its images.
_FAILURE_KEPT_SECONDS = 60.0


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """The request holds a token, which is for the registry alone."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def _access_token(authority: str) -> str:
    # What the environment, or the machine, identifies this worker as. No developer's sign-in.
    with DefaultAzureCredential(
        authority=authority,
        exclude_shared_token_cache_credential=True,
        exclude_visual_studio_code_credential=True,
        exclude_cli_credential=True,
        exclude_developer_cli_credential=True,
        exclude_powershell_credential=True,
    ) as credential:
        return credential.get_token(_SCOPE).token


def _refresh_token(host: str, tenant: str, access_token: str) -> str:
    """Exchange the token for one of the registry's own. Raises ``OSError`` or ``ValueError``."""
    form = {"grant_type": "access_token", "service": host, "tenant": tenant, "access_token": access_token}
    request = urllib.request.Request(  # noqa: S310  # always https
        f"https://{host}/oauth2/exchange", data=urllib.parse.urlencode(form).encode(), method="POST"
    )
    opener = urllib.request.build_opener(_NoRedirects)
    with opener.open(request, timeout=_TIMEOUT_SECONDS) as response:
        answer = json.loads(response.read(_MAX_ANSWER_BYTES))
    token = answer.get("refresh_token") if isinstance(answer, dict) else None
    if not isinstance(token, str) or not token:
        raise ValueError("the registry gave no token")
    return token


def _sign_in(host: str, authority: str, tenant: str) -> tuple[str, str] | None:
    try:
        return _USERNAME, _refresh_token(host, tenant, _access_token(authority))
    except (AzureError, OSError, ValueError) as exc:
        # Other credentials, or none, may do. Its text can hold what the registry answered, but no token.
        logger.warning("Could not sign in to %s with an Azure identity: %.500s", host, exc)
        return None


class AzureSignIn:
    """Usernames and passwords for Azure's registries, kept for a while.

    A registry has one sign-in at a time, which goes on if whoever waits for it gives up.
    """

    def __init__(self) -> None:
        self._kept: dict[str, tuple[float, tuple[str, str] | None]] = {}
        self._under_way: dict[str, asyncio.Task[None]] = {}
        self._calls = BlockingCalls(_MAX_SIGN_INS)

    async def credentials(self, host: str) -> tuple[str, str] | None:
        """None if the host is not an Azure registry, or this worker has no Azure identity it accepts."""
        authority = next((value for suffix, value in _AUTHORITIES.items() if host.endswith(suffix)), None)
        tenant = os.environ.get("AZURE_TENANT_ID")
        # Trivy needs the tenant too.
        if authority is None or not tenant:
            return None
        if self._is_due(host):
            if (sign_in := self._under_way.get(host)) is None:
                sign_in = asyncio.create_task(self._sign_in(host, authority, tenant))
                self._under_way[host] = sign_in
            done, _ = await asyncio.wait([sign_in], timeout=_WAIT_SECONDS)
            if not done:
                logger.warning("Signing in to %s with an Azure identity takes too long", host)
                self._keep(host, None)
        return self._kept[host][1]

    def _is_due(self, host: str) -> bool:
        return host not in self._kept or time.monotonic() >= self._kept[host][0]

    def _keep(self, host: str, found: tuple[str, str] | None) -> None:
        self._kept[host] = time.monotonic() + (_KEPT_SECONDS if found else _FAILURE_KEPT_SECONDS), found

    async def _sign_in(self, host: str, authority: str, tenant: str) -> None:
        found = None
        try:
            # No time limit: the thread would go on after it, and another could start beside it.
            found = await self._calls.run(None, _sign_in, host, authority, tenant)
        except Exception:
            logger.exception("Could not sign in to %s with an Azure identity", host)
        finally:
            self._keep(host, found)
            del self._under_way[host]
