# Copyright 2026-present Orbit Contributors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Azure Key Vault adapter version, identity cleanup, and error behavior."""

import asyncio

import pytest
from orbit_secrets import (
    SecretAccessDeniedError,
    SecretOperationError,
    SecretReference,
    SecretUnavailableError,
)

from orbit_secrets_azure import AzureSecretsConfig, AzureSecretsProvider


class Properties:
    version = "abc-123"


class Response:
    value = "azure-secret"
    properties = Properties()


class FakeCredential:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True


class FakeClient:
    def __init__(self, response=None, error=None, gate=None):
        self.response = response or Response()
        self.error = error
        self.gate = gate
        self.started = asyncio.Event()
        self.args = None
        self.closed = False

    async def get_secret(self, name, version=None):
        self.args = (name, version)
        self.started.set()
        if self.gate is not None:
            await self.gate.wait()
        if self.error:
            raise self.error
        return self.response

    async def close(self):
        self.closed = True


@pytest.mark.asyncio
async def test_resolve_returns_version_and_closes_client_and_identity():
    credential, client = FakeCredential(), FakeClient()
    provider = AzureSecretsProvider(
        AzureSecretsConfig(vault_url="https://vault.example.net"),
        credential_factory=lambda: credential,
        client_factory=lambda _url, _credential: client,
    )
    result = await provider.resolve(SecretReference(name="orders-db", version="pinned"))
    assert result.reveal_text() == "azure-secret"
    assert result.version == "abc-123"
    assert client.args == ("orders-db", "pinned")
    await provider.aclose()
    assert client.closed and credential.closed


@pytest.mark.asyncio
async def test_denied_response_is_sanitized():
    class HttpResponseError(Exception):
        status_code = 403

    client = FakeClient(error=HttpResponseError("secret token"))
    provider = AzureSecretsProvider(
        AzureSecretsConfig(vault_url="https://vault.example.net"),
        credential_factory=FakeCredential,
        client_factory=lambda _url, _credential: client,
    )
    with pytest.raises(SecretAccessDeniedError) as caught:
        await provider.resolve(SecretReference(name="orders-db"))
    assert "secret token" not in str(caught.value)
    await provider.aclose()


@pytest.mark.asyncio
async def test_timeout_is_sanitized_and_retryable():
    gate = asyncio.Event()
    client = FakeClient(gate=gate)
    provider = AzureSecretsProvider(
        AzureSecretsConfig(vault_url="https://vault.example.net", request_timeout_seconds=0.01),
        credential_factory=FakeCredential,
        client_factory=lambda _url, _credential: client,
    )

    read = asyncio.create_task(provider.resolve(SecretReference(name="orders-db")))
    await asyncio.wait_for(client.started.wait(), timeout=1)
    with pytest.raises(SecretUnavailableError) as caught:
        await read

    assert caught.value.retryable
    await provider.aclose()
    assert client.closed


@pytest.mark.asyncio
async def test_cancellation_releases_close_drain_and_closes_owned_resources():
    gate = asyncio.Event()
    credential, client = FakeCredential(), FakeClient(gate=gate)
    provider = AzureSecretsProvider(
        AzureSecretsConfig(vault_url="https://vault.example.net"),
        credential_factory=lambda: credential,
        client_factory=lambda _url, _credential: client,
    )
    read = asyncio.create_task(provider.resolve(SecretReference(name="orders-db")))
    await asyncio.wait_for(client.started.wait(), timeout=1)
    close = asyncio.create_task(provider.aclose())
    await asyncio.sleep(0)
    assert not close.done()

    read.cancel()
    with pytest.raises(asyncio.CancelledError):
        await read
    await close

    assert client.closed and credential.closed


@pytest.mark.asyncio
async def test_close_attempts_both_resources_and_retries_only_failed_client():
    class FailOnceClient(FakeClient):
        def __init__(self):
            super().__init__()
            self.close_calls = 0

        async def close(self):
            self.close_calls += 1
            if self.close_calls == 1:
                raise RuntimeError("temporary transport close failure")
            self.closed = True

    class CountingCredential(FakeCredential):
        def __init__(self):
            super().__init__()
            self.close_calls = 0

        async def close(self):
            self.close_calls += 1
            self.closed = True

    credential, client = CountingCredential(), FailOnceClient()
    provider = AzureSecretsProvider(
        AzureSecretsConfig(vault_url="https://vault.example.net"),
        credential_factory=lambda: credential,
        client_factory=lambda _url, _credential: client,
    )
    await provider.resolve(SecretReference(name="orders-db"))

    with pytest.raises(SecretOperationError, match="failed"):
        await provider.aclose()
    assert credential.closed and credential.close_calls == 1
    assert not client.closed and client.close_calls == 1

    await provider.aclose()
    assert client.closed and client.close_calls == 2
    assert credential.close_calls == 1


@pytest.mark.parametrize(
    "url",
    [
        "http://vault.example.net",
        "https://user:pass@vault.example.net",
        "https://vault.example.net/?x=1",
    ],
)
def test_config_rejects_unsafe_vault_urls(url: str) -> None:
    with pytest.raises(ValueError):
        AzureSecretsConfig(vault_url=url)
