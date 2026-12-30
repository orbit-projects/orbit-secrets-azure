"""Opt-in Azure Key Vault checks using a dedicated non-production secret."""

from __future__ import annotations

import os

import pytest
from orbit_secrets import SecretReference

from orbit_secrets_azure import AzureSecretsConfig, AzureSecretsProvider

_ENABLED = os.environ.get("ORBIT_SECRETS_RUN_LIVE_TESTS") == "1"
_VAULT_URL = os.environ.get("ORBIT_AZURE_SECRETS_TEST_VAULT_URL")
_SECRET_NAME = os.environ.get("ORBIT_AZURE_SECRETS_TEST_SECRET_NAME")
_VERSION = os.environ.get("ORBIT_AZURE_SECRETS_TEST_VERSION")


@pytest.mark.skipif(
    not _ENABLED or not _VAULT_URL or not _SECRET_NAME,
    reason="requires explicit opt-in and a dedicated Azure Key Vault test secret",
)
async def test_live_key_vault_resolve_and_refresh() -> None:
    """Read the configured secret twice through the real Azure SDK without exposing its value."""
    provider = AzureSecretsProvider(AzureSecretsConfig(vault_url=_VAULT_URL or ""))
    reference = SecretReference(name=_SECRET_NAME or "", version=_VERSION)
    try:
        first = await provider.resolve(reference)
        second = await provider.refresh(reference)
        assert first.version
        assert second.version
        if _VERSION is not None:
            assert first.version == _VERSION
            assert second.version == _VERSION
    finally:
        await provider.aclose()
