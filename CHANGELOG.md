# Changelog

## Unreleased

- Add an opt-in live Key Vault read check using the real Azure SDK and a dedicated test secret.

- Verify wheel and source distribution installation and imports in CI.
- Attempt to close both the Key Vault client and identity credential, and retry only failed cleanup.

## 0.1.0a1

- Add the initial asynchronous Orbit Secrets provider adapter.
- Document the supported Python 3.11–3.14 range.
