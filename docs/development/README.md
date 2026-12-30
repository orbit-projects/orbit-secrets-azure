# Development

Use injectable fake client/credential factories. Tests must prove exact provider request arguments, version extraction, bounded response handling, error sanitization, cancellation, concurrent-close draining, and idempotent shutdown without provider credentials. Keep provider SDK imports lazy so contract tests can execute without cloud configuration.

```bash
python -m pip install -e '.[dev]'
pytest
ruff check src tests
ruff format --check src tests
mypy
python -m build
```

Declare the SDK dependency range tested in CI. Fake clients establish adapter logic only; they do not establish cloud service compatibility or IAM policy correctness.

## Release readiness

CI installs the built wheel and source distribution into separate temporary targets without
resolving dependencies, then verifies imports come from each installed archive. This checks
archive contents, but not installation against independently published dependency releases.

Before publishing a release, verify the exact source revision, dependency set, and built artifacts:

- Require the hosted Python 3.11–3.14 matrix, dependency audit, and wheel/source builds to pass on
  the candidate commit. Inspect the distributions for the provider module and expected Azure SDK
  dependencies; editable installation alone does not validate the package contents.
- Check the supported `azure-keyvault-secrets` and `azure-identity` ranges against the async secret
  lookup and credential/client lifecycle used by the adapter. Keep compatibility evidence with the
  declared dependency bounds.
- Preserve fake-backed coverage for secret name and version lookup, text-value decoding and version
  extraction, sanitized provider failures, finite timeouts and concurrency bounds, cancellation,
  draining active calls, and repeated shutdown. These checks cover adapter behavior but do not prove
  Key Vault service compatibility or authorization.
- Verify DefaultAzureCredential guidance, managed identity usage, least-privilege secret-read
  permissions, timeout/concurrency configuration, and shutdown ownership. Keep secret values out of
  logs, traces, test artifacts, errors, and release notes.
- Confirm the changelog, supported Python range, package metadata, and alpha status match the
  release candidate. Distinguish fake-backed CI from any live Key Vault evidence.

Optional live validation must use a dedicated non-production vault and one synthetic test secret
with narrowly scoped read access. Do not use production vaults for release tests or disclose secret
contents in evidence.

## Live Azure check

The opt-in live test calls Key Vault through the real async SDK and `DefaultAzureCredential`. Set
`ORBIT_SECRETS_RUN_LIVE_TESTS=1`, `ORBIT_AZURE_SECRETS_TEST_VAULT_URL`, and
`ORBIT_AZURE_SECRETS_TEST_SECRET_NAME` for a dedicated synthetic secret in a non-production vault.
Optionally set `ORBIT_AZURE_SECRETS_TEST_VERSION` to pin the immutable version. Grant the test
identity read access only to that secret. The check reads twice and asserts version metadata; it
never prints or asserts secret contents.
