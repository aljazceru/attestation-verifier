# Contributing

## Run the tests

```
cargo test --workspace
```

GitHub Actions runs formatting, Clippy, the full test suite and a release build on every
push and pull request (`.github/workflows/ci.yml`). Run the same checks locally before you
open a pull request.

Rules for tests:

- **No live provider calls.** A test never contacts a provider, `api.github.com`, Intel, AMD or
  NVIDIA. Feed recorded responses from `crates/*/tests/fixtures/`, or start a server on
  `127.0.0.1` (`crates/attestation-providers/tests/fixtures/tls/` holds the test CA and leaf
  certificates that the local TLS server uses; those keys are test material, not secrets).
- **No secrets in fixtures.** Recorded requests and headers must not carry API keys, bearer
  tokens or private keys. Refer to keys by variable name.
- **Fail closed.** A check that decides whether evidence is genuine fails with an error; see
  [docs/core-rules.md](docs/core-rules.md).

`--offline` works once the dependencies are in the local Cargo cache. GitHub's API allows 60
anonymous requests per hour per IP, so a manual run that lists releases can be rate limited;
tests never depend on that quota.

## Add a provider

A provider touches up to seven places. `maple` (one fixed target) and `nanogpt` (one check per
catalog model) are the two shapes; copy the one that fits.

1. **Fetch and verify:** `crates/attestation-providers/src/<slug>.rs`, exported from
   `crates/attestation-providers/src/lib.rs`. It downloads the evidence, then calls
   `attestation-core` for every signature, chain and binding check.
2. **Roster:** an entry in `PROVIDERS` (`crates/attestation-verifier/src/providers.rs`) with
   `slug`, `name`, a one-sentence `summary`, the environment variable names in `env_vars`, and
   `model_checks`. Add the slug to `registry_slugs_are_unique_and_cover_every_check_type` in the
   same file.
3. **Re-export:** add the module to `pub use attestation_providers::{..}` in
   `crates/attestation-verifier/src/lib.rs`.
4. **Targets:** in `crates/attestation-verifier/src/main.rs`, push a fixed `CheckTarget` in
   `build_targets_with_catalogs`, or call `emit_model_targets` with the provider's catalog. A
   catalog-driven provider also needs its URL in `fetch_model_catalog_detailed`
   (`crates/attestation-verifier/src/runner.rs`), a rule in `is_confidential_catalog_model`
   there and in `is_supported_catalog_model` (`main.rs`), and its arm in the discovery loop of
   `cmd_run`.
5. **Dispatch:** an arm in `run_check` (`crates/attestation-verifier/src/runner.rs`) and, where
   the provider differs from the existing ones, the matching branch in
   `derive_verification_gates_with_policy` and the route evidence.
6. **Policy:** thresholds and pins go in `crates/attestation-providers/src/policy.rs`, not into
   the provider module.
7. **Fixture and tests:** record the provider's responses under
   `crates/attestation-providers/tests/fixtures/<slug>/` and load them with `include_str!`.
   Expected:
   - a test in the provider module that runs the recorded evidence through the verify function
     and asserts the outcome;
   - one test per genuineness failure that asserts an `Err` (wrong nonce, broken chain, bad
     signature), beside the module's other tests;
   - for a catalog-driven provider, a test like
     `build_targets_with_catalogs_skips_non_confidential_nanogpt_models` (`main.rs`) showing
     which catalog entries become checks;
   - the registry test from step 2 passing with the new slug.

The SQLite schema needs no change: rows carry the provider as text.

## Rules for checks

[docs/core-rules.md](docs/core-rules.md) lists every finding and its class. The rules it applies:

- `authenticate` returns `Err` for anything that makes evidence not genuine: a bad signature, a
  broken certificate chain, a nonce or report-data binding that does not match, a revoked
  signing chain, a key binding between quote and channel that fails. A caller cannot skip an
  `Err`.
- `appraise` returns findings for policy only: TCB status, debug flags, measurements, compose
  rules, expiry grace, version fields. A caller decides what a finding means to it.
- Do not turn a genuineness failure into a finding, and do not add a severity or pass/fail
  field to `Finding`.

`attestation-core` stays offline: no network, clock, environment variables, files or async, and
none of `reqwest`, `tokio`, `hyper`, `sigstore` in its dependency tree. Everything that varies
between runs (the current time, collateral, trust roots, reference values) is an argument.

## Comments

Write as few as possible; a comment that restates the code goes stale. Keep a comment only when
the code cannot say it: a licence or attribution notice, the security reason a check must stay,
the source of a pinned value, a known limitation. One or two lines. When unsure, leave it out.
