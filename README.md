# attestation-verifier

A command-line tool that fetches remote-attestation evidence from confidential-inference
providers, verifies it, and stores each result in SQLite. No provider is checked until you
enable it (`provider enable <slug>`) or name it (`run --only <slug>`, `check <slug>`).

License: MIT (`LICENSE`). Ported code and test data from other parties are listed in
[THIRD-PARTY.md](THIRD-PARTY.md). Contributor notes: [CONTRIBUTING.md](CONTRIBUTING.md).

## What it checks

A **check** runs against one target: a provider's enclave or router, or one model it serves.
Depending on what the provider's protocol offers, a check does some of the following. The
outcome of each part is stored as a **gate** named `hardware`, `tcb`, `freshness`, `channel`,
`workload`, `source-provenance` or `route`.

- **Hardware quote.** A quote that carries a nonce generated for this check is verified: Intel
  TDX (DCAP quote verified with `dcap-qvl`, collateral from Intel PCS or the endpoint named by
  `PCCS_URL`), AMD SEV-SNP (VCEK chain up to the built-in AMD root keys), AWS Nitro (Maple),
  NVIDIA GPU attestation (Prem).
- **TCB.** The authenticated quote is compared with the thresholds in
  `crates/attestation-providers/src/policy.rs`: TCB status, security-version numbers, debug and
  attribute flags, measurements.
- **Channel.** Where the protocol binds one, the TLS key served on the connection must equal the
  key bound into the quote.
- **Workload and source provenance.** Measurements are compared with a signed release (Sigstore
  bundles, GitHub build attestations) or with values the provider publishes.
- **Route.** Which parties the evidence places on the path (router, workload operator, TEE
  platform, cloud host), with the evidence for each.

### Providers

`attestation-verifier providers` lists the slugs and their environment variables;
`providers --json` adds a one-sentence summary per provider. The roster at the time of writing:

| Slug | Environment variables | What is checked |
|---|---|---|
| `tinfoil` | `TINFOIL_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, `TINFOIL_BILLABLE_PROBES` | Router enclave (TDX or SEV-SNP quote, TLS key binding, measurement from the signed release), plus one check per catalog model, embedding and audio models included. A replica of the model is attested directly, and the router's own list, read over its attested TLS key, must name that replica with the keys its quote endorses. |
| `venice` | none | One check per `e2ee-*` model over the dstack/ACI attestation report. |
| `near` | `NEAR_API_KEY` (optional) | One check per `nearai` and `attested-3p` model over the `cloud-api.near.ai` attestation reports. The machine's quote is Intel TDX or, on dstack's AMD hosts, SEV-SNP. Every model candidate in a report is verified and the worst outcome stands; the gateway quote and its TLS key are checked on top. |
| `redpill` | none | One check per model the catalog marks as TEE, over the `api.redpill.ai` attestation reports. |
| `chutes` | `CHUTES_API_KEY`, `CHUTES_VERIFY_CONCURRENCY` | Intel TDX quote and report-data binding for each discovered chute model, plus a health-style check of the API. From sek8s 1.6.0 on, the quote also binds the GPU evidence and the chute, launch config and image digest it was taken for. |
| `maple` | none | AWS Nitro Enclave attestation with an ECDH key exchange on `enclave.trymaple.ai`, and GitHub's signed build record for the running PCR0-2. |
| `privatemode` | `PRIVATEMODE_API_KEY`, `PRIVATEMODE_RECORD_ATTEST` | SEV-SNP quote with the AMD certificate chain, manifest and policy binding and a channel bound to the mesh CA, plus one check per discovered model. |
| `nanogpt` | `NANOGPT_API_KEY`, `CHUTES_API_KEY` | One check per TEE model over `api.nano-gpt.com`, including evidence relayed from Chutes. |
| `ppq` | `GITHUB_TOKEN`, `GH_TOKEN` | One check per `private/` model, verifying PPQ's copy of the Tinfoil router bundle (SEV-SNP quote, enclave certificate binding, measurement from the signed release), and a replica of the model PPQ's catalog names as `upstream_model`. |
| `confidentialai` | none | The `c8s` `attest-lb` front-door receipt: TDX quote, nonce transcript binding, TLS leaf, mesh identity, route digest and signed release pins. The key that signed the routes must be bound to the front door's RTMR3, directly or through the deployment's attested Trust Authority. |
| `prem` | `PREM_API_KEY` | One `gateway.prem.io/attestation/attest` report per model: a TDX or SEV-SNP report bound to the nonce and the manifest, NVIDIA tokens bound to that CPU report, and the measurements, model and GPU count compared with Prem's signed Trustbase release. The model list comes from `--models-file`. |

`check` needs `--model <id>` for `venice`, `near`, `redpill`, `nanogpt`, `ppq` and `prem`;
they have only per-model checks.

### Statuses and gates

Every check ends in one of four statuses:

| Status | Meaning |
|---|---|
| `verified` | Nothing the check evaluated failed. Gates it could not evaluate stay `not-proven` or `not-applicable`. |
| `partial` | The evidence did not establish everything the check looks for, or the platform's TCB is behind the vendor's current level. The `error` column lists what is missing. |
| `failed` | Something contradicted the check: an invalid signature or certificate chain, a nonce or measurement mismatch, a policy rejection, a missing credential. |
| `unreachable` | No evidence was obtained: a network or vendor collateral error, the GitHub rate limit, or the check deadline expired. This says nothing about the provider's enclave. |

Each gate is in one of five states: `verified`, `failed`, `outdated` (TCB behind the vendor's
current level), `not-proven`, `not-applicable`. The status is the overall verdict; the gates
show which parts were established.

## What it does not prove

- **Only the moment of the check.** Evidence is fetched during the check. A `verified` row says
  nothing about requests made earlier or later, or through an endpoint the check did not use.
- **Only the enclave, not the service around it.** A verified quote shows that hardware with a
  vendor-signed TCB ran code with the quoted measurements. It does not show that this code is the
  model the provider advertises, that the weights are what the provider says, or what happens to
  data that does not pass through the enclave.
- **Provider-published references.** Where no signed release exists, measurements are compared
  with values the provider itself publishes. The check then confirms consistency with the
  provider's own statement. `workload_reference.basis` in the check's `result_json` is
  `provider-published` in that case and `signed-release` otherwise. Prem is compared against the
  provider's published TDX policy (`crates/attestation-verifier/policies/prem/tdx-reference.json`)
  and its Sigstore-signed Trustbase measurements, whose policy rules are re-implemented here and
  pinned by hash (`trustbase-policy-pins.json`), not executed;
  Maple's PCR0 is pinned against the PCR history Maple publishes and signs, and PCR0-2 are matched
  to a build record signed under GitHub's identity for Maple's release workflow.
- **Router-served models.** For PPQ's `private/` models and for Tinfoil models served through
  its router, the check verifies the router enclave. Where the router pins a model to a signed
  repository, the model enclave behind it is attested by the router, not by this tool. Where it
  pins a Tinfoil config registry project, one replica of that project is attested directly with
  this run's nonce. The `route` gate passes only when the attested router lists that replica with
  the keys its quote endorses. Which listed replica answers a given request is not shown.
- **Where a Chutes key lives.** Chutes VM images before sek8s 1.6.0 also sign keys supplied from
  outside the VM. The `channel` gate passes only on an image listed in `ChutesPolicy` whose quote
  names the workload that asked for it; a newer image stays `not-proven` until it is added.
- **The connection for dstack-based reports** (Venice, Redpill, NEAR AI). The report ties a
  workload to a quote, not to the connection a client uses, so `route_binding` is recorded as
  `not-verified`.
- **Which enclave served a Prem request.** The report binds the GPU tokens to the CPU report,
  but nothing binds either to the connection or session an inference request uses.
- **Anything, when a check did not run.** With `CHUTES_API_KEY` or `PRIVATEMODE_API_KEY` unset,
  that provider is recorded as failed with zero checks, and `run` still exits 0. Read
  `attestation_provider_attempts.error` and `attestation_checks.status`, not only the exit code.

## Build

```
cargo build --release -p attestation-verifier --locked
```

Needs a Rust toolchain and a C compiler (`aws-lc-sys`, `ring` and the bundled SQLite are compiled
from C). The binary is `target/release/attestation-verifier`. There are no runtime configuration
files: the provider roster, the policy and `crates/attestation-verifier/policies/` are compiled in.
Before merging, run `cargo fmt --all -- --check`, Clippy, `cargo test --workspace --locked` and a release build locally.

## Quickstart

```
$ attestation-verifier providers
tinfoil          disabled TINFOIL_API_KEY GITHUB_TOKEN GH_TOKEN TINFOIL_BILLABLE_PROBES
venice           disabled -
near             disabled NEAR_API_KEY
redpill          disabled -
chutes           disabled CHUTES_API_KEY CHUTES_VERIFY_CONCURRENCY
maple            disabled -
privatemode      disabled PRIVATEMODE_API_KEY PRIVATEMODE_RECORD_ATTEST
nanogpt          disabled NANOGPT_API_KEY CHUTES_API_KEY
ppq              disabled GITHUB_TOKEN GH_TOKEN
confidentialai   disabled -
prem             disabled PREM_API_KEY
11 provider(s) known, 0 enabled (no database; pass --database or set ATTESTATION_DB_PATH)

$ attestation-verifier migrate --database attestation.sqlite3
Migrated attestation database at attestation.sqlite3

$ attestation-verifier provider enable maple --database attestation.sqlite3
enabled maple

$ attestation-verifier run --database attestation.sqlite3
Zero-trust TEE verifier: N checks; run #1
Stored run #1: N checks, V verified, P partial, F failed, U unreachable
```

The last two lines show the format; the counts are what the run produced. Every `run`
contacts the enabled providers' live APIs.

`run` with nothing enabled contacts nothing:

```
$ attestation-verifier run --database attestation.sqlite3
No providers enabled; nothing to run.
Enable one with `attestation-verifier provider enable <slug>` (see `attestation-verifier providers`), or name one with `--only`.
```

To check one provider once without writing a database, or one model of a catalog provider:

```
$ attestation-verifier check maple
$ attestation-verifier check venice --model e2ee-deepseek-v4-flash --json
```

API keys are read from the environment under the names in the table above:

```
$ export NEAR_API_KEY=...          # value is never written to the database
$ attestation-verifier provider enable near --database attestation.sqlite3
```

## Commands

Running the binary with no subcommand is the same as `run`. `attestation-verifier help <command>`
prints the rest. This is the output of `--help`:

```
Zero-trust TEE attestation verifier for confidential inference

Usage: attestation-verifier [OPTIONS] [COMMAND]

Commands:
  providers  List every provider this binary knows and whether it is enabled
  provider   Enable or disable providers for `run`
  check      Check one provider once. Writes no database and no history
  run        Run enabled providers, or exactly --only, and store results in SQLite
  migrate    Create or upgrade the SQLite schema without contacting providers
  help       Print this message or the help of the given subcommand(s)

Options:
      --database <DATABASE>
          SQLite database path for attestation run history (or ATTESTATION_DB_PATH)
      --output <OUTPUT>
          Optional JSON snapshot export path
      --migrate-only
          Apply SQLite schema migrations without contacting providers
  -o, --only <ONLY>
          Only run specific providers (comma-separated slugs; works for providers that are not enabled)
      --accept-coverage-removal <ACCEPT_COVERAGE_REMOVAL>
          Accept reviewed empty catalogs or mass removals for these providers. Malformed catalogs and missing credentials can never be overridden
      --cache-dir <CACHE_DIR>
          Directory for the sidecar cache files (github-release-lists.json, c8s-matched-release.json). Default: the database's directory
      --models-file <MODELS_FILE>
          JSON file listing Prem model ids to check (array of ids, or an object with a "models" array of ids / {"source_id": ...}). Required to run prem
  -v, --verbose
          Verbose output
  -h, --help
          Print help
```

`run --help` prints the same options. The other commands:

```
$ attestation-verifier providers --help
Usage: attestation-verifier providers [OPTIONS]

Options:
      --json                 Emit machine-readable JSON
      --database <DATABASE>  SQLite database holding verifier_enabled (or ATTESTATION_DB_PATH). Without one every provider is reported as disabled
  -h, --help                 Print help

$ attestation-verifier provider --help
Usage: attestation-verifier provider <COMMAND>

Commands:
  enable   Enable providers (one or more slugs)
  disable  Disable providers (one or more slugs)
  help     Print this message or the help of the given subcommand(s)

$ attestation-verifier provider enable --help
Usage: attestation-verifier provider enable [OPTIONS] <SLUGS>...

Arguments:
  <SLUGS>...  Provider slugs to enable

Options:
      --note <NOTE>          Optional note stored with the enable record
      --database <DATABASE>  SQLite database path (or ATTESTATION_DB_PATH)
  -h, --help                 Print help

$ attestation-verifier check --help
Usage: attestation-verifier check [OPTIONS] <SLUG>

Arguments:
  <SLUG>  Provider slug (see `providers`)

Options:
      --model <MODEL>          Check only this model id (required for catalog/discovery providers)
      --json                   Emit machine-readable JSON results
      --cache-dir <CACHE_DIR>  Directory for the sidecar cache files (default: user cache dir)
  -h, --help                   Print help

$ attestation-verifier migrate --help
Usage: attestation-verifier migrate [OPTIONS]

Options:
      --database <DATABASE>  SQLite database path (or ATTESTATION_DB_PATH)
  -h, --help                 Print help
```

`provider disable` takes the same arguments as `provider enable` without `--note`.

Behaviour the help does not spell out:

- `--only` runs the named providers whether they are enabled or not and leaves `verifier_enabled`
  as it is. An unknown slug is an error.
- `--migrate-only` does the same as `migrate` and cannot be combined with `--only`, `--output`
  or `--accept-coverage-removal`.
- `--output` writes the run's full result (the same JSON as `attestation_runs.snapshot_json`)
  to a file.
- `--cache-dir` moves the two cache files, `github-release-lists.json` and
  `c8s-matched-release.json`. `run` defaults to the database's directory; `check` defaults to
  `$XDG_CACHE_HOME/attestation-verifier`, else `$HOME/.cache/attestation-verifier`, else the
  temp directory.
- `check` prints one line per check (`PASS`, `WARN` for `partial`, `FAIL` otherwise) and a final
  `N/M check(s) verified` count on stderr. Without `--model`, a provider that only has per-model
  checks is refused with a hint.

### Exit codes

| Command | 0 | 1 |
|---|---|---|
| `run` | The run was stored, whatever the check results. | Nothing is enabled and `--only` is absent; or an error (unknown slug, another `run` holds the database, unreadable `--models-file`). |
| `check` | Every check is `verified`. | Any check is `partial`, `failed` or `unreachable`; or an error (unknown slug). |
| `providers`, `provider`, `migrate` | Success. | Error (unknown slug, no database path). |

## Environment variables

| Variable | Read by | Effect |
|---|---|---|
| `ATTESTATION_DB_PATH` | all commands that take `--database` | Database path used when `--database` is absent. The container image sets `/data/attestation.sqlite3`. |
| `ATTESTATION_CHECK_TIMEOUT_SECS` | `run`, `check` | Wall-clock limit per check. Default 300, minimum 1. A check that exceeds it is stored `unreachable`. |
| `PCCS_URL` | TDX quote verification | Base URL of the Intel PCS/PCCS collateral service. Default `https://api.trustedservices.intel.com`. |
| `TINFOIL_API_KEY` | `tinfoil` | Key for the Tinfoil inference API. |
| `TINFOIL_BILLABLE_PROBES` | `tinfoil` | Exactly `1` enables the inference probes Tinfoil charges for (`/v1/decisions`, `/v1/embeddings`, `/v1/audio/transcriptions`, `/v1/audio/speech`, `/v1/realtime` and the privacy filter's `/redact` API). Any other value, or unset, leaves them off and the check reports that they were not sent. Read once per process. |
| `GITHUB_TOKEN`, `GH_TOKEN` | `tinfoil`, `ppq` | Token for `api.github.com`, for a higher rate limit. `GITHUB_TOKEN` is tried first. It is attached only to lookups for an allowlisted repository owner (`github_token_for_repo` in `crates/attestation-providers/src/tinfoil.rs`); every other GitHub request is anonymous. |
| `NEAR_API_KEY` | `near` | Optional. The `cloud-api.near.ai` attestation report is public for publicly listed models; the key is only needed for models that are not. |
| `CHUTES_API_KEY` | `chutes`, `nanogpt` | Key for `api.chutes.ai` and `llm.chutes.ai`. Without it Chutes is recorded as failed with `CHUTES_API_KEY not configured` and no request is made. |
| `CHUTES_VERIFY_CONCURRENCY` | `chutes` | How many Chutes checks run at once. Default 2, clamped to 1..6. Other providers run one check at a time. |
| `PRIVATEMODE_API_KEY` | `privatemode` | Key for `api.privatemode.ai`. Without it Privatemode is recorded as failed with `PRIVATEMODE_API_KEY not configured` and no request is made. |
| `PRIVATEMODE_RECORD_ATTEST` | `privatemode` | `1` or `true` stores each full attestation document (about 2.7 MB per check) as an evidence artifact. Debug use only; the default keeps parsed fields and hashes. |
| `NANOGPT_API_KEY` | `nanogpt` | Key for `api.nano-gpt.com`. |
| `PREM_API_KEY` | `prem` | Key for `gateway.prem.io`. |

`providers` prints the names a provider reads; it never prints values. Before a target is
recorded, metadata keys containing `api_key`, `token`, `secret`, `password` or `authorization`
are dropped.

## Database

`migrate` creates the schema; `run` also creates or upgrades it. A consumer may read these
tables (`attestation_runs.schema_version` is `2`):

| Table | One row per | Columns to know |
|---|---|---|
| `verifier_enabled` | enabled provider | `slug`, `enabled_at`, `note` |
| `attestation_runs` | `run` | `id`, `status` (`running`, `complete`, `aborted`), `started_at`, `completed_at`, `summary_total`, `summary_verified`, `summary_partial`, `summary_failed`, `summary_unreachable`, `verifier_version`, `verifier_build_json`, `policy_json`, `policy_hash`, `targets_json`, `target_set_hash`, `snapshot_json`, `schema_version`, `previous_run_digest`, `run_digest` |
| `attestation_provider_attempts` | provider in a run | `run_id`, `provider`, `status`, `discovery_status`, `expected_target_ids_json`, `attempted_target_ids_json`, `completed_target_ids_json`, `exclusions_json`, `error` |
| `attestation_checks` | check | `run_id`, `provider`, `check_id`, `model`, `status`, `error`, `checked_at`, `latency_ms`, `trust_tier`, `route_binding`, `result_json`, `artifact_count` |
| `attestation_gate_results` | check and gate | `check_row_id`, `gate_name`, `state`, `detail` |
| `attestation_route_edges` | check and route role | `check_row_id`, `role`, `organization`, `confidence`, `evidence` |
| `attestation_artifacts` | evidence artifact | `sha256`, `media_type`, `encoding`, `size_bytes`, `content_encoding`, `content` |
| `attestation_check_artifacts` | check and artifact | `check_row_id`, `artifact_sha256`, `kind`, `source_url`, `collected_at`, `metadata_json` |

- `check_row_id` is `attestation_checks.id`, the integer row id, not the text `check_id`.
- `result_json` is the complete check result: gates with their `detail`, route evidence, and
  the provider-specific fields the check extracted.
- `attestation_artifacts.content` is gzip-compressed (`content_encoding` is `gzip`);
  `size_bytes` is the uncompressed size.
- `trust_tier` is `none`, `tee-only`, `app-e2ee` or `hw-verified-tls`; `route_binding` is
  `not-verified` unless the check proved the route, then `verified`.
- A run that was interrupted stays `running` until the next `run` marks it `aborted`. Read
  `status = 'complete'` rows only. `run_digest` chains each completed run to the previous one
  (SHA-256 over the previous digest, the run's timestamps, version, policy and target-set hashes
  and the snapshot). It is a hash chain, not a signature: anyone who can write the file can
  recompute it.
- The database uses WAL journal mode. While the tool runs, `-wal` and `-shm` files sit next to
  it; copy all three or use `sqlite3 attestation.sqlite3 '.backup copy.sqlite3'`.
- `run` and `migrate` hold an OS lock on `attestation.sqlite3.writer.lock` for their duration.
  A second one fails with `another attestation writer holds the database lock`. Readers are not
  blocked.

## Network access

`migrate`, `providers` and `provider` open no network connection. `run` and `check` contact:

- the provider's API and attestation endpoints;
- vendor services for collateral and GPU attestation: `api.trustedservices.intel.com` (or
  `PCCS_URL`), `kdsintf.amd.com` and `wkdsintf.amd.com`, `nras.attestation.nvidia.com`;
- GitHub: `api.github.com` for release lists and build attestations, `raw.githubusercontent.com`
  for source files at a pinned commit, and its download hosts;
- `ghcr.io` and Docker Hub, to read image and guest manifests by digest;
- the public Sigstore services, to verify signed releases.

Each API key is sent only to its provider's own endpoints. The one exception is
`CHUTES_API_KEY`, which the `nanogpt` check also sends to Chutes for the evidence NanoGPT relays.

### GitHub release lists

Requests to `api.github.com` are anonymous unless a token is attached for the allowlisted owner
(see `GITHUB_TOKEN` above). The anonymous limit is 60 requests per hour per source IP. When it
is spent, the affected check ends `unreachable` with `GitHub API rate limit in effect for Ns`,
unless a cached release list can stand in. The cache (`github-release-lists.json`) is kept next
to the database and is used for at most 72 hours; every candidate it names is still verified
against the signed release, so a stale list can leave a newer release unnamed but cannot make a
wrong one pass.

## Container image

The `Dockerfile` at the repository root builds the release binary and copies it into
`debian:bookworm-slim`:

```
docker build -t attestation-verifier:local .
docker run --rm attestation-verifier:local --help
mkdir -p data
docker run --rm -v "$PWD/data:/data" attestation-verifier:local migrate
docker run --rm -v "$PWD/data:/data" attestation-verifier:local provider enable tinfoil
docker run --rm -v "$PWD/data:/data" -e TINFOIL_API_KEY attestation-verifier:local run
```

The image sets `ATTESTATION_DB_PATH=/data/attestation.sqlite3` and runs `run` when no command
is given, so mount a writable directory at `/data` and pass provider keys with `-e`. The image
has no `USER`: the process runs as root inside the container.

## Repository layout

- `crates/attestation-core`: the offline checks on decoded evidence. No network, clock,
  environment variables, files or async code.
- `crates/attestation-providers`: fetching and verification per provider; calls `attestation-core`.
- `crates/attestation-verifier`: the binary. `main.rs` is the command line, `providers.rs` the
  provider roster, `runner.rs` the checks, `storage.rs` the SQLite schema. `build.rs` hashes the
  sources and `Cargo.lock` into `attestation_runs.verifier_build_json`.
