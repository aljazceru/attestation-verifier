# Third-party material in this tree

This project's own code is under the MIT license (`LICENSE`). Everything listed here came from
another party and stays under that party's terms; the MIT license does not relicense it.

"Not stated" means neither the file nor a README next to it names a license; it is not a claim
about the upstream project's license.

Paths are relative to the repository root. `providers/` and `core/` below mean
`crates/attestation-providers/tests/fixtures/` and `crates/attestation-core/tests/fixtures/`;
where both hold a file of the same name under the same sub-directory, the bytes are identical.

## Ported code

| Location | What it is | Where it came from | License |
|---|---|---|---|
| `crates/attestation-providers/src/c8s.rs` (matched-workload stamp parser, X.509 extension OID 1.3.6.1.4.1.66378.1.5) | Rust port of the stamp parser | TEErminator `internal/verifier/workloadext.go` @ `9dd8caa`. The same publisher carries this parser in c8s `pkg/ratls` under AGPL-3.0; the port was made from the MIT copy | MIT. Copyright (c) 2026 Confidential |
| `crates/attestation-providers/src/venice.rs` (`parse_ghcb_certificate_table`) | Rust port of the SNP certificate-table parser | `nearai/inference-sdk` `rs/src/snp/certificates.rs` @ `dede042` | MIT. Copyright (c) 2026 NEAR AI |
| `crates/attestation-core/src/snp_launch_digest.rs` (SEV-SNP launch digest arithmetic: `PAGE_INFO` hashing, VMSA page contents, CPUID signature) | Rust port | IBM `sev-snp-measure` @ `8f2b337`: `sevsnpmeasure/gctx.py`, `vmsa.py`, `vcpu_types.py` | Apache-2.0 (`LICENSES/Apache-2.0.txt`). Copyright 2022- IBM Inc. |

## Written here, following a reference implementation

The code in these rows was written for this project. The reference decided which checks exist,
their order and what they reject. No passage was copied.

| Location | What follows the reference | Reference | License of the reference |
|---|---|---|---|
| `crates/attestation-core/src/snp_coordinator.rs` (`check_guest_policy`, `check_platform_info`, TCB ordering checks in `check_reference_value`), the same checks in `crates/attestation-providers/src/privatemode_sdk.rs`, and the endorsed-minimum TCB rule in `crates/attestation-providers/src/snp.rs` | Order of the checks, the report byte layout, the CPUID-to-product mapping, `MinimumTCB`/`MinimumLaunchTCB` semantics | Google `go-sev-guest` v0.14.1: `validate/validate.go`, `abi`, `kds` | Apache-2.0. Copyright 2022 Google LLC |
| `crates/attestation-providers/src/c8s.rs` (routes write token, `verify_routes_token`) | The token rules and the RTMR3 operator-key seed | TEErminator `internal/routes/signed.go` (`VerifyWriteToken`), `internal/verifier/pins.go` (`operatorSeed`) @ `9dd8caa` | MIT. Copyright (c) 2026 Confidential |
| `crates/attestation-providers/src/venice.rs` (dstack attestation envelope, `decode_dstack_envelope`, and the `HOST_DATA`/`mr_config` checks) | The SCALE layout and the checks on the SNP report, `HOST_DATA` and the v3 `mr_config` | `nearai/inference-sdk` `rs/src/dstack`, `rs/src/snp` @ `dede042`; `Dstack-TEE/dstack` `dstack-attest` | MIT. Copyright (c) 2026 NEAR AI; Apache-2.0 |
| `crates/attestation-providers/src/chutes.rs` (`sek8s_report_data`) | The sek8s 1.6.0 report-data layout | `chutesai/sek8s` @ `d176344` | MIT. Copyright (c) 2025 Chutes Global Corp |
| `crates/attestation-providers/src/ppq.rs` (`upstream_from_catalog`) | How a private model id maps to the upstream model | `PayPerQ/ppq-private-mode-proxy` `lib/proxy.ts` @ `b362cfa` | MIT. Copyright (c) 2026 New Caird Technologies, Inc. (PPQ.AI) |
| `crates/attestation-providers/src/prem/trustbase.rs` (`policy_gpus`) | How the GPUs in an agent policy are counted | `prem-research/reticle` `attestation-server/src/metadata/evaluator.rego` | MIT. Copyright (c) 2026 Prem Labs |
| `crates/attestation-providers/src/prem.rs`, `prem/bind.rs`, `prem/report.rs` | The report wire types and the byte encodings that are hashed into the report data | `prem-research/reticle` 0.6.x, `attestation-protocol` | MIT. Copyright (c) 2026 Prem Labs |
| `crates/attestation-providers/src/prem/trustbase.rs` | The TDX, SEV-SNP and NVIDIA acceptance rules, re-implemented in Rust from Prem's published Rego policies. The SHA-256 of each policy file is pinned in `crates/attestation-verifier/policies/prem/trustbase-policy-pins.json` and compared with the Sigstore-signed release on every check | `https://trustbase.prem.io` (`prem-research/trustbase` v1.1.11): `tdx/policy.rego`, `sev/policy.rego`, `nvidia/policy.rego` | not stated |

Compared on 2026-12-21 with `reticle` @ `8a24d9c`, `trustbase` @ `1f29f37` and `TEErminator` @
`a7df15a`: outside the ported parser, the only word sequences shared with those sources are
protocol identifiers, field names and error-message fragments.

## Checked against sources that are not MIT or Apache-2.0

`crates/attestation-providers/src/tinfoil_v3.rs` verifies Tinfoil's v3 attestation document.
Tinfoil's reference verifier for that format is the `verify/` directory of `tinfoilsh/tinfoil-go`,
which is under AGPL-3.0 (the rest of that repository is Apache-2.0). The module was written for
this project by an author who had read that verifier to learn the format; it has its own
structure and names and is about a sixth of the reference's size. Compared on 2026-12-21 with
`tinfoil-go` @ `3f1e7cd`: three error messages matched the reference word for word and were
reworded; what remains shared is format URLs, OIDs and field names. The config registry root
public key pinned in the module is the one in `verify/internal/endorsement/signing_keys.go` of
`tinfoil-go` v0.18.3.

`crates/attestation-providers/src/c8s_chain.rs` verifies the Trust Authority chain and mesh CA
evidence of Confidential AI's C8s. The format's reference implementation is `pkg/published` and
`pkg/cdschain` of `confidential-dot-ai/confidential-kubernetes`, which is under AGPL-3.0; that
repository's `docs/ta-ha.md` describes the entry hash, the entry types and the report data. The
author of the module had read the Go packages. Compared on 2026-12-23 with commit `7452dc8`: nine
short phrases in error messages and comments matched and were reworded or removed; the only shared
run of six words left is the repository's name.

`router_lists_replica` in `crates/attestation-providers/src/tinfoil_v3.rs` reads a JSON document
served by Tinfoil's router (`tinfoilsh/confidential-model-router`, AGPL-3.0). It uses the served
field names only; compared on 2026-12-23, it shares no run of seven words with the router's source.

Privatemode's coordinator software is published by its vendor under the Business Source
License 1.1, with a few files under Apache-2.0. The Privatemode checks in this tree implement
the provider's attestation protocol from its wire format. They were compared with that
software on 2026-12-06 (commit `af47640`): no copied passage, comment or message was found
in the files under the Business Source License.

## Data

| Location | What it is | Where it came from | License |
|---|---|---|---|
| `providers/prem/v2/trustbase/{tdx,sev,nvidia,azure}/policy.rego` | Prem's Rego policy files, byte-identical to the published ones. Tests need the exact bytes: each file's SHA-256 is a subject of the Sigstore bundle next to them | `https://trustbase.prem.io`, release v1.1.11, fetched 2026-12-14 | not stated |
| `providers/prem/v2/` (see `provenance.json` there) | Unified-flow attestation responses, an NRAS JWKS subset, the Trustbase measurement catalog, policy index and Sigstore bundle | `gateway.prem.io`, `nras.attestation.nvidia.com`, `trustbase.prem.io`, captured 2026-12-14 | not stated |
| `providers/prem/legacy/` (see `provenance.json` there), `core/nvidia/`, `core/tdx/monitor/prem-tdx-quote.bin` | TDX quote, NVIDIA EAT and JWKS subset, module-discovery responses, an HTTP 502 body. `http-cases.json` is synthetic | `gateway.prem.io` and `nras.attestation.nvidia.com`, captured 2026-10-17 | not stated |
| `crates/attestation-verifier/policies/prem/` | Reference values transcribed from Prem's published TDX policy, and the pinned policy hashes; each file records its source | `https://trustbase.prem.io`, release v1.1.11 | not stated |
| `core/tdx/sdk-dcap-qvl/`, `core/tdx/tdx_quote.bin`, `core/tdx/tdx_quote_td15ex.bin` | Sample TDX quotes with collateral | `sample/` directory of the `dcap-qvl` crate | MIT. Copyright (c) 2026 Phala Network |
| `providers/c8s/`, `core/c8s/`, `providers/confidentialai/` | `attest-lb` receipts captured from `api.confidential.ai`, the `/routes` manifest, release bundles (v0.16.9 with its Sigstore bundle, v0.23.7), allowlists and a component set | Confidential AI front door and the `confidential-dot-ai/confidential-inference` release assets | not stated |
| `providers/c8s/*-2026-12-21.json`, `providers/c8s/chain-log-2026-12-21.json.gz` | Front-door receipt, routes, Trust Authority chain and mesh CA evidence, captured together | `api.confidential.ai`, captured 2026-12-21 | not stated |
| `providers/c8s/guest-statement-v0.137.4.json`, `providers/c8s/ta-manifest-v0.137.4.json` | Signed guest statement and Trust Authority guest manifest | Release assets and registry blob of `confidential-dot-ai/confidential-kubernetes` v0.137.4 | not stated |
| `providers/c8s/matched-workload-stamp-v1.der` | Golden DER vector for the stamp parser | Same vector as TEErminator `workloadext_test.go` | MIT. Copyright (c) 2026 Confidential |
| `providers/privatemode/`, `core/privatemode/` (see `README.md` in each) | Manifest, attest request/response, secret handshake, model list | Privatemode (`cdn.confidential.cloud`, `api.privatemode.ai`), captured 2026-09-18 | not stated |
| `providers/ghattest/`, `core/ghattest/` | GitHub attestation API answers for `nearai/compose-manager` and `astral-sh/uv`, a compose-manager manifest, a Sigstore trusted root | `api.github.com` attestations endpoint; public Sigstore trusted root | not stated |
| `providers/maple/` | `GET /attestation/{nonce}` documents, a trimmed copy of the signed PCR0 release history, and GitHub's attestation for one enclave build | Maple/OpenSecret (`enclave.trymaple.ai`), Maple's published PCR history, and the `api.github.com` attestations endpoint | not stated |
| `providers/near/`, `core/near/` | NEAR AI model and compose-manager reports, signer keys, a TLS binding, the compose-manager actions log, an excerpt of `prod/pack-small-models.yaml`, and an SEV-SNP model report with its AMD VCEK | NEAR AI attestation endpoints, `nearai/cvm-compose-files` and AMD KDS | not stated |
| `providers/nanogpt/`, `core/nanogpt/` | Chutes-format evidence relayed by NanoGPT, including one Chutes binding sample | NanoGPT and Chutes attestation endpoints | not stated |
| `providers/ppq/`, `core/ppq/` | Router attestation bundle and the router leaf certificate | PPQ (`api.ppq.ai`) | not stated |
| `providers/snp/`, `core/snp/` | SNP reports, AMD KDS VCEK/ASK/ARK certificates, and a trimmed `platform-endorsements.json` predicate | AMD KDS; Tinfoil's signed release from `tinfoilsh/cvmimage`; reports captured from provider hosts | not stated |
| `providers/tinfoil/`, `core/tinfoil/`, `core/sigstore_ppq_bundle_fixture.json`, `core/sigstore_bundle_fixture.json` | Public model config, GitHub releases API responses, release assets, Sigstore bundles, router `config.yml` at two commits, two v3 replica attestation documents with their nonces | Tinfoil; GitHub releases and attestations of `tinfoilsh/*` repositories; `inference-gateway.tinfoil.sh` | not stated |
| `providers/venice/`, `providers/venice-aci1-run3131.json`, `core/venice/`, `core/venice-aci1-run3131.json` | Venice `aci/1` envelopes; `venice-aci1-run3131.json` is a sanitized capture | Venice attestation endpoint | not stated |
| `core/tdx/monitor/`, `core/sigstore_trusted_root.json` | TDX quotes extracted from the provider captures above, and the Sigstore trusted root used to verify the bundles | Same sources as the provider rows; public Sigstore trusted root | not stated |
| `crates/attestation-providers/src/assets/aws_nitro_root.der`, the AMD root keys in `crates/attestation-core/src/snp.rs`, the Tinfoil registry root key in `crates/attestation-providers/src/tinfoil_v3.rs` | Vendor public keys and root certificates, embedded for chain verification | AWS Nitro Enclaves; AMD Key Distribution Service; Tinfoil (see above) | not stated |

`providers/tls/`, `core/tls/a.cert.der` and `core/coordinator-test-ca/` are certificates and
revocation lists generated for this project's tests; see "Test keys".

## Test keys

These private keys exist only so tests can sign synthetic certificates or serve TLS on
127.0.0.1. They guard nothing and are safe to publish.

| Location | What it is for |
|---|---|
| `TEST_KEY_PEM` in `crates/attestation-providers/src/ppq.rs` | Fixed P-256 key; signs the test CA and leaf certificates of the PPQ TLS-binding tests |
| `TEST_KEY_PEM` in `crates/attestation-providers/src/tls.rs` | The same fixed P-256 key; signs the private test CA and the 127.0.0.1 leaves of the local TLS capture tests |
| `TEST_KEY_A_PEM`, `TEST_KEY_B_PEM` in `crates/attestation-providers/src/snp.rs` | Fixed P-256 keys; sign the synthetic ARK/ASK/VCEK chains of the platform-endorsement tests |
| `crates/attestation-providers/tests/fixtures/tls/reg.key.der` | RSA-2048 key of `reg.cert.der` (`CN=127.0.0.1`, issued by test CA `ca.cert.der`); serves one HTTPS response locally in the `registry.rs` tests |

Tests also derive signing keys at run time from fixed byte patterns
(`crates/attestation-providers/src/aci.rs`, `crates/attestation-core/tests/dstack_monitor.rs`)
and from `rcgen` with a random generator; no key material is stored for those.
