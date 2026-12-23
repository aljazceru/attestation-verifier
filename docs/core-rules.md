# attestation-core: the genuineness rule, audited

This document states the one rule every module of `crates/attestation-core` must obey, shows how to add a check that obeys it, and lists where the crate does not obey it today. It is written from the source. Line numbers refer to the tree as read on 2026-12-05.

Path shorthand: a bare `nvidia.rs:616` means `crates/attestation-core/src/nvidia.rs:616`. For callers, `providers/` is `crates/attestation-providers/src/`, `sdk-att/` is `sdk/crates/confidential-inference-attestation/src/`, `sdk-prov/` is `sdk/crates/confidential-inference-providers/src/`.

## 1. The rule

> `authenticate` returns `Err` for anything that makes evidence not genuine. `appraise` returns findings for policy only. A caller can ignore a finding; a caller cannot ignore an `Err`.

- **Genuineness** is: signature or certificate-chain validity; trust in the root; revocation of the signing chain; nonce / report-data binding (freshness, anti-replay); key binding between a quote and the channel or certificate it vouches for; signer identity where the signature is only meaningful for that signer.
- **Policy** is: TCB status; debug flags; measurement values compared with expectations; compose-file rules; expiry grace; version fields; optional claims.

Why it matters:

- The crate has two callers. The monitor records findings and grades them; the SDK refuses a connection. Both are free to skip a finding. Neither may be able to skip a forgery.
- A caller that skips every finding must still never accept replayed, forged or revoked evidence. That only holds if those conditions cannot be expressed as something skippable.
- A `bool`, an `Option<bool>`, a fact field, a status enum with a success variant and an `Option` input that turns a check off are all skippable. For this rule they count the same as a finding.

The crate's module documentation states the rule in one line (`lib.rs:2`). Section 4 lists where the code does otherwise.

## 2. How to add a check

- **Classify it first.** Ask: if a caller ignored this result, could it accept evidence that was forged, replayed, revoked, or bound to a different key, channel or signer? If yes it is genuineness, whatever the legacy code did.
- **Genuineness checks go in the module's `authenticate` function** (or a function it calls). Every value the check depends on (nonce, expected report data, trust root, CRL, expected signer) is a required parameter of `authenticate`. It is not an `Option`, not a flag, and not a field of the policy struct.
- **Return them as `Err`.** Use `crate::Error::InvalidEvidence`, `InvalidCertificate` or `CertificateRevoked` (`lib.rs:20-24`) or the module's error type. Do not add a `Finding` variant, a `bool`, an `Option<bool>`, a fact field such as `x_matches`, or an enum with a `Verified` variant. Facts describe evidence that already passed.
- **A policy struct may** set thresholds, allowlists, expected measurement or digest values, grace periods, and which optional claims are required. **It may not** switch off, make optional, or loosen a signature, chain, revocation, nonce, report-data or key-binding check, and it may not carry the nonce or the trust root.
- **Test each rejection** with a test named `<module>_rejects_<what>` (for example `snp_rejects_report_data_for_another_channel`) that starts from a genuine fixture, changes one thing, and asserts `Err`. A new policy `Finding` variant needs `code()`, `Display`, and a decision in each caller's exhaustive `match`.

## 3. Modules

One row per variant of every finding-like enum. "Class" applies the definitions in section 1; "(debatable)" means both readings are given in section 4 or in the reason. "Returned" is what the code does today. Error enums (`lib.rs:20`, `dstack.rs:15`, `tdx.rs:17`, `nvidia.rs:43`, `ppq.rs:20`, `tinfoil_config.rs:16`, `tinfoil_config.rs:673`) are always delivered as `Err` and are not tabulated.

### aci

There is no `authenticate`. `appraise_report_binding` (`aci.rs:216`) returns `Ok((facts, findings))` for every input that parses, including a forged endorsement. Nothing in the module ties `report_data_hex` to a hardware quote: `evidence` is an opaque `Value` (`aci.rs:77`).

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `Finding::UnsupportedApiVersion` | aci.rs:199 | policy | version field | finding |
| `Finding::WorkloadIdMismatch` | aci.rs:199 | genuineness | claimed workload id is not the hash of the identity key | finding + fact `workload_id_matches` |
| `Finding::KeysetDigestMismatch` | aci.rs:199 | genuineness | claimed digest is not the hash of the keyset that carries the channel keys | finding + fact `keyset_digest_matches` |
| `Finding::ReportDataMismatch` | aci.rs:200 | genuineness | report data does not bind workload id, keyset and nonce | finding + fact `report_data_matches` |
| `Finding::EndorsementAlgorithmMismatch` | aci.rs:200 | genuineness (debatable) | endorsement names another algorithm than the identity key; the signature is verified under the identity key's algorithm either way (`aci.rs:164`), so this can be read as a label check | finding + fact |
| `Finding::EndorsementSignatureInvalid` | aci.rs:200 | genuineness | keyset endorsement signature does not verify | finding + fact `endorsement_signature_valid` |
| `Finding::OutsideFreshnessWindow` | aci.rs:201 | policy | expiry; the window (`fetched_at`, `stale_after`) is not covered by the keyset digest or the report data, so it is provider-asserted | finding + fact `freshness_valid` |
| `Finding::KeysetEpochExpired` | aci.rs:201 | policy | expiry of a signed keyset | finding + fact `keyset_epoch_valid` |
| `Finding::MalformedReportDataHex` | aci.rs:201 | genuineness | binding cannot be evaluated | finding |
| `Finding::MalformedEndorsementSignatureHex` | aci.rs:201 | genuineness | signature cannot be evaluated | finding |

Genuineness through a non-`Result` value: `ReportBindingFacts` bools (`aci.rs:188-194`); `legacy_signer_matches_keyset -> bool` (`aci.rs:268`); `report_data(.., nonce: Option<&str>)` (`aci.rs:156`) computes a nonce-less binding value for `None`. `selected_tls_binding` (`aci.rs:251`) is correct: it returns `Err`.

### chutes

No `authenticate`, no `Finding`. The module never authenticates a quote: `tdx_quote_details` (`chutes.rs:553`) and `tdx_quote_report_data_hex` (`chutes.rs:527`) return `report_data` parsed from unverified bytes, and every binding function takes that value as a string.

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `ChutesE2eeReportDataBinding::Verified` | chutes.rs:30 | n/a (success) | prefix of report data equals `sha256(nonce ++ key)` | enum value |
| `ChutesE2eeReportDataBinding::InvalidNonce` | chutes.rs:31 | genuineness | nonce unusable, binding not proven | enum value |
| `ChutesE2eeReportDataBinding::MissingPublicKey` | chutes.rs:32 | genuineness | no key to bind | enum value |
| `ChutesE2eeReportDataBinding::ReportDataMismatch` | chutes.rs:33 | genuineness | quote does not bind nonce and key | enum value |
| `ChutesLiveReportDataBinding::Verified` | chutes.rs:56 | n/a (success) | report data equals `sha256(nonce ++ key) ++ cert SPKI hash` | enum value |
| `ChutesLiveReportDataBinding::InvalidNonce` | chutes.rs:57 | genuineness | nonce unusable | enum value |
| `ChutesLiveReportDataBinding::MissingPublicKey` | chutes.rs:58 | genuineness | no key to bind | enum value |
| `ChutesLiveReportDataBinding::InvalidCertificateDigest` | chutes.rs:59 | genuineness | no certificate to bind | enum value |
| `ChutesLiveReportDataBinding::ReportDataMismatch` | chutes.rs:60 | genuineness | quote does not bind nonce, key and certificate | enum value |
| `TdxQuoteDetailsError::Parse` | chutes.rs:536 | malformed | quote bytes do not parse | `Err`; turned into `None` by `tdx_quote_report_data_hex` |
| `TdxQuoteDetailsError::NotTdx` | chutes.rs:537 | malformed | SGX or other report | `Err`; turned into `None` by `tdx_quote_report_data_hex` |

Genuineness through a non-`Result` value: `verify_e2ee_report_data_binding` (`chutes.rs:108`) and `verify_live_report_data_binding` (`chutes.rs:140`) return the enums above; `report_data_binds_key_and_nonce -> bool` (`chutes.rs:201`, no nonce validation at all); `report_data_binds_with_validated_nonce -> bool` (`chutes.rs:210`); `binding_is_fresh -> bool` (`chutes.rs:222`); `expected_report_data_prefix -> Option` (`chutes.rs:81`). Selection helpers that fall back instead of failing: `choose_relay_item` returns the first item when no key matches (`chutes.rs:358`); `redpill_chutes_best_index` returns a winner even when no candidate binds the nonce (`chutes.rs:371-389`).

### snp_coordinator

`authenticate` (`snp_coordinator.rs:150`) returns `Err` for the AMD chain, pinned ARK/ASK, report signature, VCEK extensions and validity (`verify_hardware`, `snp_coordinator.rs:692`), for a report-data mismatch (`snp_coordinator.rs:180-184`) and for a chain revoked by an embedded CRL (`snp_coordinator.rs:190-195`). `appraise` (`snp_coordinator.rs:340`) produces the findings below.

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `CoordinatorFinding::InvalidExpectedManifestDigest` | snp_coordinator.rs:256 | policy | caller's pin is malformed; the pin comparison is then skipped (`snp_coordinator.rs:369`) | finding |
| `CoordinatorFinding::AmdBulletinTcb` | snp_coordinator.rs:257 | policy | TCB floor | finding |
| `CoordinatorFinding::GuestPolicyAllowsDebug` | snp_coordinator.rs:258 | policy | debug flag | finding |
| `CoordinatorFinding::GuestPolicyAllowsMigrationAgent` | snp_coordinator.rs:259 | policy | guest policy flag | finding |
| `CoordinatorFinding::ActiveManifestDigestMismatch` | snp_coordinator.rs:260 | policy | reference value compared with the caller's pin | finding |
| `CoordinatorFinding::NoGenoaReferenceValues` | snp_coordinator.rs:261 | policy | no reference value applies | finding |
| `CoordinatorFinding::TooManySnpReferenceValues` | snp_coordinator.rs:262 | policy | size bound | finding |
| `CoordinatorFinding::ExactReferenceValueNotSatisfied` | snp_coordinator.rs:263 | policy | measurement, TCB, chip allowlist against the manifest | finding |
| `CoordinatorFinding::ExpandedReferenceValueNotSatisfied` | snp_coordinator.rs:264 | policy | same with the vCPU-expanded measurement | finding |
| `CoordinatorFinding::HostDataNotCoordinatorPolicy` | snp_coordinator.rs:265 | policy | workload role compared with the manifest | finding |
| `CoordinatorFinding::ReportDataBindingMismatch` (removed) | snp_coordinator.rs:180 | genuineness | report data does not bind nonce, manifest history and CAs | hard error (converted 2026-12): the variant no longer exists; `authenticate` returns `Err(Error::InvalidEvidence)` (`snp_coordinator.rs:180-184`) |
| `CoordinatorFinding::NoPolicies` | snp_coordinator.rs:266 | policy | optional collateral absent | finding |
| `CoordinatorFinding::PolicyNotInManifestHistory` | snp_coordinator.rs:267 | genuineness (debatable) | a served policy blob is not named by the attested history, yet it is still placed in `facts.policies` (`snp_coordinator.rs:210`) | finding + fact `all_policies_in_history` |
| `CoordinatorFinding::HostDataNotServedPolicy` | snp_coordinator.rs:268 | policy | the launch policy's text was not served | finding + fact `host_data_served_policy` |
| `CoordinatorFinding::EmbeddedCrlInvalid` | snp_coordinator.rs:269 | genuineness (debatable) | a current CRL naming the ARK as issuer fails its signature or algorithm check | finding |
| `CoordinatorFinding::EmbeddedCrlRevokesChain` (removed) | snp_coordinator.rs:820 | genuineness | an authentic embedded CRL revokes the chain | hard error (converted 2026-12): the variant no longer exists; `authenticate` returns `Err(Error::CertificateRevoked)` through `ensure_embedded_crls_do_not_revoke_chain` (`snp_coordinator.rs:190-195`, `snp_coordinator.rs:802-825`) |
| `CoordinatorFinding::PolicyOutsideActiveManifest` | snp_coordinator.rs:270 | policy | blob belongs to a superseded manifest | finding |

Genuineness through a non-`Result` value: `authenticate_secret_response` (`snp_coordinator.rs:1493`) returns `Ok(SecretBindingFacts)` whose four bools are the whole result: `mesh_cert_chain_verified` (`snp_coordinator.rs:1415`, set at 1725), `mesh_cert_validity_ok` (1626, set at 1729), `mesh_cert_san_authorized` (1627, set at 1745), `handshake_signature_verified` (1628, set at 1759). `CoordinatorFacts::all_policies_in_history` (`snp_coordinator.rs:139`). The `Ok(bool)` of `snp::check_embedded_crl` is discarded (`snp_coordinator.rs:423` in `appraise`, `snp_coordinator.rs:817` in `authenticate`), so "no current CRL was present" is not reported at all.

### dstack

No `authenticate`. Quote authentication is the caller's; this module compares claims with values the caller says came from a quote.

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `Finding::MissingTcbBinding` | dstack.rs:786 | genuineness | nothing ties `tcb_info` to the quote; appraisal stops here (`dstack.rs:893`) | finding + fact `measurements_present` |
| `Finding::TcbMeasurementMismatch` | dstack.rs:787 | genuineness | `tcb_info` names another MRTD / RTMR0 than the quote | finding + fact `measurements_match_quote` |
| `Finding::TcbComposeHashMismatch` | dstack.rs:788 | genuineness (debatable) | `compose_hash` is not `sha256(app_compose)`; both are unsigned fields, so this is self-consistency, not a quote binding | finding + fact `compose_hash_matches_digest` |
| `Finding::TcbMrConfigIdInvalid` | dstack.rs:789 | genuineness | quote MRCONFIGID unusable; only raised when `require_mr_config_id_v1` | finding + fact |
| `Finding::TcbMrConfigIdDoesNotBindCompose` | dstack.rs:790 | genuineness | the quote does not commit to this compose file; only raised when `require_mr_config_id_v1` | finding + fact |
| `Finding::ComposeHashMismatch` | dstack.rs:791 | genuineness | compose text is not the one the authenticated hash names (`dstack.rs:1446`) | finding |
| `Finding::ForbiddenAllowedEnv` | dstack.rs:792 | policy | compose rule | finding |
| `Finding::AllowedEnvsMalformed` | dstack.rs:793 | policy | compose rule | finding |
| `Finding::DockerComposeMissing` | dstack.rs:794 | policy | compose rule | finding |
| `Finding::DockerComposeNoServices` | dstack.rs:795 | policy | compose rule | finding |
| `Finding::DockerComposeInvalid` | dstack.rs:796 | policy | compose rule | finding |
| `Finding::PreLaunchScriptMalformed` | dstack.rs:797 | policy | compose rule | finding |
| `Finding::PreLaunchProvisionsAuthorizedKeys` | dstack.rs:798 | policy | compose rule | finding |
| `TcbComposeHashBinding::Verified` | dstack.rs:748 | n/a (success) | claims repeat the quote's MRTD / RTMR0 and are self-consistent; MRCONFIGID is not looked at | enum value |
| `TcbComposeHashBinding::MissingBinding` | dstack.rs:749 | genuineness | no claim or no quote measurements | enum value |
| `TcbComposeHashBinding::MeasurementMismatch` | dstack.rs:750 | genuineness | claims name another TD | enum value |
| `TcbComposeHashBinding::ComposeHashMismatch` | dstack.rs:751 | genuineness (debatable) | as `TcbComposeHashMismatch` | enum value |

Genuineness through a non-`Result` value: `TcbComposeFacts` (`dstack.rs:776-781`, five `Option<bool>` / `bool`); `verify_dstack_tcb_compose_hash` (`dstack.rs:920`); `monitor_tcb_compose_hash_result -> Option<bool>` (`dstack.rs:941`); `report_data_binding_checks -> (Option<bool>, Option<bool>)` (`dstack.rs:964`); `compose_manager_report_data_binds -> Option<bool>` (`dstack.rs:979`); `same_td_measurements -> bool` (`dstack.rs:996`); `compose_actions_hash_valid -> Option<bool>` (`dstack.rs:1039`); `ActiveComposeFile::verified` (`dstack.rs:1256`). `normalize_provider_value` (`dstack.rs:466`) fills `quote_measurements` from provider JSON fields before it looks at a quote (`dstack.rs:581`), and copies `request_bound` / `response_bound` from provider JSON (`dstack.rs:547-548`). `verify_compose_file_bytes` (`dstack.rs:1190`) is correct: a hash mismatch is `Err`.

### nvidia

`NrasJwks::authenticate` (`nvidia.rs:82`) and `authenticate_overall` (`nvidia.rs:76`) check JWT shape, the ES384 pin, the `kid` and the signature, and nothing else. They take no nonce. All 48 variants come from `appraise` (`nvidia.rs:870`) or `appraise_overall` (`nvidia.rs:863`).

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `Finding::MissingEatNonce` | nvidia.rs:616 | genuineness | overall token carries no nonce: replayable | finding |
| `Finding::EatNonceMismatch` | nvidia.rs:617 | genuineness | overall token answers another challenge | finding |
| `Finding::MissingIssuer` | nvidia.rs:618 | genuineness (debatable) | signer identity claim absent | finding |
| `Finding::UnexpectedIssuer` | nvidia.rs:619 | genuineness (debatable) | token issued by another service than expected | finding |
| `Finding::MissingClaimsVersion` | nvidia.rs:620 | policy | version field | finding |
| `Finding::UnexpectedClaimsVersion` | nvidia.rs:621 | policy | version field | finding |
| `Finding::OverallResultNotTrue` | nvidia.rs:622 | policy (debatable) | NRAS verdict claim; in the overall-only path it is the only sign that device evidence verified | finding |
| `Finding::MissingExp` | nvidia.rs:623 | policy | expiry | finding |
| `Finding::MalformedTimeClaim` | nvidia.rs:624 | policy | expiry | finding |
| `Finding::Expired` | nvidia.rs:625 | policy | expiry with grace | finding |
| `Finding::NotYetValid` | nvidia.rs:626 | policy | validity window | finding |
| `Finding::InconsistentValidityInterval` | nvidia.rs:627 | policy | validity window | finding |
| `Finding::MissingNbf` | nvidia.rs:628 | policy | optional claim | finding |
| `Finding::MissingIat` | nvidia.rs:629 | policy | optional claim | finding |
| `Finding::MissingSubmods` | nvidia.rs:630 | genuineness | overall token signs no per-GPU token | finding |
| `Finding::SubmodSetMismatch` | nvidia.rs:631 | genuineness | a GPU token was added or dropped beside the signed set | finding |
| `Finding::SubmodDigestMalformed` | nvidia.rs:632 | genuineness | binding digest cannot be evaluated | finding |
| `Finding::SubmodDigestTagNotDigest` | nvidia.rs:633 | policy | encoding strictness; the digest is still compared | finding |
| `Finding::SubmodDigestMismatch` | nvidia.rs:634 | genuineness | a GPU token is not the one the overall token signs | finding |
| `Finding::EmptyGpuSet` | nvidia.rs:635 | genuineness (debatable) | no device evidence at all; or a true statement about zero GPUs | finding |
| `Finding::GpuMissingEatNonce` | nvidia.rs:636 | genuineness | GPU token replayable | finding |
| `Finding::GpuEatNonceMismatch` | nvidia.rs:637 | genuineness | GPU token answers another challenge | finding |
| `Finding::GpuMissingIssuer` | nvidia.rs:638 | genuineness (debatable) | as `MissingIssuer` | finding |
| `Finding::GpuUnexpectedIssuer` | nvidia.rs:639 | genuineness (debatable) | as `UnexpectedIssuer` | finding |
| `Finding::GpuMissingExp` | nvidia.rs:640 | policy | expiry | finding |
| `Finding::GpuMalformedTimeClaim` | nvidia.rs:641 | policy | expiry | finding |
| `Finding::GpuExpired` | nvidia.rs:642 | policy | expiry with grace | finding |
| `Finding::GpuNotYetValid` | nvidia.rs:643 | policy | validity window | finding |
| `Finding::GpuInconsistentValidityInterval` | nvidia.rs:644 | policy | validity window | finding |
| `Finding::GpuMissingNbf` | nvidia.rs:645 | policy | optional claim | finding |
| `Finding::GpuMissingIat` | nvidia.rs:646 | policy | optional claim | finding |
| `Finding::GpuMeasresNotSuccess` | nvidia.rs:647 | policy | measurements compared with reference values | finding |
| `Finding::GpuRequiredClaimNotTrue` | nvidia.rs:648 | mixed | one variant for 16 claims (`nvidia.rs:17-34`): genuineness for report signature (`:84`), report nonce (`:83`), certificate-chain FWID match (`:81`) and both RIM signatures (`:87`, `:92`); policy for the other eleven | finding |
| `Finding::GpuRequiredClaimMissing` | nvidia.rs:649 | mixed | same sixteen claims, absent | finding |
| `Finding::GpuCertChainMissing` | nvidia.rs:650 | genuineness | no chain status for the device evidence | finding |
| `Finding::GpuCertChainRevoked` | nvidia.rs:651 | genuineness | device, driver-RIM or VBIOS-RIM signing chain revoked | finding |
| `Finding::GpuCertChainStatusInvalid` | nvidia.rs:652 | genuineness | chain not valid | finding |
| `Finding::GpuCertChainOcspStatusInvalid` | nvidia.rs:653 | genuineness | revocation status not good | finding |
| `Finding::GpuCertChainOcspNonceMismatch` | nvidia.rs:658 | genuineness (debatable) | revocation answer not fresh | finding |
| `Finding::GpuCertChainOcspResponseInvalid` | nvidia.rs:659 | genuineness (debatable) | revocation answer not authentic | finding |
| `Finding::GpuSecureBootDisabled` | nvidia.rs:660 | policy | device posture | finding |
| `Finding::GpuMissingSecboot` | nvidia.rs:661 | policy | optional claim | finding |
| `Finding::GpuDebugStatusNotDisabled` | nvidia.rs:662 | policy | debug flag | finding |
| `Finding::GpuMissingDbgstat` | nvidia.rs:663 | policy | optional claim | finding |
| `Finding::GpuAttestationWarning` | nvidia.rs:664 | policy | NRAS warning | finding |
| `Finding::GpuMismatchedMeasurementRecords` | nvidia.rs:665 | policy | measurements compared with reference values | finding |
| `Finding::GpuMissingUeid` | nvidia.rs:666 | policy | optional claim | finding |
| `Finding::GpuDuplicateUeid` | nvidia.rs:667 | policy (debatable) | one device presented as two | finding |

Other non-`Result` or pass-on-absence paths: `check_payload_nonce` returns `Ok` when the provider payload has no `nonce` (`nvidia.rs:404-405`); `select_jwk_for_token` (`nvidia.rs:259`) picks a key for a `kid`-less token; `nras_token_key_id -> Option` (`nvidia.rs:107`) reads an unverified header; `extract_nras_token` (`nvidia.rs:507`) returns the first JWT-shaped string anywhere in a response.

### ppq

`authenticate_ppq_bundle` (`ppq.rs:566`) decodes; it verifies no signature and takes no nonce. The quote is verified by the caller.

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `PpqFinding::DomainMismatch` | ppq.rs:609 | genuineness | the enclave certificate does not vouch for the domain the bundle names | finding + fact `domain_matches` (`ppq.rs:558`) |
| `PpqFinding::HpkeKeyInvalid` | ppq.rs:610 | genuineness | certificate binds no usable HPKE key | finding |
| `PpqFinding::AttestationHashMismatch` | ppq.rs:611 | genuineness | certificate is not bound to this attestation document | finding |
| `PpqFinding::EmptyVcek` | ppq.rs:612 | policy | collateral completeness | finding |
| `PpqFinding::MissingVcekField` | ppq.rs:613 | policy | collateral completeness | finding |
| `PpqFinding::MissingDigest` | ppq.rs:614 | policy | optional field | finding |
| `PpqFinding::MissingSigstoreBundle` | ppq.rs:615 | policy | optional field | finding |
| `PpqFinding::UnsupportedFormat` | ppq.rs:616 | policy | accepted evidence format | finding |
| `PpqQuoteFinding::CertificateSpkiMismatch` | ppq.rs:681 | genuineness | key binding between certificate and parsed key hash | finding |
| `PpqQuoteFinding::FormatOrHardwareMismatch` | ppq.rs:682 | policy (debatable) | verifier authenticated another evidence type than the bundle declares | finding |
| `PpqQuoteFinding::ReportDataMismatch` | ppq.rs:683 | genuineness | quote does not bind certificate key and HPKE key | finding |

Genuineness through a non-`Result` value: `appraise_monitor_certificate` (`ppq.rs:492`) returns `MonitorCertificateBinding` with `domain_matches` (`ppq.rs:484`), `hpke_matches` (`ppq.rs:485`), `attestation_hash_matches` (`ppq.rs:486`); `appraise_router_key -> (Option<bool>, Option<bool>)` (`ppq.rs:469`); `appraise_sigstore_predicate` (`ppq.rs:152`) returns `subject_digest_matches` (`ppq.rs:147`) with two policy bools; `hpke_key_from_report_data -> Option` (`ppq.rs:448`); `dns_name_matches` / `domain_matches_sans -> bool` (`ppq.rs:399`, `ppq.rs:411`).

### redpill

No finding-like enum. `verify_signature` (`redpill.rs:18`) and `replay_event_log` (`redpill.rs:44`) return `Err` for a bad signature, a bad event digest or a replay that does not reach the quoted RTMR3. Two exceptions: `app_compose_matches_replay -> bool` (`redpill.rs:131`) reports the compose-to-event binding as a bool; `check_mr_config_id` (`redpill.rs:112`) returns `Ok` for layouts `00`, `02` and `03` after checking padding only (`redpill.rs:124-126`), so its `Ok` binds the compose hash for layout `01` alone.

### sigstore

`authenticate` (`sigstore.rs:338`) returns `Err` for the Rekor entry, inclusion proof, checkpoint, Fulcio chain, SCT and DSSE signature (`sigstore/rekor.rs:235`, `sigstore/sct.rs:234`). It proves that some identity Fulcio certified signed some payload. Who, and about what, is left to `appraise` (`sigstore.rs:540`).

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `Finding::InvalidRepository` | sigstore.rs:475 | policy | caller input malformed; appraisal stops, nothing else is checked (`sigstore.rs:542-544`) | finding |
| `Finding::InvalidArtifactDigest` | sigstore.rs:476 | policy | caller input malformed | finding |
| `Finding::WorkflowIdentityMismatch` | sigstore.rs:477 | genuineness | signed by another workflow identity | finding |
| `Finding::IssuerMismatch` | sigstore.rs:478 | genuineness | identity vouched for by another OIDC issuer | finding |
| `Finding::RepositoryMismatch` | sigstore.rs:479 | genuineness | signed by another repository | finding |
| `Finding::RefIsNotTag` | sigstore.rs:480 | policy | which refs of the right signer are acceptable | finding |
| `Finding::PayloadTypeMismatch` | sigstore.rs:481 | policy | type field | finding |
| `Finding::PayloadNotJson` | sigstore.rs:482 | policy | signed payload is not a statement | finding |
| `Finding::UnexpectedStatement` | sigstore.rs:483 | policy | type fields | finding |
| `Finding::SubjectDigestMismatch` | sigstore.rs:487 | genuineness (debatable) | the signature is about another artifact | finding |

Other non-`Result` paths: `Statement::names_digest -> bool` (`sigstore.rs:392`); `leaf_certificate_der` (`sigstore.rs:179`) and `extension_string` (`sigstore.rs:166`) read a leaf that nothing has authenticated.

### snp

`authenticate` (`snp.rs:490`) and `authenticate_with_chain` (`snp.rs:383`) return `Err` for chain, signature, VCEK extensions, validity and (when supplied) report data. Neither checks revocation. All findings are policy.

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `SnpFinding::TinfoilGuestPolicy` | snp.rs:570 | policy | guest policy bits, debug included | finding |
| `SnpFinding::PlatformReservedOrTio` | snp.rs:572 | policy | platform flags | finding |
| `SnpFinding::TcbReservedSpl` | snp.rs:573 | policy | shape of signed TCB fields | finding |
| `SnpFinding::CurrentTcbDiffersCommitted` | snp.rs:574 | policy | TCB status | finding |
| `SnpFinding::CurrentTcbBelowReported` | snp.rs:575 | policy | TCB status | finding |
| `SnpFinding::TcbBelowTinfoilMinimum` | snp.rs:576 | policy | TCB floor | finding |
| `SnpFinding::AmdBulletinTcb` | snp.rs:578 | policy | TCB floor | finding |
| `SnpFinding::FirmwareBelowMinimum` | snp.rs:579 | policy | version field | finding |
| `SnpFinding::FirmwareMismatch` | snp.rs:580 | policy | version field | finding |
| `SnpFinding::GuestPolicyAllowsDebug` | snp.rs:581 | policy | debug flag | finding |
| `SnpFinding::GuestPolicyAllowsMigrationAgent` | snp.rs:581 | policy | guest policy flag | finding |
| `SnpFinding::SmtEnabled` | snp.rs:582 | policy | platform flag | finding |
| `SnpFinding::TsmeDisabled` | snp.rs:583 | policy | platform flag | finding |
| `SnpFinding::TcbNotProven` | snp.rs:584 | policy | TCB status | never constructed in this crate; `appraise_monitor_tcb_report` returns `MonitorTcbAppraisal::not_proven` instead (`snp.rs:730`) |
| `SnpFinding::TcbOutOfDate` | snp.rs:585 | policy | TCB status | never constructed in this crate; see `MonitorTcbAppraisal::out_of_date` (`snp.rs:731`) |

Genuineness through a non-`Result` value or a skippable input: `expected_report_data_sha256: Option` (`snp.rs:249`, `snp.rs:280`); `check_embedded_crl -> Result<bool>` (`snp.rs:1351`), where `Ok(false)` means "not a current CRL from this ARK" and is reached before the signature and revocation tests (`snp.rs:1354-1369`). Not genuineness but worth knowing: `appraise_report` returns no findings for a report of the wrong length (`snp.rs:653-655`).

### tdx

`authenticate` (`tdx.rs:185`) returns `Err` for whatever `dcap-qvl` rejects. It has no nonce or report-data parameter. All findings are policy.

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `Finding::TcbNotUpToDate` | tdx.rs:124 | policy | TCB status (the status string comes from `dcap-qvl`; see Coverage) | finding |
| `Finding::Advisories` | tdx.rs:125 | policy | TCB status | finding |
| `Finding::TcbComponentNotUpToDate` | tdx.rs:126 | policy | TCB status | finding |
| `Finding::TcbSvnBelowMinimum` | tdx.rs:127 | policy | TCB floor | finding |
| `Finding::MrSeamNotAllowlisted` | tdx.rs:128 | policy | measurement compared with an allowlist | finding |
| `Finding::TdAttributeDebugSet` | tdx.rs:129 | policy | debug flag | finding |
| `Finding::TdAttributeRequiredMissing` | tdx.rs:130 | policy | attribute mask | finding |
| `Finding::TdAttributeDisallowed` | tdx.rs:131 | policy | attribute mask | finding |
| `Finding::XfamDisallowed` | tdx.rs:132 | policy | attribute mask | finding |

`parse` (`tdx.rs:173`) and `appraise_report` (`tdx.rs:229`) work on quotes that were never authenticated; the doc comment on `parse` says so.

### tinfoil

Parsing only; the quote is authenticated by `tdx` or `snp`.

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `Finding::MeasurementMissing` | tinfoil.rs:216 | policy | release names no value to compare | finding |
| `Finding::MeasurementMismatch` | tinfoil.rs:217 | policy | measurement compared with a release | finding |
| `Finding::ImageNotDigestPinned` | tinfoil.rs:218 | policy | image pinning rule | never constructed in this crate; `unpinned_images` returns strings (`tinfoil.rs:318`) |

Genuineness through a non-`Result` value: `attested_tls_binding -> Option<bool>` (`tinfoil.rs:182`), the channel binding. `release_digest` returns `Ok(None)` when the deployment bytes do not hash to the published value (`tinfoil.rs:276-287`); the caller is expected to skip that candidate.

### tinfoil_config

No `authenticate`; the bytes are authenticated by the Sigstore bundle that carries them.

| Variant | Line | Class | Reason | Returned |
|---|---|---|---|---|
| `Finding::ConfigHashMismatch` | tinfoil_config.rs:84 | genuineness (debatable) | config is not the one the measured command line commits to | finding |
| `Finding::NoConfigHash` | tinfoil_config.rs:85 | genuineness (debatable) | command line commits to no config | finding |
| `Finding::DuplicateConfigHash` | tinfoil_config.rs:86 | genuineness (debatable) | binding is ambiguous | finding |
| `Finding::MergeKey` | tinfoil_config.rs:87 | policy | config rule; ends the list (`tinfoil_config.rs:206-209`) | finding |
| `Finding::ControlKeys` | tinfoil_config.rs:88 | policy | config rule | finding |
| `Finding::Healthcheck` | tinfoil_config.rs:89 | policy | config rule | finding |
| `Finding::MalformedEnv` | tinfoil_config.rs:90 | policy | config rule | finding |
| `Finding::RouterOverrides` | tinfoil_config.rs:91 | policy | config rule | finding |
| `Finding::NoContainers` | tinfoil_config.rs:92 | policy | config rule | finding |
| `Finding::DuplicateField` | tinfoil_config.rs:93 | policy | config rule | finding |
| `Finding::NoContainerList` | tinfoil_config.rs:94 | policy | config rule | finding |
| `Finding::UpstreamNotNamed` | tinfoil_config.rs:95 | policy | config rule | finding |
| `Finding::UpstreamAmbiguous` | tinfoil_config.rs:96 | policy | config rule | finding |
| `Finding::UpstreamNoImage` | tinfoil_config.rs:97 | policy | config rule | finding |
| `Finding::ImageNotDigestPinned` | tinfoil_config.rs:98 | policy | image pinning rule | finding |
| `Finding::ImageNotOfRepository` | tinfoil_config.rs:99 | policy | image compared with the released repository | finding |
| `Finding::LaunchConfigMalformed` | tinfoil_config.rs:100 | policy (debatable) | launch field absent or not a digest | `Option<Finding>` from `appraise_launch_config` |
| `Finding::LaunchConfigMismatch` | tinfoil_config.rs:101 | policy (debatable) | measured launch field compared with the release's config hash | `Option<Finding>` |
| `Finding::EnvGuardAbsent` | tinfoil_config.rs:102 | policy | release carries no config | finding |

### The reverse deviation

Policy returned as `Err` is not a security gap, but the monitor cannot grade it. Seen in: `snp_coordinator::ensure_well_formed_report` and `ensure_genoa_cpuid` inside `authenticate` (`snp_coordinator.rs:715-716`); `snp_coordinator::verify_reference_values` (`snp_coordinator.rs:1123`); `snp_coordinator::ensure_baseline_guest_policy` (`snp_coordinator.rs:755`); `snp::verify_report_policy` (`snp.rs:964`); `tinfoil::bind_release_measurement` (`tinfoil.rs:161`); the model-name comparison in `dstack::normalize_provider_value` (`dstack.rs:658-667`).

## 4. Known gaps

Every genuineness check a caller can skip today, most serious first. "Careless caller" means one that calls the function, takes the `Ok`, and does not inspect findings, bools or enum values. The two snp_coordinator conversions (report-data binding, embedded CRL revocation) are not listed.

1. **sigstore: the signer is not part of authentication.** `IssuerMismatch`, `RepositoryMismatch`, `WorkflowIdentityMismatch` are findings (`sigstore.rs:477-479`, raised at `sigstore.rs:597-609`). Anyone who can run a GitHub workflow can produce a bundle that `authenticate` accepts. A careless caller accepts a release signed by any repository. Smallest change: pass `issuer`, `repository`, `workflow`, `reference` to `authenticate` and return `Err`; keep `RefIsNotTag` as a finding.
2. **sigstore: the artifact is not part of authentication.** `SubjectDigestMismatch` is a finding (`sigstore.rs:487`, raised at `sigstore.rs:572-577`) and `subject_sha256: None` skips it (`sigstore.rs:470`). A careless caller accepts the right signer's signature over a different artifact. Debatable: it can be read as a digest compared with an expectation (policy); the other reading is that a signature over another artifact says nothing about this one. Smallest change: a required `subject_sha256` argument of `authenticate`, with a separately named function for callers that only want signer facts.
3. **sigstore: issuer and repository checks passed on absence. Fixed.** An empty issuer or repository list now fails with `IssuerMismatch` / `RepositoryMismatch` (`appraise_signer`; tests in `tests/sigstore_signer.rs`). They are still findings, not errors: see gap 1.
4. **nvidia: nonce binding is a finding.** `MissingEatNonce`, `EatNonceMismatch`, `GpuMissingEatNonce`, `GpuEatNonceMismatch` (`nvidia.rs:616-617`, `nvidia.rs:636-637`, raised at `nvidia.rs:904-930`). A careless caller accepts a token set recorded in any earlier session. Smallest change: add `expected_nonce` (and the case rule) to `NrasJwks::authenticate` and `authenticate_overall`, return `Err`, delete the four variants.
5. **aci: there is no authentication step.** `appraise_report_binding` returns `Ok` with `EndorsementSignatureInvalid`, `MalformedEndorsementSignatureHex`, `ReportDataMismatch`, `MalformedReportDataHex`, `WorkloadIdMismatch`, `KeysetDigestMismatch`, `EndorsementAlgorithmMismatch` as findings and as bools (`aci.rs:199-201`, `aci.rs:225-241`). A careless caller accepts a keyset with a forged endorsement, or a report replayed under another nonce. Smallest change: split the function; `authenticate(report, nonce) -> Result<ReportBindingFacts>` returns `Err` for those seven, `appraise(facts, now)` keeps the three policy variants.
6. **ppq: certificate and key bindings are findings.** `authenticate_ppq_bundle` returns `Ok` with `domain_matches == false` (`ppq.rs:580`) and leaves `DomainMismatch`, `HpkeKeyInvalid`, `AttestationHashMismatch` to `appraise_ppq_facts` (`ppq.rs:652-660`); `appraise_ppq_quote_binding` returns `CertificateSpkiMismatch` and `ReportDataMismatch` as findings (`ppq.rs:724-735`). A careless caller encrypts to an HPKE key that the quote does not vouch for: someone else's genuine quote beside the attacker's certificate. Smallest change: `Err` for those five in the two functions; keep the collateral variants as findings.
7. **ppq: the same bindings as bools.** `appraise_monitor_certificate` returns `domain_matches`, `hpke_matches`, `attestation_hash_matches` (`ppq.rs:539-544`); `appraise_sigstore_predicate` returns `subject_digest_matches` (`ppq.rs:165`). Same consequence as items 6 and 2. Smallest change: return `Err` for a false binding and drop the fields.
8. **dstack: the compose file is not bound to the quote.** `appraise_tcb_compose` returns findings (`dstack.rs:884-917`); with `require_mr_config_id_v1 = false` the MRCONFIGID test is skipped (`dstack.rs:909`), and `verify_dstack_tcb_compose_hash` never performs it (`dstack.rs:920-939`). What remains compares `tcb_info` with MRTD / RTMR0, which do not measure the compose file, and compares two unsigned fields with each other. A careless caller, or any caller that trusts `TcbComposeHashBinding::Verified`, accepts an arbitrary `app_compose` beside a genuine quote from any TD with the same base image. Smallest change: return `Result`; replace the bool with a required binding source, either MRCONFIGID v1 or a compose hash replayed from RTMR3 (`redpill::replay_event_log`).
9. **dstack: compose text against the authenticated hash is a finding.** `ComposeHashMismatch` (`dstack.rs:791`, raised at `dstack.rs:1446`). A careless caller applies compose policy to a text that is not the measured one. Smallest change: move the comparison into `parse_app_compose_raw` and return `Err`.
10. **chutes: bindings are enum values and bools, over an unauthenticated input.** `verify_e2ee_report_data_binding` (`chutes.rs:108`), `verify_live_report_data_binding` (`chutes.rs:140`), `report_data_binds_key_and_nonce` (`chutes.rs:201`), `report_data_binds_with_validated_nonce` (`chutes.rs:210`), `binding_is_fresh` (`chutes.rs:222`). A caller that does not compare with `Verified` / `true` accepts a replayed quote or a swapped key. A caller that takes `report_data` from `tdx_quote_details` (`chutes.rs:553`) "verifies" bytes anyone could have written. `report_data_binds_key_and_nonce` accepts any nonce string, the empty one included. Smallest change: `Result<(), BindingError>` whose error type is the non-`Verified` variants, and take `&tdx::TdReportFacts` from an authenticated `TdxFacts` instead of a hex string.
11. **snp_coordinator: the secret-service handshake is four bools.** `authenticate_secret_response` returns `Ok` with `mesh_cert_chain_verified`, `handshake_signature_verified`, `mesh_cert_san_authorized`, `mesh_cert_validity_ok` all possibly false (`snp_coordinator.rs:1555-1560`). A careless caller accepts a key encapsulation signed by any key, under a certificate the mesh CA never issued. Smallest change: return `Err` for each, and return `Ok(())`.
12. **tdx: no nonce.** `authenticate(quote_bytes, collateral, now)` (`tdx.rs:185-189`) cannot check report data; the module documentation leaves it to the caller (`tdx.rs:2`). A careless caller accepts any genuine quote ever produced on any up-to-date platform. Smallest change: a required `expected_report_data` argument (bytes, or a closure for formats that hash their context) and `Err` on mismatch.
13. **snp: `expected_report_data_sha256: None` disables the binding.** `snp.rs:249` with the skip at `snp.rs:501`, and `snp.rs:280` with the skip at `snp.rs:459`. With `None`, `authenticate` accepts any genuine Genoa report. Only the first 32 of 64 bytes are compared when it is `Some` (`snp.rs:502`). Smallest change: make the field `&[u8; 32]`; snp_coordinator does not call this function, so nothing needs the `None`.
14. **nvidia: the per-GPU set binding is a finding.** `MissingSubmods`, `SubmodSetMismatch`, `SubmodDigestMalformed`, `SubmodDigestMismatch`, `EmptyGpuSet` (`nvidia.rs:630-635`, raised at `nvidia.rs:875`, `nvidia.rs:1090-1131`). A careless caller accepts GPU tokens the overall token does not sign (each is separately signed by NRAS, so a token from another machine fits), or a set with no GPU. `EmptyGpuSet` is debatable: zero GPUs can be read as a true statement to be graded. Smallest change: run `appraise_submods` inside `NrasJwks::authenticate` and return `Err`.
15. **snp and snp_coordinator: revocation is optional or evidence-controlled.** `snp::authenticate` and `authenticate_with_chain` take no CRL; `verify_genoa_crl_at` is a separate call (`snp.rs:1282`). snp_coordinator consults only CRLs embedded in the evidence (`snp_coordinator.rs:190`, `snp_coordinator.rs:816`): a coordinator that omits them is never revocation-checked, and the caller is not told, because the `Ok(bool)` is dropped (`snp_coordinator.rs:817`, `snp_coordinator.rs:423`). `check_embedded_crl` returns `Ok(false)` for a CRL outside its window before it looks at the signature or the revoked list (`snp.rs:1364-1366`), although `verify_amd_crl` deliberately reports a revocation whatever the window (`snp.rs:1322-1331`). A careless caller, and for snp_coordinator any caller, accepts a chain whose ASK AMD has revoked. Smallest change: a required `crl_der` in `SnpAuthenticateInput`, `ChainAuthenticateInput` and `CoordinatorAuthenticateInput`, checked with `verify_amd_crl`; test revocation before the window in `check_embedded_crl`.
16. **snp_coordinator: `EmbeddedCrlInvalid` stays a finding** (`snp_coordinator.rs:269`, raised at `snp_coordinator.rs:425`). Debatable: a CRL that fails its signature carries no revocation signal (policy reading), or revocation collateral that claims the ARK and does not verify is itself a sign of tampering (genuineness reading). Under the second reading the smallest change is to propagate the `Err` as the conversion does for the revoking case.
17. **nvidia: device-evidence signatures, nonces and revocation, as relayed by NRAS, are findings.** `GpuRequiredClaimNotTrue` / `GpuRequiredClaimMissing` cover `…report-signature-verified`, `…report-nonce-match`, `…cert-chain-fwid-match` and both RIM signature claims together with eleven policy claims (`nvidia.rs:648-649`, raised at `nvidia.rs:1164-1176`); `GpuCertChainRevoked`, `GpuCertChainStatusInvalid`, `GpuCertChainOcspStatusInvalid`, `GpuCertChainMissing`, `GpuCertChainOcspNonceMismatch`, `GpuCertChainOcspResponseInvalid` (`nvidia.rs:650-659`, raised at `nvidia.rs:1225-1289`). A careless caller accepts a GPU whose attestation report had a bad signature or the wrong nonce, or whose device certificate is revoked. Debatable: the JWT that says so is genuine, and these are NRAS's statements about the device (policy reading); the device evidence is what is being attested and NRAS reports it as not genuine (genuineness reading). Smallest change: split the sixteen claims into two constants, and return `Err` from `authenticate` for the five genuineness claims and for a revoked or invalid chain.
18. **snp: `authenticate_with_chain` trusts the ARK and ASK it is given.** `snp.rs:276-277`; the chain is checked for shape and self-signature (`snp.rs:399-443`) but not against a pin. A caller that passes the certificates found beside the evidence accepts a self-made chain. Debatable: supplying the trust anchor is a normal caller duty, as with `NrasJwks::from_json` (`nvidia.rs:66`), the `trusted_root` of `sigstore::authenticate` and the collateral of `tdx::authenticate`. Smallest change: take pinned digests per `SnpGeneration` inside the crate, as `verify_genoa_chain_certs` does (`snp.rs:1405`).
19. **tinfoil and ppq: channel binding is tri-state.** `tinfoil::attested_tls_binding -> Option<bool>` (`tinfoil.rs:182`); `ppq::appraise_router_key -> (Option<bool>, Option<bool>)` (`ppq.rs:469`). A caller that tests `!= Some(false)` treats "nothing was compared" as a pass and accepts an attestation relayed from another TLS endpoint. Smallest change: `Result<(), BindingError>` with "no leaf captured" as an error variant.
20. **dstack: report-data bindings are `Option<bool>` with optional inputs.** `report_data_binding_checks` (`dstack.rs:964-977`) returns `None` when no nonce or an empty nonce is passed, and `Some(true)` for an empty signing address (`dstack.rs:970-971`); `compose_manager_report_data_binds` (`dstack.rs:979-994`) returns `None` for missing inputs. A careless caller accepts a replayed quote. Smallest change: required arguments, `Result`, and refuse an empty address.
21. **dstack: a mismatching actions hash can be "inconclusive".** `compose_actions_hash_valid` returns `None` instead of `Some(false)` when the hash differs and the actions contain a non-ASCII string or a non-integer number (`dstack.rs:1045-1048`). The hash is what the compose-manager quote commits to. Whoever writes the actions log can add one such value and turn a failed binding into an unknown. Smallest change: implement the producer's canonical form exactly and return `Err` on any mismatch. `same_td_measurements -> bool` (`dstack.rs:996`) has the same shape problem.
22. **dstack: `quote_measurements` may not come from a quote.** `normalize_provider_value` prefers provider JSON fields (`dstack.rs:581-583`, `dstack.rs:598-615`) and parses the quote only as a fallback, without authenticating it (`dstack.rs:617-634`). `TcbComposeHashBinding::Verified` can then mean "the provider's claims agree with the provider's claims". Smallest change: remove `explicit_quote_measurements`, or rename the field to say it is a claim.
23. **snp_coordinator: unauthenticated policy blobs reach the facts.** `PolicyNotInManifestHistory` (`snp_coordinator.rs:267`); the blob is inserted regardless (`snp_coordinator.rs:205-211`). A careless caller reads a policy document the attested history does not name. Debatable: the signed report is intact and the blob is extra data. Smallest change: leave such blobs out of `facts.policies`, or return `Err`.
24. **redpill: compose-to-event binding as a bool.** `app_compose_matches_replay` (`redpill.rs:131`). Smallest change: `Result<()>`.
25. **nvidia: the `iss` claim is a finding.** `MissingIssuer`, `UnexpectedIssuer`, `GpuMissingIssuer`, `GpuUnexpectedIssuer` (`nvidia.rs:618-619`, `nvidia.rs:638-639`). Debatable: the JWKS already fixes who can sign (policy reading); if the key set serves more than one service, `iss` is what tells them apart (genuineness reading). A careless caller accepts a token from any service whose key is in the JWKS it loaded. Smallest change: an `expected_issuer` argument of `authenticate`.
26. **tinfoil_config: config-to-command-line binding is a finding.** `ConfigHashMismatch`, `NoConfigHash`, `DuplicateConfigHash` (`tinfoil_config.rs:84-86`, raised at `tinfoil_config.rs:199-204`). Debatable: config and command line are fields of one signed predicate, so a mismatch is a defective release (policy reading); the enclave reads the hash from the measured command line, so a config that does not match is not the one running (genuineness reading). A careless caller appraises, and reports, a config the enclave does not run. Smallest change: check it in `parse_release_predicate` and return `Err`.

## 5. Inputs that relax a check

"Set by" comes from a search of `crates/attestation-providers`, `crates/attestation-verifier` and `sdk/crates`. "No caller found" means no call site in those three trees; the monitor still carries its own copies of several of these functions and does not call the crate's version. `crates/attestation-verifier` has no reference to the crate at all.

| Input | Line | Effect | Set by | Lets non-genuine evidence through? |
|---|---|---|---|---|
| `SnpAuthenticateInput::expected_report_data_sha256: Option` | snp.rs:249 | `None` skips the report-data binding | SDK passes `Some` (sdk-att/sev_snp.rs:181); no `None` found | yes |
| `ChainAuthenticateInput::expected_report_data_sha256: Option` | snp.rs:280 | same | no caller found | yes |
| `ChainAuthenticateInput::{ark_der, ask_der}` | snp.rs:276 | the trust root is whatever is passed | no caller found | yes, unless the caller pins |
| no CRL input on `snp::authenticate`, `snp_coordinator::authenticate` | snp.rs:246, snp_coordinator.rs:115 | revocation only if the caller also calls `verify_genoa_crl_at` | SDK calls it in one entry point (sdk-att/sev_snp.rs:99), not in `verify_tinfoil_quote_with_vcek_at` (sdk-att/sev_snp.rs:157) nor in sdk-att/privatemode.rs; the monitor uses its own CRL code | yes (revoked ASK) |
| embedded CRL blobs | snp_coordinator.rs:563 | the evidence decides whether coordinator revocation is checked | the evidence | yes |
| `SnpPolicy` five bools | snp.rs:541-542 | each `false` drops a group of posture checks | SDK uses `SnpPolicy::tinfoil()` (sdk-att/sev_snp.rs:185); the monitor uses its own type | no, policy only |
| `appraise_monitor_tcb_report(generation: None)` | snp.rs:938 | no TCB minimum applied; `not_proven` set | no caller found | no |
| `EndorsedPlatformInfo` `Option` fields | snp.rs:134-141 | `None` leaves a platform bit unconstrained | monitor (providers/snp.rs:87, 183) | no |
| `tdx::authenticate` has no report-data input | tdx.rs:185 | binding left to the caller | SDK compares it itself after sdk-att/tdx.rs:362; the monitor does not use this module | yes, if the caller forgets |
| `TdxPolicy` fields | tdx.rs:115-119 | empty `accepted_mr_seams` accepts any (`tdx.rs:234`); zero minimum and zero required mask check nothing | SDK: zero, empty, zero, fixed masks (sdk-att/tdx.rs:420-425) | no |
| every `now` argument | snp.rs:250, snp_coordinator.rs:117, snp_coordinator.rs:1410, tdx.rs:188, nvidia.rs:611, aci.rs:216 | a stale time accepts expired certificates, collateral and tokens | both callers pass the system clock | only with a wrong clock |
| `appraise_tcb_compose(.., require_mr_config_id_v1)` | dstack.rs:887 | `false` skips the only compose-to-quote binding | no caller found | yes |
| `verify_dstack_tcb_compose_hash` | dstack.rs:920 | never checks MRCONFIGID | SDK (sdk-att/tcb.rs:11, sdk-att/verifier.rs:1698) | yes |
| `tcb_info: Option`, `quote: Option` | dstack.rs:885-886 | `None` gives `MissingTcbBinding` and nothing else | no caller found | only if the finding is ignored |
| `report_data_binding_checks(.., Option, Option)` | dstack.rs:966-967 | `None` or empty nonce is not evaluated; empty address matches | no caller found (monitor has its own at providers/venice.rs:1772) | yes |
| `compose_manager_report_data_binds(.., Option, Option)` | dstack.rs:981-982 | missing input gives `None` | no caller found (monitor has its own at providers/venice.rs:1791) | yes |
| provider-chosen fields in `normalize_provider_value` | dstack.rs:581, dstack.rs:547, dstack.rs:709 | measurements, `request_bound` and a default 5-minute expiry come from provider JSON | SDK (sdk-prov/dstack.rs:44) | yes for the measurements |
| `NrasAppraisalPolicy::expected_nonce` | nvidia.rs:605 | the nonce lives in policy, so authentication cannot use it | all three NVIDIA call sites | yes (gap 4) |
| `NrasAppraisalPolicy::nonce_case_insensitive` | nvidia.rs:608 | `true` folds case | monitor detached path `true` (providers/nvidia/eat.rs:108); monitor simple path `false` (providers/nvidia.rs:224); SDK `false` (sdk-att/gpu.rs:241) | no for hex nonces |
| `NrasAppraisalPolicy::expiry_grace_secs` | nvidia.rs:610 | seconds a token may be past `exp` | monitor 60 (providers/nvidia/eat.rs:109, providers/nvidia.rs:225); SDK -1 (sdk-att/gpu.rs:242) | no, policy |
| `appraise_overall` instead of `appraise` | nvidia.rs:863 | no submodule or per-GPU check; a token naming no GPU passes | monitor simple path (providers/nvidia.rs:228); SDK `verify_token` (sdk-att/gpu.rs:226) | yes for GPU evidence |
| `select_jwk_for_token` | nvidia.rs:259 | `kid`-less token accepted with a one-key JWKS; first of duplicate `kid`s | monitor, as a pre-check before the strict path (providers/nvidia.rs:205, 229) | not by itself |
| `NrasPayloadShape::EvidenceFieldsOnly` | nvidia.rs:336 | empty nonce not refused (`nvidia.rs:379`); either shape passes a payload without `nonce` (`nvidia.rs:404`) | monitor (providers/nvidia.rs:293); SDK uses `WholePayload` (sdk-prov/nvidia.rs:170) | no, request building |
| `NrasJwks::from_json` | nvidia.rs:66 | the trust root is whatever JWKS is passed | both callers | yes, unless fetched from NRAS |
| `sigstore::Policy::subject_sha256: None` | sigstore.rs:470 | any artifact accepted | SDK passes `Some` (sdk-att/sigstore.rs:33); monitor does not use this module | yes |
| `sigstore::Policy::{workflow, reference}: None` | sigstore.rs:464, sigstore.rs:465 | any workflow file or ref of the repository | SDK passes `None` for both (sdk-att/sigstore.rs:27-28) | widens the accepted signer |
| `sigstore::Policy::require_tag: false` | sigstore.rs:466 | branch refs accepted | SDK passes `true` (sdk-att/sigstore.rs:29) | no, policy |
| `sigstore::Policy::predicate_type: None` | sigstore.rs:469 | any predicate type | SDK passes `Some` (sdk-att/sigstore.rs:32) | no, policy |
| `sigstore::authenticate(.., trusted_root)` | sigstore.rs:338 | Fulcio, CT and Rekor keys are whatever is passed | SDK (sdk-att/sigstore.rs:108) | yes, unless pinned |
| `CoordinatorPolicy::expected_manifest_sha256` | snp_coordinator.rs:251 | a malformed value skips the pin (`snp_coordinator.rs:369`) | SDK validates it first (sdk-att/privatemode.rs:265) | no, policy |
| `SecretAuthenticateInput::{mesh_ca_pem, manifest_bytes}` | snp_coordinator.rs:1408-1409 | must come from authenticated `CoordinatorFacts`; nothing enforces it; a manifest SAN of `*` authorizes any name (`snp_coordinator.rs:1536`) | no caller found | yes |
| `tinfoil::attested_tls_binding(None, ..)` | tinfoil.rs:183 | `None` result | no caller found (monitor has its own at providers/tinfoil.rs:642) | yes, if `None` is a pass |
| `ppq::appraise_router_key(None, ..)` | ppq.rs:470 | `(None, None)` | no caller found | yes, if `None` is a pass |
| `ppq::decode_san_chunks` under `SPARSE_SAN_CHUNKS` | ppq.rs:323, ppq.rs:317 | sparse indices, padding unchecked | only `appraise_monitor_certificate` (`ppq.rs:531`) | not by itself |
| `tinfoil::Limits::max_base64_chars: None` | tinfoil.rs:57 | no input size bound | SDK (`SDK_LIMITS`, sdk-att/tinfoil.rs:210) | no |
| `appraise_launch_config`: all-zero field | tinfoil_config.rs:732 | zero is accepted without a release hash | SDK (sdk-att/tinfoil_config.rs:95) | no; the config then rests on the command-line hash alone |
| `appraise_env_guard(None)` | tinfoil_config.rs:547 | `EnvGuardAbsent` only | no caller found | no |
| `aci::report_data(.., nonce: Option)` | aci.rs:156 | `None` yields a nonce-less value | only `appraise_report_binding`, with `Some` (`aci.rs:219`) | yes, if compared directly |
| `redpill::check_mr_config_id`, evidence-chosen layout | redpill.rs:124-126 | layouts `00`, `02`, `03` pass without a compose binding | SDK (sdk-att/redpill.rs:124), which takes the binding from `replay_event_log` | not by itself |
| `chutes::choose_relay_item(.., pubkeys: None)` | chutes.rs:351 | first item chosen, key unknown | no caller found | selection only |
| `chutes::provider_nonce` | chutes.rs:98 | a non-canonical nonce is replaced by its hash | SDK (sdk-att/e2ee.rs:16, sdk-prov/chutes.rs:141) | no |

How the two callers treat the findings today, for context: the SDK matches every enum exhaustively and refuses on all genuineness variants in this document except snp_coordinator's `EmbeddedCrlInvalid`, which it skips (sdk-att/privatemode.rs:145; the other half of the former embedded-CRL pair, `EmbeddedCrlRevokesChain`, no longer exists, and a revoking CRL reaches the SDK as an `Err` from `authenticate`, sdk-att/privatemode.rs:274-281); the monitor's simple NVIDIA path treats six `appraise_overall` findings as fatal and re-checks nonce and result itself (providers/nvidia.rs:229-268).

## Coverage

Read in full: `lib.rs`, `aci.rs`, `chutes.rs`, `snp_coordinator.rs`, `snp_launch_digest.rs`, `dstack.rs`, `nvidia.rs`, `ppq.rs`, `redpill.rs`, `sigstore.rs`, `sigstore/rekor.rs`, `sigstore/sct.rs`, `snp.rs`, `tdx.rs`, `tinfoil.rs`, `tinfoil_config.rs`. Variant lists were also extracted mechanically and match the tables: 168 variants (aci 10, chutes 11, snp_coordinator 15, dstack 17, nvidia 48, ppq 11, redpill 0, sigstore 10, snp 15, tdx 9, tinfoil 3, tinfoil_config 19); the snp_coordinator table keeps two more rows, for the two variants the conversion removed.

Skimmed, by search and by reading around each hit only: the caller files named in section 5. Statements about callers are limited to the lines cited. "No caller found" is a search result, not a proof.

Not read:

- `crates/attestation-core/tests/` (test names only) and the fixtures. No statement here rests on a test.
- `dcap-qvl`, `ring`, `x509-cert` and the other dependencies. In particular it was not checked what `dcap_qvl::verify::verify` rejects, whether it pins Intel's root, or whether a `Revoked` TCB status is an `Err` there or reaches `tdx::Finding::TcbNotUpToDate` as a string. If it is the latter, that is one more gap of the kind listed in section 4.
- No code was compiled or run. Nothing here was confirmed by a failing or passing test.
