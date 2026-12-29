use attestation_core::{snp, snp_coordinator, snp_launch_digest};
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha384};

const CAPTURED_AT_MS: u64 = 1_789_717_200_000;
const MANIFEST_SHA256: &str = "f53011576c782d61912c884158a781ae5b55f3a49948e577c6292befc2535ab7";

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
            .replace("crates/attestation-core", "crates/attestation-core/tests")
    ))
    .unwrap()
}

fn fixture_json(path: &str) -> Value {
    serde_json::from_slice(&fixture(path)).unwrap()
}

fn b64(value: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(value.as_str().unwrap())
        .unwrap()
}

fn attestation_document() -> Vec<u8> {
    b64(&fixture_json("privatemode/attest-response.json")["AttestationDoc"])
}

fn nonce() -> Vec<u8> {
    b64(&fixture_json("privatemode/attest-request.json")["Nonce"])
}

fn authenticate_fixture() -> snp_coordinator::CoordinatorFacts {
    let evidence = snp_coordinator::parse(&attestation_document()).unwrap();
    snp_coordinator::authenticate(
        &evidence,
        &snp_coordinator::CoordinatorAuthenticateInput {
            nonce: &nonce(),
            now_epoch_ms: CAPTURED_AT_MS,
        },
    )
    .unwrap()
}

#[test]
fn monitor_privatemode_fixture_establishes_same_hardware_facts() {
    let facts = authenticate_fixture();
    let manifest = fixture_json("privatemode/manifest.json");
    let trusted = manifest["ReferenceValues"]["snp"][0]["TrustedMeasurement"]
        .as_str()
        .unwrap();
    assert_eq!(facts.measurement_hex, trusted);
    assert_eq!(facts.active_manifest_sha256, MANIFEST_SHA256);
    assert_eq!(facts.active_manifest, fixture("privatemode/manifest.json"));
    assert!(facts.all_policies_in_history);
    assert!(facts.host_data_served_policy);
    assert_eq!(facts.manifest_history_len, 1);
    assert_eq!(facts.policies.len(), 9);
    assert!(facts
        .manifest_policy_roles
        .get(&facts.host_data_hex)
        .is_some_and(|role| role.as_deref() == Some("coordinator")));

    let findings = snp_coordinator::appraise(
        &facts,
        &snp_coordinator::CoordinatorPolicy {
            expected_manifest_sha256: MANIFEST_SHA256.into(),
        },
    );
    assert_eq!(findings, Vec::<snp_coordinator::CoordinatorFinding>::new());
}

#[test]
fn transition_chain_reproduces_report_data_like_monitor_test() {
    let facts = authenticate_fixture();
    let document: Value = serde_json::from_slice(&attestation_document()).unwrap();
    let manifests: Vec<Vec<u8>> = document["manifests"]
        .as_array()
        .unwrap()
        .iter()
        .map(b64)
        .collect();
    let transition = snp_coordinator::transition_digest(&manifests);
    let root_ca = b64(&document["root_ca"]);
    let mesh_ca = b64(&document["mesh_ca"]);
    let root = snp_coordinator::sha256(&root_ca);
    let mesh = snp_coordinator::sha256(&mesh_ca);
    let expected = snp_coordinator::expected_report_data(&nonce(), &transition, &root, &mesh);
    assert_eq!(&facts.report[snp::REPORT_DATA], &expected);
    assert_eq!(
        manifests.last().unwrap(),
        &fixture("privatemode/manifest.json")
    );
}

#[test]
fn proto_report_reconstructs_abi_layout_like_monitor_test() {
    let document: Value = serde_json::from_slice(&attestation_document()).unwrap();
    let raw = b64(&document["raw_attestation_doc"]);
    let parsed = snp_coordinator::parse_attestation(&raw).unwrap();
    assert_eq!(parsed.report.len(), snp::REPORT_BYTES);
    let facts = authenticate_fixture();
    assert_eq!(parsed.report, facts.report);
    assert!(
        !parsed.vcek_der.is_empty() && !parsed.ask_der.is_empty() && !parsed.ark_der.is_empty()
    );
    assert!(
        !parsed.extras_crl_blobs.is_empty(),
        "monitor fixture carries embedded CRL extras"
    );
}

#[test]
fn vmsa_expansion_helpers_match_monitor_assertions() {
    let seed_hex = hex::encode([0xab_u8; 48]);
    let measurement = [0xab_u8; 48];
    assert!(snp_coordinator::measurement_matches_entry(
        &measurement,
        &seed_hex,
        "0080b004",
        "Genoa"
    ));
    let wrong = [0xcd_u8; 48];
    assert!(!snp_coordinator::measurement_matches_entry(
        &wrong, &seed_hex, "0080b004", "Genoa"
    ));
    assert_eq!(
        snp_coordinator::vcpu_sig_for_product("Milan"),
        Some(0x00a00f11)
    );
    assert_eq!(
        snp_coordinator::vcpu_sig_for_product("Genoa"),
        Some(0x00a10f10)
    );
    assert_eq!(
        snp_coordinator::vcpu_sig_for_product("Turin"),
        Some(0x00b00f20)
    );
    assert_eq!(snp_coordinator::vcpu_sig_for_product("Bergamo"), None);

    // Both values were computed with IBM's sev-snp-measure for the same inputs.
    let seed = [0xab_u8; 48];
    let ap = snp_launch_digest::vmsa_page(0x0080b004, 1, 0x00a10f10);
    assert_eq!(
        hex::encode(Sha384::digest(ap)),
        "2eb1a41390605ea8527eded2db4f86244f621bd8b4abd7791e6ea37949d43373\
         d47725b1f20213bb83332de70d646a4f"
    );
    let mut ld = seed;
    snp_launch_digest::extend_with_vmsa(&mut ld, &ap);
    assert_eq!(
        hex::encode(ld),
        "6c54e1a1673cb1d7fdb232e726d8cff839cc311b1cd7d673f51a9a9ffe55abf6\
         9f1c299251566e99241787d493d33f84"
    );
    assert!(snp_coordinator::measurement_matches_entry(
        &ld, &seed_hex, "0080b004", "Genoa"
    ));
}

#[test]
fn exact_sdk_measurement_and_expanded_monitor_measurement_disagree() {
    let seed = [0xab_u8; 48];
    let seed_hex = hex::encode(seed);
    let ap = snp_launch_digest::vmsa_page(0x0080b004, 1, 0x00a10f10);
    let mut measurement = seed;
    snp_launch_digest::extend_with_vmsa(&mut measurement, &ap);
    let mut facts = authenticate_fixture();
    facts.report[snp::MEASUREMENT].copy_from_slice(&measurement);
    for entry in &mut facts.snp_reference_values {
        entry.trusted_measurement = seed_hex.clone();
        entry.ap_eip = "0080b004".into();
        entry.product_name = "Genoa".into();
    }
    let findings = snp_coordinator::appraise(
        &facts,
        &snp_coordinator::CoordinatorPolicy {
            expected_manifest_sha256: MANIFEST_SHA256.into(),
        },
    );
    assert!(findings.iter().any(|finding| matches!(
        finding,
        snp_coordinator::CoordinatorFinding::ExactReferenceValueNotSatisfied { .. }
    )));
    assert!(!findings.iter().any(|finding| matches!(
        finding,
        snp_coordinator::CoordinatorFinding::ExpandedReferenceValueNotSatisfied { .. }
    )));
}

#[test]
fn history_policy_acceptance_disagreement_is_explicit() {
    let mut facts = authenticate_fixture();
    let digest = facts.policies.keys().next().unwrap().clone();
    facts.active_policy_sha256s.remove(&digest);
    let findings = snp_coordinator::appraise(
        &facts,
        &snp_coordinator::CoordinatorPolicy {
            expected_manifest_sha256: MANIFEST_SHA256.into(),
        },
    );
    assert!(findings.iter().any(|finding| matches!(
        finding,
        snp_coordinator::CoordinatorFinding::PolicyOutsideActiveManifest { digest: d } if d == &digest
    )));
    assert!(!findings.iter().any(|finding| matches!(
        finding,
        snp_coordinator::CoordinatorFinding::PolicyNotInManifestHistory
    )));
}

#[test]
fn snp_monitor_fixtures_parse_and_expose_expected_facts() {
    let turin = fixture("snp/turin-report.bin");
    let genoa = fixture("snp/near-tinfoil-router-report.bin");
    assert_eq!(turin.len(), snp::REPORT_BYTES);
    assert_eq!(genoa.len(), snp::REPORT_BYTES);
    assert_eq!(turin[snp::CPUID_FAMILY_OFFSET], 0x1a);
    assert_eq!(turin[snp::CPUID_FAMILY_OFFSET + 1], 0x02);
    assert_eq!(turin[snp::CPUID_FAMILY_OFFSET + 2], 1);
    let turin_platform = u64::from_le_bytes(turin[64..72].try_into().unwrap());
    assert_eq!(
        turin_platform & 0b10,
        0,
        "fixture monitor test asserts TSME off"
    );

    let turin_appraisal = snp::appraise_monitor_tcb_report(&turin, Some(snp::SnpGeneration::Turin));
    assert_eq!(turin_appraisal.out_of_date, None);
    assert!(turin_appraisal
        .not_proven
        .as_deref()
        .unwrap()
        .contains("no Turin bootloader/TEE/SNP/FMC minimum is enforced"));

    let genoa_appraisal = snp::appraise_monitor_tcb_report(&genoa, Some(snp::SnpGeneration::Genoa));
    assert_eq!(genoa_appraisal.out_of_date, None);
    assert_eq!(genoa_appraisal.not_proven, None);
}

#[test]
fn real_turin_vcek_endorses_real_turin_report_with_core_chain() {
    let report_bytes = fixture("snp/turin-report.bin");
    let vcek = fixture("snp/turin-vcek.der");
    let ark = fixture("snp/turin-ark.der");
    let ask = fixture("snp/turin-ask.der");
    let (not_before, _) = snp::certificate_validity_epoch_millis(&vcek).unwrap();
    let input = snp::ChainAuthenticateInput {
        ark_der: &ark,
        ask_der: &ask,
        vcek_der: &vcek,
        generation: snp::SnpGeneration::Turin,
        expected_report_data_sha256: None,
        now_epoch_ms: not_before + 1_000,
    };
    let evidence = snp::parse(&report_bytes).unwrap();
    let facts = snp::authenticate_with_chain(&evidence, &input).unwrap();
    assert_eq!(facts.chip_id_hex.len(), 128);
    assert_eq!(facts.cpuid_family, Some(0x1a));

    let mut wrong_chip = report_bytes.clone();
    wrong_chip[snp::CHIP_ID.start] ^= 0xff;
    let wrong = snp::parse(&wrong_chip).unwrap();
    assert!(snp::authenticate_with_chain(&wrong, &input).is_err());

    let mut wrong_fmc = report_bytes.clone();
    wrong_fmc[snp::REPORTED_TCB.start] ^= 1;
    let wrong = snp::parse(&wrong_fmc).unwrap();
    assert!(snp::authenticate_with_chain(&wrong, &input).is_err());
}

#[test]
fn platform_endorsements_fixture_reproduces_monitor_policy_facts() {
    let predicate = fixture("snp/platform-endorsements-predicate.json");
    let endorsements =
        snp::parse_platform_endorsements_predicate(&predicate, "platform-v0.1.15").unwrap();
    assert_eq!(endorsements.tag, "platform-v0.1.15");
    assert_eq!(endorsements.machine_count(), 4);

    let turin_chip = "2a24dc0d1fa8665f0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
    let (name, info) = endorsements.expected_platform_info(turin_chip).unwrap();
    assert_eq!(name, "amd-turin-prod");
    assert_eq!(info.tsme_enabled, Some(false));
    assert_eq!(info.iommu_write_safe, Some(true));

    let evidence = snp::parse(&fixture("snp/turin-report.bin")).unwrap();
    assert!(endorsements
        .expected_platform_info(&snp::hex(&evidence.report[snp::CHIP_ID]))
        .is_none());
    let platform_info = 0b1100100u64;
    assert!(snp::endorsed_platform_info_mismatches(platform_info, info).is_empty());
    let mut altered = info.clone();
    altered.tsme_enabled = Some(true);
    assert_eq!(
        snp::endorsed_platform_info_mismatches(platform_info, &altered),
        vec!["tsme_enabled: policy true vs reported false".to_string()]
    );
}

#[test]
fn secret_response_fixture_reproduces_monitor_channel_binding_facts() {
    let secret_bytes = fixture("privatemode/secret-response.json");
    let secret = snp_coordinator::parse_secret_response(&secret_bytes).unwrap();
    let request: serde_json::Value =
        serde_json::from_slice(&fixture("privatemode/secret-request.json")).unwrap();
    let client_key = base64::engine::general_purpose::STANDARD
        .decode(request["PublicKey"].as_str().unwrap())
        .unwrap();
    let document = attestation_document();
    let evidence = snp_coordinator::parse(&document).unwrap();
    let mesh_ca = evidence.mesh_ca_pem.clone();
    let (not_before, _) = snp::certificate_validity_epoch_millis(&secret.mesh_cert_der).unwrap();
    let manifest = fixture("privatemode/manifest.json");
    let facts = snp_coordinator::authenticate_secret_response(
        &secret,
        &snp_coordinator::SecretAuthenticateInput {
            client_public_key: &client_key,
            mesh_ca_pem: &mesh_ca,
            manifest_bytes: &manifest,
            now_epoch_ms: not_before + 1_000,
        },
    )
    .unwrap();
    assert!(facts.mesh_cert_chain_verified);
    assert!(facts.mesh_cert_validity_ok);
    assert!(facts.mesh_cert_san_authorized);
    assert!(facts.handshake_signature_verified);

    let mut wrong_client_key = client_key.clone();
    wrong_client_key[0] ^= 0xff;
    let err = snp_coordinator::authenticate_secret_response(
        &secret,
        &snp_coordinator::SecretAuthenticateInput {
            client_public_key: &wrong_client_key,
            mesh_ca_pem: &mesh_ca,
            manifest_bytes: &manifest,
            now_epoch_ms: not_before + 1_000,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("secret-service handshake signature is invalid"),
        "{err}"
    );
}

#[test]
fn monitor_genoa_router_report_authenticates_with_core() {
    let report = fixture("snp/near-tinfoil-router-report.bin");
    let vcek = fixture("snp/near-tinfoil-router-vcek.der");
    let (not_before, _) = snp::certificate_validity_epoch_millis(&vcek).unwrap();
    let evidence = snp::parse(&report).unwrap();
    let facts = snp::authenticate(
        &evidence,
        &snp::SnpAuthenticateInput {
            vcek_der: &vcek,
            expected_report_data_sha256: None,
            now_epoch_ms: not_before + 1_000,
        },
    )
    .unwrap();
    assert_eq!(facts.report, report);
    assert_eq!(facts.chip_id_hex.len(), 128);
    assert_eq!(facts.measurement_hex.len(), 96);
}

#[test]
fn cpuid_less_v2_report_shows_sdk_monitor_tcb_disagreement() {
    let mut report = vec![0_u8; snp::REPORT_BYTES];
    report[..4].copy_from_slice(&2_u32.to_le_bytes());
    let tcb = 7_u64 | (0x16_u64 << 48) | (0x53_u64 << 56);
    for range in [snp::CURRENT_TCB, snp::REPORTED_TCB] {
        report[range].copy_from_slice(&tcb.to_le_bytes());
    }
    let sdk_error = snp::verify_amd_bulletin_tcb(
        &report,
        &report[snp::REPORTED_TCB],
        &report[snp::CURRENT_TCB],
    )
    .unwrap_err()
    .to_string();
    assert!(sdk_error.contains("AMD-SB-3019 minimum for a CPUID-less report"));
    let monitor = snp::appraise_monitor_tcb_report(&report, Some(snp::SnpGeneration::Genoa));
    assert!(monitor
        .not_proven
        .as_deref()
        .unwrap()
        .contains("No AMD-published TCB minimum is configured"));
    assert_eq!(monitor.out_of_date, None);
}
