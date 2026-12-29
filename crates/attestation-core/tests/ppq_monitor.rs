//! PPQ monitor-parity tests, and where the SDK and the monitor disagree on the same evidence.

use attestation_core::ppq::*;
use attestation_core::snp::REPORT_BYTES;
use attestation_core::tinfoil;
use base64::Engine;
use serde_json::Value;

const FIXTURE_BUNDLE: &str = include_str!("fixtures/ppq/attestation-2026-11-26.json");
const FIXTURE_LEAF: &[u8] = include_bytes!("fixtures/ppq/router-leaf.der");

fn fixture_bundle() -> PpqBundle {
    PpqBundle::from_json(FIXTURE_BUNDLE.as_bytes()).unwrap()
}

fn fixture_report_data(report: &[u8]) -> String {
    assert_eq!(report.len(), REPORT_BYTES);
    report[0x50..0x90]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn fixture_bundle_certificate_binds_everything() {
    let bundle = fixture_bundle();
    let doc = &bundle.attestation_report;
    let report = tinfoil::decode_attestation_body(&doc.body, tinfoil::MONITOR_LIMITS).unwrap();
    let report_data = fixture_report_data(&report);
    let hpke = hpke_key_from_report_data(&report_data).unwrap();

    let binding = appraise_monitor_certificate(
        &bundle.enclave_cert,
        &bundle.domain,
        &doc.format,
        &doc.body,
        &hpke,
    )
    .unwrap();

    assert!(binding.domain_matches);
    assert!(binding.hpke_matches);
    assert!(binding.attestation_hash_matches);

    let leaf_spki = certificate_spki_sha256_hex(FIXTURE_LEAF).unwrap();
    assert_eq!(binding.spki_sha256, leaf_spki);
    assert_eq!(
        appraise_router_key(Some(&leaf_spki), &binding.spki_sha256, &report_data),
        (Some(true), Some(true))
    );
}

#[test]
fn hpke_key_is_second_half_of_report_data() {
    let report_data = format!("{}{}", "aa".repeat(32), "bb".repeat(32));
    assert_eq!(
        hpke_key_from_report_data(&report_data).as_deref(),
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    );
    let zeroed = format!("{}{}", "aa".repeat(32), "00".repeat(32));
    assert_eq!(hpke_key_from_report_data(&zeroed), None);
    assert_eq!(hpke_key_from_report_data("short"), None);
}

#[test]
fn certificate_dcode_chunks_decode_to_ascii() {
    let domains = vec![
        "00mfrggzdf.hatt.tinfoil.sh".to_string(),
        "01mztwq2lk.hatt.tinfoil.sh".to_string(),
    ];
    let decoded = decode_san_chunks(&domains, "hatt", SPARSE_SAN_CHUNKS).unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), "abcdefghij");
}

#[test]
fn router_key_appraisal_verdicts() {
    let report_data = format!("{}{}", "cc".repeat(32), "bb".repeat(32));
    let live_key = "ee".repeat(32);
    assert_eq!(
        appraise_router_key(Some(&live_key), &"dd".repeat(64), &report_data),
        (Some(false), Some(false))
    );
    assert_eq!(
        appraise_router_key(None, &"00".repeat(64), &"00".repeat(128)),
        (None, None)
    );
}

#[test]
fn sdk_strict_and_monitor_relaxed_san_decoders_disagree() {
    let sparse = vec![
        "00mfrggzdf.hpke.tinfoil.sh".to_string(),
        "02mztwq2lk.hpke.tinfoil.sh".to_string(),
    ];
    let sparse_refs: Vec<&str> = sparse.iter().map(String::as_str).collect();
    assert!(decode_san_chunks(&sparse_refs, "hpke", CANONICAL_SAN_CHUNKS).is_err());
    assert!(decode_san_chunks(&sparse, "hpke", SPARSE_SAN_CHUNKS).is_ok());

    let padded = vec!["00mz.hpke.example".to_string()];
    let padded_refs: Vec<&str> = padded.iter().map(String::as_str).collect();
    assert!(decode_san_chunks(&padded_refs, "hpke", CANONICAL_SAN_CHUNKS).is_err());
    assert!(decode_san_chunks(&padded, "hpke", SPARSE_SAN_CHUNKS).is_ok());

    let loose = vec!["00mfrggzdf.not-hpke.hpke.tinfoil.sh".to_string()];
    let loose_refs: Vec<&str> = loose.iter().map(String::as_str).collect();
    assert!(decode_san_chunks(&loose_refs, "hpke", CANONICAL_SAN_CHUNKS).is_err());
    assert!(decode_san_chunks(&loose, "hpke", SPARSE_SAN_CHUNKS).is_ok());
}

#[test]
fn domain_matching_is_case_sensitive_only_on_the_monitor() {
    let sans = vec!["*.EXAMPLE.com".to_string()];
    assert!(dns_name_matches("*.EXAMPLE.com", "a.example.com"));
    assert!(!domain_matches_sans(&sans, "a.example.com"));
    assert!(dns_name_matches(
        "InFeReNcE.tinfoil.sh",
        "inference.tinfoil.sh"
    ));
    assert!(!domain_matches_sans(
        &["InFeReNcE.tinfoil.sh".to_string()],
        "inference.tinfoil.sh"
    ));
}

#[test]
fn monitor_requires_fields_and_snp_format_the_sdk_treats_as_optional() {
    let mut wire: Value = serde_json::from_str(FIXTURE_BUNDLE).unwrap();
    wire.as_object_mut().unwrap().remove("digest");
    wire.as_object_mut().unwrap().remove("sigstoreBundle");
    wire.as_object_mut().unwrap().remove("vcek");
    let bundle = PpqBundle::from_json(serde_json::to_vec(&wire).unwrap().as_slice()).unwrap();

    let facts = authenticate_ppq_bundle(&bundle).unwrap();
    let findings = appraise_ppq_facts(&facts);
    for expected in [
        PpqFinding::MissingDigest,
        PpqFinding::MissingSigstoreBundle,
        PpqFinding::MissingVcekField,
        PpqFinding::EmptyVcek,
    ] {
        assert!(findings.contains(&expected), "missing {expected:?}");
    }
    assert!(!findings.contains(&PpqFinding::UnsupportedFormat));

    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&[0u8; 64]).unwrap();
    let tdx_body = base64::engine::general_purpose::STANDARD.encode(encoder.finish().unwrap());
    let mut tdx_wire = serde_json::from_str::<Value>(FIXTURE_BUNDLE).unwrap();
    tdx_wire["enclaveAttestationReport"]["format"] =
        Value::String(tinfoil::TDX_GUEST_V2_FORMAT.into());
    tdx_wire["enclaveAttestationReport"]["body"] = Value::String(tdx_body);
    let tdx_bundle =
        PpqBundle::from_json(serde_json::to_vec(&tdx_wire).unwrap().as_slice()).unwrap();
    let tdx_facts = authenticate_ppq_bundle(&tdx_bundle).unwrap();
    assert_eq!(tdx_facts.format, PpqQuoteFormat::TdxGuestV2);
    let tdx_findings = appraise_ppq_facts(&tdx_facts);
    assert!(tdx_findings.contains(&PpqFinding::UnsupportedFormat));
    assert!(!tdx_findings.contains(&PpqFinding::DomainMismatch));
}

#[test]
fn attestation_body_size_caps_differ() {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
    let body = base64::engine::general_purpose::STANDARD.encode(encoder.finish().unwrap());

    assert!(tinfoil::decode_attestation_body(&body, tinfoil::SDK_LIMITS).is_err());
    assert_eq!(
        tinfoil::decode_attestation_body(&body, tinfoil::MONITOR_LIMITS)
            .unwrap()
            .len(),
        2 * 1024 * 1024
    );
}

#[test]
fn real_fixture_is_clean_under_both_rule_sets() {
    let bundle = fixture_bundle();
    let facts = authenticate_ppq_bundle(&bundle).unwrap();
    assert_eq!(facts.format, PpqQuoteFormat::SevSnpGuestV2);
    assert!(appraise_ppq_facts(&facts).is_empty());
    assert!(facts.domain_matches);
    assert_eq!(facts.hpke_public_key.len(), 32);
    assert_eq!(
        facts.attestation_hash,
        facts.attestation_doc_hash.as_bytes()
    );
    assert!(!facts.vcek.is_empty());
    assert!(facts.vcek_present && facts.digest.is_some() && facts.sigstore_bundle_present);
}
