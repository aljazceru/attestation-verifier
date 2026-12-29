//! Chutes monitor-parity tests, and where the SDK and the monitor disagree on quote decoding,
//! report-data binding and TDX report versions.

use attestation_core::chutes::*;
use base64::Engine;
use serde_json::{json, Value};

const OWN_NONCE_FIXTURE: &str =
    include_str!("fixtures/nanogpt/nanogpt-deepseek-v3.2-redpill-chutes-own-nonce.json");
const RELAY_FIXTURE: &str = include_str!("fixtures/nanogpt/nanogpt-chutes-evidence-shape.json");
const BINDING_SAMPLE: &str = include_str!("fixtures/nanogpt/chutes-binding-sample.json");
const TDX_QUOTE: &[u8] = include_bytes!("fixtures/tdx/tdx_quote.bin");
const TDX_QUOTE_TD15EX: &[u8] = include_bytes!("fixtures/tdx/tdx_quote_td15ex.bin");

fn report_data_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn own_nonce_relay_shape_is_detected_precisely() {
    let raw: Value = serde_json::from_str(OWN_NONCE_FIXTURE).unwrap();
    assert!(is_own_nonce_instances(&raw));

    let mut other = raw.clone();
    other.as_object_mut().unwrap().remove("attestation_type");
    assert!(!is_own_nonce_instances(&other));

    let mut partial = raw.clone();
    partial["all_attestations"][0]
        .as_object_mut()
        .unwrap()
        .remove("intel_quote");
    assert!(!is_own_nonce_instances(&partial));

    let mut later_keyless: Value = serde_json::from_str(OWN_NONCE_FIXTURE).unwrap();
    later_keyless["all_attestations"][2]["e2e_pubkey"] = Value::Null;
    assert!(is_own_nonce_instances(&later_keyless));
    let mut first_keyless: Value = serde_json::from_str(OWN_NONCE_FIXTURE).unwrap();
    first_keyless["all_attestations"][0]["e2e_pubkey"] = Value::Null;
    assert!(!is_own_nonce_instances(&first_keyless));

    let dstack_shape = json!({
        "model_attestations": [{
            "model_name": "deepseek-v3.2",
            "nonce": "aa",
            "intel_quote": "0011"
        }]
    });
    assert!(!is_own_nonce_instances(&dstack_shape));
}

#[test]
fn relayed_instance_quote_binds_its_own_nonce_and_e2e_key() {
    let raw: Value = serde_json::from_str(OWN_NONCE_FIXTURE).unwrap();
    let item = &raw["all_attestations"][0];
    let nonce = item["nonce"].as_str().unwrap();
    let pubkey = item["e2e_pubkey"].as_str().unwrap();
    let quote_bytes =
        decode_quote(item["intel_quote"].as_str().unwrap(), STRICT_QUOTE_TEXT).unwrap();
    let details = tdx_quote_details(&quote_bytes, TD_REPORT_V1_0_AND_V1_5).unwrap();
    let report_data = &details.report_data;

    assert!(report_data_binds_key_and_nonce(report_data, nonce, pubkey));
    assert!(!report_data_binds_key_and_nonce(
        report_data,
        &"11".repeat(32),
        pubkey
    ));
    let verifier_nonce = "aa35219bfa02f1a4c3a19b09b366a805990a11d5a0dc832a61aabb29124be52e";
    assert_ne!(nonce, verifier_nonce);
    assert!(!report_data_binds_key_and_nonce(
        report_data,
        verifier_nonce,
        pubkey
    ));
}

#[test]
fn evidence_relay_shape_is_detected_and_parsed() {
    let raw: Value = serde_json::from_str(RELAY_FIXTURE).unwrap();
    assert!(is_evidence_relay(&raw));
    assert!(!is_evidence_relay(&json!({"format": "x", "body": "y"})));
    assert!(!is_evidence_relay(&json!({
        "all_attestations": [{"instance_id": "a", "intel_quote": "0011"}]
    })));
    assert!(!is_evidence_relay(&json!({"evidence": []})));
    assert!(!is_evidence_relay(&json!({"evidence": {"quote": "x"}})));
    assert!(!is_evidence_relay(&json!({"unrelated": true})));

    let items = evidence_relay_items(&raw);
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.tee_type.as_deref(), Some("tdx"));
    assert_eq!(item.instance_id, "5b610c42-3c57-4c1e-bc27-93bc8e6b554e");
    assert!(!item.quote.is_empty());
    assert!(!item.gpu_evidence.is_empty());
    assert!(decode_quote(&item.quote, STRICT_QUOTE_TEXT).is_some());
}

#[test]
fn nanogpt_models_resolve_to_exactly_one_tee_chute() {
    let chutes = vec![
        ("chute-glm51", "zai-org/GLM-5.1-TEE", true),
        ("chute-glm52", "zai-org/GLM-5.2-TEE", true),
        ("chute-kimi26", "moonshotai/Kimi-K2.6-TEE", true),
        ("chute-kimi3", "moonshotai/Kimi-K3-TEE", true),
        ("chute-gemma", "google/gemma-4-31B-turbo-TEE", true),
        ("chute-glm51-plain", "zai-org/GLM-5.1", false),
    ]
    .into_iter()
    .map(|(chute_id, name, tee)| ChutesPublicChute {
        chute_id: chute_id.to_string(),
        name: name.to_string(),
        tee,
    })
    .collect::<Vec<_>>();
    let resolve = |model: &str| match_chutes_chute(model, &chutes).map(|chute| chute.name.clone());

    assert_eq!(
        resolve("TEE/glm-5.1"),
        Some("zai-org/GLM-5.1-TEE".to_string())
    );
    assert_eq!(
        resolve("TEE/glm-5.2:thinking"),
        Some("zai-org/GLM-5.2-TEE".to_string())
    );
    assert_eq!(
        resolve("glm-5.2-thinking"),
        Some("zai-org/GLM-5.2-TEE".to_string())
    );
    assert_eq!(
        resolve("TEE/kimi-k3"),
        Some("moonshotai/Kimi-K3-TEE".to_string())
    );
    assert_eq!(resolve("TEE/gpt-oss-120b"), None);
    let only_plain = vec![ChutesPublicChute {
        chute_id: "plain".into(),
        name: "zai-org/GLM-5.1".into(),
        tee: false,
    }];
    assert!(match_chutes_chute("TEE/glm-5.1", &only_plain).is_none());

    let ambiguous = vec![
        ChutesPublicChute {
            chute_id: "a".into(),
            name: "zai-org/GLM-5.1-TEE".into(),
            tee: true,
        },
        ChutesPublicChute {
            chute_id: "b".into(),
            name: "other-org/glm-5.1-TEE".into(),
            tee: true,
        },
    ];
    assert!(match_chutes_chute("TEE/glm-5.1", &ambiguous).is_none());
}

#[test]
fn binding_helper_matches_real_captured_sample() {
    let sample: Value = serde_json::from_str(BINDING_SAMPLE).unwrap();
    let nonce = sample["nonce"].as_str().unwrap();
    let pubkey = sample["e2e_pubkey"].as_str().unwrap();
    let quote_bytes = decode_quote(sample["intel_quote"].as_str().unwrap(), STRICT_QUOTE_TEXT)
        .expect("sample quote must decode");
    let details = tdx_quote_details(&quote_bytes, TD_REPORT_V1_0_AND_V1_5).unwrap();
    let report_data = &details.report_data;

    assert!(report_data_binds_key_and_nonce(report_data, nonce, pubkey));
    assert!(!report_data_binds_key_and_nonce(
        report_data,
        &"00".repeat(32),
        pubkey
    ));
    assert!(!report_data_binds_key_and_nonce(
        report_data,
        nonce,
        "not-the-pubkey"
    ));
}

#[test]
fn redpill_binding_matches_chutes_scheme() {
    let nonce_hex = "a".repeat(64);
    let e2e_pubkey = "pubkey-value";
    let expected = expected_report_data(&nonce_hex, e2e_pubkey);
    let report_data = format!("{expected}{}", "00".repeat(32));

    assert!(report_data_binds_with_validated_nonce(
        &report_data,
        &nonce_hex,
        e2e_pubkey
    ));
    assert!(!report_data_binds_with_validated_nonce(
        &report_data,
        &nonce_hex,
        "wrong-pubkey"
    ));
    assert!(!report_data_binds_with_validated_nonce(
        &report_data,
        "",
        e2e_pubkey
    ));
}

#[test]
fn redpill_binding_rejects_provider_nonce_that_is_not_our_challenge() {
    let verifier_nonce = "11".repeat(32);
    let provider_nonce = "a1".repeat(32);
    let e2e_pubkey = "ml-kem-key";
    let expected = expected_report_data(&provider_nonce, e2e_pubkey);
    let report_data = format!("{expected}{}", "00".repeat(32));

    assert!(!binding_is_fresh(
        &report_data,
        &provider_nonce,
        &verifier_nonce,
        e2e_pubkey,
    ));
    assert!(binding_is_fresh(
        &report_data,
        &provider_nonce,
        &provider_nonce,
        e2e_pubkey,
    ));
    // The nonce comparison ignores case but the preimage is hashed verbatim, so this is false.
    assert!(!binding_is_fresh(
        &report_data,
        &provider_nonce.to_uppercase(),
        &provider_nonce,
        e2e_pubkey,
    ));
}

#[test]
fn redpill_candidate_ranking_and_selection() {
    assert_eq!(redpill_chutes_candidate_score(true, true, true, true), 15);
    assert_eq!(redpill_chutes_candidate_score(true, false, false, false), 8);
    assert_eq!(redpill_chutes_candidate_score(false, true, false, false), 4);
    assert_eq!(redpill_chutes_candidate_score(false, false, true, true), 3);
    assert_eq!(redpill_chutes_candidate_score(false, false, false, true), 1);

    let candidates = [
        (false, false, true, false),
        (true, false, true, true),
        (false, true, true, true),
        (true, true, true, true),
    ];
    assert_eq!(redpill_chutes_best_index(&candidates), Some(2));
    let ties = [(true, false, false, false), (true, false, false, false)];
    assert_eq!(redpill_chutes_best_index(&ties), Some(0));
    assert_eq!(redpill_chutes_best_index(&[]), None);
}

#[test]
fn nanogpt_body_decode_bounds() {
    let huge = "A".repeat(9 * 1024 * 1024);
    let err = decode_nanogpt_body(&huge).expect_err("oversized base64 must be rejected");
    assert!(err.contains("limit"), "{err}");

    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&vec![0u8; 32 * 1024 * 1024]).unwrap();
    let body = base64::engine::general_purpose::STANDARD.encode(encoder.finish().unwrap());
    let err = decode_nanogpt_body(&body).expect_err("gzip bomb must be rejected");
    assert!(err.contains("expands beyond"), "{err}");
}

#[test]
fn sdk_and_monitor_quote_decoders_disagree_on_hex_strictness() {
    assert_eq!(
        decode_quote("0x0102", TOLERANT_QUOTE_TEXT),
        Some(vec![1, 2])
    );
    assert_eq!(decode_quote("0x0102", STRICT_QUOTE_TEXT), None);
    assert_eq!(
        decode_quote(" 0102 ", TOLERANT_QUOTE_TEXT),
        Some(vec![1, 2])
    );
    assert_eq!(decode_quote(" 0102 ", STRICT_QUOTE_TEXT), None);
    assert_eq!(decode_quote(" aGk= ", TOLERANT_QUOTE_TEXT), None);
    assert_eq!(decode_quote(" aGk= ", STRICT_QUOTE_TEXT), None);
    assert_eq!(
        decode_quote("aGk=", TOLERANT_QUOTE_TEXT),
        Some(b"hi".to_vec())
    );
    assert_eq!(decode_quote("aGk=", STRICT_QUOTE_TEXT), None);
    assert_eq!(
        decode_quote(&report_data_hex(&[0u8; 64]), STRICT_QUOTE_TEXT),
        Some(vec![0u8; 64])
    );
}

#[test]
fn report_data_binding_case_and_nonce_rules_differ() {
    let nonce = "33".repeat(32);
    let key = "chutes-test-public-key";
    let expected = expected_report_data(&nonce, key);

    let upper = format!("{}tail", expected.to_uppercase());
    assert_eq!(
        verify_e2ee_report_data_binding(&upper, &nonce, key),
        ChutesE2eeReportDataBinding::Verified
    );
    assert!(!report_data_binds_key_and_nonce(&upper, &nonce, key));
    assert!(report_data_binds_with_validated_nonce(
        &upper.to_lowercase(),
        &nonce,
        key
    ));

    let weird = "not-a-nonce";
    let rd = format!("{}tail", expected_report_data(weird, key));
    assert_eq!(
        verify_e2ee_report_data_binding(&rd, weird, key),
        ChutesE2eeReportDataBinding::InvalidNonce
    );
    assert!(report_data_binds_key_and_nonce(&rd, weird, key));
    assert!(!report_data_binds_with_validated_nonce(&rd, weird, key));
}

#[test]
fn tdx_report_version_coverage_differs() {
    let td10 = tdx_quote_details(TDX_QUOTE, ALL_TD_REPORT_VERSIONS).unwrap();
    assert!(td10.report_data.len() == 128);
    assert_eq!(
        tdx_quote_details(TDX_QUOTE, TD_REPORT_V1_0_AND_V1_5).unwrap(),
        td10
    );

    let td15ex = tdx_quote_details(TDX_QUOTE_TD15EX, ALL_TD_REPORT_VERSIONS).unwrap();
    assert!(td15ex.report_data.len() == 128);
    assert!(matches!(
        tdx_quote_details(TDX_QUOTE_TD15EX, TD_REPORT_V1_0_AND_V1_5),
        Err(TdxQuoteDetailsError::NotTdx)
    ));
}
