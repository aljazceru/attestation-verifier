//! Prem behaviour tests over recorded fixtures.
use super::*;

fn captured_tdx() -> crate::tdx::TdxVerificationResult {
    let quote = dcap_qvl::quote::Quote::parse(include_bytes!("../tests/fixtures/prem/tdx-quote.bin")).unwrap();
    let td = match &quote.report {
        dcap_qvl::quote::Report::TD10(td) => td,
        dcap_qvl::quote::Report::TD15(td) => &td.base,
        _ => panic!("expected recorded TDX quote"),
    };
    crate::tdx::TdxVerificationResult {
        tee_tcb_svn: hex::encode(td.tee_tcb_svn), mr_seam: hex::encode(td.mr_seam),
        mr_signer_seam: hex::encode(td.mr_signer_seam), td_attributes: hex::encode(td.td_attributes),
        xfam: hex::encode(td.xfam), mr_td: hex::encode(td.mr_td), mr_config_id: hex::encode(td.mr_config_id),
        report_data: hex::encode(td.report_data), rtmr0: hex::encode(td.rt_mr0),
        rtmr1: hex::encode(td.rt_mr1), rtmr2: hex::encode(td.rt_mr2), rtmr3: hex::encode(td.rt_mr3),
        seam_attributes: hex::encode(td.seam_attributes), mr_owner: hex::encode(td.mr_owner),
        mr_owner_config: hex::encode(td.mr_owner_config),
        tcb_level: "fixture parsing only; manufacturer verification not exercised".into(),
        tcb_out_of_date: None,
        policy_rejection: None,
    }
}
#[test]
fn full_challenge_binding_rejects_prefix_only_and_malformed_data() {
    let nonce = [7u8; 64];
    assert!(nonce_binds_full_challenge(&hex::encode(nonce), &nonce));
    assert!(!nonce_binds_full_challenge(&hex::encode(&nonce[..32]), &nonce));
    let mut wrong = nonce; wrong[63] ^= 1;
    assert!(!nonce_binds_full_challenge(&hex::encode(wrong), &nonce));
    assert!(!nonce_binds_full_challenge("not-hex", &nonce));
}
#[test]
fn recorded_quote_echo_is_nonce_only_not_a_key_commitment() {
    let challenge: Value = serde_json::from_str(include_str!("../tests/fixtures/prem/tdx-challenge.json")).unwrap();
    let nonce: [u8; 64] = hex::decode(challenge["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
    assert!(nonce_binds_full_challenge(&captured_tdx().report_data, &nonce));
}
#[test]
fn published_policy_rejects_every_unsafe_production_field() {
    let td = captured_tdx();
    assert!(appraise_published_tdx_invariants(&td, &crate::policy::TdxPolicy::default()).is_ok());
    for name in ["debug", "attributes", "xfam", "svn", "signer", "seam", "config", "owner", "owner_config"] {
        let mut bad = td.clone();
        match name {
            "debug" => bad.td_attributes.replace_range(..2, "01"),
            "attributes" => bad.td_attributes.replace_range(14.., "01"),
            "xfam" => bad.xfam.replace_range(14.., "01"),
            "svn" => bad.tee_tcb_svn.replace_range(..2, "06"),
            "signer" => bad.mr_signer_seam.replace_range(..2, "01"),
            "seam" => bad.seam_attributes.replace_range(..2, "01"),
            "config" => bad.mr_config_id.replace_range(..2, "01"),
            "owner" => bad.mr_owner.replace_range(..2, "01"),
            _ => bad.mr_owner_config.replace_range(..2, "01"),
        }
        assert!(appraise_published_tdx_invariants(&bad, &crate::policy::TdxPolicy::default()).is_err(), "{name}");
    }
    let stricter = crate::policy::TdxPolicy { minimum_tee_tcb_svn: "ff".repeat(16), ..Default::default() };
    assert!(appraise_published_tdx_invariants(&td, &stricter).is_err());
}
#[test]
fn tdx_floor_and_masks_follow_reference_data() {
    let td = captured_tdx();
    let policy = crate::policy::TdxPolicy::default();
    let reference: PremTdxReference = serde_json::from_str(include_str!("../../attestation-verifier/policies/prem/tdx-reference.json")).unwrap();
    assert!(appraise_tdx_with_reference(&td, &policy, &reference).is_ok());
    let mut missing = td.clone();
    missing.td_attributes = "00".repeat(8);
    let error = appraise_tdx_with_reference(&missing, &policy, &reference).unwrap_err();
    assert!(error.to_string().contains("TDATTRIBUTES required bit 28 (SEPT_VE_DISABLE) missing"));
    let mut stricter = reference.clone();
    stricter.tdattributes_required[7] |= 0x80;
    let error = appraise_tdx_with_reference(&td, &policy, &stricter).unwrap_err();
    assert!(error.to_string().contains("TDATTRIBUTES required bit 63 missing"));
    stricter = reference.clone();
    stricter.tee_tcb_svn_min[0] = hex::decode(&td.tee_tcb_svn).unwrap()[0].checked_add(1).unwrap();
    assert!(appraise_tdx_with_reference(&td, &policy, &stricter).is_err());
    stricter = reference.clone();
    stricter.tdattributes_allowed = [0; 8];
    assert!(appraise_tdx_with_reference(&td, &policy, &stricter).is_err());
    stricter = reference;
    stricter.xfam_allowed = [0; 8];
    assert!(appraise_tdx_with_reference(&td, &policy, &stricter).is_err());
}
#[test]
fn policy_currency_reports_match_drift_and_unavailable_without_hard_failure() {
    use sha2::{Digest, Sha256};
    let bytes = include_bytes!("../tests/fixtures/prem/tdx-quote.bin").as_slice();
    let hash = hex::encode(Sha256::digest(bytes));
    let url = "https://raw.githubusercontent.com/prem-research/confidential-policies/main/tdx/policy.rego";
    let current = policy_currency_check(url, &hash, Ok(bytes));
    assert_eq!(current.status, "verified");
    let pin = "00".repeat(32);
    let drift = policy_currency_check(url, &pin, Ok(bytes));
    assert_eq!(drift.check, "published_policy_current");
    assert_eq!(drift.status, "drift");
    assert_eq!(drift.pinned_sha256.as_deref(), Some(pin.as_str()));
    assert_eq!(drift.observed_sha256.as_deref(), Some(hash.as_str()));
    assert!(drift.reason.contains(&hash) && drift.reason.contains(&pin));
    let unavailable = policy_currency_check(url, &hash, Err("fixture timeout".into()));
    assert_eq!(unavailable.status, "unproven");
    assert!(unavailable.reason.contains("fixture timeout"));
    assert_eq!(unavailable.pinned_sha256.as_deref(), Some(hash.as_str()));
    assert!(unavailable.observed_sha256.is_none());
}
#[test]
fn measurements_are_compared_without_promoting_an_unpinned_baseline() {
    let measured = workload_comparison(&captured_tdx());
    assert_eq!(measured.len(), 6);
    assert!(measured.iter().all(|m| !m.approved_workload_binding));
    for name in ["rtmr0", "rtmr1", "rtmr2"] {
        let field = measured.iter().find(|m| m.field == name).unwrap();
        assert!(!field.matches_documented_baseline, "captured {name} differs from the published example");
        assert!(!field.observed.is_empty() && !field.documented_baseline.is_empty());
    }
}
#[test]
fn quoted_hardware_and_session_presence_never_prove_an_inference_route() {
    let details = PremCheckDetails {
        cpu_module: "tdx".into(), gpu_module: "none".into(), cpu_verified: true,
        cpu_nonce_match: true, gpu_advertised: false, gpu_verified: false, gpu_nonce_match: false,
        nvidia: None, stage_errors: vec![], model: Some("fixture-model".into()),
        source_url: "https://gateway.prem.io/attestation/modules".into(), notes: vec![], checks: vec![],
        measurements: vec![], responses: vec![PremResponseObservation {
            source_url: "https://gateway.prem.io/attestation/tdx".into(), http_status: 200,
            session_header_present: true, same_response_tls_spki: Some("edge-key-only".into()),
        }],
    };
    assert!(!details.hardware_satisfied());
    let checks = assurance_checks(&details);
    assert_eq!(checks.iter().find(|c| c.check == "tdx_key_or_tls_commitment").unwrap().status, "not_exposed");
    for name in ["model_and_inference_route", "cpu_to_gpu_binding", "exact_serving_gpu_set", "returned_gpu_evidence"] {
        assert_eq!(checks.iter().find(|c| c.check == name).unwrap().status, "unproven");
    }
}
#[tokio::test]
async fn missing_model_credentials_and_noncanonical_origins_fail_before_network() {
    assert!(verify("https://gateway.prem.io", Some("model"), None, &Policy::default()).await.is_err());
    for base in ["https://example.invalid", "http://gateway.prem.io", "https://gateway.prem.io/extra", "https://gateway.prem.io?key=bad"] {
        assert!(verify(base, Some("model"), Some("fixture-only"), &Policy::default()).await.is_err());
    }
}

fn http_contract(count: usize) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let task = std::thread::spawn(move || {
        for _ in 0..count {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            let mut request = Vec::new(); let mut byte = [0u8; 1];
            while request.len() < 8192 && !request.ends_with(b"\r\n\r\n") {
                if socket.read(&mut byte).unwrap_or(0) == 0 { break; }
                request.push(byte[0]);
            }
            let text = String::from_utf8(request).unwrap();
            let path = text.lines().next().unwrap().split_whitespace().nth(1).unwrap();
            let uri = reqwest::Url::parse(&format!("http://fixture{path}")).unwrap();
            let valid_nonce = uri.query_pairs().any(|(k, v)| k == "nonce" && hex::decode(v.as_bytes()).is_ok_and(|b| b.len() == 64));
            let (status, body): (&str, &[u8]) = if uri.path() == "/attestation/tdx" && valid_nonce {
                ("200 OK", include_bytes!("../tests/fixtures/prem/tdx-quote.bin"))
            } else if uri.path() == "/attestation/tdx" { ("400 Bad Request", b"nonce must be 64 bytes") }
            else { ("502 Bad Gateway", include_bytes!("../tests/fixtures/prem/modules-502.txt")) };
            write!(socket, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nx-session-id: fixture-private-session\r\nConnection: close\r\n\r\n", body.len()).unwrap();
            socket.write_all(body).unwrap();
        }
    });
    (format!("http://{addr}"), task)
}
#[tokio::test]
async fn recorded_502_contract_retains_failure_evidence_without_session_secret() {
    let (base, task) = http_contract(1);
    let url = attestation_url(&base, "modules", Some("fixture-model"), None);
    let (result, artifacts) = crate::evidence::capture_artifacts(
        fetch_evidence(&reqwest::Client::new(), None, &url, "prem-modules", 65536)).await;
    assert!(result.unwrap_err().is_transient());
    assert!(artifacts.iter().any(|a| a.content.as_slice() == include_bytes!("../tests/fixtures/prem/modules-502.txt")));
    assert!(artifacts.iter().all(|a| !String::from_utf8_lossy(&a.content).contains("fixture-private-session")));
    task.join().unwrap();
}
#[tokio::test]
async fn recorded_tdx_http_contract_accepts_64_bytes_but_not_32() {
    let (base, task) = http_contract(2); let client = reqwest::Client::new();
    let short = attestation_url(&base, "tdx", None, Some(&"aa".repeat(32)));
    assert!(fetch_evidence(&client, None, &short, "prem-cpu-evidence", 65536).await.is_err());
    let challenge: Value = serde_json::from_str(include_str!("../tests/fixtures/prem/tdx-challenge.json")).unwrap();
    let full = attestation_url(&base, "tdx", None, challenge["nonce"].as_str());
    let response = fetch_evidence(&client, None, &full, "prem-cpu-evidence", 65536).await.unwrap();
    assert_eq!(response.body.as_slice(), include_bytes!("../tests/fixtures/prem/tdx-quote.bin"));
    assert!(response.observation.session_header_present);
    task.join().unwrap();
}
