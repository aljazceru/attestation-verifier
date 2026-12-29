use attestation_core::snp_coordinator;
use base64::Engine;
use serde_json::Value;

const CAPTURED_AT_MS: u64 = 1_789_717_200_000;

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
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

fn good_privatemode_case() -> (snp_coordinator::CoordinatorEvidence, Vec<u8>) {
    (
        snp_coordinator::parse(&attestation_document()).unwrap(),
        nonce(),
    )
}

#[test]
fn coordinator_authenticate_rejects_report_data_that_does_not_bind_the_nonce() {
    let (evidence, nonce) = good_privatemode_case();
    let wrong_nonce = [0x5a; 32];
    assert_ne!(nonce, wrong_nonce);
    let err = snp_coordinator::authenticate(
        &evidence,
        &snp_coordinator::CoordinatorAuthenticateInput {
            nonce: &wrong_nonce,
            now_epoch_ms: CAPTURED_AT_MS,
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("report_data binding mismatch"),
        "{err}"
    );
}

#[test]
fn coordinator_has_no_switch_for_genuineness() {
    let source = std::fs::read_to_string(format!(
        "{}/src/snp_coordinator.rs",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    for forbidden in [
        "enforce_report_data_binding",
        "ReportDataBindingMismatch",
        "EmbeddedCrlRevokesChain",
    ] {
        assert!(
            !source.contains(forbidden),
            "snp_coordinator.rs still contains {forbidden}"
        );
    }
}

fn test_ca_fixture(name: &str) -> Vec<u8> {
    fixture(&format!("coordinator-test-ca/{name}"))
}

fn test_ca_cert(name: &str) -> x509_cert::Certificate {
    use x509_cert::der::Decode;
    x509_cert::Certificate::from_der(&test_ca_fixture(name)).unwrap()
}

fn embedded_crl_decision(
    root: &str,
    leaf: &str,
    crl: &str,
) -> std::result::Result<bool, attestation_core::Error> {
    let root_cert = test_ca_cert(root);
    let leaf_cert = test_ca_cert(leaf);
    attestation_core::snp::check_embedded_crl(
        &test_ca_fixture(crl),
        &root_cert,
        &[&root_cert, &leaf_cert],
        1_796_515_200_000,
    )
}

#[test]
fn coordinator_test_ca_crl_revokes_test_leaf() {
    assert!(matches!(
        embedded_crl_decision("root.crt.der", "leaf.crt.der", "revoking.crl.der"),
        Err(attestation_core::Error::CertificateRevoked(_))
    ));
}

#[test]
fn coordinator_test_ca_crl_does_not_apply_to_unrelated_chain() {
    assert_eq!(
        embedded_crl_decision("root2.crt.der", "leaf2.crt.der", "revoking.crl.der"),
        Ok(false)
    );
}

#[test]
fn coordinator_test_ca_stale_crl_carries_no_revocation_signal() {
    assert_eq!(
        embedded_crl_decision("root.crt.der", "leaf.crt.der", "stale.crl.der"),
        Ok(false)
    );
}
