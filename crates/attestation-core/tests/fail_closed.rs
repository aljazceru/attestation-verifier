//! Invalid evidence must fail closed: parse and authenticate return `Err`, never a
//! skippable finding or a silent pass. All cases are offline and deterministic.

use attestation_core::{aci, dstack, nvidia, ppq, sigstore, snp, snp_coordinator, tdx, tinfoil};
use base64::Engine;
use dcap_qvl::QuoteCollateralV3;
use serde_json::Value;

const SDK_QUOTE: &[u8] = include_bytes!("fixtures/tdx/sdk-dcap-qvl/tdx_quote.bin");
const SDK_COLLATERAL: &[u8] = include_bytes!("fixtures/tdx/sdk-dcap-qvl/tdx_quote_collateral.json");
const SDK_TD15EX_COLLATERAL: &[u8] =
    include_bytes!("fixtures/tdx/sdk-dcap-qvl/tdx_quote_td15ex_collateral.json");
const NOW_SECS: u64 = 1_750_377_600;
const SNP_REPORT: &[u8] = include_bytes!("fixtures/snp/near-tinfoil-router-report.bin");
const SNP_VCEK: &[u8] = include_bytes!("fixtures/snp/near-tinfoil-router-vcek.der");
const SNP_TURIN_VCEK: &[u8] = include_bytes!("fixtures/snp/turin-vcek.der");
const NVIDIA_JWKS: &str = include_str!("fixtures/nvidia/nvidia-jwks.json");
const PPQ_BUNDLE: &[u8] = include_bytes!("fixtures/ppq/attestation-2026-11-26.json");
const SIGSTORE_BUNDLE: &[u8] = include_bytes!("fixtures/sigstore_bundle_fixture.json");
const SIGSTORE_ROOT: &str = include_str!("fixtures/sigstore_trusted_root.json");
const CAPTURED_AT_MS: u64 = 1_789_717_200_000;

fn collateral(json: &[u8]) -> QuoteCollateralV3 {
    serde_json::from_slice(json).unwrap()
}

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

fn snp_input<'a>(
    vcek_der: &'a [u8],
    expected_report_data_sha256: Option<&'a [u8; 32]>,
    now_epoch_ms: u64,
) -> snp::SnpAuthenticateInput<'a> {
    snp::SnpAuthenticateInput {
        vcek_der,
        expected_report_data_sha256,
        now_epoch_ms,
    }
}

#[test]
fn tdx_rejects_malformed_truncated_tampered_and_mismatched_collateral() {
    let good = collateral(SDK_COLLATERAL);
    tdx::authenticate(SDK_QUOTE, &good, NOW_SECS).expect("fixture quote must authenticate");

    for quote in [&[][..], &[0u8; 16], &SDK_QUOTE[..47], &SDK_QUOTE[..100]] {
        assert!(
            tdx::authenticate(quote, &good, NOW_SECS).is_err(),
            "truncated quote of {} bytes must fail",
            quote.len()
        );
        assert!(tdx::parse(quote).is_err());
    }

    let mut tampered = SDK_QUOTE.to_vec();
    tampered[48 + 520] ^= 0x01;
    assert!(tdx::authenticate(&tampered, &good, NOW_SECS).is_err());

    let mut measurement = SDK_QUOTE.to_vec();
    // MRTD sits in the TD report body; flipping it must break the quote signature.
    measurement[48 + 48] ^= 0x01;
    assert!(tdx::authenticate(&measurement, &good, NOW_SECS).is_err());

    assert!(tdx::authenticate(SDK_QUOTE, &good, 1).is_err());
    assert!(tdx::authenticate(SDK_QUOTE, &collateral(SDK_TD15EX_COLLATERAL), NOW_SECS).is_err());
}

#[test]
fn snp_rejects_truncated_oversized_tampered_untrusted_expired_and_mismatched_report_data() {
    let (not_before, not_after) = snp::certificate_validity_epoch_millis(SNP_VCEK).unwrap();
    let now = not_before + 1_000;
    let evidence = snp::parse(SNP_REPORT).unwrap();
    snp::authenticate(&evidence, &snp_input(SNP_VCEK, None, now))
        .expect("fixture SNP report must authenticate");

    for report in [
        &[][..],
        &SNP_REPORT[..SNP_REPORT.len() - 1],
        &[SNP_REPORT, &[0]].concat(),
    ] {
        assert!(snp::parse(report).is_err(), "len {}", report.len());
        let constructed = snp::SnpEvidence {
            report: report.to_vec(),
        };
        assert!(
            snp::authenticate(&constructed, &snp_input(SNP_VCEK, None, now)).is_err(),
            "authenticate must reject constructed length {}",
            report.len()
        );
    }

    let mut tampered = SNP_REPORT.to_vec();
    tampered[snp::MEASUREMENT.start] ^= 0x01;
    let tampered_evidence = snp::parse(&tampered).unwrap();
    assert!(snp::authenticate(&tampered_evidence, &snp_input(SNP_VCEK, None, now)).is_err());

    assert!(snp::authenticate(&evidence, &snp_input(SNP_TURIN_VCEK, None, now)).is_err());
    assert!(snp::authenticate(&evidence, &snp_input(&[0u8; 32], None, now)).is_err());
    assert!(snp::authenticate(&evidence, &snp_input(SNP_VCEK, None, 0)).is_err());
    assert!(snp::authenticate(&evidence, &snp_input(SNP_VCEK, None, not_after)).is_err());

    let wrong = [0x5a; 32];
    assert_ne!(
        &SNP_REPORT[snp::REPORT_DATA.start..snp::REPORT_DATA.start + 32],
        &wrong
    );
    assert!(snp::authenticate(&evidence, &snp_input(SNP_VCEK, Some(&wrong), now)).is_err());
}

#[test]
fn coordinator_rejects_malformed_truncated_wrong_nonce_and_expired_certs() {
    let document = attestation_document();
    let evidence = snp_coordinator::parse(&document).unwrap();
    let good_nonce = nonce();
    snp_coordinator::authenticate(
        &evidence,
        &snp_coordinator::CoordinatorAuthenticateInput {
            nonce: &good_nonce,
            now_epoch_ms: CAPTURED_AT_MS,
        },
    )
    .expect("fixture coordinator document must authenticate");

    for raw in [&[][..], b"{", b"{}", &document[..document.len() / 2]] {
        assert!(
            snp_coordinator::parse(raw).is_err(),
            "malformed coordinator document must fail"
        );
    }

    assert!(snp_coordinator::authenticate(
        &evidence,
        &snp_coordinator::CoordinatorAuthenticateInput {
            nonce: &good_nonce[..good_nonce.len() - 1],
            now_epoch_ms: CAPTURED_AT_MS,
        },
    )
    .is_err());

    let mut wrong = good_nonce.clone();
    wrong[0] ^= 0xff;
    assert!(snp_coordinator::authenticate(
        &evidence,
        &snp_coordinator::CoordinatorAuthenticateInput {
            nonce: &wrong,
            now_epoch_ms: CAPTURED_AT_MS,
        },
    )
    .is_err());

    assert!(snp_coordinator::authenticate(
        &evidence,
        &snp_coordinator::CoordinatorAuthenticateInput {
            nonce: &good_nonce,
            now_epoch_ms: 0,
        },
    )
    .is_err());
}

#[test]
fn parsers_reject_malformed_documents_across_modules() {
    assert!(aci::parse(b"").is_err());
    assert!(aci::parse(b"{").is_err());
    assert!(aci::parse(b"[]").is_err());

    assert!(dstack::parse::<Value, Value, Value>(b"").is_err());
    assert!(dstack::parse::<Value, Value, Value>(b"{").is_err());
    assert!(dstack::parse::<Value, Value, Value>(b"{}").is_err());

    assert!(sigstore::parse(b"").is_err());
    assert!(sigstore::parse(b"{").is_err());
    assert!(sigstore::parse(b"{}").is_err());
    let bundle = sigstore::parse(SIGSTORE_BUNDLE).unwrap();
    let root: Value = serde_json::from_str(SIGSTORE_ROOT).unwrap();
    sigstore::authenticate(&bundle, &root).expect("fixture Sigstore bundle must authenticate");
    let mut tampered: Value = serde_json::from_slice(SIGSTORE_BUNDLE).unwrap();
    tampered["dsseEnvelope"]["payload"] = Value::String("AAAA".into());
    assert!(sigstore::authenticate(
        &sigstore::parse(&serde_json::to_vec(&tampered).unwrap()).unwrap(),
        &root
    )
    .is_err());

    assert!(ppq::PpqBundle::from_json(b"").is_err());
    assert!(ppq::PpqBundle::from_json(b"{").is_err());
    assert!(ppq::PpqBundle::from_json(b"{}").is_err());
    let mut bundle = ppq::PpqBundle::from_json(PPQ_BUNDLE).unwrap();
    bundle.enclave_cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".into();
    assert!(ppq::authenticate_ppq_bundle(&bundle).is_err());

    assert!(tinfoil::parse_live_capture("", tinfoil::SDK_LIMITS).is_err());
    assert!(tinfoil::parse_live_capture("%%%", tinfoil::SDK_LIMITS).is_err());
    assert!(tinfoil::parse_live_capture("e30=", tinfoil::SDK_LIMITS).is_err());

    assert!(nvidia::NrasJwks::from_json("").is_err());
    assert!(nvidia::NrasJwks::from_json("{").is_err());
    let jwks = nvidia::NrasJwks::from_json(NVIDIA_JWKS).unwrap();
    assert!(jwks.authenticate_overall("").is_err());
    assert!(jwks.authenticate_overall("not-a-jwt").is_err());
    assert!(jwks
        .authenticate_overall("eyJhbGciOiJFUzM4NCJ9.e30.AAAA")
        .is_err());
    assert!(nvidia::parse_detached_eat("").is_err());
    assert!(nvidia::parse_detached_eat("not json").is_err());
}

#[test]
fn secret_response_rejects_malformed_expired_and_untrusted_inputs() {
    let secret_bytes = fixture("privatemode/secret-response.json");
    let secret = snp_coordinator::parse_secret_response(&secret_bytes).unwrap();
    let request: Value =
        serde_json::from_slice(&fixture("privatemode/secret-request.json")).unwrap();
    let client_key = base64::engine::general_purpose::STANDARD
        .decode(request["PublicKey"].as_str().unwrap())
        .unwrap();
    let evidence = snp_coordinator::parse(&attestation_document()).unwrap();
    let mesh_ca = evidence.mesh_ca_pem.clone();
    let (not_before, not_after) =
        snp::certificate_validity_epoch_millis(&secret.mesh_cert_der).unwrap();
    let manifest = fixture("privatemode/manifest.json");

    snp_coordinator::authenticate_secret_response(
        &secret,
        &snp_coordinator::SecretAuthenticateInput {
            client_public_key: &client_key,
            mesh_ca_pem: &mesh_ca,
            manifest_bytes: &manifest,
            now_epoch_ms: not_before + 1_000,
        },
    )
    .expect("fixture secret response must authenticate");

    assert!(snp_coordinator::parse_secret_response(b"").is_err());
    assert!(snp_coordinator::parse_secret_response(b"{").is_err());
    assert!(snp_coordinator::parse_secret_response(b"{}").is_err());

    let mut truncated = secret.clone();
    truncated
        .mesh_cert_der
        .truncate(truncated.mesh_cert_der.len() / 2);
    assert!(snp_coordinator::authenticate_secret_response(
        &truncated,
        &snp_coordinator::SecretAuthenticateInput {
            client_public_key: &client_key,
            mesh_ca_pem: &mesh_ca,
            manifest_bytes: &manifest,
            now_epoch_ms: not_before + 1_000,
        },
    )
    .is_err());

    assert!(snp_coordinator::authenticate_secret_response(
        &secret,
        &snp_coordinator::SecretAuthenticateInput {
            client_public_key: &client_key,
            mesh_ca_pem: b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            manifest_bytes: &manifest,
            now_epoch_ms: not_before + 1_000,
        },
    )
    .is_err());

    assert!(snp_coordinator::authenticate_secret_response(
        &secret,
        &snp_coordinator::SecretAuthenticateInput {
            client_public_key: &client_key,
            mesh_ca_pem: &mesh_ca,
            manifest_bytes: &manifest,
            now_epoch_ms: 0,
        },
    )
    .is_err());
    assert!(snp_coordinator::authenticate_secret_response(
        &secret,
        &snp_coordinator::SecretAuthenticateInput {
            client_public_key: &client_key,
            mesh_ca_pem: &mesh_ca,
            manifest_bytes: &manifest,
            now_epoch_ms: not_after + 1,
        },
    )
    .is_err());
}
