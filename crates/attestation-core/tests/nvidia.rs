//! Offline NVIDIA NRAS tests: the captured live EAT plus the monitor's adversarial cases, replayed
//! through `attestation_core::nvidia`.

use attestation_core::nvidia::{
    self, Finding, NrasAppraisalPolicy, NrasFacts, NrasJwks, NrasPayloadShape,
    MONITOR_NRAS_ARCH_FALLBACKS, NVIDIA_NRAS_CLAIMS_VERSION, NVIDIA_NRAS_ISSUER,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const NOW: i64 = 1_800_000_000;

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn nonce() -> String {
    "07".repeat(32)
}

struct TestKeys {
    pair: EcdsaKeyPair,
    jwks: Value,
}

fn test_keys(kid: &str) -> TestKeys {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
        .expect("generate p384 key");
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .expect("parse p384 key");
    let public = pair.public_key().as_ref();
    assert_eq!(public[0], 0x04, "expected uncompressed point");
    let jwks = json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-384",
            "kid": kid,
            "x": B64.encode(&public[1..49]),
            "y": B64.encode(&public[49..97]),
            "alg": "ES384",
        }]
    });
    TestKeys { pair, jwks }
}

fn sign_jwt(keys: &TestKeys, kid: &str, payload: &Value) -> String {
    let header = json!({"alg": "ES384", "typ": "JWT", "kid": kid});
    let signing_input = format!(
        "{}.{}",
        B64.encode(serde_json::to_vec(&header).unwrap()),
        B64.encode(serde_json::to_vec(payload).unwrap())
    );
    let rng = ring::rand::SystemRandom::new();
    let signature = keys
        .pair
        .sign(&rng, signing_input.as_bytes())
        .expect("sign jwt");
    format!("{}.{}", signing_input, B64.encode(signature.as_ref()))
}

fn claims(extra: &[(&str, Value)]) -> Value {
    let mut payload = json!({
        "iss": NVIDIA_NRAS_ISSUER,
        "iat": NOW,
        "nbf": NOW - 60,
        "exp": NOW + 3600,
    });
    for (key, value) in extra {
        payload[*key] = value.clone();
    }
    payload
}

fn good_gpu_claims(nonce_hex: &str) -> Value {
    let chain = json!({
        "x-nvidia-cert-status": "valid",
        "x-nvidia-cert-ocsp-status": "good",
        "x-nvidia-cert-ocsp-nonce-matches": true,
        "x-nvidia-cert-ocsp-response-valid": true,
    });
    claims(&[
        ("measres", Value::from("success")),
        ("eat_nonce", Value::from(nonce_hex)),
        ("ueid", Value::from("GPU-00000000-0000-0000-0000-000000000000")),
        ("secboot", Value::from(true)),
        ("dbgstat", Value::from("disabled")),
        ("hwmodel", Value::from("H100")),
        ("x-nvidia-gpu-arch-check", Value::from(true)),
        ("x-nvidia-gpu-driver-version", Value::from("575.57.08")),
        ("x-nvidia-gpu-vbios-version", Value::from("96.00.5F.00.01")),
        ("x-nvidia-gpu-attestation-report-cert-chain", chain.clone()),
        (
            "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
            Value::from(true),
        ),
        ("x-nvidia-gpu-attestation-report-parsed", Value::from(true)),
        (
            "x-nvidia-gpu-attestation-report-nonce-match",
            Value::from(true),
        ),
        (
            "x-nvidia-gpu-attestation-report-signature-verified",
            Value::from(true),
        ),
        ("x-nvidia-gpu-driver-rim-fetched", Value::from(true)),
        (
            "x-nvidia-gpu-driver-rim-schema-validated",
            Value::from(true),
        ),
        ("x-nvidia-gpu-driver-rim-cert-chain", chain.clone()),
        (
            "x-nvidia-gpu-driver-rim-signature-verified",
            Value::from(true),
        ),
        ("x-nvidia-gpu-driver-rim-version-match", Value::from(true)),
        (
            "x-nvidia-gpu-driver-rim-measurements-available",
            Value::from(true),
        ),
        ("x-nvidia-gpu-vbios-rim-fetched", Value::from(true)),
        ("x-nvidia-gpu-vbios-rim-schema-validated", Value::from(true)),
        ("x-nvidia-gpu-vbios-rim-cert-chain", chain),
        (
            "x-nvidia-gpu-vbios-rim-signature-verified",
            Value::from(true),
        ),
        ("x-nvidia-gpu-vbios-rim-version-match", Value::from(true)),
        (
            "x-nvidia-gpu-vbios-rim-measurements-available",
            Value::from(true),
        ),
        ("x-nvidia-gpu-vbios-index-no-conflict", Value::from(true)),
    ])
}

fn valid_eat(
    keys: &TestKeys,
    nonce_hex: &str,
    gpu_claims: &[(&str, Value)],
    modules: &[&str],
    submod_tag: &str,
) -> String {
    let mut gpu_jwts = BTreeMap::new();
    let mut submods = serde_json::Map::new();
    for module in modules {
        let mut claims = good_gpu_claims(nonce_hex);
        for (key, value) in gpu_claims {
            claims[*key] = value.clone();
        }
        let jwt = sign_jwt(keys, "test-kid", &claims);
        let digest = hex_encode(&Sha256::digest(jwt.as_bytes()));
        submods.insert(
            module.to_string(),
            json!([submod_tag, ["SHA-256", digest]]),
        );
        gpu_jwts.insert(module.to_string(), jwt);
    }
    let overall = sign_jwt(
        keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex)),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(true)),
            ("submods", Value::Object(submods)),
        ]),
    );
    let gpu_map: serde_json::Map<String, Value> = gpu_jwts
        .into_iter()
        .map(|(k, v)| (k, Value::String(v)))
        .collect();
    json!([["JWT", overall], Value::Object(gpu_map)]).to_string()
}

fn one_gpu_eat(keys: &TestKeys, nonce_hex: &str) -> String {
    valid_eat(keys, nonce_hex, &[], &["GPU0"], "GPU0")
}

fn jwks(keys: &TestKeys) -> NrasJwks {
    NrasJwks::from_json(&keys.jwks.to_string()).expect("jwks")
}

fn authenticate(eat: &str, keys: &TestKeys) -> NrasFacts {
    let evidence = nvidia::parse_detached_eat(eat).expect("parse");
    jwks(keys)
        .authenticate(&evidence.overall_token, &evidence.gpu_tokens)
        .expect("authenticate")
}

fn monitor_policy<'a>(nonce_hex: &'a str, now_secs: i64) -> NrasAppraisalPolicy<'a> {
    NrasAppraisalPolicy {
        expected_nonce: nonce_hex,
        expected_issuer: NVIDIA_NRAS_ISSUER,
        expected_claims_version: NVIDIA_NRAS_CLAIMS_VERSION,
        nonce_case_insensitive: true,
        expiry_grace_secs: 60,
        null_measurement_records_fail: true,
        now_secs,
    }
}

fn sdk_policy<'a>(nonce_hex: &'a str, now_secs: i64) -> NrasAppraisalPolicy<'a> {
    NrasAppraisalPolicy {
        nonce_case_insensitive: false,
        expiry_grace_secs: -1,
        null_measurement_records_fail: false,
        ..monitor_policy(nonce_hex, now_secs)
    }
}

fn monitor_verdicts(findings: &[Finding]) -> (Vec<String>, Vec<String>) {
    let mut failures = Vec::new();
    let mut gaps = Vec::new();
    let mut fail = |msg: String| failures.push(msg);
    let mut gap = |msg: String| gaps.push(msg);
    for finding in findings {
        match finding {
            Finding::MissingEatNonce => fail("overall token has no eat_nonce".into()),
            Finding::EatNonceMismatch { .. } => {
                fail("overall eat_nonce does not bind the verifier nonce".into())
            }
            Finding::MissingIssuer | Finding::UnexpectedIssuer { .. } => {
                fail("overall issuer invalid".into())
            }
            Finding::MissingClaimsVersion => {
                gap("overall token has no x-nvidia-ver".into())
            }
            Finding::UnexpectedClaimsVersion { actual, .. } => gap(format!(
                "unrecognized NRAS claims version {actual}; appraisal unproven"
            )),
            Finding::OverallResultNotTrue { .. } => {
                fail("x-nvidia-overall-att-result is not true".into())
            }
            Finding::MissingExp | Finding::GpuMissingExp { .. } => {
                fail("no exp claim".into())
            }
            Finding::MalformedTimeClaim { claim } => {
                if *claim == "exp" {
                    fail("exp claim is not an integer".into())
                } else {
                    gap(format!("{claim} claim is not an integer"))
                }
            }
            Finding::GpuMalformedTimeClaim { claim, .. } => {
                if *claim == "exp" {
                    fail("exp claim is not an integer".into())
                } else {
                    gap(format!("{claim} claim is not an integer"))
                }
            }
            Finding::Expired { exp } => fail(format!("token expired at {exp}")),
            Finding::GpuExpired { exp, .. } => fail(format!("token expired at {exp}")),
            Finding::NotYetValid { claim, value } => {
                fail(format!("{claim} {value} is in the future"))
            }
            Finding::GpuNotYetValid { claim, value, .. } => {
                fail(format!("{claim} {value} is in the future"))
            }
            Finding::InconsistentValidityInterval
            | Finding::GpuInconsistentValidityInterval { .. } => {
                fail("inconsistent JWT validity interval".into())
            }
            Finding::MissingNbf => fail("no nbf claim".into()),
            Finding::GpuMissingNbf { .. } | Finding::MissingIat | Finding::GpuMissingIat { .. } => {
                gap("missing optional time claim".into())
            }
            Finding::MissingSubmods => fail("overall token has no submods map".into()),
            Finding::SubmodSetMismatch { .. } => {
                fail("detached submodule set does not match overall submods".into())
            }
            Finding::SubmodDigestMalformed { .. } => {
                fail("submodule has a non-SHA-256 or malformed digest".into())
            }
            Finding::SubmodDigestTagNotDigest { .. } => {}
            Finding::SubmodDigestMismatch { .. } => {
                fail("submodule digest does not match detached JWT".into())
            }
            Finding::EmptyGpuSet => fail("detached EAT contains no GPU claims".into()),
            Finding::GpuMissingEatNonce { .. } | Finding::GpuEatNonceMismatch { .. } => {
                fail("eat_nonce does not bind the verifier nonce".into())
            }
            Finding::GpuMissingIssuer { .. } => {
                gap("no iss claim on detached GPU token".into())
            }
            Finding::GpuUnexpectedIssuer { .. } => fail("unexpected issuer".into()),
            Finding::GpuMeasresNotSuccess { .. } => fail("measres is not success".into()),
            Finding::GpuRequiredClaimNotTrue { .. } | Finding::GpuRequiredClaimMissing { .. } => {
                fail("required GPU claim is not true".into())
            }
            Finding::GpuCertChainMissing { .. } => {
                gap("cert chain claim missing".into())
            }
            Finding::GpuCertChainRevoked { .. }
            | Finding::GpuCertChainStatusInvalid { .. }
            | Finding::GpuCertChainOcspStatusInvalid { .. }
            | Finding::GpuCertChainOcspNonceMismatch { .. }
            | Finding::GpuCertChainOcspResponseInvalid { .. } => {
                fail("cert chain is not valid and unrevoked".into())
            }
            Finding::GpuSecureBootDisabled { .. } => {
                fail("secure boot is disabled (secboot=false)".into())
            }
            Finding::GpuMissingSecboot { .. } => gap("no secboot claim".into()),
            Finding::GpuDebugStatusNotDisabled { .. } => {
                fail("GPU debug status is not disabled".into())
            }
            Finding::GpuMissingDbgstat { .. } => gap("no dbgstat claim".into()),
            Finding::GpuAttestationWarning { .. } => {
                fail("token carries an x-nvidia-attestation-warning".into())
            }
            Finding::GpuMismatchedMeasurementRecords { .. } => {
                fail("token carries mismatched measurement records".into())
            }
            Finding::GpuMissingUeid { .. } => {
                gap("has no device identity; distinct-device coverage unproven".into())
            }
            Finding::GpuDuplicateUeid { .. } => {
                fail("duplicates another GPU UEID".into())
            }
        }
    }
    (failures, gaps)
}

fn monitor_passed(facts: &NrasFacts, findings: &[Finding]) -> bool {
    let (failures, gaps) = monitor_verdicts(findings);
    failures.is_empty() && gaps.is_empty() && !facts.gpus.is_empty()
}

fn has(failures: &[String], needle: &str) -> bool {
    failures.iter().any(|f| f.contains(needle))
}

#[test]
fn parses_detached_eat() {
    let parsed = nvidia::parse_detached_eat(
        r#"[["JWT","overall.token.here"],{"GPU0":"gpu.jwt.here"}]"#,
    )
    .expect("parse");
    assert_eq!(parsed.overall_token, "overall.token.here");
    assert_eq!(parsed.gpu_tokens["GPU0"], "gpu.jwt.here");
}

#[test]
fn rejects_malformed_eat_envelopes() {
    for bad in [
        r#"{"overall":"x"}"#,
        r#"[["JWT","x"]]"#,
        r#"[["JWT","x"],{} , "extra"]"#,
        r#"[["JOSE","x"],{"GPU0":"y"}]"#,
        r#"[["JWT","x"],{"GPU0":42}]"#,
        r#"not json"#,
    ] {
        assert!(nvidia::parse_detached_eat(bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn accepts_fully_valid_eat() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let eat = one_gpu_eat(&keys, &nonce_hex);
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    assert_eq!(found, vec![Finding::SubmodDigestTagNotDigest {
        module: "GPU0".into()
    }]);
    let (failures, gaps) = monitor_verdicts(&found);
    assert!(failures.is_empty() && gaps.is_empty());
    assert!(monitor_passed(&facts, &found));
    assert_eq!(facts.gpus.len(), 1);
    assert_eq!(facts.gpus[0].module, "GPU0");
    assert_eq!(
        facts.gpus[0].claims["hwmodel"].as_str(),
        Some("H100")
    );
}

#[test]
fn accepts_fully_valid_eat_with_digest_tag() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let eat = valid_eat(&keys, &nonce_hex, &[], &["GPU-0"], "DIGEST");
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    assert!(found.is_empty(), "{found:?}");
    assert!(monitor_passed(&facts, &found));
}

#[test]
fn rejects_wrong_nonce() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let eat = one_gpu_eat(&keys, &nonce_hex);
    let wrong = "09".repeat(32);
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&wrong, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "does not bind the verifier nonce"));
    assert!(!monitor_passed(&facts, &found));
}

#[test]
fn rejects_forged_signature() {
    let keys = test_keys("test-kid");
    let attacker = test_keys("test-kid");
    let nonce_hex = nonce();
    let eat = one_gpu_eat(&attacker, &nonce_hex);
    let evidence = nvidia::parse_detached_eat(&eat).unwrap();
    assert!(jwks(&keys)
        .authenticate(&evidence.overall_token, &evidence.gpu_tokens)
        .is_err());
}

#[test]
fn rejects_tampered_gpu_claims() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let mut eat = one_gpu_eat(&keys, &nonce_hex);
    let pos = eat.len() - 20;
    let byte = eat.as_bytes()[pos];
    let replacement = if byte == b'A' { b'B' } else { b'A' };
    eat.replace_range(pos..pos + 1, std::str::from_utf8(&[replacement]).unwrap());
    let evidence = nvidia::parse_detached_eat(&eat).unwrap();
    assert!(jwks(&keys)
        .authenticate(&evidence.overall_token, &evidence.gpu_tokens)
        .is_err());
}

#[test]
fn rejects_submod_digest_mismatch() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce_hex));
    let bad_digest = hex_encode(&Sha256::digest(b"different"));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(true)),
            (
                "submods",
                json!({"GPU0": ["GPU0", ["SHA-256", bad_digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "digest does not match"));
    assert!(found.contains(&Finding::SubmodDigestMismatch {
        module: "GPU0".into()
    }));
}

#[test]
fn rejects_extra_detached_module() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce_hex));
    let mut extra_claims = good_gpu_claims(&nonce_hex);
    extra_claims["ueid"] = Value::from("GPU-11111111-1111-1111-1111-111111111111");
    let extra = sign_jwt(&keys, "test-kid", &extra_claims);
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(true)),
            (
                "submods",
                json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU0": gpu_jwt, "GPU1": extra}]).to_string();
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "does not match overall submods"));
    assert!(found.iter().any(|f| matches!(f, Finding::SubmodSetMismatch { .. })));
}

#[test]
fn rejects_wrong_algorithm() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let header = json!({"alg": "ES256", "typ": "JWT", "kid": "test-kid"});
    let signing_input = format!(
        "{}.{}",
        B64.encode(serde_json::to_vec(&header).unwrap()),
        B64.encode(serde_json::to_vec(&good_gpu_claims(&nonce_hex)).unwrap())
    );
    let rng = ring::rand::SystemRandom::new();
    let signature = keys.pair.sign(&rng, signing_input.as_bytes()).unwrap();
    let gpu_jwt = format!("{}.{}", signing_input, B64.encode(signature.as_ref()));
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(true)),
            (
                "submods",
                json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
    let evidence = nvidia::parse_detached_eat(&eat).unwrap();
    assert!(jwks(&keys)
        .authenticate(&evidence.overall_token, &evidence.gpu_tokens)
        .is_err());
}

#[test]
fn rejects_expired_token() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let mut gpu_claims = good_gpu_claims(&nonce_hex);
    gpu_claims["exp"] = Value::from(1_000_000_000_i64);
    gpu_claims["iat"] = Value::from(999_999_000_i64);
    gpu_claims["nbf"] = Value::from(999_999_000_i64);
    let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(true)),
            (
                "submods",
                json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "expired"));
    assert!(!monitor_passed(&facts, &found));
}

#[test]
fn rejects_failed_measurements() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let eat = valid_eat(
        &keys,
        &nonce_hex,
        &[("measres", Value::from("failure"))],
        &["GPU0"],
        "GPU0",
    );
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "measres"));
}

#[test]
fn rejects_debug_enabled_gpu() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let eat = valid_eat(
        &keys,
        &nonce_hex,
        &[("dbgstat", Value::from("enabled"))],
        &["GPU0"],
        "GPU0",
    );
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "debug status"));
}

#[test]
fn submod_digest_forms() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce_hex));
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    for (entry, expected) in [
        (json!(["GPU0", ["SHA-256", digest]]), None),
        (json!(["GPU0", ["SHA-384", digest]]), Some(Finding::SubmodDigestMalformed { module: "GPU0".into() })),
        (json!("not-an-array"), Some(Finding::SubmodDigestMalformed { module: "GPU0".into() })),
        (json!(["GPU0", ["SHA-256", "zz"]]), Some(Finding::SubmodDigestMalformed { module: "GPU0".into() })),
    ] {
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(nonce_hex.as_str())),
                ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
                ("x-nvidia-overall-att-result", Value::from(true)),
                ("submods", json!({"GPU0": entry})),
            ]),
        );
        let eat = json!([["JWT", overall], {"GPU0": gpu_jwt.clone()}]).to_string();
        let facts = authenticate(&eat, &keys);
        let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
        match expected {
            Some(want) => assert!(found.contains(&want), "{found:?}"),
            None => assert!(
                !found.iter().any(|f| matches!(
                    f,
                    Finding::SubmodDigestMalformed { .. } | Finding::SubmodDigestMismatch { .. }
                )),
                "{found:?}"
            ),
        }
    }
}

#[test]
fn empty_signed_gpu_set_is_not_a_pass() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(true)),
            ("submods", json!({})),
        ]),
    );
    let eat = json!([["JWT", overall], {}]).to_string();
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "no GPU claims"));
    assert!(!monitor_passed(&facts, &found));
}

#[test]
fn overall_failure_result_is_not_a_pass() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce_hex));
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(false)),
            (
                "submods",
                json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "x-nvidia-overall-att-result"));
    assert!(!monitor_passed(&facts, &found));
}

#[test]
fn unexpected_claims_version_is_a_gap_not_a_failure() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce_hex));
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from("4.0")),
            ("x-nvidia-overall-att-result", Value::from(true)),
            (
                "submods",
                json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    assert!(found.contains(&Finding::UnexpectedClaimsVersion {
        expected: NVIDIA_NRAS_CLAIMS_VERSION.into(),
        actual: "4.0".into(),
    }));
    assert!(found.iter().all(|f| matches!(
        f,
        Finding::UnexpectedClaimsVersion { .. } | Finding::SubmodDigestTagNotDigest { .. }
    )));
    let (failures, gaps) = monitor_verdicts(&found);
    assert!(failures.is_empty(), "{failures:?}");
    assert!(gaps.iter().any(|g| g.contains("unrecognized NRAS claims version 4.0")));
    assert!(!monitor_passed(&facts, &found));
}

#[test]
fn missing_security_config_claims_are_gaps_not_failures() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let mut gpu_claims = good_gpu_claims(&nonce_hex);
    gpu_claims.as_object_mut().unwrap().remove("secboot");
    gpu_claims.as_object_mut().unwrap().remove("dbgstat");
    let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(true)),
            (
                "submods",
                json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, gaps) = monitor_verdicts(&found);
    assert!(failures.is_empty(), "{failures:?}");
    assert!(!gaps.is_empty());
    assert!(!monitor_passed(&facts, &found));
    assert!(found.contains(&Finding::GpuMissingSecboot { module: "GPU0".into() }));
    assert!(found.contains(&Finding::GpuMissingDbgstat { module: "GPU0".into() }));
}

#[test]
fn mixed_multi_gpu_results_fail_the_aggregate() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let mut bad_claims = good_gpu_claims(&nonce_hex);
    bad_claims["secboot"] = Value::from(false);
    bad_claims["ueid"] = Value::from("GPU-11111111-1111-1111-1111-111111111111");
    let eat = {
        let good = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce_hex));
        let bad = sign_jwt(&keys, "test-kid", &bad_claims);
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(nonce_hex.as_str())),
                ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    json!({
                        "GPU-0": ["DIGEST", ["SHA-256", hex_encode(&Sha256::digest(good.as_bytes()))]],
                        "GPU-1": ["DIGEST", ["SHA-256", hex_encode(&Sha256::digest(bad.as_bytes()))]],
                    }),
                ),
            ]),
        );
        json!([["JWT", overall], {"GPU-0": good, "GPU-1": bad}]).to_string()
    };
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "secure boot"));
    assert!(found.contains(&Finding::GpuSecureBootDisabled {
        module: "GPU-1".into()
    }));
    assert!(!monitor_passed(&facts, &found));
}

#[test]
fn forged_gpu_nonce_fails_binding() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let attacker_nonce = "03".repeat(32);
    let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&attacker_nonce));
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(true)),
            (
                "submods",
                json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "does not bind the verifier nonce"));
    assert!(!monitor_passed(&facts, &found));
}

#[test]
fn materially_future_iat_fails() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let eat = valid_eat(
        &keys,
        &nonce_hex,
        &[("iat", Value::from(NOW + 3600))],
        &["GPU0"],
        "GPU0",
    );
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "iat"));
    assert!(!monitor_passed(&facts, &found));
}

#[test]
fn detached_token_without_iss_is_a_gap_not_a_failure() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let mut gpu_claims = good_gpu_claims(&nonce_hex);
    gpu_claims.as_object_mut().unwrap().remove("iss");
    let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
            ("x-nvidia-overall-att-result", Value::from(true)),
            (
                "submods",
                json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
    let facts = authenticate(&eat, &keys);
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, gaps) = monitor_verdicts(&found);
    assert!(failures.is_empty(), "{failures:?}");
    assert!(gaps.iter().any(|g| g.contains("iss")));
    assert!(!monitor_passed(&facts, &found));
}

const CAPTURED_EAT: &str = include_str!("fixtures/nvidia/nvidia-eat.json");
const CAPTURED_JWKS: &str = include_str!("fixtures/nvidia/nvidia-jwks.json");
const CAPTURED_CHALLENGE: &str = include_str!("fixtures/nvidia/nvidia-challenge.json");
const CAPTURED_AT: i64 = 1_792_253_294 + 60; // iat + 60s, inside validity

fn captured() -> (NrasFacts, String) {
    let challenge: Value = serde_json::from_str(CAPTURED_CHALLENGE).unwrap();
    let nonce_hex = challenge["nonce"].as_str().unwrap().to_string();
    let jwks = NrasJwks::from_json(CAPTURED_JWKS).expect("jwks");
    let evidence = nvidia::parse_detached_eat(CAPTURED_EAT).expect("parse");
    let facts = jwks
        .authenticate(&evidence.overall_token, &evidence.gpu_tokens)
        .expect("authenticate");
    (facts, nonce_hex)
}

#[test]
fn captured_nvidia_eat_passes_full_appraisal() {
    let (facts, nonce_hex) = captured();
    let found = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, CAPTURED_AT));
    assert!(
        found.is_empty(),
        "failures={:?} gaps={:?}",
        monitor_verdicts(&found).0,
        monitor_verdicts(&found).1
    );
    assert!(monitor_passed(&facts, &found));
    assert_eq!(facts.gpus.len(), 8);
    assert_eq!(
        facts.gpus[0].claims["hwmodel"].as_str(),
        Some("GB100")
    );
    assert!(facts
        .gpus
        .iter()
        .all(|gpu| gpu.claims["eat_nonce"].as_str() == Some(nonce_hex.as_str())));
}

#[test]
fn captured_nvidia_eat_rejects_wrong_nonce() {
    let (facts, _) = captured();
    let wrong = "ee".repeat(32);
    let found = nvidia::appraise(&facts, &monitor_policy(&wrong, CAPTURED_AT));
    let (failures, _) = monitor_verdicts(&found);
    assert!(has(&failures, "does not bind the verifier nonce"));
    assert!(!monitor_passed(&facts, &found));
}

#[test]
fn sdk_and_monitor_disagree_on_expiry_grace() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let mut overall_claims = claims(&[
        ("eat_nonce", Value::from(nonce_hex.as_str())),
        ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
        ("x-nvidia-overall-att-result", Value::from(true)),
        ("submods", json!({})),
    ]);
    overall_claims["exp"] = json!(NOW);
    let token = sign_jwt(&keys, "test-kid", &overall_claims);
    let jwks = jwks(&keys);
    let facts = jwks.authenticate_overall(&token).expect("authenticate");

    let sdk = nvidia::appraise_overall(&facts, &sdk_policy(&nonce_hex, NOW));
    assert!(sdk.contains(&Finding::Expired { exp: NOW }));

    let monitor = nvidia::appraise_overall(&facts, &monitor_policy(&nonce_hex, NOW));
    assert!(!monitor.iter().any(|f| matches!(f, Finding::Expired { .. })));
}

#[test]
fn sdk_and_monitor_disagree_on_nonce_case() {
    let keys = test_keys("test-kid");
    let nonce_hex = "0d97a70c".repeat(8);
    let upper = nonce_hex.to_uppercase();
    let overall_claims = claims(&[
        ("eat_nonce", Value::from(upper.as_str())),
        ("x-nvidia-ver", Value::from(NVIDIA_NRAS_CLAIMS_VERSION)),
        ("x-nvidia-overall-att-result", Value::from(true)),
        ("submods", json!({})),
    ]);
    let token = sign_jwt(&keys, "test-kid", &overall_claims);
    let facts = jwks(&keys).authenticate_overall(&token).expect("authenticate");

    let sdk = nvidia::appraise_overall(&facts, &sdk_policy(&nonce_hex, NOW));
    assert!(sdk.contains(&Finding::EatNonceMismatch {
        expected: nonce_hex.clone(),
        actual: upper.clone(),
    }));

    let monitor = nvidia::appraise_overall(&facts, &monitor_policy(&nonce_hex, NOW));
    assert!(!monitor.iter().any(|f| matches!(f, Finding::EatNonceMismatch { .. })));
}

#[test]
fn sdk_and_monitor_disagree_on_claims_version() {
    let keys = test_keys("test-kid");
    let nonce_hex = nonce();
    let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce_hex));
    let digest = hex_encode(&Sha256::digest(gpu_jwt.as_bytes()));
    let overall = sign_jwt(
        &keys,
        "test-kid",
        &claims(&[
            ("eat_nonce", Value::from(nonce_hex.as_str())),
            ("x-nvidia-ver", Value::from("4.0")),
            ("x-nvidia-overall-att-result", Value::from(true)),
            (
                "submods",
                json!({"GPU-0": ["DIGEST", ["SHA-256", digest]]}),
            ),
        ]),
    );
    let eat = json!([["JWT", overall], {"GPU-0": gpu_jwt}]).to_string();
    let facts = authenticate(&eat, &keys);

    let sdk = nvidia::appraise(&facts, &sdk_policy(&nonce_hex, NOW));
    assert!(sdk.contains(&Finding::UnexpectedClaimsVersion {
        expected: NVIDIA_NRAS_CLAIMS_VERSION.into(),
        actual: "4.0".into(),
    }));

    let monitor = nvidia::appraise(&facts, &monitor_policy(&nonce_hex, NOW));
    let (failures, gaps) = monitor_verdicts(&monitor);
    assert!(failures.is_empty(), "{failures:?}");
    assert!(!gaps.is_empty());
}

#[test]
fn monitor_request_payload_shape() {
    let payload = json!({
        "nonce": "AABB",
        "evidence_list": [{"evidence": "signed-evidence", "certificate": "gpu-cert"}],
    });
    let request = nvidia::build_nras_attest_request(
        &payload,
        "aabb",
        "gpu-hopper-h100",
        NVIDIA_NRAS_CLAIMS_VERSION,
        NrasPayloadShape::EvidenceFieldsOnly,
    )
    .expect("request");
    assert_eq!(request["nonce"], "aabb");
    assert_eq!(request["arch"], "gpu-hopper-h100");
    assert_eq!(request["claims_version"], "3.0");
    assert_eq!(request["evidence_list"].as_array().unwrap().len(), 1);

    let payload = json!({"evidence": "evidence-blob", "certificate": "cert-blob", "extra": 1});
    let request = nvidia::build_nras_attest_request(
        &payload,
        "aabb",
        "h100",
        NVIDIA_NRAS_CLAIMS_VERSION,
        NrasPayloadShape::EvidenceFieldsOnly,
    )
    .expect("request");
    assert_eq!(request["evidence_list"][0]["evidence"], "evidence-blob");
    assert_eq!(request["evidence_list"][0]["certificate"], "cert-blob");
    assert!(request["evidence_list"][0].get("extra").is_none());

    let payload = json!({"evidence_list": []});
    let err = nvidia::build_nras_attest_request(
        &payload,
        "aabb",
        "h100",
        NVIDIA_NRAS_CLAIMS_VERSION,
        NrasPayloadShape::EvidenceFieldsOnly,
    )
    .unwrap_err();
    assert!(err.to_string().contains("no GPU evidence"), "{err}");

    let payload = json!({
        "nonce": "deadbeef",
        "evidence_list": [{"evidence": "signed-evidence"}],
    });
    let err = nvidia::build_nras_attest_request(
        &payload,
        "aabb",
        "h100",
        NVIDIA_NRAS_CLAIMS_VERSION,
        NrasPayloadShape::EvidenceFieldsOnly,
    )
    .unwrap_err();
    assert!(matches!(err, nvidia::NvidiaError::NonceMismatch { .. }), "{err}");
}

#[test]
fn sdk_request_payload_shape() {
    let payload = json!([{"evidence": "one"}, {"evidence": "two"}]);
    let request = nvidia::build_nras_attest_request(
        &payload,
        "33".repeat(32).as_str(),
        "HOPPER",
        NVIDIA_NRAS_CLAIMS_VERSION,
        NrasPayloadShape::WholePayload,
    )
    .expect("request");
    assert_eq!(request["evidence_list"].as_array().unwrap().len(), 2);
    assert_eq!(request["arch"], "HOPPER");

    let payload = json!({"evidence": "blob", "nonce": "33".repeat(32)});
    let request = nvidia::build_nras_attest_request(
        &payload,
        &"33".repeat(32),
        "BLACKWELL",
        NVIDIA_NRAS_CLAIMS_VERSION,
        NrasPayloadShape::WholePayload,
    )
    .expect("request");
    assert_eq!(request["evidence_list"][0]["evidence"], "blob");
    assert_eq!(request["evidence_list"][0]["nonce"], "33".repeat(32));
}

#[test]
fn monitor_helpers() {
    let value = json!([["JWT", "overall.jwt.here"], {"GPU0": "gpu.jwt.here"}]);
    assert_eq!(
        nvidia::extract_eat_overall_token(&value),
        Some("overall.jwt.here")
    );
    assert_eq!(nvidia::extract_eat_overall_token(&json!({"token": "t.j.w"})), Some("t.j.w"));
    let nested = json!({"outer": {"jwt": "a.b.c"}});
    assert_eq!(nvidia::extract_eat_overall_token(&nested), None);
    assert_eq!(nvidia::extract_nras_token(&nested), Some("a.b.c"));

    assert!(nvidia::payload_has_gpu_evidence(r#"{"evidence_list":[{"evidence":"x"}]}"#));
    assert!(nvidia::payload_has_gpu_evidence(r#"{"evidence":"x"}"#));
    assert!(nvidia::payload_has_gpu_evidence("raw-evidence-string"));
    assert!(!nvidia::payload_has_gpu_evidence(r#"{"evidence_list":[]}"#));
    assert!(!nvidia::payload_has_gpu_evidence("   "));

    assert_eq!(MONITOR_NRAS_ARCH_FALLBACKS[0], "gpu-hopper-h100");
    assert_eq!(MONITOR_NRAS_ARCH_FALLBACKS.len(), 7);
}
