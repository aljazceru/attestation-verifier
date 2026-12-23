//! Signed-fixture and adversarial EAT tests.
use super::*;
    use base64::Engine;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};

    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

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
        let x = B64.encode(&public[1..49]);
        let y = B64.encode(&public[49..97]);
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-384",
                "kid": kid,
                "x": x,
                "y": y,
                "alg": "ES384",
            }]
        });
        TestKeys { pair, jwks }
    }

    fn sign_jwt(keys: &TestKeys, kid: &str, payload: &Value) -> String {
        let header = serde_json::json!({"alg": "ES384", "typ": "JWT", "kid": kid});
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
        let now = chrono::Utc::now().timestamp();
        let mut payload = serde_json::json!({
            "iss": NVIDIA_ISSUER,
            "iat": now,
            "nbf": now - 60,
            "exp": now + 3600,
        });
        for (key, value) in extra {
            payload[*key] = value.clone();
        }
        payload
    }

    fn good_gpu_claims(nonce: &[u8; GPU_NONCE_LEN]) -> Value {
        let chain = serde_json::json!({
            "x-nvidia-cert-status": "valid",
            "x-nvidia-cert-ocsp-status": "good",
            "x-nvidia-cert-ocsp-nonce-matches": true,
            "x-nvidia-cert-ocsp-response-valid": true,
        });
        claims(&[
            ("measres", Value::from("success")),
            ("eat_nonce", Value::from(hex::encode(nonce))),
            (
                "ueid",
                Value::from("GPU-00000000-0000-0000-0000-000000000000"),
            ),
            ("secboot", Value::from(true)),
            ("dbgstat", Value::from("disabled")),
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

    fn valid_eat(keys: &TestKeys, nonce: &[u8; GPU_NONCE_LEN]) -> String {
        let gpu_jwt = sign_jwt(keys, "test-kid", &good_gpu_claims(nonce));
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string()
    }
    #[test]
    fn parses_detached_eat() {
        let raw = r#"[["JWT","overall.token.here"],{"GPU0":"gpu.jwt.here"}]"#;
        let parsed = parse_detached_eat(raw).expect("parse");
        assert_eq!(parsed.overall_jwt, "overall.token.here");
        assert_eq!(parsed.gpu_jwts["GPU0"], "gpu.jwt.here");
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
            assert!(parse_detached_eat(bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn accepts_fully_valid_eat() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let eat = valid_eat(&keys, &nonce);
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("valid eat");
        assert!(result.overall_jwt_valid && result.issuer_valid);
        assert!(result.nonce_matches && result.overall_result);
        assert!(result.submod_set_consistent && result.submod_digests_match);
        assert_eq!(result.gpus.len(), 1);
        assert!(result.failures.is_empty(), "{:?}", result.failures);
        assert!(
            result.gpus[0].failures.is_empty(),
            "{:?}",
            result.gpus[0].failures
        );
    }

    #[test]
    fn rejects_wrong_nonce() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let eat = valid_eat(&keys, &nonce);
        let wrong = [9u8; GPU_NONCE_LEN];
        let result = appraise_detached_eat(&eat, &keys.jwks, &wrong).expect("appraised");
        assert!(!result.nonce_matches);
        assert!(result
            .failures
            .iter()
            .any(|f| f.contains("does not bind the verifier nonce")));
        assert!(result.gpus.iter().all(|gpu| !gpu.nonce_matches));
    }

    #[test]
    fn rejects_forged_signature() {
        let keys = test_keys("test-kid");
        let attacker = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let gpu_jwt = sign_jwt(&attacker, "test-kid", &good_gpu_claims(&nonce));
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &attacker,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        assert!(appraise_detached_eat(&eat, &keys.jwks, &nonce).is_err());
    }

    #[test]
    fn rejects_tampered_gpu_claims() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let mut eat = valid_eat(&keys, &nonce);
        let pos = eat.len() - 20;
        let byte = eat.as_bytes()[pos];
        let replacement = if byte == b'A' { b'B' } else { b'A' };
        eat.replace_range(pos..pos + 1, std::str::from_utf8(&[replacement]).unwrap());
        assert!(appraise_detached_eat(&eat, &keys.jwks, &nonce).is_err());
    }

    #[test]
    fn rejects_submod_digest_mismatch() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce));
        let bad_digest = hex::encode(Sha256::digest(b"different"));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", bad_digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(!result.submod_digests_match);
    }

    #[test]
    fn rejects_extra_detached_module() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce));
        let extra = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce));
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat =
            serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt, "GPU1": extra}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(!result.submod_set_consistent);
    }

    #[test]
    fn rejects_wrong_algorithm() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let header = serde_json::json!({"alg": "ES256", "typ": "JWT", "kid": "test-kid"});
        let signing_input = format!(
            "{}.{}",
            B64.encode(serde_json::to_vec(&header).unwrap()),
            B64.encode(serde_json::to_vec(&good_gpu_claims(&nonce)).unwrap())
        );
        let rng = ring::rand::SystemRandom::new();
        let signature = keys.pair.sign(&rng, signing_input.as_bytes()).unwrap();
        let gpu_jwt = format!("{}.{}", signing_input, B64.encode(signature.as_ref()));
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        assert!(appraise_detached_eat(&eat, &keys.jwks, &nonce).is_err());
    }

    #[test]
    fn rejects_expired_token() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let mut gpu_claims = good_gpu_claims(&nonce);
        gpu_claims["exp"] = Value::from(1_000_000_000_i64);
        gpu_claims["iat"] = Value::from(999_999_000_i64);
        gpu_claims["nbf"] = Value::from(999_999_000_i64);
        let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(!result.appraisal_passed());
        assert!(result
            .gpus
            .iter()
            .any(|gpu| gpu.failures.iter().any(|f| f.contains("expired"))));
    }

    #[test]
    fn rejects_failed_measurements() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let mut gpu_claims = good_gpu_claims(&nonce);
        gpu_claims["measres"] = Value::from("failure");
        let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(result
            .gpus
            .iter()
            .any(|gpu| gpu.failures.iter().any(|f| f.contains("measres"))));
    }

    #[test]
    fn explicit_null_mismatch_records_fail_and_empty_or_absent_pass() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        for (value, should_fail) in [
            (Some(Value::Null), true),
            (Some(serde_json::json!([{"index": 1}])), true),
            (Some(serde_json::json!([])), false),
            (None, false),
        ] {
            let mut gpu_claims = good_gpu_claims(&nonce);
            if let Some(value) = value {
                gpu_claims["x-nvidia-mismatch-measurement-records"] = value;
            }
            let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
            let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
            let overall = sign_jwt(
                &keys,
                "test-kid",
                &claims(&[
                    ("eat_nonce", Value::from(hex::encode(nonce))),
                    ("x-nvidia-ver", Value::from("3.0")),
                    ("x-nvidia-overall-att-result", Value::from(true)),
                    ("submods", serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]})),
                ]),
            );
            let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
            let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
            let failed = result
                .gpus
                .iter()
                .any(|gpu| gpu.failures.iter().any(|f| f.contains("mismatched measurement records")));
            assert_eq!(failed, should_fail);
        }
    }

    #[test]
    fn rejects_debug_enabled_gpu() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let mut gpu_claims = good_gpu_claims(&nonce);
        gpu_claims["dbgstat"] = Value::from("enabled");
        let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(result
            .gpus
            .iter()
            .any(|gpu| gpu.failures.iter().any(|f| f.contains("debug status"))));
    }

    #[test]
fn parses_submod_digest_repr() {
        let digest = hex::encode(Sha256::digest(b"hello"));
        let value = serde_json::json!(["GPU0", ["SHA-256", digest]]);
        assert!(parse_submod_digest(&value).is_some());
        assert!(parse_submod_digest(&serde_json::json!(["GPU0", ["SHA-384", digest]])).is_none());
        assert!(parse_submod_digest(&serde_json::json!("not-an-array")).is_none());
        assert!(parse_submod_digest(&serde_json::json!(["GPU0", ["SHA-256", "zz"]])).is_none());
    }

    #[test]
fn empty_signed_gpu_set_is_not_a_pass() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                ("submods", serde_json::json!({})),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(result.submod_set_consistent);
        assert!(result.gpus.is_empty());
        assert!(!result.nonce_matches);
        assert!(!result.appraisal_passed());
        assert!(result.failures.iter().any(|f| f.contains("no GPU claims")));
    }

    #[test]
    fn overall_failure_result_is_not_a_pass() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce));
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(false)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(!result.overall_result);
        assert!(!result.appraisal_passed());
        assert!(result
            .failures
            .iter()
            .any(|f| f.contains("x-nvidia-overall-att-result")));
    }

    #[test]
    fn unexpected_claims_version_is_not_a_pass() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce));
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("4.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(!result.appraisal_passed());
        assert!(result.failures.is_empty(), "version alone must not hard-fail: {:?}", result.failures);
        assert!(result.gaps.iter().any(|gap| gap.contains("unrecognized NRAS claims version 4.0; appraisal unproven")));
    }

    #[test]
    fn missing_security_config_claims_block_a_pass() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let mut gpu_claims = good_gpu_claims(&nonce);
        gpu_claims.as_object_mut().unwrap().remove("secboot");
        gpu_claims.as_object_mut().unwrap().remove("dbgstat");
        let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(result.gpus[0].failures.is_empty());
        assert!(!result.gpus[0].gaps.is_empty());
        assert!(!result.appraisal_passed());
    }

    #[test]
    fn mixed_multi_gpu_results_fail_the_aggregate() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let good = sign_jwt(&keys, "test-kid", &good_gpu_claims(&nonce));
        let mut bad_claims = good_gpu_claims(&nonce);
        bad_claims["secboot"] = Value::from(false);
        let bad = sign_jwt(&keys, "test-kid", &bad_claims);
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({
                        "GPU-0": ["DIGEST", ["SHA-256", hex::encode(Sha256::digest(good.as_bytes()))]],
                        "GPU-1": ["DIGEST", ["SHA-256", hex::encode(Sha256::digest(bad.as_bytes()))]],
                    }),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU-0": good, "GPU-1": bad}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(!result.appraisal_passed());
        let bad_gpu = result
            .gpus
            .iter()
            .find(|gpu| gpu.module == "GPU-1")
            .unwrap();
        assert!(bad_gpu.failures.iter().any(|f| f.contains("secure boot")));
    }

    #[test]
    fn forged_gpu_nonce_fails_binding() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let attacker_nonce = [3u8; GPU_NONCE_LEN];
        let gpu_jwt = sign_jwt(&keys, "test-kid", &good_gpu_claims(&attacker_nonce));
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(!result.nonce_matches);
        assert!(!result.appraisal_passed());
    }

    #[test]
    fn materially_future_iat_fails() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let mut gpu_claims = good_gpu_claims(&nonce);
        gpu_claims["iat"] = Value::from(chrono::Utc::now().timestamp() + 3600);
        let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(!result.appraisal_passed());
        assert!(result.gpus[0].failures.iter().any(|f| f.contains("iat")));
    }

    #[test]
fn detached_token_without_iss_is_a_gap_not_a_failure() {
        let keys = test_keys("test-kid");
        let nonce = [7u8; GPU_NONCE_LEN];
        let mut gpu_claims = good_gpu_claims(&nonce);
        gpu_claims.as_object_mut().unwrap().remove("iss");
        let gpu_jwt = sign_jwt(&keys, "test-kid", &gpu_claims);
        let digest = hex::encode(Sha256::digest(gpu_jwt.as_bytes()));
        let overall = sign_jwt(
            &keys,
            "test-kid",
            &claims(&[
                ("eat_nonce", Value::from(hex::encode(nonce))),
                ("x-nvidia-ver", Value::from("3.0")),
                ("x-nvidia-overall-att-result", Value::from(true)),
                (
                    "submods",
                    serde_json::json!({"GPU0": ["GPU0", ["SHA-256", digest]]}),
                ),
            ]),
        );
        let eat = serde_json::json!([["JWT", overall], {"GPU0": gpu_jwt}]).to_string();
        let result = appraise_detached_eat(&eat, &keys.jwks, &nonce).expect("appraised");
        assert!(result.gpus[0].failures.is_empty());
        assert!(result.gpus[0].gaps.iter().any(|g| g.contains("iss")));
        assert!(!result.appraisal_passed());
    }

    #[test]
    fn captured_nvidia_eat_passes_full_appraisal() {
        let eat = include_str!("../../tests/fixtures/prem/legacy/nvidia-eat.json");
        let jwks: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/prem/legacy/nvidia-jwks.json"))
                .expect("jwks json");
        let challenge: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/prem/legacy/nvidia-challenge.json"))
                .expect("challenge json");
        let nonce_hex = challenge["nonce"].as_str().expect("nonce hex");
        let nonce_vec = hex::decode(nonce_hex).expect("nonce bytes");
        let nonce: [u8; GPU_NONCE_LEN] = nonce_vec.try_into().expect("32-byte nonce");
        // 1792253294 is the captured token's iat.
        let result =
            appraise_detached_eat_at(eat, &jwks, &nonce, 1792253294 + 60).expect("appraised");
        assert!(
            result.appraisal_passed(),
            "failures={:?} gaps={:?}",
            result.failures,
            result.gaps
        );
        assert_eq!(result.gpus.len(), 8);
        assert!(result.gpus.iter().all(|gpu| gpu.nonce_matches));
        assert_eq!(result.gpus[0].hwmodel.as_deref(), Some("GB100"));
    }

    #[test]
    fn captured_nvidia_eat_rejects_wrong_nonce() {
        let eat = include_str!("../../tests/fixtures/prem/legacy/nvidia-eat.json");
        let jwks: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/prem/legacy/nvidia-jwks.json"))
                .expect("jwks json");
        let wrong = [0xeeu8; GPU_NONCE_LEN];
        let result =
            appraise_detached_eat_at(eat, &jwks, &wrong, 1792253294 + 60).expect("appraised");
        assert!(!result.nonce_matches);
        assert!(!result.appraisal_passed());
    }
