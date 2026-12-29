use attestation_core::{aci, dstack};
use serde_json::Value;
use sha3::Digest as _;

fn json(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn monitor_compose_manager_fixture_facts_match() {
    let fixture = json("tests/fixtures/near/near-compose-manager-binding.json");
    let model: dstack::TdxQuoteFacts =
        serde_json::from_value(fixture["model_tdx"].clone()).unwrap();
    let cm_tdx: dstack::TdxQuoteFacts =
        serde_json::from_value(fixture["compose_manager_tdx"].clone()).unwrap();
    let cm = &fixture["compose_manager_attestation"];
    assert_eq!(
        dstack::compose_manager_report_data_binds(
            &cm_tdx.report_data,
            cm["actions_hash"].as_str(),
            cm["nonce"].as_str()
        ),
        Some(true)
    );
    assert_eq!(
        dstack::compose_manager_report_data_binds(
            &cm_tdx.report_data,
            cm["actions_hash"].as_str(),
            Some(&"ff".repeat(32))
        ),
        Some(false)
    );
    assert_eq!(
        dstack::compose_manager_report_data_binds(&"00".repeat(64), None, Some(&"ab".repeat(32))),
        None
    );
    assert!(dstack::same_td_measurements(&model, &cm_tdx));
    let mut drift = cm_tdx.clone();
    drift.rtmr2 = "00".repeat(48);
    assert!(!dstack::same_td_measurements(&model, &drift));
}

#[test]
fn monitor_live_actions_replay_matches_monitor_assertions() {
    let actions = json("tests/fixtures/near/compose-manager-actions.json");
    let replay = dstack::replay_compose_actions(Some(&actions));
    assert!(!replay.complete);
    assert!(replay
        .incomplete_reason
        .as_deref()
        .unwrap()
        .contains("pack-small-models.yaml"));
    let versions: std::collections::BTreeSet<(&str, &str)> = replay
        .files
        .iter()
        .map(|f| (f.file.as_str(), f.commit.as_str()))
        .collect();
    for commit in [
        "2a23eb9",
        "debab94",
        "054aa2b921fba7b644258941efe9dcacb5038a5e",
    ] {
        assert!(
            versions
                .iter()
                .any(|(file, c)| *file == "prod/pack-small-models.yaml" && c.starts_with(commit)),
            "{commit}"
        );
    }
    assert!(replay.files.iter().all(|f| f.file_sha256.is_some()));
}

#[test]
fn monitor_compose_file_bytes_match_monitor_assertions() {
    let bytes = include_bytes!("fixtures/near/compose-prod-pack-small-models-excerpt.yaml");
    let digest = dstack::sha256_digest(bytes)
        .trim_start_matches("sha256:")
        .to_string();
    let (pinned, unpinned) = dstack::verify_compose_file_bytes(bytes, &digest).unwrap();
    assert!(!pinned.is_empty());
    assert_eq!(unpinned, vec!["privacy-filter".to_string()]);
    assert!(dstack::verify_compose_file_bytes(b"services: {}", &digest).is_err());
}

#[test]
fn monitor_extract_tcb_details_from_fixture_shapes() {
    let raw = json("tests/fixtures/venice/venice-p-glm53-aci-draft.json");
    let tcb = &raw["attestation"]["evidence"];
    let (base, _rtmr0, _mrtd, _os) = dstack::extract_tcb_details(Some(tcb));
    let base = base.expect("Venice draft fixture discloses app_compose");
    assert!(!base.images.is_empty() || base.parse_error.is_some());

    for path in [
        "tests/fixtures/nanogpt/nanogpt-chutes-evidence-shape.json",
        "tests/fixtures/nanogpt/chutes-binding-sample.json",
    ] {
        let raw = json(path);
        assert!(
            dstack::app_compose_strings_in_json(&raw).is_empty(),
            "{path}"
        );
    }
}

#[test]
fn sdk_and_monitor_disagree_on_mrconfigid_and_yaml_details() {
    let app = r#"{"docker_compose_file":"services:\n  app:\n    image: repo/app@sha256:1111111111111111111111111111111111111111111111111111111111111111\n"}"#;
    let digest = dstack::sha256_digest(app.as_bytes())
        .trim_start_matches("sha256:")
        .to_string();
    let tcb = dstack::DstackTcbInfo {
        mrtd: "aa".repeat(48),
        rtmr0: "bb".repeat(48),
        app_compose: app.into(),
        compose_hash: digest,
    };
    let measurements = dstack::TdxQuoteMeasurements {
        mr_td: "aa".repeat(48),
        rtmr0: "bb".repeat(48),
    };
    assert_eq!(
        dstack::verify_dstack_tcb_compose_hash(Some(&tcb), Some(&measurements)),
        dstack::TcbComposeHashBinding::Verified
    );
    let mut quote = dstack::TdxQuoteFacts {
        mr_td: "aa".repeat(48),
        rtmr0: "bb".repeat(48),
        mr_config_id: "00".repeat(48),
        ..Default::default()
    };
    assert_eq!(
        dstack::monitor_tcb_compose_hash_result(Some(&tcb), Some(&quote)),
        Some(false)
    );
    quote.mr_config_id = format!("01{}{}", "aa".repeat(32), "");
    assert_eq!(
        dstack::monitor_tcb_compose_hash_result(Some(&tcb), Some(&quote)),
        Some(false)
    );

    let unpinned = r#"{"docker_compose_file":"services:\n  app:\n    image: repo/app:latest\n"}"#;
    assert!(dstack::parse_dstack_workload_images(unpinned).is_err());
    let parsed: Value = serde_json::from_str(unpinned).unwrap();
    let services =
        dstack::compose_service_images(parsed["docker_compose_file"].as_str().unwrap()).unwrap();
    let (_pinned, monitor_unpinned) = dstack::split_pinned_services(services);
    assert_eq!(monitor_unpinned, vec!["app"]);
}

#[test]
fn pr85_compose_policy_fires_one_finding_per_rule() {
    let raw = r#"{"allowed_envs":["DSTACK_ROOT_PUBLIC_KEY","DSTACK_AUTHORIZED_KEYS"],"pre_launch_script":"echo $DSTACK_ROOT_PUBLIC_KEY >> /root/.ssh/authorized_keys"}"#;
    let facts = dstack::parse_app_compose_raw(raw).unwrap();
    let findings = dstack::appraise_compose_policy(&facts, &facts.compose_hash);
    let codes: Vec<_> = findings.iter().map(|f| f.code()).collect();
    assert_eq!(
        codes
            .iter()
            .filter(|c| **c == "forbidden-allowed-env")
            .count(),
        2
    );
    assert!(codes.contains(&"pre-launch-provisions-authorized-keys"));
    assert!(codes.contains(&"docker-compose-missing"));

    let wrong = dstack::appraise_compose_policy(&facts, &"00".repeat(32));
    assert!(wrong.iter().any(|f| f.code() == "compose-hash-mismatch"));
}

#[test]
fn compose_policy_table_for_monitor_fixtures() {
    let files = [
        (
            "venice-aci1-run3131",
            "tests/fixtures/venice-aci1-run3131.json",
        ),
        (
            "venice-p-glm53-aci-draft",
            "tests/fixtures/venice/venice-p-glm53-aci-draft.json",
        ),
        (
            "near-glm-5.3-tinfoil-backed",
            "tests/fixtures/near/near-glm-5.3-tinfoil-backed.json",
        ),
        (
            "nanogpt-chutes-evidence-shape",
            "tests/fixtures/nanogpt/nanogpt-chutes-evidence-shape.json",
        ),
        (
            "nanogpt-deepseek-redpill",
            "tests/fixtures/nanogpt/nanogpt-deepseek-v3.2-redpill-chutes-own-nonce.json",
        ),
        (
            "nanogpt-chutes-binding",
            "tests/fixtures/nanogpt/chutes-binding-sample.json",
        ),
    ];
    let mut rows = Vec::new();
    for (name, path) in files {
        let raw = json(path);
        let mut all = Vec::new();
        for compose in dstack::app_compose_strings_in_json(&raw) {
            if let Ok(facts) = dstack::parse_app_compose_raw(&compose) {
                let findings = dstack::appraise_compose_policy(&facts, &facts.compose_hash);
                let mut codes: Vec<_> = findings.iter().map(|f| f.code()).collect();
                codes.sort();
                codes.dedup();
                all.extend(codes);
            }
        }
        all.sort();
        all.dedup();
        rows.push(format!(
            "{name}: {}",
            if all.is_empty() {
                "none".into()
            } else {
                all.join(",")
            }
        ));
    }
    println!("COMPOSE_POLICY_TABLE\n{}", rows.join("\n"));
    assert!(
        rows.iter()
            .any(|r| r.starts_with("venice-p-glm53-aci-draft:")
                && r.contains("pre-launch-provisions-authorized-keys")),
        "{rows:?}"
    );
}

#[test]
fn aci_report_binding_matches_monitor_test_values() {
    use k256::ecdsa::{signature::Signer, Signature, SigningKey};
    let nonce = "nonce-1";
    let identity = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
    let e2ee = SigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
    let identity_public = identity
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let e2ee_public = e2ee
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let keyset = aci::WorkloadKeyset {
        workload_identity: aci::WorkloadIdentity {
            public_key: aci::PublicKeyMaterial {
                algo: "ecdsa-secp256k1".into(),
                public_key_hex: dstack::hex_encode(&identity_public),
            },
            subject: None,
        },
        keyset_epoch: aci::KeysetEpoch {
            version: 1,
            not_after: 2_000,
        },
        receipt_signing_keys: vec![],
        e2ee_public_keys: vec![aci::KeyedPublicKey {
            key_id: "e2ee".into(),
            algo: "secp256k1-aes-256-gcm-hkdf-sha256".into(),
            public_key_hex: dstack::hex_encode(&e2ee_public),
        }],
        tls_public_keys: vec![aci::TlsPublicKey {
            domain: Some("api.redpill.ai".into()),
            spki_sha256_hex: "ab".repeat(32),
        }],
    };
    let workload_id = aci::workload_id(&keyset.workload_identity).unwrap();
    let digest = aci::workload_keyset_digest(&keyset).unwrap();
    let rd = aci::report_data(&workload_id, &digest, Some(nonce)).unwrap();
    let payload = aci::keyset_endorsement_payload(&keyset).unwrap();
    let sig: Signature = identity.sign(&payload);
    let report = aci::AttestationReport {
        api_version: "aci/1".into(),
        workload_id: workload_id.clone(),
        workload_keyset_digest: digest,
        attestation: aci::AttestationEnvelope {
            vendor: "fixture".into(),
            tee_type: "tdx".into(),
            workload_keyset: keyset,
            report_data_hex: dstack::hex_encode(&rd),
            keyset_endorsement: aci::KeysetEndorsement {
                algo: "ecdsa-secp256k1".into(),
                value_hex: dstack::hex_encode(&sig.to_bytes()),
            },
            source_provenance: Default::default(),
            freshness: aci::Freshness {
                fetched_at: 1_000,
                stale_after: 1_500,
            },
            evidence: serde_json::json!({"downstream_tls_binding":{"domain":"api.redpill.ai","spki_sha256":"ab".repeat(32)}}),
        },
        service_capabilities: Default::default(),
    };
    let (facts, findings) = aci::appraise_report_binding(&report, nonce, 1_100).unwrap();
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(facts.computed_workload_id, workload_id);
    let (_facts, findings) = aci::appraise_report_binding(&report, "wrong", 1_100).unwrap();
    assert!(findings.iter().any(|f| f.code() == "report-data-mismatch"));
    let (_facts, findings) = aci::appraise_report_binding(&report, nonce, 1_500).unwrap();
    assert!(findings
        .iter()
        .any(|f| f.code() == "outside-freshness-window"));
    assert_eq!(
        aci::selected_tls_binding(&report, "api.redpill.ai").unwrap(),
        "ab".repeat(32)
    );
    assert!(aci::legacy_signer_matches_keyset(
        &report.attestation.workload_keyset,
        &dstack::hex_encode(&e2ee_public),
        &format!(
            "0x{}",
            dstack::hex_encode(&sha3::Keccak256::digest(&e2ee_public[1..])[12..])
        )
    ));
}

#[test]
fn venice_run3131_is_draft_aci_not_strict_report() {
    let text = std::fs::read_to_string("tests/fixtures/venice-aci1-run3131.json").unwrap();
    let err = aci::parse(text.as_bytes()).unwrap_err().to_string();
    assert!(
        err.contains("workload_id")
            || err.contains("keyset_epoch")
            || err.contains("keyset_endorsement"),
        "{err}"
    );
}
