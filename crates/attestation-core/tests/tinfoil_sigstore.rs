//! The monitor's Sigstore and Tinfoil fixtures through the core: what each side's own tests assert
//! and where the two sides disagree.

use attestation_core::sigstore::{self, Finding as S, Policy};
use attestation_core::tinfoil::{self, Finding as T, LiveMeasurements};
use attestation_core::tinfoil_config::{self, Finding as C};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};

const ROOT: &str = include_str!("fixtures/sigstore_trusted_root.json");

const MONITOR_BUNDLES: [(&str, &str, &str, &str); 6] = [
    (
        "tests/fixtures/tinfoil/router_v0.0.179_bundle.json",
        "router v0.0.179, tag ref",
        "tinfoilsh/confidential-model-router",
        "63ccf36e517f064725749c9feaf5c0521f4a4e8603398db9d7877f357757dfbc",
    ),
    (
        "tests/fixtures/tinfoil/gpt_oss_120b_v0.0.29_bundle.json",
        "model release v0.0.29, tag ref",
        "tinfoilsh/confidential-gpt-oss-120b",
        "03becbb2f6d3fe129d7605e3ffd1d653706786b1f67bce46406bc852eda60ebe",
    ),
    (
        "tests/fixtures/ghattest/nearai-compose-manager-attestations.json",
        "SLSA v1, build.yml@refs/heads/master",
        "nearai/compose-manager",
        "ae4332fdb0bfccf6410bc153a58d0b72a596a989cbb98fd5b6461fe32e079814",
    ),
    (
        "tests/fixtures/ghattest/astral-sh-uv-attestation.json",
        "SLSA v1, build-docker.yml@refs/heads/main",
        "astral-sh/uv",
        "4f5d923c9dcea037f57bda425dd209f3ec643da2f0b74227f68d09dab0b3bb36",
    ),
    (
        "tests/fixtures/c8s/release-bundle.sigstore-v0.16.9.json",
        "message-signature (hashedrekord) bundle",
        "confidential-dot-ai/confidential-inference",
        "",
    ),
    (
        "tests/fixtures/sigstore_ppq_bundle_fixture.json",
        "SDK fixture: router v0.0.168",
        "tinfoilsh/confidential-model-router",
        "adc71cdb94b8762993777156f3290463f3a8ee2ea42665289a83d502cdf69d76",
    ),
];

fn trusted_root() -> Value {
    serde_json::from_str(ROOT).unwrap()
}

fn bundle(path: &str) -> Value {
    let json: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    json.get("attestations")
        .and_then(|a| a[0].get("bundle"))
        .cloned()
        .unwrap_or(json)
}

fn monitor_policy<'a>(repository: &'a str) -> Policy<'a> {
    Policy {
        issuer: sigstore::GITHUB_OIDC_ISSUER,
        repository,
        workflow: None,
        reference: None,
        require_tag: false,
        payload_type: sigstore::INTOTO_PAYLOAD_TYPE,
        statement_type: sigstore::INTOTO_STATEMENT_TYPE,
        predicate_type: None,
        subject_sha256: None,
    }
}

fn sdk_policy<'a>(repository: &'a str, digest: &'a str) -> Policy<'a> {
    Policy {
        require_tag: true,
        predicate_type: Some("https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1"),
        subject_sha256: Some(digest),
        ..monitor_policy(repository)
    }
}

fn verified(path: &str) -> sigstore::Facts {
    let evidence = sigstore::parse(&serde_json::to_vec(&bundle(path)).unwrap()).unwrap();
    sigstore::authenticate(&evidence, &trusted_root())
        .unwrap_or_else(|e| panic!("{path} does not authenticate: {e}"))
}

#[test]
fn monitor_bundles_through_the_verifier() {
    let mut rows = Vec::new();
    for (path, expect, repository, subject) in MONITOR_BUNDLES {
        let json = serde_json::to_vec(&bundle(path)).unwrap();
        let outcome =
            sigstore::parse(&json).and_then(|e| sigstore::authenticate(&e, &trusted_root()));
        let row = match &outcome {
            Err(error) => format!("{path}\n  authenticate: REJECT {error}\n  expect: {expect}"),
            Ok(facts) => {
                let statement = sigstore::statement(facts).unwrap();
                let monitor = sigstore::appraise(facts, &monitor_policy(repository));
                let sdk = sigstore::appraise(facts, &sdk_policy(repository, subject));
                format!(
                    "{path}\n  authenticate: ACCEPT integrated_time={} workflow={:?} ref={} sha={:?} repos={:?}\n  identity={:?}\n  subject={:?} predicate={:?}\n  monitor policy (issuer+repo) findings={:?}\n  SDK policy (tag, Tinfoil predicate, digest) findings={:?}\n  expect: {expect}",
                    facts.integrated_time,
                    facts.signer.workflow_name,
                    facts.signer.workflow_ref,
                    facts.signer.workflow_sha,
                    facts.signer.repositories,
                    facts.signer.identities,
                    statement.subjects.iter().map(|s| s.sha256.as_deref().unwrap_or("")).collect::<Vec<_>>(),
                    statement.predicate_type,
                    monitor.iter().map(S::code).collect::<Vec<_>>(),
                    sdk.iter().map(S::code).collect::<Vec<_>>(),
                )
            }
        };
        rows.push(row.clone());
        eprintln!("{row}");
        assert!(
            sigstore::leaf_certificate_der(&bundle(path)).is_some(),
            "{path}"
        );
        let _ = expect;
    }
    assert_eq!(rows.len(), 6);
}

#[test]
fn monitor_assertions_on_tinfoil_bundles() {
    let router = bundle("tests/fixtures/tinfoil/router_v0.0.179_bundle.json");
    let leaf = sigstore::leaf_certificate_der(&router).unwrap();
    assert_eq!(
        sigstore::extension_string(&leaf, "1.3.6.1.4.1.57264.1.3").unwrap(),
        Some("0f1270114bd6066772a83540b8a491c0450b6e0d".into())
    );
    assert_eq!(
        sigstore::extension_string(&leaf, "1.3.6.1.4.1.57264.1.5").unwrap(),
        Some("tinfoilsh/confidential-model-router".into())
    );
    let plain = include_bytes!("fixtures/tls/a.cert.der");
    assert_eq!(
        sigstore::extension_string(plain, "1.3.6.1.4.1.57264.1.3").unwrap(),
        None
    );
    let carrier =
        json!({"verificationMaterial": {"certificate": {"rawBytes": STANDARD.encode(plain)}}});
    assert_eq!(
        sigstore::leaf_certificate_der(&carrier),
        Some(plain.to_vec())
    );

    let model = bundle("tests/fixtures/tinfoil/gpt_oss_120b_v0.0.29_bundle.json");
    let model_leaf = sigstore::leaf_certificate_der(&model).unwrap();
    assert_eq!(
        sigstore::extension_string(&model_leaf, "1.3.6.1.4.1.57264.1.5").unwrap(),
        Some("tinfoilsh/confidential-gpt-oss-120b".into())
    );
    let digest = tinfoil::release_hash(
        include_str!("fixtures/tinfoil/gpt_oss_120b_v0.0.29_tinfoil.hash").trim(),
    )
    .unwrap();
    let statement = sigstore::statement(&verified(
        "tests/fixtures/tinfoil/gpt_oss_120b_v0.0.29_bundle.json",
    ))
    .unwrap();
    assert!(statement.names_digest(&digest));
    assert!(!statement.names_digest(&"ab".repeat(32)));
}

#[test]
fn monitor_assertions_on_release_assets_and_measurements() {
    const DEPLOYMENT_07: &[u8] = include_bytes!("fixtures/tinfoil/rel_v0.0.7+b200_deployment.json");
    const DEPLOYMENT_08: &[u8] = include_bytes!("fixtures/tinfoil/rel_v0.0.8+b200_deployment.json");
    const HASH_07: &str = include_str!("fixtures/tinfoil/rel_v0.0.7+b200_tinfoil.hash");
    const HASH_08: &str = include_str!("fixtures/tinfoil/rel_v0.0.8+b200_tinfoil.hash");
    const LIVE_RTMR1: &str = "7e57f9877b4533e7dcb8dd7419dfaf422f3c7cef6fd337a4eaf27ae90a751ff04945ef0d4fb6c3753285cb1f09ce048e";
    const LIVE_RTMR2: &str = "d2874f914be55a3b4f9cce518223a5c752190d2177313a2911e2979fc6881951ca0642e72a02127a7619bada9ed21f14";

    assert_eq!(
        tinfoil::release_digest(HASH_07, DEPLOYMENT_07).unwrap(),
        Some("83494c29a2f8d67b0a7c71f85c442363afd6b96f40b60be268c6b531d70c8210".into())
    );
    assert_eq!(
        tinfoil::release_digest(HASH_08, DEPLOYMENT_07).unwrap(),
        None
    );
    let live_tdx = LiveMeasurements::Tdx {
        rtmr1: LIVE_RTMR1.into(),
        rtmr2: LIVE_RTMR2.into(),
    };
    let deployment_07: Value = serde_json::from_slice(DEPLOYMENT_07).unwrap();
    let deployment_08: Value = serde_json::from_slice(DEPLOYMENT_08).unwrap();
    assert!(
        tinfoil::appraise_measurements(&tinfoil::measurements(&deployment_07), &live_tdx)
            .is_empty()
    );
    assert_eq!(
        tinfoil::appraise_measurements(&tinfoil::measurements(&deployment_08), &live_tdx),
        vec![T::MeasurementMismatch {
            field: "tdx_measurement.rtmr2"
        }]
    );
    let live_snp = LiveMeasurements::Snp {
        measurement: deployment_07["snp_measurement"].as_str().unwrap().into(),
    };
    assert!(
        tinfoil::appraise_measurements(&tinfoil::measurements(&deployment_07), &live_snp)
            .is_empty()
    );
    assert_eq!(
        tinfoil::appraise_measurements(
            &tinfoil::measurements(&deployment_07),
            &LiveMeasurements::Snp {
                measurement: "00".repeat(48)
            }
        ),
        vec![T::MeasurementMismatch {
            field: "snp_measurement"
        }]
    );
    assert_eq!(
        tinfoil::appraise_measurements(
            &tinfoil::measurements(&json!({"snp_measurement": ""})),
            &live_snp
        ),
        vec![T::MeasurementMissing {
            field: "snp_measurement"
        }]
    );
    let wrong_predicate =
        json!({"tdx_measurement": {"rtmr1": LIVE_RTMR1, "rtmr2": "ff".repeat(24)}});
    assert_eq!(
        tinfoil::appraise_measurements(&tinfoil::measurements(&wrong_predicate), &live_tdx),
        vec![T::MeasurementMismatch {
            field: "tdx_measurement.rtmr2"
        }]
    );
    for bad in ["abc", "zz", "", "１２３４"] {
        assert!(tinfoil::release_hash(bad).is_err(), "{bad:?}");
    }
    assert!(tinfoil::release_hash(&"a".repeat(64)).is_ok());
    let _ = (HASH_08, deployment_08);
}

#[test]
fn monitor_assertions_on_router_config_and_images() {
    const CONFIG: &[u8] = include_bytes!("fixtures/tinfoil/router_config_at_0f127011.yml");
    for (model, repo) in [
        ("gpt-oss-120b", "tinfoilsh/confidential-gpt-oss-120b"),
        ("glm-5-3", "tinfoilsh/confidential-glm5-3-nvfp4"),
        (
            "deepseek-v4-1-flash",
            "tinfoilsh/confidential-deepseek-v4-1-flash",
        ),
        ("gemma4-31b", "tinfoilsh/confidential-gemma4-31b"),
        ("llama3-3-70b", "tinfoilsh/confidential-llama3-3-70b"),
        ("inkling-2-small", "tinfoilsh/confidential-inkling-2-small"),
        (
            "gpt-oss-safeguard-120b",
            "tinfoilsh/confidential-gpt-oss-safeguard-120b",
        ),
        ("kimi-k3-1-pro", "tinfoilsh/confidential-kimi-k3-1-pro"),
    ] {
        assert_eq!(
            tinfoil::router_model_repo(CONFIG, model)
                .unwrap()
                .as_deref(),
            Some(repo),
            "models.{model}.repo"
        );
    }
    assert_eq!(
        tinfoil::router_model_repo(CONFIG, "no-such-model").unwrap(),
        None
    );
    assert!(tinfoil::router_model_repo(b"models: [", "gpt-oss-120b").is_err());
    assert_eq!(
        tinfoil::router_admission_model_name("private/gpt-oss-120b"),
        "gpt-oss-120b"
    );
    for (commit, safe) in [
        ("0f1270114bd6066772a83540b8a491c0450b6e0d", true),
        ("v0.0.179", false),
        ("0f1270114bd6066772a83540b8a491c0450b6e", false),
        ("0F1270114BD6066772A83540B8A491C0450B6E0D", false),
        ("0f1270114bd6066772a83540b8a491c0450b6e0g", false),
    ] {
        assert_eq!(tinfoil::is_safe_source_commit(commit), safe, "{commit}");
    }
    let config = r#"
services:
  model:
    image: "ghcr.io/tinfoilsh/confidential-gemma4-31b@sha256:149806fdf6a375ee80322c8d9a32cdba4c018f782866d78580491a4292d8ffb2" # v0.0.15
"#;
    let images = tinfoil::config_images(config);
    assert_eq!(images, vec!["ghcr.io/tinfoilsh/confidential-gemma4-31b@sha256:149806fdf6a375ee80322c8d9a32cdba4c018f782866d78580491a4292d8ffb2"]);
    let pinned = "ghcr.io/example/pinned@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    let unpinned = "ghcr.io/example/unpinned:latest".to_owned();
    assert_eq!(
        tinfoil::unpinned_images(&[pinned.clone(), unpinned]),
        vec!["ghcr.io/example/unpinned:latest"]
    );
    assert!(tinfoil::unpinned_images(&[pinned]).is_empty());
}

const PRODUCTION_ROUTER_CONFIG: fn() -> Vec<u8> = || {
    let facts = verified("tests/fixtures/tinfoil/router_v0.0.179_bundle.json");
    let statement = sigstore::statement(&facts).unwrap();
    STANDARD
        .decode(statement.predicate["config"].as_str().unwrap())
        .unwrap()
};

#[test]
fn monitor_assertions_on_the_env_guard() {
    assert!(tinfoil_config::appraise_env_guard(Some(&PRODUCTION_ROUTER_CONFIG())).is_empty());
    for (config, variable) in [
        ("containers:\n  - name: proxy\n    env:\n      - INIT_CONFIG_URL: \"https://evil.example/x.yml\"\n", "INIT_CONFIG_URL"),
        ("containers:\n  - name: proxy\n    env:\n      - DEBUG: \"1\"\n", "DEBUG"),
        ("containers:\n  - name: proxy\n    env: [\"INIT_CONFIG_URL=https://evil.example/x.yml\"]\n", "INIT_CONFIG_URL"),
        ("shim:\n  env:\n    DEBUG: \"true\"\n", "DEBUG"),
        ("containers:\n  - name: proxy\n    env:\n      - name: DEBUG\n        value: \"1\"\n", "DEBUG"),
        ("containers:\n  - name: proxy\n    secrets:\n      - INIT_CONFIG_URL\n", "INIT_CONFIG_URL"),
        ("containers:\n  - name: proxy\n    secrets: [DEBUG]\n", "DEBUG"),
    ] {
        let findings = tinfoil_config::appraise_env_guard(Some(config.as_bytes()));
        assert!(
            findings.iter().any(|f| matches!(f, C::RouterOverrides(set) if set.iter().any(|v| v == variable))),
            "{config:?} must block naming {variable}, got {findings:?}"
        );
    }
    assert!(!tinfoil_config::appraise_env_guard(Some(b"containers: [unterminated")).is_empty());
    assert_eq!(
        tinfoil_config::appraise_env_guard(None),
        vec![C::EnvGuardAbsent]
    );
    for config in [
        "containers:\n  - name: proxy\n    env:\n      - DEBUG: \"1\"\n        EXTRA: \"2\"\n",
        "containers:\n  - name: proxy\n    env:\n      - UNRELATED: \"1\"\n        OTHER: \"2\"\n",
        "containers:\n  - name: proxy\n    env:\n      - name: DEBUG\n",
        "containers:\n  - name: proxy\n    env:\n      - name: \"\"\n",
        "containers:\n  - name: proxy\n    env:\n      - <<: {DEBUG: \"1\"}\n",
        "containers:\n  - name: proxy\n    env:\n      <<: {INIT_CONFIG_URL: \"https://evil.example/x.yml\"}\n",
    ] {
        assert!(!tinfoil_config::appraise_env_guard(Some(config.as_bytes())).is_empty(), "{config:?}");
    }
    for config in [
        "",
        "   \n",
        "just-a-scalar",
        "[1, 2]",
        "networks:\n  web: {}\n",
    ] {
        assert_eq!(
            tinfoil_config::appraise_env_guard(Some(config.as_bytes())),
            vec![C::NoContainers],
            "{config:?}"
        );
    }
}

#[test]
fn monitor_assertions_on_github_build_attestations() {
    for (path, identity, caller, commit) in [
        ("tests/fixtures/ghattest/nearai-compose-manager-attestations.json", "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master", ".github/workflows/build.yml", "77abaec8bd6822462714855e1a39c33bf0ff542d"),
        ("tests/fixtures/ghattest/astral-sh-uv-attestation.json", "https://github.com/astral-sh/uv/.github/workflows/build-docker.yml@refs/heads/main", ".github/workflows/release.yml", "ea4560831e503c6ce34d18739476a71ac6e9a9de"),
    ] {
        let facts = verified(path);
        let statement = sigstore::statement(&facts).unwrap();
        assert_eq!(statement.predicate_type.as_deref(), Some("https://slsa.dev/provenance/v1"));
        let provenance = sigstore::slsa_provenance(&statement);
        assert_eq!(provenance.caller_workflow.as_deref(), Some(caller), "{path} caller");
        assert_eq!(provenance.source_commit.as_deref(), Some(commit));
        assert_eq!(provenance.builder.as_deref(), Some(identity), "{path} builder");
        assert!(facts.signer.identities.iter().any(|i| i == identity), "{:?}", facts.signer.identities);
        let policy = Policy {
            issuer: sigstore::GITHUB_OIDC_ISSUER,
            repository: repository_of(identity),
            workflow: Some(workflow_of(identity)),
            reference: Some(reference_of(identity)),
            require_tag: false,
            payload_type: sigstore::INTOTO_PAYLOAD_TYPE,
            statement_type: sigstore::INTOTO_STATEMENT_TYPE,
            predicate_type: None,
            subject_sha256: None,
        };
        assert!(sigstore::appraise(&facts, &policy).is_empty(), "{path}");
    }
}

fn repository_of(identity: &str) -> &str {
    let rest = identity.strip_prefix("https://github.com/").unwrap();
    rest.split_once('/')
        .map(|(o, n)| &rest[..o.len() + 1 + n.split_once('/').unwrap().0.len()])
        .unwrap()
}

fn workflow_of(identity: &str) -> &str {
    identity
        .split_once(".github/workflows/")
        .unwrap()
        .1
        .split_once('@')
        .unwrap()
        .0
}

fn reference_of(identity: &str) -> &str {
    identity.rsplit_once('@').unwrap().1
}

#[test]
fn the_sides_disagree() {
    let config =
        "containers:\n  - name: proxy\n    entrypoint: [\"env\", \"DEBUG=true\", \"./proxy\"]\n";
    assert!(
        tinfoil_config::appraise_env_guard(Some(config.as_bytes())).is_empty(),
        "monitor: clean"
    );
    let parsed = tinfoil_config::parse(config.as_bytes()).unwrap();
    let cmdline = format!(
        "tinfoil-config-hash={}",
        tinfoil_config::sha256(config.as_bytes())
    );
    assert_eq!(
        tinfoil_config::appraise_deployment(&parsed, &cmdline),
        vec![C::ControlKeys(vec!["entrypoint".into()])]
    );
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write as _;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
    let body = STANDARD.encode(encoder.finish().unwrap());
    assert!(tinfoil::decode_attestation_body(&body, tinfoil::SDK_LIMITS).is_err());
    assert!(tinfoil::decode_attestation_body(&body, tinfoil::MONITOR_LIMITS).is_ok());
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&vec![0u8; 64 * 1024 * 1024]).unwrap();
    let bomb = STANDARD.encode(encoder.finish().unwrap());
    assert!(tinfoil::decode_attestation_body(&bomb, tinfoil::MONITOR_LIMITS).is_err());
    let facts = verified("tests/fixtures/ghattest/nearai-compose-manager-attestations.json");
    assert!(sigstore::appraise(&facts, &monitor_policy("nearai/compose-manager")).is_empty());
    let sdk = sigstore::appraise(
        &facts,
        &sdk_policy(
            "nearai/compose-manager",
            "ae4332fdb0bfccf6410bc153a58d0b72a596a989cbb98fd5b6461fe32e079814",
        ),
    );
    assert_eq!(
        sdk,
        vec![
            S::WorkflowIdentityMismatch,
            S::RefIsNotTag,
            S::UnexpectedStatement {
                statement_type: Some("https://in-toto.io/Statement/v1".into()),
                predicate_type: Some("https://slsa.dev/provenance/v1".into())
            }
        ]
    );
}

#[test]
fn sdk_fixtures_through_the_verifier() {
    for path in [
        "tests/fixtures/sigstore_bundle_fixture.json",
        "tests/fixtures/sigstore_ppq_bundle_fixture.json",
    ] {
        let facts = verified(path);
        assert!(
            sigstore::appraise(
                &facts,
                &sdk_policy(
                    "tinfoilsh/confidential-model-router",
                    "adc71cdb94b8762993777156f3290463f3a8ee2ea42665289a83d502cdf69d76"
                )
            )
            .is_empty(),
            "{path}"
        );
        let statement = sigstore::statement(&facts).unwrap();
        let release = tinfoil_config::parse_release_predicate(&statement.predicate).unwrap();
        assert_eq!(release.snp_measurement, "e716274321b31eaf1301d3eddfbe477da1a69c6a8afeea9f8cd36b6546d94728ffb88b4eb11f0a4cc76e40e3b294b8a7");
        assert_eq!(
            release.config_sha256(),
            "47f8fc8130e2c1c4f770eb9b1665a4f3784bb14d0e6c5e72f64b1d23c7f50ef7"
        );
        assert!(
            tinfoil_config::appraise_release(&release, "tinfoilsh/confidential-model-router")
                .is_empty()
        );
    }
}
