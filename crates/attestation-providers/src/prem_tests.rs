//! Behavioral Prem regressions for the unified attestation flow, replayed
//! from recorded captures; never live-provider results.
use super::*;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};

const DEEPSEEK: &str =
    include_str!("../tests/fixtures/prem/v2/attest-deepseek-v4.1-flash-1017.json");
const QWEN38: &str = include_str!("../tests/fixtures/prem/v2/attest-qwen38-27b.json");
const DEEPGRAM: &str =
    include_str!("../tests/fixtures/prem/v2/attest-deepgram_general-nova-3.json");
const DEEPSEEK_GPU_NONCE: &str = "1567fcd88ddb6942e33f38121f9998e8714056a793316e36dc418beb5c944c4a";
const QWEN38_GPU_NONCE: &str = "359175a1c994ad1ab057964348124093b62aef1d4ec1f52ff18f017cb7e19d4c";

struct Capture {
    model: String,
    nonce: [u8; 64],
    requested_at: i64,
    status: u16,
    report: CvmReport,
    eat: String,
}

fn capture_json(text: &str) -> Value {
    serde_json::from_str(text).expect("capture json")
}

fn capture(text: &'static str) -> Capture {
    let json = capture_json(text);
    assert_eq!(json["status"].as_u64(), Some(200), "not a 200 capture");
    let nonce: [u8; 64] = hex::decode(json["nonce_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let report: CvmReport = serde_json::from_value(json["body"].clone()).expect("CvmReport");
    let eat = match &report.gpu {
        GpuReport::Nvidia(eat) => eat.clone(),
        GpuReport::Absent => String::new(),
    };
    let requested_at =
        chrono::DateTime::parse_from_rfc3339(json["requested_at_utc"].as_str().unwrap())
            .unwrap()
            .timestamp();
    Capture {
        model: json["model"].as_str().unwrap().to_string(),
        nonce,
        requested_at,
        status: json["status"].as_u64().unwrap() as u16,
        report,
        eat,
    }
}

fn trustbase_snapshot() -> TrustbaseSnapshot {
    TrustbaseSnapshot::from_pairs(&[
        (
            "provenance.sigstore.json",
            include_bytes!("../tests/fixtures/prem/v2/trustbase/provenance.sigstore.json"),
        ),
        (
            "measurements.json",
            include_bytes!("../tests/fixtures/prem/v2/trustbase/measurements.json"),
        ),
        (
            "policies.json",
            include_bytes!("../tests/fixtures/prem/v2/trustbase/policies.json"),
        ),
        (
            "/tdx/policy.rego",
            include_bytes!("../tests/fixtures/prem/v2/trustbase/tdx/policy.rego"),
        ),
        (
            "/sev/policy.rego",
            include_bytes!("../tests/fixtures/prem/v2/trustbase/sev/policy.rego"),
        ),
        (
            "/nvidia/policy.rego",
            include_bytes!("../tests/fixtures/prem/v2/trustbase/nvidia/policy.rego"),
        ),
        (
            "/azure/policy.rego",
            include_bytes!("../tests/fixtures/prem/v2/trustbase/azure/policy.rego"),
        ),
    ])
}

fn snapshot_with(path: &str, bytes: Vec<u8>) -> TrustbaseSnapshot {
    let mut snapshot = trustbase_snapshot();
    snapshot
        .files
        .iter_mut()
        .find(|file| file.path.trim_start_matches('/') == path.trim_start_matches('/'))
        .unwrap()
        .bytes = bytes;
    snapshot
}

async fn offline_trust_root() -> sigstore::trust::sigstore::SigstoreTrustRoot {
    sigstore::trust::sigstore::SigstoreTrustRoot::from_trusted_root_json_unchecked(include_bytes!(
        "../tests/fixtures/ghattest/sigstore-trusted-root.json"
    ))
    .unwrap()
}

fn invariants() -> PremTdxReference {
    serde_json::from_str(include_str!(
        "../../attestation-verifier/policies/prem/tdx-reference.json"
    ))
    .unwrap()
}

fn offline_jwks() -> Value {
    serde_json::from_str(include_str!("../tests/fixtures/prem/v2/nras-jwks.json")).unwrap()
}

fn tdx_quote(cap: &Capture) -> Vec<u8> {
    match &cap.report.cpu {
        CpuReport::Tdx(quote) => report::decode_tdx_quote(quote).unwrap(),
        _ => panic!("expected a TDX capture"),
    }
}

fn sev_quote(cap: &Capture) -> report::SevQuote {
    match &cap.report.cpu {
        CpuReport::Sev(quote) => quote.as_ref().clone(),
        _ => panic!("expected an SEV capture"),
    }
}

fn appraise_at_capture_time(cap: &Capture, gpu_nonce: &[u8; 32]) -> PremNvidiaVerificationResult {
    crate::nvidia::eat::appraise_detached_eat_at(
        &cap.eat,
        &offline_jwks(),
        gpu_nonce,
        cap.requested_at + 60,
    )
    .expect("EAT appraised")
}

#[test]
fn deepseek_manifest_binding_passes_for_the_live_tdx_capture() {
    let cap = capture(DEEPSEEK);
    assert_eq!(cap.status, 200);
    let manifest = &cap.report.manifest;
    assert_eq!(manifest.workload_id, "dsv41-flash-b200-hgx-8-768g");
    assert_eq!(manifest.podvm_version, "v0.3.21");
    assert!(
        manifest.init_data.is_none(),
        "the deployed flow carries no init_data"
    );
    let expected = bind::cpu_nonce(&cap.nonce, manifest);
    let quote = tdx_quote(&cap);
    assert_eq!(&quote[48 + 520..48 + 584], &expected[..]);
    let fields = parse_tdx_report(&quote).unwrap();
    assert_eq!(hex::decode(&fields.report_data).unwrap(), expected);
    assert_eq!(hex::encode(&expected[..32]).len(), 64);
}

#[test]
fn qwen38_manifest_binding_passes_for_the_live_sev_capture() {
    let cap = capture(QWEN38);
    assert_eq!(cap.status, 200);
    let manifest = &cap.report.manifest;
    assert_eq!(manifest.workload_id, "qwen38-27b-h100-pcie-1-96g");
    let expected = bind::cpu_nonce(&cap.nonce, manifest);
    let quote = sev_quote(&cap);
    assert_eq!(quote.report.report_data.as_slice(), &expected[..]);
    let raw = report::reconstruct_raw_snp_report(&quote).unwrap();
    let parsed = crate::snp::parse_report(&raw).unwrap();
    assert_eq!(parsed.report_data.as_slice(), &expected[..]);
    assert_eq!(parsed.measurement, quote.report.measurement);
}

#[test]
fn tampered_manifest_breaks_the_cpu_binding() {
    for path in [DEEPSEEK, QWEN38] {
        let cap = capture(path);
        let observed = match &cap.report.cpu {
            CpuReport::Tdx(quote) => hex::decode(
                parse_tdx_report(&report::decode_tdx_quote(quote).unwrap())
                    .unwrap()
                    .report_data,
            )
            .unwrap(),
            CpuReport::Sev(quote) => quote.report.report_data.to_vec(),
            CpuReport::Azr(_) => unreachable!(),
        };
        let manifest = &cap.report.manifest;
        assert_eq!(bind::cpu_nonce(&cap.nonce, manifest).to_vec(), observed);
        let other_workload = PodManifest {
            workload_id: "not-a-registered-workload".into(),
            ..manifest.clone()
        };
        assert_ne!(
            bind::cpu_nonce(&cap.nonce, &other_workload).to_vec(),
            observed,
            "{path}: workload_id"
        );
        let other_release = PodManifest {
            podvm_version: "v0.3.22".into(),
            ..manifest.clone()
        };
        assert_ne!(
            bind::cpu_nonce(&cap.nonce, &other_release).to_vec(),
            observed,
            "{path}: podvm_version"
        );
        let with_init = PodManifest {
            init_data: Some(bind::InitData { gpus: 8 }),
            ..manifest.clone()
        };
        assert_ne!(
            bind::cpu_nonce(&cap.nonce, &with_init).to_vec(),
            observed,
            "{path}: init_data changes the encoding"
        );
        let mut other_nonce = cap.nonce;
        other_nonce[63] ^= 1;
        assert_ne!(
            bind::cpu_nonce(&other_nonce, manifest).to_vec(),
            observed,
            "{path}: nonce"
        );
    }
}

#[test]
fn gpu_nonce_derivation_and_eat_appraisal_pass_for_both_captures() {
    let jwks = offline_jwks();
    for (path, expected_hex, gpus) in [
        (DEEPSEEK, DEEPSEEK_GPU_NONCE, 8),
        (QWEN38, QWEN38_GPU_NONCE, 1),
    ] {
        let cap = capture(path);
        let cpu_postcard = bind::cpu_report_postcard(&cap.report.cpu).unwrap();
        let gpu_nonce = bind::gpu_nonce(&cap.nonce, &cpu_postcard);
        assert_eq!(hex::encode(gpu_nonce), expected_hex, "{path}");
        let appraisal = appraise_at_capture_time(&cap, &gpu_nonce);
        assert!(
            appraisal.appraisal_passed(),
            "{path}: failures={:?} gaps={:?}",
            appraisal.failures,
            appraisal.gaps
        );
        assert!(appraisal.nonce_matches);
        assert_eq!(appraisal.gpus.len(), gpus);
        assert!(appraisal.gpus.iter().all(|gpu| gpu.nonce_matches));
        let mut tampered = cpu_postcard.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let wrong = bind::gpu_nonce(&cap.nonce, &tampered);
        let rejected = crate::nvidia::eat::appraise_detached_eat_at(
            &cap.eat,
            &jwks,
            &wrong,
            cap.requested_at + 60,
        )
        .unwrap();
        assert!(
            !rejected.appraisal_passed() && !rejected.nonce_matches,
            "{path}"
        );
        // The same tokens are expired today: the recorded clock is what makes the replay valid.
        let now = chrono::Utc::now().timestamp();
        let expired =
            crate::nvidia::eat::appraise_detached_eat_at(&cap.eat, &jwks, &gpu_nonce, now + 86_400)
                .unwrap();
        assert!(
            expired.failures.iter().any(|f| f.contains("expired")),
            "{path}"
        );
    }
}

#[test]
fn sev_postcard_encoding_equals_the_recorded_vector() {
    let cap = capture(QWEN38);
    let quote = sev_quote(&cap);
    let encoded = bind::cpu_report_postcard_sev(&quote);
    let vector =
        hex::decode(include_str!("../tests/fixtures/prem/v2/sev-postcard-qwen38.hex").trim())
            .unwrap();
    assert_eq!(encoded.len(), 590);
    assert_eq!(encoded, vector);
    let deepseek = capture(DEEPSEEK);
    let CpuReport::Tdx(quote_base64) = &deepseek.report.cpu else {
        unreachable!()
    };
    let mut expected = vec![1u8];
    bind::put_varint(&mut expected, quote_base64.len() as u64);
    expected.extend_from_slice(quote_base64.as_bytes());
    assert_eq!(bind::cpu_report_postcard_tdx(quote_base64), expected);
    assert_eq!(
        bind::cpu_report_postcard(&deepseek.report.cpu).unwrap(),
        expected
    );
    assert!(bind::cpu_report_postcard(
        &CvmReport {
            manifest: deepseek.report.manifest.clone(),
            cpu: CpuReport::Azr(Value::Object(Default::default())),
            gpu: GpuReport::Absent,
        }
        .cpu
    )
    .is_err());
}

#[test]
fn sev_raw_report_reconstruction_is_exact() {
    let cap = capture(QWEN38);
    let quote = sev_quote(&cap);
    let raw = report::reconstruct_raw_snp_report(&quote).unwrap();
    assert_eq!(raw.len(), 1184);
    let r = &quote.report;
    // AMD SNP ABI version-3 layout (little endian), mirroring sev 7.x encoding.
    assert_eq!(&raw[0x000..0x004], &3u32.to_le_bytes());
    assert_eq!(&raw[0x008..0x010], &r.policy.to_le_bytes());
    assert_eq!(&raw[0x010..0x020], &r.family_id);
    assert_eq!(
        &raw[0x038..0x040],
        &[9, 0, 0, 0, 0, 0, 23, 72],
        "Genoa TCB: bootloader, tee, -, snp, microcode"
    );
    assert_eq!(&raw[0x04C..0x050], &[0; 4], "reserved before report_data");
    assert_eq!(&raw[0x050..0x090], &r.report_data);
    assert_eq!(&raw[0x090..0x0C0], &r.measurement);
    assert_eq!(&raw[0x0C0..0x0E0], &r.host_data);
    assert_eq!(&raw[0x188..0x18B], &[25, 17, 1], "cpuid fam/model/step");
    assert_eq!(&raw[0x18B..0x1A0], &[0; 21], "reserved before chip_id");
    assert_eq!(&raw[0x1A0..0x1E0], &r.chip_id);
    assert_eq!(
        &raw[0x1E8..0x1EB],
        &[39, 55, 1],
        "current version build/minor/major"
    );
    assert_eq!(
        &raw[0x1F8..0x2A0],
        &[0; 168],
        "v5 mitigation vectors + reserved are zero for v3"
    );
    assert_eq!(&raw[0x2A0..0x2E8], &r.signature.r);
    assert_eq!(&raw[0x2E8..0x330], &r.signature.s);
    assert_eq!(&raw[0x330..0x4A0], &[0; 368]);
    let parsed = crate::snp::parse_report(&raw).unwrap();
    assert_eq!(parsed.report_data, r.report_data);
    assert_eq!(parsed.measurement, r.measurement);
    assert_eq!(parsed.host_data, r.host_data);
    assert_eq!(parsed.chip_id, r.chip_id);
    assert_eq!(parsed.signature.r(), &r.signature.r);
    assert_eq!(parsed.signature.s(), &r.signature.s);
    assert_eq!(parsed.current.major, 1);
    assert_eq!(parsed.current.minor, 55);
    assert_eq!(parsed.current.build, 39);
    assert!(!parsed.policy.debug_allowed() && !parsed.policy.migrate_ma_allowed());
    assert_eq!(parsed.vmpl, 1);
    assert_eq!(
        hex::encode(Sha256::digest(raw)),
        "9a86311b6611bc643ce16cee5151eacfb264199a7969ae47100eb69057cfad79"
    );
    let mut inconsistent = quote.clone();
    inconsistent.cpu_fam_id = 0x1a;
    assert!(report::reconstruct_raw_snp_report(&inconsistent).is_err());
    let mut missing_step = quote.clone();
    missing_step.report.cpuid_step = None;
    assert!(report::reconstruct_raw_snp_report(&missing_step).is_err());
}

#[test]
fn tdx_measurements_match_the_signed_trustbase_snapshot() {
    let cap = capture(DEEPSEEK);
    let measurements: Value = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/prem/v2/trustbase/measurements.json"
    ))
    .unwrap();
    let fields = parse_tdx_report(&tdx_quote(&cap)).unwrap();
    let claims = tdx_claims(&fields).unwrap();
    let matched =
        trustbase::tdx_allow(&measurements, &cap.report.manifest, &claims, &invariants()).unwrap();
    assert_eq!(matched.reference, "granite-rapids-a06d1");
    assert_eq!(matched.release_version, "v0.3.21");
    assert_eq!(matched.compared.len(), 5);
    assert!(matched.compared.iter().all(|row| row.matches_reference));
    appraise_tdx_with_reference(&fields, &crate::policy::TdxPolicy::default(), &invariants())
        .unwrap();

    let mut tampered = fields.clone();
    let mut rtmr1 = hex::decode(&tampered.rtmr1).unwrap();
    rtmr1[0] ^= 1;
    tampered.rtmr1 = hex::encode(rtmr1);
    let error = trustbase::tdx_allow(
        &measurements,
        &cap.report.manifest,
        &tdx_claims(&tampered).unwrap(),
        &invariants(),
    )
    .unwrap_err();
    assert!(
        error.contains("rtmr_1 observed") && error.contains("does not match signed reference"),
        "{error}"
    );

    let other = PodManifest {
        workload_id: "qwen38-27b-h100-pcie-1-96g".into(),
        ..cap.report.manifest.clone()
    };
    assert!(
        trustbase::tdx_allow(&measurements, &other, &claims, &invariants())
            .unwrap_err()
            .contains("no signed TDX reference")
    );
    let other = PodManifest {
        podvm_version: "v0.3.20".into(),
        ..cap.report.manifest.clone()
    };
    assert!(
        trustbase::tdx_allow(&measurements, &other, &claims, &invariants())
            .unwrap_err()
            .contains("no signed Trustbase release")
    );
    let mut bad = fields.clone();
    bad.td_attributes.replace_range(..2, "01");
    assert!(trustbase::tdx_allow(
        &measurements,
        &cap.report.manifest,
        &tdx_claims(&bad).unwrap(),
        &invariants()
    )
    .unwrap_err()
    .contains("debug"));
    let mut stricter = invariants();
    stricter.tee_tcb_svn_min[0] = 8;
    assert!(
        trustbase::tdx_allow(&measurements, &cap.report.manifest, &claims, &stricter)
            .unwrap_err()
            .contains("TCB SVN")
    );
    let mut bad = fields.clone();
    bad.mr_config_id.replace_range(..2, "01");
    assert!(trustbase::tdx_allow(
        &measurements,
        &cap.report.manifest,
        &tdx_claims(&bad).unwrap(),
        &invariants()
    )
    .unwrap_err()
    .contains("mr_config_id"));
    let mut revoked = measurements.clone();
    revoked["revoked"] = serde_json::json!([{"id": "alias", "sha256": measurements["workloads"]["dsv41-flash-b200-hgx-8-768g"]["initdata"]["sha256"], "reason": "test"}]);
    assert!(
        trustbase::tdx_allow(&revoked, &cap.report.manifest, &claims, &invariants())
            .unwrap_err()
            .contains("revoked")
    );
    let mut malformed = measurements.clone();
    malformed["revoked"] = serde_json::json!([{"id": "x", "sha256": "zz", "reason": "test"}]);
    assert!(
        trustbase::tdx_allow(&malformed, &cap.report.manifest, &claims, &invariants()).is_err()
    );
    let mut wrong_schema = measurements.clone();
    wrong_schema["schema_version"] = serde_json::json!(2);
    assert!(
        trustbase::tdx_allow(&wrong_schema, &cap.report.manifest, &claims, &invariants())
            .unwrap_err()
            .contains("schema_version")
    );
}

#[test]
fn sev_measurements_match_the_signed_trustbase_snapshot() {
    let cap = capture(QWEN38);
    let measurements: Value = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/prem/v2/trustbase/measurements.json"
    ))
    .unwrap();
    let parsed =
        crate::snp::parse_report(&report::reconstruct_raw_snp_report(&sev_quote(&cap)).unwrap())
            .unwrap();
    let claims = trustbase::SevClaims {
        vmpl: parsed.vmpl,
        policy_debug_allowed: parsed.policy.debug_allowed(),
        policy_migrate_ma_allowed: parsed.policy.migrate_ma_allowed(),
        host_data: &parsed.host_data,
        measurement: &parsed.measurement,
    };
    let matched = trustbase::sev_allow(&measurements, &cap.report.manifest, &claims).unwrap();
    assert_eq!(matched.reference, "EPYC-v4");
    assert_eq!(matched.compared.len(), 2);
    assert!(matched.compared.iter().all(|row| row.matches_reference));

    let wrong_host = trustbase::SevClaims {
        host_data: &[0xaa; 32],
        ..claims
    };
    assert!(
        trustbase::sev_allow(&measurements, &cap.report.manifest, &wrong_host)
            .unwrap_err()
            .contains("host_data")
    );
    let debug = trustbase::SevClaims {
        policy_debug_allowed: true,
        ..claims
    };
    assert!(
        trustbase::sev_allow(&measurements, &cap.report.manifest, &debug)
            .unwrap_err()
            .contains("debug")
    );
    let migrate = trustbase::SevClaims {
        policy_migrate_ma_allowed: true,
        ..claims
    };
    assert!(
        trustbase::sev_allow(&measurements, &cap.report.manifest, &migrate)
            .unwrap_err()
            .contains("migration")
    );
    let vmpl2 = trustbase::SevClaims { vmpl: 2, ..claims };
    assert!(
        trustbase::sev_allow(&measurements, &cap.report.manifest, &vmpl2)
            .unwrap_err()
            .contains("VMPL")
    );
    let wrong_measurement = trustbase::SevClaims {
        measurement: &[0x11; 48],
        ..claims
    };
    let error =
        trustbase::sev_allow(&measurements, &cap.report.manifest, &wrong_measurement).unwrap_err();
    assert!(error.contains("matches no signed"), "{error}");
    let other = PodManifest {
        workload_id: "dsv41-flash-b200-hgx-8-768g".into(),
        ..cap.report.manifest.clone()
    };
    assert!(trustbase::sev_allow(&measurements, &other, &claims)
        .unwrap_err()
        .contains("host_data"));
}

fn agent_policy(devices: usize, gpus: &str) -> String {
    let devices = vec![serde_json::json!({ "container_path": "/dev/v" }); devices];
    let data = serde_json::json!({
        "devices": { "vfio": { "device_path": "/dev/v" } },
        "containers": [{ "devices": devices, "OCI": { "Annotations": { "cdi.k8s.io/gpu": gpus } } }],
    });
    format!("package agent_policy\npolicy_data := {data}\n")
}

/// Synthetic: Prem publishes its definitions without a licence.
fn definition_toml(model: &str, gpus: usize) -> Vec<u8> {
    let annotations: Vec<String> = (0..gpus)
        .map(|gpu| format!("nvidia.com/pgpu={gpu}"))
        .collect();
    let mounts = serde_json::json!([{ "modelid": model }]);
    let policy = agent_policy(gpus, &annotations.join(","));
    format!("[data]\n\"model-mounts.json\" = '''{mounts}'''\n\"policy.rego\" = '''\n{policy}'''\n")
        .into_bytes()
}

fn sign_definition(measurements: &mut Value, manifest: &PodManifest, definition: &[u8]) {
    let sha384 = hex::encode(Sha384::digest(definition));
    let initdata = &mut measurements["workloads"][&manifest.workload_id]["initdata"];
    initdata["sha256"] = hex::encode(Sha256::digest(definition)).into();
    initdata["mr_config_id"] = sha384.as_str().into();
    initdata["host_data"] = sha384[..64].into();
}

#[test]
fn signed_definition_names_the_model_and_gpu_count() {
    let mut measurements: Value = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/prem/v2/trustbase/measurements.json"
    ))
    .unwrap();
    let (qwen_cap, deepseek_cap) = (capture(QWEN38), capture(DEEPSEEK));
    let (qwen_manifest, deepseek_manifest) =
        (&qwen_cap.report.manifest, &deepseek_cap.report.manifest);
    let qwen = definition_toml("Qwen/Qwen3.8-27B-FP8@c", 1);
    let deepseek = definition_toml("deepseek-ai/DeepSeek-V4.1-Flash-1017@c", 8);
    sign_definition(&mut measurements, qwen_manifest, &qwen);
    sign_definition(&mut measurements, deepseek_manifest, &deepseek);
    let row = |model: &str, definition: &trustbase::WorkloadDefinition| {
        model_row(Some(model), Some(&Ok(definition.clone()))).status
    };
    let qwen_definition =
        trustbase::workload_definition(&measurements, qwen_manifest, &qwen).unwrap();
    let deepseek_definition =
        trustbase::workload_definition(&measurements, deepseek_manifest, &deepseek).unwrap();
    assert_eq!((qwen_definition.gpus, deepseek_definition.gpus), (1, 8));
    assert_eq!(row(&qwen_cap.model, &qwen_definition), "verified");
    assert_eq!(row(&deepseek_cap.model, &deepseek_definition), "verified");
    assert_eq!(row("qwen/qwen3.8-27b-fp8", &qwen_definition), "verified");
    assert_eq!(row(&deepseek_cap.model, &qwen_definition), "unproven");
    for other in ["deepseek-v4.1-flash-1214", "deepseek-v4.1-flash"] {
        assert_eq!(row(other, &deepseek_definition), "unproven", "{other}");
    }
    for other in [
        "",
        "qwen38-27b-int4",
        "qwen3.8-2.7b",
        "qwen38-27",
        "qwen3-8-27b",
        "qwen38-27b-fp8-x",
        "other-org/qwen3.8-27b-fp8",
    ] {
        assert_eq!(row(other, &qwen_definition), "unproven", "{other}");
    }
    assert!(!trustbase::same_model(
        "qwen38-27b",
        "Qwen/Qwen3.8-2.7B-FP8@c"
    ));
    assert!(!trustbase::same_model(
        "qwen3-235b-a22b",
        "Qwen/Qwen3-235B-A2.2B@c"
    ));
    let mut mounts = qwen_definition.clone();
    mounts
        .models
        .push("deepseek-ai/DeepSeek-V4.1-Flash-1017@c".into());
    assert_eq!(row(&qwen_cap.model, &mounts), "unproven");
    mounts.models.clear();
    assert_eq!(row(&qwen_cap.model, &mounts), "unproven");
    assert_eq!(trustbase::policy_gpus(&agent_policy(1, "a=0")), Ok(1));
    assert!(trustbase::policy_gpus(&agent_policy(1, "a=0,a=1")).is_err());
    assert_eq!(
        model_row(Some("qwen38-27b"), Some(&Err("HTTP 503".into()))).status,
        "unproven"
    );
    assert_eq!(model_row(Some("qwen38-27b"), None).status, "unproven");

    let mut tampered = qwen.clone();
    *tampered.last_mut().unwrap() ^= 1;
    for (manifest, bytes) in [(qwen_manifest, &tampered), (deepseek_manifest, &qwen)] {
        let error = trustbase::workload_definition(&measurements, manifest, bytes).unwrap_err();
        assert!(error.contains("signed digests"), "{error}");
    }
    for field in ["sha256", "mr_config_id", "host_data"] {
        let mut other = measurements.clone();
        let entry = &mut other["workloads"][&qwen_manifest.workload_id]["initdata"][field];
        *entry = serde_json::json!("0".repeat(entry.as_str().unwrap().len()));
        assert!(
            trustbase::workload_definition(&other, qwen_manifest, &qwen)
                .unwrap_err()
                .contains("signed digests"),
            "{field}"
        );
    }
    let url = trustbase::definition_url(&measurements, qwen_manifest).unwrap();
    assert_eq!(url, format!("https://raw.githubusercontent.com/prem-research/trustbase/1f29f37cffc8d51adbdd0d5fd1332680b2906207/init-data/{}.toml", hex::encode(Sha256::digest(&qwen))));
    let mut unsafe_revision = measurements.clone();
    unsafe_revision["release"]["source_revision"] = serde_json::json!("../../other/repo/main");
    assert!(trustbase::definition_url(&unsafe_revision, qwen_manifest).is_err());
}

#[tokio::test]
async fn trustbase_bundle_verifies_offline_and_binds_every_file() {
    let pins = trustbase::TrustbasePins::load().unwrap();
    let provenance = trustbase::verify_trustbase_provenance(
        &trustbase_snapshot(),
        &pins,
        offline_trust_root().await,
    )
    .await
    .expect("the recorded bundle verifies against the trusted-root fixture");
    assert_eq!(provenance.release_tag, "v1.1.11");
    assert_eq!(provenance.release_version, "v1.1.11");
    assert_eq!(
        provenance.source_revision,
        "1f29f37cffc8d51adbdd0d5fd1332680b2906207"
    );
    assert!(provenance.signing_identity.starts_with(
        "https://github.com/prem-research/trustbase/.github/workflows/release.yml@refs/tags/v1."
    ));
    assert_eq!(provenance.anchor_subject, "/azure/policy.rego");
    assert_eq!(provenance.files.len(), 5);
    assert!(provenance.files.iter().all(|file| file.matches_subject));
    assert!(provenance
        .rekor_note
        .contains("Rekor inclusion is not claimed"));
    assert_eq!(
        provenance.policy_sha256["/tdx/policy.rego"],
        "470c42b3b82fbadf40b92382525123b64b023dfb066f159ac303bb197a21be5b"
    );
    assert_eq!(provenance.measurements["release"]["version"], "v1.1.11");
}

#[tokio::test]
async fn tampered_measurements_fail_the_subject_digest() {
    let pins = trustbase::TrustbasePins::load().unwrap();
    let mut tampered =
        include_bytes!("../tests/fixtures/prem/v2/trustbase/measurements.json").to_vec();
    let position = tampered.windows(7).position(|w| w == b"\"mr_td\"").unwrap();
    tampered[position + 10..position + 14].copy_from_slice(b"c78f");
    let error = trustbase::verify_trustbase_provenance(
        &snapshot_with("measurements.json", tampered),
        &pins,
        offline_trust_root().await,
    )
    .await
    .unwrap_err();
    assert!(!error.is_transient());
    let text = error.to_string();
    assert!(
        text.contains("measurements.json SHA-256")
            && text.contains("does not match its signed subject digest"),
        "{text}"
    );

    let swapped = include_bytes!("../tests/fixtures/prem/v2/trustbase/azure/policy.rego").to_vec();
    let error = trustbase::verify_trustbase_provenance(
        &snapshot_with("/sev/policy.rego", swapped),
        &pins,
        offline_trust_root().await,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("/sev/policy.rego"), "{error}");

    let mut other_workflow = pins.clone();
    other_workflow.identity_workflow = ".github/workflows/other.yml".into();
    let error = trustbase::verify_trustbase_provenance(
        &trustbase_snapshot(),
        &other_workflow,
        offline_trust_root().await,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("does not match"), "{error}");
    let mut other_tag = pins.clone();
    other_tag.identity_workflow = ".github/workflows/release.yml".into();
    let mut mismatch = trustbase_snapshot();
    let position = mismatch
        .files
        .iter()
        .position(|f| f.path == "measurements.json")
        .unwrap();
    mismatch.files[position].bytes =
        include_bytes!("../tests/fixtures/prem/v2/trustbase/measurements.json").to_vec();
}

#[test]
fn signed_rego_hash_drift_is_incomplete_not_failed() {
    let pins = trustbase::TrustbasePins::load().unwrap();
    let provenance = None;
    let matching: BTreeMap<String, String> = [
        (
            "tdx/policy.rego".to_string(),
            "470c42b3b82fbadf40b92382525123b64b023dfb066f159ac303bb197a21be5b".to_string(),
        ),
        (
            "sev/policy.rego".to_string(),
            "802b20d2ee6c177e552efa5cac381796aa8461e2f48c03ce93c41f592f13678e".to_string(),
        ),
        (
            "nvidia/policy.rego".to_string(),
            "23403163723e25372dc5efdb5f496c680bf27cbccc4769f509d0f1a65cdcc020".to_string(),
        ),
    ]
    .into_iter()
    .collect();
    let checks = trustbase::policy_currency_checks(provenance, &matching, &pins);
    assert_eq!(checks.len(), 3);
    assert!(checks.iter().all(|check| check.status == "incomplete"
        && check.pinned_sha256.is_some()
        && check.observed_sha256.is_some()));
    assert!(checks.iter().all(|check| check
        .reason
        .contains("not bound to a verified Trustbase bundle")));

    let drift: BTreeMap<String, String> = matching.clone();
    let checks = trustbase::policy_currency_checks(provenance, &drift, &pins);
    let nvidia = checks
        .iter()
        .find(|c| c.check == "upstream_policy_currency_nvidia")
        .unwrap();
    assert_eq!(
        nvidia.pinned_sha256.as_deref(),
        Some("23403163723e25372dc5efdb5f496c680bf27cbccc4769f509d0f1a65cdcc020")
    );

    let verified = TrustbaseProvenance {
        signing_identity: "https://github.com/prem-research/trustbase/.github/workflows/release.yml@refs/tags/v1.1.11".into(),
        release_tag: "v1.1.11".into(),
        release_version: "v1.1.11".into(),
        source_revision: "x".into(),
        anchor_subject: "/azure/policy.rego".into(),
        files: pins.policies.values().map(|pin| TrustbaseFileDigest {
            path: pin.subject.clone(),
            url: format!("https://trustbase.prem.io{}", pin.subject),
            sha256: pin.sha256.clone(),
            subject_sha256: Some(pin.sha256.clone()),
            matches_subject: true,
        }).collect(),
        rekor_note: "n".into(),
        measurements: Value::Null,
        policy_sha256: BTreeMap::new(),
    };
    let mut drifted = matching.clone();
    drifted.insert("nvidia/policy.rego".to_string(), "00".repeat(32));
    let checks = trustbase::policy_currency_checks(Some(&verified), &drifted, &pins);
    let nvidia = checks
        .iter()
        .find(|c| c.check == "upstream_policy_currency_nvidia")
        .unwrap();
    assert_eq!(nvidia.status, "incomplete");
    assert_eq!(
        nvidia.observed_sha256.as_deref(),
        Some("00".repeat(32).as_str())
    );
    assert!(
        nvidia.reason.contains(&"00".repeat(32))
            && nvidia
                .reason
                .contains("23403163723e25372dc5efdb5f496c680bf27cbccc4769f509d0f1a65cdcc020")
    );
    let checks = trustbase::policy_currency_checks(Some(&verified), &matching, &pins);
    assert!(
        checks.iter().all(|c| c.status == "verified"),
        "{:?}",
        checks
    );
    let checks = trustbase::policy_currency_checks(Some(&verified), &BTreeMap::new(), &pins);
    assert!(checks
        .iter()
        .all(|c| c.status == "incomplete" && c.observed_sha256.is_none()));
}

#[test]
fn nvidia_rule_mirrors_the_signed_policy() {
    let measurements: Value = serde_json::from_slice(include_bytes!(
        "../tests/fixtures/prem/v2/trustbase/measurements.json"
    ))
    .unwrap();
    let cap = capture(DEEPSEEK);
    let gpu_nonce = bind::gpu_nonce(
        &cap.nonce,
        &bind::cpu_report_postcard(&cap.report.cpu).unwrap(),
    );
    let appraisal = appraise_at_capture_time(&cap, &gpu_nonce);
    fn claims(appraisal: &PremNvidiaVerificationResult) -> trustbase::NvidiaClaims<'_> {
        trustbase::NvidiaClaims {
            claims_version: appraisal.claims_version.as_deref(),
            overall_result: appraisal.overall_result,
            submod_set_consistent: appraisal.submod_set_consistent,
            gpus: &appraisal.gpus,
        }
    }
    let matched =
        trustbase::nvidia_allow(&measurements, &cap.report.manifest, &claims(&appraisal)).unwrap();
    assert_eq!(matched.reference, "8 NVIDIA GPUs");
    let other = PodManifest {
        podvm_version: "v0.3.19".into(),
        ..cap.report.manifest.clone()
    };
    assert!(
        trustbase::nvidia_allow(&measurements, &other, &claims(&appraisal))
            .unwrap_err()
            .contains("no signed Trustbase release")
    );
    let mut version = appraisal.clone();
    version.claims_version = Some("2.0".into());
    assert!(
        trustbase::nvidia_allow(&measurements, &cap.report.manifest, &claims(&version))
            .unwrap_err()
            .contains("x-nvidia-ver")
    );
    let mut duplicate = appraisal.clone();
    duplicate.gpus[1].ueid = duplicate.gpus[0].ueid.clone();
    assert!(
        trustbase::nvidia_allow(&measurements, &cap.report.manifest, &claims(&duplicate))
            .unwrap_err()
            .contains("duplicates another GPU UEID")
    );
    let mut blank = appraisal.clone();
    blank.gpus[0].ueid = Some("  ".into());
    assert!(
        trustbase::nvidia_allow(&measurements, &cap.report.manifest, &claims(&blank))
            .unwrap_err()
            .contains("UEID is blank")
    );
    let mut gap = appraisal.clone();
    gap.gpus[0]
        .gaps
        .push("x-nvidia-gpu-attestation-report-cert-chain claim missing".into());
    assert!(trustbase::nvidia_allow(&measurements, &cap.report.manifest, &claims(&gap)).is_err());
    let mut revoked = measurements.clone();
    revoked["revoked"] = serde_json::json!([{"id": "x", "sha256": measurements["workloads"]["dsv41-flash-b200-hgx-8-768g"]["initdata"]["sha256"], "reason": "test"}]);
    assert!(
        trustbase::nvidia_allow(&revoked, &cap.report.manifest, &claims(&appraisal))
            .unwrap_err()
            .contains("revoked")
    );
}

#[tokio::test]
async fn azure_report_is_unsupported_not_a_pass() {
    let cap = capture(DEEPSEEK);
    let report = CvmReport {
        manifest: cap.report.manifest.clone(),
        cpu: CpuReport::Azr(serde_json::json!({"quote": "eyJ"})),
        gpu: cap.report.gpu.clone(),
    };
    let mut result = PremVerification {
        snp: None,
        tdx: None,
        details: empty_details(
            Some(&cap.model),
            "https://gateway.prem.io/attestation/attest?model=m&nonce=00".into(),
        ),
        transient_errors: vec![],
        verification_errors: vec![],
    };
    let client = reqwest::Client::new();
    let policy = Policy::default();
    appraise_evidence(report, &cap.nonce, &client, &policy, &mut result).await;
    assert_eq!(result.details.cpu_module, "azure");
    assert!(!result.details.cpu_verified && !result.details.gpu_verified);
    assert!(result.transient_errors.is_empty());
    assert!(
        result
            .verification_errors
            .iter()
            .any(|e| e.contains("Azr") && e.contains("unsupported")),
        "{:?}",
        result.verification_errors
    );
    assert!(result
        .verification_errors
        .iter()
        .any(|e| e.starts_with("gpu:") && e.contains("GPU nonce cannot be derived")));
    assert!(result.details.nvidia.is_none());
}

#[tokio::test]
async fn deepgram_502_is_unreachable_not_a_crypto_failure() {
    let json = capture_json(DEEPGRAM);
    assert_eq!(json["status"].as_u64(), Some(502));
    assert_eq!(json["x_session_id_present"], false);
    let error_body = serde_json::to_vec(&json["body"]).unwrap();
    assert!(serde_json::from_slice::<CvmReport>(&error_body).is_err());
    let mut result = PremVerification {
        snp: None,
        tdx: None,
        details: empty_details(
            Some("deepgram/general-nova-3"),
            "https://gateway.prem.io/attestation/attest?model=deepgram/general-nova-3&nonce=00"
                .into(),
        ),
        transient_errors: vec![],
        verification_errors: vec![],
    };
    stage_error(&mut result, "attestation", VerifyError::Network { reason: "prem-attestation HTTP 502 Bad Gateway; response artifact retained, not proof the API is absent".into() });
    assert!(result
        .transient_errors
        .iter()
        .all(|e| e.starts_with("attestation:")));
    assert!(result.verification_errors.is_empty());
    assert!(
        !result.details.cpu_verified
            && !result.details.gpu_verified
            && result.details.nvidia.is_none()
    );
}

#[test]
fn remaining_gaps_stay_recorded_after_a_clean_appraisal() {
    let cap = capture(DEEPSEEK);
    let mut details = empty_details(
        Some(&cap.model),
        "https://gateway.prem.io/attestation/attest?model=m&nonce=aa".into(),
    );
    details.cpu_module = "tdx".into();
    details.gpu_module = "nvidia".into();
    details.cpu_verified = true;
    details.gpu_advertised = true;
    details.gpu_verified = true;
    details.cpu_nonce_match = true;
    details.gpu_nonce_match = true;
    details.attested_gpu_count = Some(8);
    details.committed_gpu_count = None;
    details.manifest = Some(cap.report.manifest.clone());
    details.model_workload_observation = Some(format!(
        "{} -> {}",
        cap.model, cap.report.manifest.workload_id
    ));
    details.responses.push(PremResponseObservation {
        source_url: "https://gateway.prem.io/attestation/attest?model=m&nonce=aa".into(),
        http_status: 200,
        session_header_present: true,
        same_response_tls_spki: Some("edge-key-only".into()),
    });
    let outcome = Outcome::default();
    let mut checks = assurance_checks(&details, &outcome);
    checks.push(workload_row(
        &Ok(trustbase::ReferenceMatch {
            tee: "tdx",
            release_version: "v0.3.21".into(),
            workload_id: cap.report.manifest.workload_id.clone(),
            reference: "granite-rapids-a06d1".into(),
            compared: vec![],
        }),
        true,
        Some("v1.1.11"),
    ));
    let status = |name: &str| {
        checks
            .iter()
            .find(|c| c.check == name)
            .unwrap()
            .status
            .clone()
    };
    for closed in [
        "cpu_hardware_tcb_and_published_policy",
        "returned_gpu_evidence",
        "cpu_to_gpu_binding",
        "workload_measurements",
    ] {
        assert_eq!(status(closed), "verified", "{closed}");
    }
    let wl = checks
        .iter()
        .find(|c| c.check == "workload_measurements")
        .unwrap();
    assert!(
        wl.reason.contains("v1.1.11") && wl.reason.contains("v0.3.21"),
        "{}",
        wl.reason
    );
    assert_eq!(
        status("gpu_count_commitment"),
        "unproven",
        "no definition was checked"
    );
    assert_eq!(status("channel_binding"), "not_exposed");
    assert_eq!(status("session_header"), "not_a_receipt");
    for gap in [
        "model_and_inference_route",
        "exact_serving_gpu_set",
        "untrusted_hypervisor",
        "rekor_inclusion",
        "mrseam_rtmr3_unpinned",
        "trustbase_provenance",
    ] {
        assert_eq!(status(gap), "unproven", "{gap}");
    }
    let row = checks
        .iter()
        .find(|c| c.check == "model_and_inference_route")
        .unwrap();
    assert!(row
        .reason
        .contains(&format!("{} -> dsv41-flash-b200-hgx-8-768g", cap.model)));
    assert!(details
        .notes
        .iter()
        .any(|n| n.contains("x-session-id") && n.contains("not a receipt")));
    let reference = trustbase::ReferenceMatch {
        tee: "tdx",
        release_version: "v0.3.21".into(),
        workload_id: "w".into(),
        reference: "p".into(),
        compared: vec![],
    };
    assert_eq!(
        workload_row(&Ok(reference), false, Some("v1.1.11")).status,
        "unproven"
    );
    assert_eq!(
        workload_row(
            &Err("mr_td observed 00 does not match signed reference 11".into()),
            true,
            Some("v1.1.11")
        )
        .status,
        "failed"
    );
    assert_eq!(
        workload_row(&Err("x".into()), false, Some("v1.1.11")).status,
        "unproven"
    );
    details.committed_gpu_count = Some(8);
    let checks = assurance_checks(&details, &outcome);
    assert_eq!(
        checks
            .iter()
            .find(|c| c.check == "gpu_count_commitment")
            .unwrap()
            .status,
        "verified"
    );
    details.attested_gpu_count = Some(7);
    let gpu_count = |details: &PremCheckDetails| {
        assurance_checks(details, &outcome)
            .into_iter()
            .find(|c| c.check == "gpu_count_commitment")
            .unwrap()
            .status
    };
    assert_eq!(gpu_count(&details), "failed");
    details.gpu_verified = false;
    assert_eq!(gpu_count(&details), "unproven");
    details.attested_gpu_count = Some(8);
    assert_eq!(gpu_count(&details), "unproven");
    details.gpu_verified = true;
    details.cpu_verified = false;
    assert_eq!(gpu_count(&details), "unproven");
    details.cpu_verified = true;
    details.gpu_verified = true;
    details.manifest.as_mut().unwrap().init_data = Some(bind::InitData { gpus: 4 });
    assert_eq!(gpu_count(&details), "failed");
}

#[tokio::test]
async fn credentials_and_canonical_origin_are_required_before_any_request() {
    let policy = Policy::default();
    assert!(
        verify("https://gateway.prem.io", Some("model"), None, &policy)
            .await
            .is_err()
    );
    assert!(verify("https://gateway.prem.io", None, Some("  "), &policy)
        .await
        .is_err());
    for base in [
        "https://example.invalid",
        "http://gateway.prem.io",
        "https://gateway.prem.io/extra",
        "https://gateway.prem.io?key=bad",
        "https://user@gateway.prem.io",
    ] {
        assert!(
            verify(base, Some("model"), Some("fixture-only"), &policy)
                .await
                .is_err(),
            "{base}"
        );
    }
    let url = attest_url(
        PREM_GATEWAY,
        Some("deepgram/general-nova-3"),
        &"ab".repeat(64),
    );
    assert_eq!(
        url,
        format!(
            "https://gateway.prem.io/attestation/attest?model=deepgram%2Fgeneral-nova-3&nonce={}",
            "ab".repeat(64)
        )
    );
    assert_eq!(
        attest_url(PREM_GATEWAY, None, "00"),
        "https://gateway.prem.io/attestation/attest?nonce=00"
    );
}

fn captured_legacy_tdx() -> crate::tdx::TdxVerificationResult {
    let quote = dcap_qvl::quote::Quote::parse(include_bytes!(
        "../tests/fixtures/prem/legacy/tdx-quote.bin"
    ))
    .unwrap();
    let td = match &quote.report {
        dcap_qvl::quote::Report::TD10(td) => td,
        dcap_qvl::quote::Report::TD15(td) => &td.base,
        _ => panic!("expected recorded TDX quote"),
    };
    crate::tdx::TdxVerificationResult {
        tee_tcb_svn: hex::encode(td.tee_tcb_svn),
        mr_seam: hex::encode(td.mr_seam),
        mr_signer_seam: hex::encode(td.mr_signer_seam),
        td_attributes: hex::encode(td.td_attributes),
        xfam: hex::encode(td.xfam),
        mr_td: hex::encode(td.mr_td),
        mr_config_id: hex::encode(td.mr_config_id),
        report_data: hex::encode(td.report_data),
        rtmr0: hex::encode(td.rt_mr0),
        rtmr1: hex::encode(td.rt_mr1),
        rtmr2: hex::encode(td.rt_mr2),
        rtmr3: hex::encode(td.rt_mr3),
        seam_attributes: hex::encode(td.seam_attributes),
        mr_owner: hex::encode(td.mr_owner),
        mr_owner_config: hex::encode(td.mr_owner_config),
        tcb_level: "fixture parsing only; manufacturer verification not exercised".into(),
        tcb_out_of_date: None,
        policy_rejection: None,
    }
}

#[test]
fn published_policy_rejects_every_unsafe_production_field() {
    let td = captured_legacy_tdx();
    assert!(appraise_published_tdx_invariants(&td, &crate::policy::TdxPolicy::default()).is_ok());
    for name in [
        "debug",
        "attributes",
        "xfam",
        "svn",
        "signer",
        "seam",
        "owner",
        "owner_config",
    ] {
        let mut bad = td.clone();
        match name {
            "debug" => bad.td_attributes.replace_range(..2, "01"),
            "attributes" => bad.td_attributes.replace_range(14.., "01"),
            "xfam" => bad.xfam.replace_range(14.., "01"),
            "svn" => bad.tee_tcb_svn.replace_range(..2, "06"),
            "signer" => bad.mr_signer_seam.replace_range(..2, "01"),
            "seam" => bad.seam_attributes.replace_range(..2, "01"),
            "owner" => bad.mr_owner.replace_range(..2, "01"),
            _ => bad.mr_owner_config.replace_range(..2, "01"),
        }
        assert!(
            appraise_published_tdx_invariants(&bad, &crate::policy::TdxPolicy::default()).is_err(),
            "{name}"
        );
    }
    let mut init_data = td.clone();
    init_data.mr_config_id = "7f".repeat(48);
    assert!(
        appraise_published_tdx_invariants(&init_data, &crate::policy::TdxPolicy::default()).is_ok()
    );
    let stricter = crate::policy::TdxPolicy {
        minimum_tee_tcb_svn: "ff".repeat(16),
        ..Default::default()
    };
    assert!(appraise_published_tdx_invariants(&td, &stricter).is_err());
}

#[test]
fn tdx_floor_and_masks_follow_reference_data() {
    let td = captured_legacy_tdx();
    let policy = crate::policy::TdxPolicy::default();
    let reference = invariants();
    assert!(appraise_tdx_with_reference(&td, &policy, &reference).is_ok());
    let mut missing = td.clone();
    missing.td_attributes = "00".repeat(8);
    let error = appraise_tdx_with_reference(&missing, &policy, &reference).unwrap_err();
    assert!(error
        .to_string()
        .contains("TDATTRIBUTES required bit 28 (SEPT_VE_DISABLE) missing"));
    let mut stricter = reference.clone();
    stricter.tdattributes_required[7] |= 0x80;
    let error = appraise_tdx_with_reference(&td, &policy, &stricter).unwrap_err();
    assert!(error
        .to_string()
        .contains("TDATTRIBUTES required bit 63 missing"));
    let mut stricter = reference.clone();
    stricter.tee_tcb_svn_min[0] = hex::decode(&td.tee_tcb_svn).unwrap()[0]
        .checked_add(1)
        .unwrap();
    assert!(appraise_tdx_with_reference(&td, &policy, &stricter).is_err());
    let mut stricter = reference.clone();
    stricter.tdattributes_allowed = [0; 8];
    assert!(appraise_tdx_with_reference(&td, &policy, &stricter).is_err());
    stricter = reference;
    stricter.xfam_allowed = [0; 8];
    assert!(appraise_tdx_with_reference(&td, &policy, &stricter).is_err());
    let live = parse_tdx_report(&tdx_quote(&capture(DEEPSEEK))).unwrap();
    assert_eq!(live.td_attributes, td.td_attributes);
    assert_eq!(live.xfam, td.xfam);
    assert_eq!(live.tee_tcb_svn, td.tee_tcb_svn);
}

fn http_contract(
    status: &'static str,
    body: &'static [u8],
) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let task = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while request.len() < 8192 && !request.ends_with(b"\r\n\r\n") {
            if socket.read(&mut byte).unwrap_or(0) == 0 {
                break;
            }
            request.push(byte[0]);
        }
        let text = String::from_utf8(request).unwrap();
        assert!(
            text.lines()
                .next()
                .unwrap()
                .starts_with("GET /attestation/attest?"),
            "{}",
            text.lines().next().unwrap()
        );
        assert!(
            text.to_ascii_lowercase()
                .contains("\r\nauthorization: bearer fixture-key\r\n"),
            "bearer credential sent"
        );
        write!(
            socket,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nx-session-id: fixture-private-session\r\nretry-after: 60\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        socket.write_all(body).unwrap();
    });
    (format!("http://{addr}"), task)
}

#[tokio::test]
async fn retained_502_contract_keeps_failure_evidence_without_the_session_value() {
    // The capture envelope stands in for the 502 body the origin returned.
    let (base, task) = http_contract("502 Bad Gateway", DEEPGRAM.as_bytes());
    let url = attest_url(&base, Some("deepgram/general-nova-3"), &"11".repeat(64));
    let (result, artifacts) = crate::evidence::capture_artifacts(fetch_evidence(
        &reqwest::Client::new(),
        Some("fixture-key"),
        &url,
        "prem-attestation",
        ATTEST_RESPONSE_LIMIT,
    ))
    .await;
    let error = result.unwrap_err();
    assert!(error.is_transient(), "{error}");
    assert!(error.to_string().contains("HTTP 502"));
    assert!(artifacts
        .iter()
        .any(|a| a.kind == "prem-attestation" && a.content.as_slice() == DEEPGRAM.as_bytes()));
    assert!(artifacts
        .iter()
        .any(|a| a.kind == "prem-response-binding-observation"));
    assert!(artifacts
        .iter()
        .all(|a| !String::from_utf8_lossy(&a.content).contains("fixture-private-session")));
    task.join().unwrap();
}

#[tokio::test]
#[ignore = "live network: AMD KDS VCEK/CRL fetch for the recorded chip"]
async fn live_reconstructed_sev_report_verifies_against_kds() {
    let cap = capture(QWEN38);
    let raw = report::reconstruct_raw_snp_report(&sev_quote(&cap)).unwrap();
    let snp = match crate::snp::verify_snp_report(
        &raw,
        None,
        "prem:live-reconstruction-check",
        &Policy::default().snp,
        None,
        crate::snp::PlatformEndorsement::NotApplicable,
    )
    .await
    {
        Ok(snp) => snp,
        // PolicyRejected is returned only after the VCEK chain and report signature verify; the
        // captured host has TSME disabled.
        Err(VerifyError::PolicyRejected { evidence, .. }) => match *evidence {
            crate::error::RejectedEvidence::Snp(snp) => snp,
            other => panic!("expected Snp rejected evidence, got {other:?}"),
        },
        Err(other) => panic!("the VCEK signature failed over the reconstructed bytes: {other}"),
    };
    assert_eq!(
        snp.measurement,
        hex::encode(sev_quote(&cap).report.measurement)
    );
    assert_eq!(
        snp.report_data,
        hex::encode(sev_quote(&cap).report.report_data)
    );
}

#[tokio::test]
#[ignore = "live network: Intel PCS collateral for the recorded quote"]
async fn live_tdx_quote_verifies_against_intel_pcs() {
    let cap = capture(DEEPSEEK);
    let quote = tdx_quote(&cap);
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&bind::cpu_nonce(&cap.nonce, &cap.report.manifest)[..32]);
    let tdx = crate::tdx::verify_tdx_quote(
        &quote,
        Some(&prefix),
        "prem:live-quote-check",
        &Policy::default().tdx,
    )
    .await
    .expect("Intel collateral verifies the recorded quote");
    assert!(tdx
        .report_data
        .eq_ignore_ascii_case(&hex::encode(bind::cpu_nonce(
            &cap.nonce,
            &cap.report.manifest
        ))));
}

#[tokio::test]
#[ignore = "live network: Trustbase and the Sigstore TUF trust root"]
async fn live_trustbase_provenance_verifies_with_the_production_trust_root() {
    let pins = trustbase::TrustbasePins::load().unwrap();
    let client = http_client().unwrap();
    let snapshot = fetch_trustbase(&client, &pins).await.unwrap();
    let provenance = trustbase::verify_trustbase_provenance_live(&snapshot, &pins)
        .await
        .unwrap();
    assert_eq!(provenance.release_tag, provenance.release_version);
}
