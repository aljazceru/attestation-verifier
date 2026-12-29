//! Prem transport and appraisal for the unified attestation flow (reticle 0.6.x /
//! `@premai/api-sdk` 2.x). Prem's signed Trustbase catalog and Rego rules are mirrored natively.
//! Hardware evidence is distinct from workload, channel and inference-route proof.
pub mod bind;
pub mod report;
pub mod trustbase;

use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use crate::nvidia::{
    DetachedEatAppraisal as PremNvidiaVerificationResult, GpuAppraisal as PremGpuVerificationResult,
};
use crate::{error::VerifyError, policy::Policy};
pub use bind::PodManifest;
pub use report::{CpuReport, CvmReport, GpuReport};
pub use trustbase::{ReferenceMatch, TrustbaseFileDigest, TrustbaseProvenance, TrustbaseSnapshot};

use sha2::{Digest, Sha256};

pub const PREM_GATEWAY: &str = "https://gateway.prem.io";
const NONCE_BYTES: usize = 64;
const ATTEST_RESPONSE_LIMIT: u64 = 16 * 1024 * 1024;
const DEFINITION_LIMIT: u64 = 1024 * 1024;
const TDX_REFERENCE_JSON: &str =
    include_str!("../../attestation-verifier/policies/prem/tdx-reference.json");
const TRUSTBASE_PINS_JSON: &str =
    include_str!("../../attestation-verifier/policies/prem/trustbase-policy-pins.json");

pub struct PremVerification {
    pub snp: Option<crate::snp::SnpVerificationResult>,
    pub tdx: Option<crate::tdx::TdxVerificationResult>,
    pub details: PremCheckDetails,
    pub transient_errors: Vec<String>,
    pub verification_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PremCheckDetails {
    pub cpu_module: String,
    pub gpu_module: String,
    pub cpu_verified: bool,
    pub gpu_advertised: bool,
    pub gpu_verified: bool,
    pub cpu_nonce_match: bool,
    pub gpu_nonce_match: bool,
    pub nvidia: Option<PremNvidiaVerificationResult>,
    pub stage_errors: Vec<String>,
    pub model: Option<String>,
    pub source_url: String,
    pub notes: Vec<String>,
    pub checks: Vec<PremAssuranceCheck>,
    pub measurements: Vec<PremMeasurement>,
    pub responses: Vec<PremResponseObservation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest: Option<PodManifest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trustbase: Option<TrustbaseProvenance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attested_gpu_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub committed_gpu_count: Option<u64>,
    /// Observation only: the manifest names the workload; nothing proves the
    /// gateway routes a later request for `model` to that TD/VM.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_workload_observation: Option<String>,
}
impl PremCheckDetails {
    /// Authentic returned CPU/GPU evidence, NOT proof of a common TD or inference route.
    pub fn hardware_satisfied(&self) -> bool {
        self.cpu_verified && self.gpu_verified
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PremAssuranceCheck {
    pub check: String,
    pub status: String,
    pub reason: String,
    pub evidence_urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PremMeasurement {
    pub field: String,
    pub observed: String,
    pub expected: String,
    pub matches_reference: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PremResponseObservation {
    pub source_url: String,
    pub http_status: u16,
    pub session_header_present: bool,
    pub same_response_tls_spki: Option<String>,
}

#[derive(Debug)]
pub(crate) struct CapturedResponse {
    pub body: Vec<u8>,
    pub observation: PremResponseObservation,
}

pub fn empty_details(model: Option<&str>, source_url: String) -> PremCheckDetails {
    PremCheckDetails {
        cpu_module: "none".into(),
        gpu_module: "none".into(),
        cpu_verified: false,
        gpu_advertised: false,
        gpu_verified: false,
        cpu_nonce_match: false,
        gpu_nonce_match: false,
        nvidia: None,
        stage_errors: vec![],
        model: model.map(str::to_owned),
        source_url,
        notes: vec![
            "The host and its hypervisor (Kata Containers and QEMU, per Prem's documentation) stay untrusted: measurements prove the guest image, not the host.".into(),
            "NVIDIA device-root, certificate, OCSP and RIM appraisal is delegated to NRAS; every signed returned GPU result is independently checked, not a provider verdict.".into(),
            "CPU report_data commits the verifier nonce and the pod manifest only: there is no attested TLS/key commitment, so the inference channel is not enclave-bound. Cloudflare-edge TLS is not an enclave key.".into(),
            "The manifest's workload_id is chosen by the gateway; nothing proves a later request for this model is routed to the attested TD/VM.".into(),
            "A gateway x-session-id header is routing metadata only; its value is never stored and it is not a receipt. No inference or paid request is made.".into(),
            "Prem's signed Trustbase references pin MRTD/RTMR0-2 and MRCONFIGID (TDX) or the SNP launch measurement and host_data (SEV); MRSEAM and RTMR3 have no reference and stay unpinned.".into(),
        ],
        checks: vec![],
        measurements: vec![],
        responses: vec![],
        manifest: None,
        trustbase: None,
        attested_gpu_count: None,
        committed_gpu_count: None,
        model_workload_observation: None,
    }
}

pub async fn verify(
    base_url: &str,
    model: Option<&str>,
    api_key: Option<&str>,
    policy: &Policy,
) -> Result<PremVerification, VerifyError> {
    let key = api_key
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .ok_or_else(|| VerifyError::Policy {
            reason: "PREM_API_KEY required: the unified attestation endpoint is authenticated and \
                     keyless evidence cannot prove model scope"
                .into(),
        })?;
    let base = canonical_base(base_url)?;
    let client = http_client()?;
    let pins = trustbase::TrustbasePins::load()?;
    let mut nonce = [0u8; NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    let nonce_hex = hex::encode(nonce);
    let url = attest_url(&base, model, &nonce_hex);
    let mut result = PremVerification {
        snp: None,
        tdx: None,
        details: empty_details(model, url.clone()),
        transient_errors: vec![],
        verification_errors: vec![],
    };
    crate::evidence::record_text(
        "prem-published-policy-references",
        "application/json",
        None,
        &serde_json::json!({
            "trustbase_policy_pins": serde_json::from_str::<serde_json::Value>(TRUSTBASE_PINS_JSON)
                .expect("checked-in Trustbase pins JSON"),
            "tdx_reference": serde_json::from_str::<serde_json::Value>(TDX_REFERENCE_JSON)
                .expect("checked-in TDX reference JSON"),
        })
        .to_string(),
        BTreeMap::new(),
    );
    let parsed = match fetch_evidence(
        &client,
        Some(key),
        &url,
        "prem-attestation",
        ATTEST_RESPONSE_LIMIT,
    )
    .await
    {
        Ok(response) => {
            if !response.observation.session_header_present {
                // Routing metadata only: its absence is an observation, not a gate.
                result.details.notes.push(
                    "The attestation response carried no x-session-id header (the SDK requires one for its session routing; it is not evidence either way).".into(),
                );
            }
            result.details.responses.push(response.observation);
            match serde_json::from_slice::<CvmReport>(&response.body) {
                Ok(parsed) => Some(parsed),
                Err(error) => {
                    stage_error(
                        &mut result,
                        "attestation",
                        VerifyError::Decode {
                            reason: format!(
                                "Prem attestation response is not a CvmReport ({{manifest, cpu, gpu}}): {error}"
                            ),
                        },
                    );
                    None
                }
            }
        }
        // A 502/timeout/4xx is unreachability, never a crypto failure.
        Err(error) => {
            stage_error(&mut result, "attestation", error);
            None
        }
    };
    let mut outcome = Outcome::default();
    if let Some(parsed) = parsed {
        appraise(
            parsed,
            &nonce,
            &client,
            policy,
            &pins,
            &mut result,
            &mut outcome,
        )
        .await;
    }
    finalize(result, &client, &pins, outcome).await
}

#[derive(Default)]
struct Outcome {
    provenance: Option<TrustbaseProvenance>,
    /// `(transient, reason)` when the provenance was not established.
    provenance_failure: Option<(bool, String)>,
    observed_policies: BTreeMap<String, String>,
    workload: Option<Result<ReferenceMatch, String>>,
    definition: Option<Result<trustbase::WorkloadDefinition, String>>,
}

impl PremCheckDetails {
    pub fn check(&self, name: &str) -> Option<&PremAssuranceCheck> {
        self.checks.iter().find(|check| check.check == name)
    }
}

async fn appraise(
    parsed: CvmReport,
    nonce: &[u8; NONCE_BYTES],
    client: &reqwest::Client,
    policy: &Policy,
    pins: &trustbase::TrustbasePins,
    result: &mut PremVerification,
    outcome: &mut Outcome,
) {
    let manifest = parsed.manifest.clone();
    let parsed_cpu = appraise_evidence(parsed, nonce, client, policy, result).await;
    appraise_trustbase(client, pins, &manifest, parsed_cpu, result, outcome).await;
}

async fn appraise_evidence(
    parsed: CvmReport,
    nonce: &[u8; NONCE_BYTES],
    client: &reqwest::Client,
    policy: &Policy,
    result: &mut PremVerification,
) -> Option<ParsedCpu> {
    let CvmReport { manifest, cpu, gpu } = parsed;
    let backend = result
        .details
        .model
        .as_deref()
        .map(|model| format!("prem:{model}"))
        .unwrap_or_else(|| "prem:gateway".into());
    let details = &mut result.details;
    details.cpu_module = cpu.module_name().into();
    details.gpu_module = gpu.module_name().into();
    details.gpu_advertised = matches!(gpu, GpuReport::Nvidia(_));
    details.manifest = Some(manifest.clone());
    details.committed_gpu_count = manifest.init_data.as_ref().map(|init| init.gpus);
    details.model_workload_observation = details
        .model
        .as_deref()
        .map(|model| format!("{model} -> {}", manifest.workload_id));

    let manifest_postcard = bind::manifest_postcard(&manifest);
    let expected_cpu_nonce = bind::cpu_nonce(nonce, &manifest);
    crate::evidence::record_text(
        "prem-manifest-binding",
        "application/json",
        details.responses.first().map(|r| r.source_url.as_str()),
        &serde_json::json!({
            "manifest": manifest,
            "manifest_postcard_hex": hex::encode(&manifest_postcard),
            "expected_cpu_nonce_hex": hex::encode(expected_cpu_nonce),
            "derivation": "SHA-512(nonce || postcard(manifest)), 64 bytes",
        })
        .to_string(),
        BTreeMap::new(),
    );

    let mut parsed_cpu: Option<ParsedCpu> = None;
    let cpu_postcard = match &cpu {
        CpuReport::Tdx(quote_base64) => {
            parsed_cpu = appraise_tdx(
                result,
                quote_base64,
                &expected_cpu_nonce,
                &backend,
                &policy.tdx,
            )
            .await;
            bind::cpu_report_postcard_tdx(quote_base64)
        }
        CpuReport::Sev(quote) => {
            parsed_cpu =
                appraise_sev(result, quote, &expected_cpu_nonce, &backend, &policy.snp).await;
            bind::cpu_report_postcard_sev(quote)
        }
        CpuReport::Azr(_) => {
            stage_error(
                result,
                "cpu",
                VerifyError::Policy {
                    reason: "Prem returned an Azure (Azr) CPU report; no independent appraisal or \
                             binding exists for it, so the CPU evidence is unsupported"
                        .into(),
                },
            );
            Vec::new()
        }
    };

    match &gpu {
        GpuReport::Absent => {
            result.details.notes.push(
                "The report carries gpu: Absent — no GPU evidence was returned for this workload."
                    .into(),
            );
        }
        GpuReport::Nvidia(eat) => {
            match bind::cpu_report_postcard(&cpu).map(|postcard| bind::gpu_nonce(nonce, &postcard))
            {
                Ok(gpu_nonce) => {
                    crate::evidence::record_text(
                        "prem-gpu-nonce-derivation",
                        "application/json",
                        None,
                        &serde_json::json!({
                            "cpu_report_postcard_len": cpu_postcard.len(),
                            "cpu_report_postcard_sha256": hex::encode(Sha256::digest(&cpu_postcard)),
                            "gpu_nonce_hex": hex::encode(gpu_nonce),
                            "derivation": "SHA-512(nonce || postcard(cpu_report))[..32]",
                        })
                        .to_string(),
                        BTreeMap::new(),
                    );
                    match crate::nvidia::verify_detached_eat(client, eat, &gpu_nonce).await {
                        Ok(nvidia) => {
                            result.details.attested_gpu_count = Some(nvidia.gpus.len());
                            result.details.gpu_nonce_match = nvidia.nonce_matches;
                            result.details.gpu_verified = nvidia.appraisal_passed();
                            result.details.nvidia = Some(nvidia);
                        }
                        Err(error) => stage_error(result, "gpu", error),
                    }
                }
                Err(error) => stage_error(
                    result,
                    "gpu",
                    VerifyError::Policy {
                        reason: format!("GPU nonce cannot be derived: {error}"),
                    },
                ),
            }
        }
    }
    parsed_cpu
}

async fn appraise_trustbase(
    client: &reqwest::Client,
    pins: &trustbase::TrustbasePins,
    manifest: &PodManifest,
    parsed_cpu: Option<ParsedCpu>,
    result: &mut PremVerification,
    outcome: &mut Outcome,
) {
    let invariants: PremTdxReference = match serde_json::from_str(TDX_REFERENCE_JSON) {
        Ok(invariants) => invariants,
        Err(error) => {
            stage_error(
                result,
                "trustbase",
                VerifyError::Policy {
                    reason: format!("Invalid Prem TDX reference policy: {error}"),
                },
            );
            return;
        }
    };
    let snapshot = match fetch_trustbase(client, pins).await {
        Ok(snapshot) => snapshot,
        Err(error) => {
            outcome.provenance_failure = Some((error.is_transient(), error.to_string()));
            return;
        }
    };
    for file in snapshot
        .files
        .iter()
        .filter(|file| file.path.ends_with(".rego"))
    {
        outcome
            .observed_policies
            .insert(file.path.trim_start_matches('/').to_string(), file.sha256());
    }
    let provenance = match sigstore::trust::sigstore::SigstoreTrustRoot::new(None).await {
        Err(error) => {
            outcome.provenance_failure =
                Some((true, format!("sigstore trust root unavailable: {error}")));
            return;
        }
        Ok(trust_root) => trustbase::verify_trustbase_provenance(&snapshot, pins, trust_root).await,
    };
    let provenance = match provenance {
        Ok(provenance) => provenance,
        Err(error) if error.is_transient() => {
            outcome.provenance_failure = Some((true, error.to_string()));
            return;
        }
        Err(error) => {
            stage_error(result, "trustbase", error.clone());
            outcome.provenance_failure = Some((false, error.to_string()));
            return;
        }
    };
    result.details.notes.push(format!(
        "Trustbase release {}: measurements and policies bound to Prem's Sigstore bundle. {}",
        provenance.release_tag,
        trustbase::REKOR_NOTE
    ));
    result.details.trustbase = Some(provenance.clone());
    outcome.provenance = Some(provenance.clone());

    match parsed_cpu {
        Some(ParsedCpu::Tdx(fields)) => {
            let comparison = match tdx_claims(&fields) {
                None => Err("TDX quote fields are not valid hex".to_string()),
                Some(claims) => {
                    trustbase::tdx_allow(&provenance.measurements, manifest, &claims, &invariants)
                }
            };
            if let Ok(reference) = &comparison {
                result.details.measurements = reference.compared.clone();
            }
            // A mismatch is critical only on hardware this run verified; otherwise unproven.
            if result.details.cpu_verified {
                if let Err(reason) = &comparison {
                    stage_error(
                        result,
                        "cpu",
                        VerifyError::Policy {
                            reason: format!("Trustbase TDX policy: {reason}"),
                        },
                    );
                }
            }
            outcome.workload = Some(comparison);
        }
        Some(ParsedCpu::Sev(parsed)) => {
            let claims = trustbase::SevClaims {
                vmpl: parsed.vmpl,
                policy_debug_allowed: parsed.policy.debug_allowed(),
                policy_migrate_ma_allowed: parsed.policy.migrate_ma_allowed(),
                host_data: &parsed.host_data,
                measurement: &parsed.measurement,
            };
            let comparison = trustbase::sev_allow(&provenance.measurements, manifest, &claims);
            if let Ok(reference) = &comparison {
                result.details.measurements = reference.compared.clone();
            }
            if result.details.cpu_verified {
                if let Err(reason) = &comparison {
                    stage_error(
                        result,
                        "cpu",
                        VerifyError::Policy {
                            reason: format!("Trustbase SEV policy: {reason}"),
                        },
                    );
                }
            }
            outcome.workload = Some(comparison);
        }
        None => {}
    }
    // Describes this machine only once verified hardware matched the signed entry.
    if result.details.cpu_verified && matches!(outcome.workload, Some(Ok(_))) {
        let definition = fetch_definition(client, &provenance.measurements, manifest).await;
        if let Ok(definition) = &definition {
            result.details.committed_gpu_count = Some(definition.gpus);
        }
        outcome.definition = Some(definition);
    }
    if result.details.gpu_verified {
        if let Some(nvidia) = &result.details.nvidia {
            let claims = trustbase::NvidiaClaims {
                claims_version: nvidia.claims_version.as_deref(),
                overall_result: nvidia.overall_result,
                submod_set_consistent: nvidia.submod_set_consistent,
                gpus: &nvidia.gpus,
            };
            if let Err(reason) =
                trustbase::nvidia_allow(&provenance.measurements, manifest, &claims)
            {
                stage_error(
                    result,
                    "gpu",
                    VerifyError::Policy {
                        reason: format!("Trustbase NVIDIA policy: {reason}"),
                    },
                );
            }
        }
    }
}

async fn fetch_definition(
    client: &reqwest::Client,
    measurements: &serde_json::Value,
    manifest: &PodManifest,
) -> Result<trustbase::WorkloadDefinition, String> {
    let url = trustbase::definition_url(measurements, manifest)?;
    let response = fetch_evidence(
        client,
        None,
        &url,
        "prem-workload-definition",
        DEFINITION_LIMIT,
    )
    .await
    .map_err(|error| error.to_string())?;
    trustbase::workload_definition(measurements, manifest, &response.body)
}

enum ParsedCpu {
    Tdx(Box<crate::tdx::TdxVerificationResult>),
    Sev(Box<sev::firmware::guest::AttestationReport>),
}

async fn appraise_tdx(
    result: &mut PremVerification,
    quote_base64: &str,
    expected_cpu_nonce: &[u8; NONCE_BYTES],
    backend: &str,
    policy: &crate::policy::TdxPolicy,
) -> Option<ParsedCpu> {
    let quote = match report::decode_tdx_quote(quote_base64) {
        Ok(quote) => quote,
        Err(error) => {
            stage_error(result, "cpu", error);
            return None;
        }
    };
    let fields = match parse_tdx_report(&quote) {
        Ok(fields) => fields,
        Err(error) => {
            stage_error(result, "cpu", error);
            return None;
        }
    };
    result.details.cpu_nonce_match =
        hex::decode(&fields.report_data).is_ok_and(|report_data| report_data == expected_cpu_nonce);
    record_cpu_binding(
        "tdx",
        expected_cpu_nonce,
        &fields.report_data,
        result.details.cpu_nonce_match,
        &[],
    );
    if !result.details.cpu_nonce_match {
        stage_error(
            result,
            "cpu",
            VerifyError::NonceMismatch {
                expected: hex::encode(expected_cpu_nonce),
                actual: fields.report_data.clone(),
            },
        );
        return Some(ParsedCpu::Tdx(Box::new(fields)));
    }
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&expected_cpu_nonce[..32]);
    match crate::tdx::verify_tdx_quote(&quote, Some(&prefix), backend, policy).await {
        Ok(tdx) => {
            if let Err(error) = appraise_published_tdx_invariants(&tdx, policy) {
                stage_error(result, "cpu", error);
            } else {
                result.details.cpu_verified = true;
            }
            result.tdx = Some(tdx);
        }
        Err(error) => {
            if let Some(crate::error::RejectedEvidence::Tdx(tdx)) = error.rejected_evidence() {
                result.tdx = Some(tdx.clone());
            }
            stage_error(result, "cpu", error);
        }
    }
    Some(ParsedCpu::Tdx(Box::new(fields)))
}

async fn appraise_sev(
    result: &mut PremVerification,
    quote: &report::SevQuote,
    expected_cpu_nonce: &[u8; NONCE_BYTES],
    backend: &str,
    policy: &crate::policy::SnpPolicy,
) -> Option<ParsedCpu> {
    let raw = match report::reconstruct_raw_snp_report(quote) {
        Ok(raw) => raw,
        Err(error) => {
            stage_error(result, "cpu", error);
            return None;
        }
    };
    crate::evidence::record_bytes(
        "prem-snp-report-reconstructed",
        "application/vnd.amd.sev-snp.report",
        None,
        &raw,
        BTreeMap::from([
            (
                "derivation".to_string(),
                "reconstructed from the gateway's parsed JSON fields; exactness is proven by the VCEK signature".to_string(),
            ),
            ("backend_id".to_string(), backend.to_string()),
        ]),
    );
    let parsed = match crate::snp::parse_report(&raw) {
        Ok(parsed) => parsed,
        Err(error) => {
            stage_error(result, "cpu", error);
            return None;
        }
    };
    result.details.cpu_nonce_match = parsed.report_data.as_slice() == expected_cpu_nonce;
    record_cpu_binding(
        "sev",
        expected_cpu_nonce,
        &hex::encode(parsed.report_data),
        result.details.cpu_nonce_match,
        &raw,
    );
    if !result.details.cpu_nonce_match {
        stage_error(
            result,
            "cpu",
            VerifyError::NonceMismatch {
                expected: hex::encode(expected_cpu_nonce),
                actual: hex::encode(parsed.report_data),
            },
        );
        return Some(ParsedCpu::Sev(Box::new(parsed)));
    }
    match crate::snp::verify_snp_report(
        &raw,
        None,
        backend,
        policy,
        None,
        crate::snp::PlatformEndorsement::NotApplicable,
    )
    .await
    {
        Ok(snp) => {
            result.details.cpu_verified = true;
            result.snp = Some(snp);
        }
        Err(error) => {
            if let Some(crate::error::RejectedEvidence::Snp(snp)) = error.rejected_evidence() {
                result.snp = Some(snp.clone());
            }
            stage_error(result, "cpu", error);
        }
    }
    Some(ParsedCpu::Sev(Box::new(parsed)))
}

fn record_cpu_binding(
    tee: &str,
    expected: &[u8; 64],
    observed_hex: &str,
    matched: bool,
    raw: &[u8],
) {
    crate::evidence::record_text(
        "prem-cpu-nonce-binding",
        "application/json",
        None,
        &serde_json::json!({
            "tee": tee,
            "expected_report_data_hex": hex::encode(expected),
            "observed_report_data_hex": observed_hex,
            "matched_all_64_bytes": matched,
            "reconstructed_report_sha256": if raw.is_empty() { None } else { Some(hex::encode(Sha256::digest(raw))) },
        })
        .to_string(),
        BTreeMap::new(),
    );
}

async fn finalize(
    mut result: PremVerification,
    client: &reqwest::Client,
    pins: &trustbase::TrustbasePins,
    outcome: Outcome,
) -> Result<PremVerification, VerifyError> {
    let _ = client;
    result.details.stage_errors = result
        .verification_errors
        .iter()
        .chain(&result.transient_errors)
        .cloned()
        .collect();
    let mut checks = assurance_checks(&result.details, &outcome);
    if let Some(workload) = &outcome.workload {
        let catalog_release = outcome
            .provenance
            .as_ref()
            .map(|p| p.release_version.as_str());
        checks.push(workload_row(
            workload,
            result.details.cpu_verified,
            catalog_release,
        ));
        checks.push(model_row(
            result.details.model.as_deref(),
            outcome.definition.as_ref(),
        ));
    }
    checks.extend(trustbase::policy_currency_checks(
        outcome.provenance.as_ref(),
        &outcome.observed_policies,
        pins,
    ));
    result.details.checks = checks;
    if let Ok(summary) = serde_json::to_string(&result.details) {
        crate::evidence::record_text(
            "prem-appraisal-and-bindings",
            "application/json",
            Some(&result.details.source_url),
            &summary,
            BTreeMap::new(),
        );
    }
    Ok(result)
}

fn workload_row(
    workload: &Result<ReferenceMatch, String>,
    cpu_verified: bool,
    catalog_release: Option<&str>,
) -> PremAssuranceCheck {
    let url = format!("{}/measurements.json", trustbase::TRUSTBASE_BASE_URL);
    let catalog = catalog_release.unwrap_or("unknown");
    match workload {
        Ok(reference) if cpu_verified => PremAssuranceCheck {
            check: "workload_measurements".into(),
            status: "verified".into(),
            reason: format!(
                "The verified {} report's measurements match the signed Trustbase reference for workload {} release {} ({}); approved workload pin closed against Trustbase release {catalog}",
                reference.tee.to_uppercase(),
                reference.workload_id,
                reference.release_version,
                reference.reference,
            ),
            evidence_urls: vec![url],
            pinned_sha256: None,
            observed_sha256: None,
        },
        Ok(reference) => PremAssuranceCheck {
            check: "workload_measurements".into(),
            status: "unproven".into(),
            reason: format!(
                "Observed measurements equal the signed Trustbase reference {} for {} release {} (Trustbase {catalog}), but the CPU report is not verified hardware this run",
                reference.reference, reference.workload_id, reference.release_version
            ),
            evidence_urls: vec![url],
            pinned_sha256: None,
            observed_sha256: None,
        },
        Err(reason) if cpu_verified => PremAssuranceCheck {
            check: "workload_measurements".into(),
            status: "failed".into(),
            reason: format!("Observed measurements do not match any signed Trustbase reference (Trustbase {catalog}): {reason}"),
            evidence_urls: vec![url],
            pinned_sha256: None,
            observed_sha256: None,
        },
        Err(reason) => PremAssuranceCheck {
            check: "workload_measurements".into(),
            status: "unproven".into(),
            reason: format!(
                "Observed measurements do not match any signed Trustbase reference (Trustbase {catalog}), and the CPU report is not verified hardware this run: {reason}"
            ),
            evidence_urls: vec![url],
            pinned_sha256: None,
            observed_sha256: None,
        },
    }
}

fn model_row(
    requested: Option<&str>,
    definition: Option<&Result<trustbase::WorkloadDefinition, String>>,
) -> PremAssuranceCheck {
    let requested = requested.unwrap_or("no model");
    let (status, reason) = match definition {
        Some(Ok(definition)) => {
            let named = if definition.models.is_empty() { "no named model".into() } else { definition.models.join(", ") };
            if matches!(definition.models.as_slice(), [model] if trustbase::same_model(requested, model)) {
                ("verified", format!("The signed workload definition this hardware commits to mounts {named}, the requested model {requested}."))
            } else {
                ("unproven", format!("The signed workload definition this hardware commits to mounts {named}; this check could not match that to the requested model {requested}."))
            }
        }
        Some(Err(reason)) => ("unproven", format!("The signed workload definition could not be checked this run, so the requested model {requested} was not matched to it: {reason}")),
        None => ("unproven", format!("No verified hardware matched a signed workload this run, so the requested model {requested} was not matched to one.")),
    };
    PremAssuranceCheck {
        check: "workload_model".into(),
        status: status.into(),
        reason,
        evidence_urls: vec![format!(
            "{}/measurements.json",
            trustbase::TRUSTBASE_BASE_URL
        )],
        pinned_sha256: None,
        observed_sha256: None,
    }
}

pub(crate) fn parse_tdx_report(
    quote: &[u8],
) -> Result<crate::tdx::TdxVerificationResult, VerifyError> {
    let parsed = dcap_qvl::quote::Quote::parse(quote).map_err(|e| VerifyError::TdxQuote {
        reason: format!("Prem TDX quote does not parse: {e}"),
    })?;
    let td = crate::tdx::td_report_base(&parsed.report)?;
    Ok(crate::tdx::TdxVerificationResult {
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
        tcb_level: "parsed only; manufacturer verification is a separate step".into(),
        tcb_out_of_date: None,
        policy_rejection: None,
    })
}

fn tdx_claims(td: &crate::tdx::TdxVerificationResult) -> Option<trustbase::TdxClaims<'_>> {
    let bytes = |value: &str, len: usize| hex::decode(value).ok().filter(|v| v.len() == len);
    Some(trustbase::TdxClaims {
        mr_td: &td.mr_td,
        rtmr: [&td.rtmr0, &td.rtmr1, &td.rtmr2, &td.rtmr3],
        mr_config_id: &td.mr_config_id,
        td_attributes: bytes(&td.td_attributes, 8)?.try_into().ok()?,
        xfam: bytes(&td.xfam, 8)?.try_into().ok()?,
        tee_tcb_svn: bytes(&td.tee_tcb_svn, 16)?.try_into().ok()?,
        seam_attributes: bytes(&td.seam_attributes, 8)?.try_into().ok()?,
        mr_signer_seam: &td.mr_signer_seam,
        mr_owner: &td.mr_owner,
        mr_owner_config: &td.mr_owner_config,
    })
}

fn canonical_base(base: &str) -> Result<String, VerifyError> {
    let url = reqwest::Url::parse(base).map_err(|_| VerifyError::Decode {
        reason: "Invalid Prem gateway".into(),
    })?;
    if url.scheme() != "https"
        || url.host_str() != Some("gateway.prem.io")
        || url.port_or_known_default() != Some(443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.path() != "/" && !url.path().is_empty())
    {
        return Err(VerifyError::Policy {
            reason: "Prem evidence/credentials require the canonical HTTPS gateway root".into(),
        });
    }
    Ok(PREM_GATEWAY.into())
}

pub(crate) fn attest_url(base: &str, model: Option<&str>, nonce_hex: &str) -> String {
    let mut url = reqwest::Url::parse(base).expect("validated canonical base or local test URL");
    url.set_path("/attestation/attest");
    {
        let mut query = url.query_pairs_mut();
        if let Some(model) = model {
            query.append_pair("model", model);
        }
        query.append_pair("nonce", nonce_hex);
    }
    url.to_string()
}

fn http_client() -> Result<reqwest::Client, VerifyError> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .tls_info(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })
}

async fn fetch_evidence(
    client: &reqwest::Client,
    key: Option<&str>,
    url: &str,
    kind: &str,
    limit: u64,
) -> Result<CapturedResponse, VerifyError> {
    let mut request = client.get(url);
    if let Some(key) = key {
        request = request.bearer_auth(key);
    }
    let response = request.send().await.map_err(|e| VerifyError::Network {
        reason: format!("{kind}: {e}"),
    })?;
    let status = response.status();
    let headers = response.headers().clone();
    let leaf = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate())
        .map(|der| der.to_vec());
    let spki = leaf
        .as_ref()
        .and_then(|der| crate::tls::certificate_public_key_fp(der).ok());
    if let Some(leaf) = leaf {
        crate::evidence::record_bytes(
            "prem-same-response-tls-leaf",
            "application/pkix-cert",
            Some(url),
            &leaf,
            BTreeMap::from([(
                "scope".into(),
                "response-only; not inference-route proof".into(),
            )]),
        );
    }
    let observation = PremResponseObservation {
        source_url: url.into(),
        http_status: status.as_u16(),
        // Routing metadata: presence only, never the value.
        session_header_present: headers.contains_key("x-session-id"),
        same_response_tls_spki: spki,
    };
    let body = crate::evidence::bounded_response_body(response, limit).await?;
    crate::evidence::record_http_response(kind, url, status.as_u16(), &headers, &body);
    if let Ok(json) = serde_json::to_string(&observation) {
        crate::evidence::record_text(
            "prem-response-binding-observation",
            "application/json",
            Some(url),
            &json,
            BTreeMap::new(),
        );
    }
    if !status.is_success() {
        return Err(VerifyError::Network {
            reason: format!(
                "{kind} HTTP {status}; response artifact retained, not proof the API is absent"
            ),
        });
    }
    Ok(CapturedResponse { body, observation })
}

async fn fetch_trustbase(
    client: &reqwest::Client,
    pins: &trustbase::TrustbasePins,
) -> Result<TrustbaseSnapshot, VerifyError> {
    let client = client.clone();
    trustbase::fetch_trustbase(pins, move |kind, url, limit| {
        let client = client.clone();
        Box::pin(async move {
            fetch_evidence(&client, None, &url, kind, limit)
                .await
                .map(|response| response.body)
        })
    })
    .await
}

fn stage_error(result: &mut PremVerification, stage: &str, error: VerifyError) {
    let message = format!("{stage}: {error}");
    if error.is_transient() {
        result.transient_errors.push(message);
    } else {
        result.verification_errors.push(message);
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PremTdxReference {
    pub source_url: String,
    pub tee_tcb_svn_min: [u8; 16],
    pub tdattributes_allowed: [u8; 8],
    pub tdattributes_required: [u8; 8],
    pub xfam_allowed: [u8; 8],
}

pub(crate) fn appraise_published_tdx_invariants(
    td: &crate::tdx::TdxVerificationResult,
    policy: &crate::policy::TdxPolicy,
) -> Result<(), VerifyError> {
    let reference: PremTdxReference =
        serde_json::from_str(TDX_REFERENCE_JSON).map_err(|error| VerifyError::Policy {
            reason: format!("Invalid Prem TDX reference policy: {error}"),
        })?;
    appraise_tdx_with_reference(td, policy, &reference)
}

fn appraise_tdx_with_reference(
    td: &crate::tdx::TdxVerificationResult,
    policy: &crate::policy::TdxPolicy,
    reference: &PremTdxReference,
) -> Result<(), VerifyError> {
    let bad = |field: &str| VerifyError::Policy {
        reason: format!(
            "Prem published TDX invariant rejected: {field} ({})",
            reference.source_url
        ),
    };
    let decode = |value: &str, len: usize| hex::decode(value).ok().filter(|v| v.len() == len);
    let attrs: [u8; 8] = decode(&td.td_attributes, 8)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| bad("TDATTRIBUTES width"))?;
    let xfam: [u8; 8] = decode(&td.xfam, 8)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| bad("XFAM width"))?;
    if attrs[0] & 1 != 0 {
        return Err(bad("DEBUG must be off"));
    }
    crate::tdx::check_required_td_attributes(&attrs, &reference.tdattributes_required)?;
    for (got, mask) in [
        (&attrs, reference.tdattributes_allowed),
        (&xfam, reference.xfam_allowed),
    ] {
        if got.iter().zip(mask).any(|(v, mask)| *v & !mask != 0) {
            return Err(bad("allowed attribute/XFAM mask"));
        }
    }
    let svn = decode(&td.tee_tcb_svn, 16).ok_or_else(|| bad("TCB SVN width"))?;
    let configured = policy
        .minimum_tee_tcb_svn_bytes()
        .map_err(|_| bad("configured SVN"))?;
    if svn
        .iter()
        .zip(reference.tee_tcb_svn_min)
        .zip(configured)
        .any(|((actual, floor), configured)| *actual < floor || *actual < configured)
    {
        return Err(bad("component-wise TCB SVN floor"));
    }
    // MRCONFIGID is the Kata Init-Data digest: the signed Trustbase `initdata.mr_config_id`
    // binds it (tdx_allow), so it is not required to be zero here.
    for (name, value, width) in [
        ("MRSIGNERSEAM", &td.mr_signer_seam, 48),
        ("SEAMATTRIBUTES", &td.seam_attributes, 8),
        ("MROWNER", &td.mr_owner, 48),
        ("MROWNERCONFIG", &td.mr_owner_config, 48),
    ] {
        if decode(value, width).is_none_or(|v| v.iter().any(|b| *b != 0)) {
            return Err(bad(name));
        }
    }
    Ok(())
}

fn assurance_checks(details: &PremCheckDetails, outcome: &Outcome) -> Vec<PremAssuranceCheck> {
    let urls: Vec<String> = details
        .responses
        .iter()
        .map(|r| r.source_url.clone())
        .collect();
    let session_observed = details.responses.iter().any(|r| r.session_header_present);
    let row = |check: &str, status: &str, reason: String| PremAssuranceCheck {
        check: check.into(),
        status: status.into(),
        reason,
        evidence_urls: urls.clone(),
        pinned_sha256: None,
        observed_sha256: None,
    };
    let mut checks = vec![
        row(
            "cpu_hardware_tcb_and_published_policy",
            if details.cpu_verified {
                "verified"
            } else {
                "unproven"
            },
            if details.cpu_module == "none" {
                "No CPU attestation report was returned, so manufacturer verification, the 64-byte report_data binding and the published production invariants could not run.".to_string()
            } else {
                format!(
                    "Shared {} manufacturer verification, full 64-byte report_data equality with SHA-512(nonce || postcard(manifest)) and the published production invariants{}",
                    details.cpu_module.to_uppercase(),
                    if details.cpu_verified { " all passed" } else { " did not all complete" }
                )
            },
        ),
        row(
            "returned_gpu_evidence",
            if details.gpu_verified {
                "verified"
            } else {
                "unproven"
            },
            if details.gpu_advertised {
                "Every returned detached GPU requires NVIDIA signature, issuer/time/nonce, set/digest and full NRAS security claims; missing evidence never passes.".to_string()
            } else if details.cpu_module == "none" {
                "No attestation report was returned, so there was no GPU evidence to appraise."
                    .to_string()
            } else {
                "The unified report carried gpu: Absent; no GPU evidence was returned to appraise."
                    .to_string()
            },
        ),
    ];
    let trustbase_url = format!("{}/provenance.sigstore.json", trustbase::TRUSTBASE_BASE_URL);
    checks.push(match &outcome.provenance {
        Some(p) => PremAssuranceCheck {
            check: "trustbase_provenance".into(),
            status: "verified".into(),
            reason: format!(
                "Sigstore bundle verified for {}; measurements.json, policies.json and the three Rego files match their signed subject digests. {}",
                p.signing_identity, p.rekor_note
            ),
            evidence_urls: vec![trustbase_url],
            pinned_sha256: None,
            observed_sha256: None,
        },
        None => {
            let (transient, reason) = outcome
                .provenance_failure
                .as_ref()
                .map(|(transient, reason)| (*transient, reason.clone()))
                .unwrap_or((true, "Trustbase was not fetched this run".into()));
            PremAssuranceCheck {
                check: "trustbase_provenance".into(),
                status: if transient { "unproven" } else { "failed" }.into(),
                reason: format!("Trustbase provenance not established: {reason}"),
                evidence_urls: vec![trustbase_url],
                pinned_sha256: None,
                observed_sha256: None,
            }
        }
    });
    checks.push(row(
        "cpu_to_gpu_binding",
        if details.gpu_nonce_match { "verified" } else { "unproven" },
        if details.gpu_nonce_match {
            format!(
                "The GPU nonce SHA-512(nonce || postcard({} report))[..32] is echoed by the signed overall EAT and every GPU token, binding the GPU evidence to this CPU report.",
                details.cpu_module
            )
        } else {
            "No GPU token echoed the nonce derived from the CPU report; the CPU and GPU evidence are not cryptographically linked.".to_string()
        },
    ));
    let attested = details
        .attested_gpu_count
        .filter(|_| details.gpu_verified)
        .and_then(|count| u64::try_from(count).ok());
    let committed = details.committed_gpu_count.filter(|_| details.cpu_verified);
    let manifest = details
        .manifest
        .as_ref()
        .and_then(|m| m.init_data.as_ref())
        .map(|init| init.gpus);
    let (status, reason) = match (committed, attested) {
        (Some(committed), _) if manifest.is_some_and(|gpus| gpus != committed) => (
            "failed",
            format!("The manifest states {} GPU(s) but the workload's signed Init-Data commits to {committed}.", manifest.unwrap_or_default()),
        ),
        (Some(committed), Some(attested)) => (
            if attested == committed { "verified" } else { "failed" },
            format!("Attested {attested} GPU(s) against the {committed} the workload's Init-Data commits to."),
        ),
        _ => ("unproven", "The attested GPU count was not checked against the workload Init-Data this run.".to_string()),
    };
    checks.push(row("gpu_count_commitment", status, reason));
    checks.push(row(
        "channel_binding",
        if details.cpu_nonce_match && details.cpu_module != "none" { "not_exposed" } else { "unproven" },
        "report_data commits the verifier nonce and the pod manifest only; no attested TLS/key commitment is exposed, so the inference channel is not enclave-bound and Cloudflare's edge certificate is not an enclave key. Prem's SDK (2.2.0) encrypts to a key it fetches from conf-engine.prem.io without comparing it with this evidence.".to_string(),
    ));
    checks.push(row(
        "model_and_inference_route",
        "unproven",
        format!(
            "x-session-id header observed={session_observed}; header presence and a model query are not signed routing proof. Observed only: {}. No inference was sent and no same-inference-connection binding was exposed.",
            details
                .model_workload_observation
                .as_deref()
                .unwrap_or("no workload reported, because no attestation report was returned")
        ),
    ));
    checks.push(row(
        "session_header",
        "not_a_receipt",
        format!("x-session-id presence observed={session_observed}; it is routing metadata, not a receipt, and its value is never stored."),
    ));
    checks.push(row(
        "exact_serving_gpu_set",
        "unproven",
        format!(
            "The NVIDIA EAT covers the {} returned GPU(s) only; the physical serving inventory, scheduler and per-request GPU assignment are unproven.",
            details.attested_gpu_count.map(|n| n.to_string()).unwrap_or_else(|| "0".into())
        ),
    ));
    checks.push(row(
        "untrusted_hypervisor",
        "unproven",
        "The host and its hypervisor (Kata Containers and QEMU, per Prem's documentation) stay untrusted; measurements prove the guest image, not the host.".to_string(),
    ));
    checks.push(row(
        "rekor_inclusion",
        "unproven",
        format!("{} Rekor inclusion is not verified.", trustbase::REKOR_NOTE),
    ));
    checks.push(row(
        "mrseam_rtmr3_unpinned",
        "unproven",
        "Prem's signed Trustbase references carry no MRSEAM or RTMR3 value; only MRSIGNERSEAM is required to be zero and RTMR3 is recorded, not appraised.".to_string(),
    ));
    checks
}

#[cfg(test)]
#[path = "prem_tests.rs"]
mod tests;
