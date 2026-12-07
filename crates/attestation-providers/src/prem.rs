//! Prem transport and appraisal, using shared Intel/AMD/NVIDIA verifiers.
//! Hardware evidence is distinct from workload, channel and inference-route proof.
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use serde_json::Value;
use std::collections::BTreeMap;
use crate::{error::VerifyError, policy::Policy};
pub use crate::nvidia::{DetachedEatAppraisal as PremNvidiaVerificationResult, GpuAppraisal as PremGpuVerificationResult};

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
}
impl PremCheckDetails {
    /// Authentic returned CPU/GPU evidence, not proof of a common TD or inference route.
    pub fn hardware_satisfied(&self) -> bool { self.cpu_verified && self.gpu_verified }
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
    pub documented_baseline: String,
    pub matches_documented_baseline: bool,
    pub approved_workload_binding: bool,
}
#[derive(Debug, Clone, Serialize)]
pub struct PremResponseObservation {
    pub source_url: String,
    pub http_status: u16,
    pub session_header_present: bool,
    pub same_response_tls_spki: Option<String>,
}
#[derive(Debug)]
struct CapturedResponse { body: Vec<u8>, observation: PremResponseObservation }

pub async fn verify(base_url: &str, model: Option<&str>, api_key: Option<&str>, policy: &Policy)
    -> Result<PremVerification, VerifyError> {
    let key = api_key.map(str::trim).filter(|key| !key.is_empty());
    if model.is_some() && key.is_none() {
        return Err(VerifyError::Policy { reason: "PREM_API_KEY required for per-model evidence; keyless gateway evidence cannot prove model scope".into() });
    }
    let base = canonical_base(base_url)?;
    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30))
        .tls_info(true).redirect(reqwest::redirect::Policy::none()).build()
        .map_err(|e| VerifyError::Network { reason: e.to_string() })?;
    let modules_url = attestation_url(&base, "modules", model, None);
    let modules = fetch_evidence(&client, key, &modules_url, "prem-modules", 64 * 1024).await?;
    let advertised: Value = serde_json::from_slice(&modules.body)
        .map_err(|e| VerifyError::Decode { reason: format!("Prem modules JSON: {e}") })?;
    let cpu = advertised.get("cpu").and_then(Value::as_str)
        .ok_or_else(|| VerifyError::Decode { reason: "Prem module discovery has no CPU module".into() })?.to_ascii_lowercase();
    let gpu = advertised.get("gpu").and_then(Value::as_str).unwrap_or("none").to_ascii_lowercase();
    let mut result = PremVerification {
        snp: None, tdx: None, transient_errors: vec![], verification_errors: vec![],
        details: PremCheckDetails {
            cpu_module: cpu.clone(), gpu_module: gpu.clone(), cpu_verified: false,
            gpu_advertised: advertised.get("gpu").is_some_and(|v| !v.is_null()),
            gpu_verified: false, cpu_nonce_match: false, gpu_nonce_match: false, nvidia: None,
            stage_errors: vec![], model: model.map(str::to_owned), source_url: modules_url,
            notes: vec![
                "Prem's closed-source KVM hypervisor remains untrusted under its security model.".into(),
                "NVIDIA device-root, certificate, OCSP and RIM appraisal is delegated to NRAS; every signed returned GPU result is independently checked, not a provider verdict.".into(),
                "Separate CPU and GPU requests/nonces do not cryptographically bind the GPU set to this TD or prove which devices served inference.".into(),
                "A gateway x-session-id header is routing metadata only; its value is never stored and no inference or paid request is made.".into(),
                "Cloudflare-edge TLS, even on the evidence response connection, is not an enclave-bound inference channel.".into(),
            ], checks: vec![], measurements: vec![], responses: vec![modules.observation],
        },
    };
    crate::evidence::record_text("prem-published-policy-references", "application/json", None,
        include_str!("../../attestation-verifier/policies/prem/tdx-reference.json"), BTreeMap::new());
    let mut cpu_nonce = [0u8; 64]; rand::thread_rng().fill_bytes(&mut cpu_nonce);
    let backend = model.map(|m| format!("prem:{m}")).unwrap_or_else(|| "prem:gateway".into());
    if cpu == "tdx" || cpu == "sev" {
        let url = attestation_url(&base, &cpu, model, Some(&hex::encode(cpu_nonce)));
        match fetch_evidence(&client, key, &url, "prem-cpu-evidence", 4 * 1024 * 1024).await {
            Ok(response) => {
                result.details.responses.push(response.observation);
                if cpu == "tdx" {
                    let mut prefix = [0u8; 32]; prefix.copy_from_slice(&cpu_nonce[..32]);
                    match crate::tdx::verify_tdx_quote(&response.body, Some(&prefix), &backend, &policy.tdx).await {
                        Ok(tdx) => {
                            result.details.cpu_nonce_match = nonce_binds_full_challenge(&tdx.report_data, &cpu_nonce);
                            result.details.measurements = workload_comparison(&tdx);
                            if !result.details.cpu_nonce_match {
                                stage_error(&mut result, "cpu", VerifyError::Policy { reason: "TDX report_data does not echo the complete 64-byte verifier nonce".into() });
                            } else if let Err(error) = appraise_published_tdx_invariants(&tdx, &policy.tdx) {
                                stage_error(&mut result, "cpu", error);
                            } else { result.details.cpu_verified = true; }
                            result.tdx = Some(tdx);
                        }
                        Err(error) => stage_error(&mut result, "cpu", error),
                    }
                } else {
                    match crate::snp::verify_snp_report(&response.body, None, &backend, &policy.snp, None, crate::snp::PlatformEndorsement::NotApplicable).await {
                        Ok(snp) => {
                            result.details.cpu_nonce_match = nonce_binds_full_challenge(&snp.report_data, &cpu_nonce);
                            result.details.cpu_verified = result.details.cpu_nonce_match;
                            if !result.details.cpu_nonce_match {
                                stage_error(&mut result, "cpu", VerifyError::Policy { reason: "SNP report_data does not echo the complete 64-byte verifier nonce".into() });
                            }
                            result.snp = Some(snp);
                        }
                        Err(error) => stage_error(&mut result, "cpu", error),
                    }
                }
            }
            Err(error) => stage_error(&mut result, "cpu", error),
        }
    } else {
        stage_error(&mut result, "cpu", VerifyError::Policy { reason: format!("No independent appraisal for advertised Prem CPU module {cpu}") });
    }
    if gpu != "none" && gpu != "nvidia" {
        stage_error(&mut result, "gpu", VerifyError::Policy {
            reason: format!("No independent appraisal for advertised Prem GPU module {gpu}"),
        });
    }
    // Discovery is unsigned, so a null or omitted GPU module cannot waive the GPU evidence fetch.
    let mut gpu_nonce = [0u8; 32]; rand::thread_rng().fill_bytes(&mut gpu_nonce);
    let gpu_url = attestation_url(&base, "nvidia", model, Some(&hex::encode(gpu_nonce)));
    match fetch_evidence(&client, key, &gpu_url, "prem-nvidia-eat", 8 * 1024 * 1024).await {
        Ok(response) => {
            result.details.responses.push(response.observation);
            match std::str::from_utf8(&response.body) {
                Ok(eat) => match crate::nvidia::verify_detached_eat(&client, eat, &gpu_nonce).await {
                    Ok(nvidia) => {
                        result.details.gpu_nonce_match = nvidia.nonce_matches;
                        result.details.gpu_verified = nvidia.appraisal_passed();
                        result.details.nvidia = Some(nvidia);
                    }
                    Err(error) => stage_error(&mut result, "gpu", error),
                },
                Err(_) => stage_error(&mut result, "gpu", VerifyError::Decode { reason: "Prem NVIDIA EAT is not UTF-8".into() }),
            }
        }
        Err(error) => stage_error(&mut result, "gpu", error),
    }
    result.details.stage_errors = result.verification_errors.iter().chain(&result.transient_errors).cloned().collect();
    result.details.checks = assurance_checks(&result.details);
    result.details.checks.extend(published_policy_currency(&client).await);
    if let Ok(summary) = serde_json::to_string(&result.details) {
        crate::evidence::record_text("prem-appraisal-and-bindings", "application/json", Some(&base), &summary, BTreeMap::new());
    }
    Ok(result)
}

fn canonical_base(base: &str) -> Result<String, VerifyError> {
    let url = reqwest::Url::parse(base).map_err(|_| VerifyError::Decode { reason: "Invalid Prem gateway".into() })?;
    if url.scheme() != "https" || url.host_str() != Some("gateway.prem.io")
        || url.port_or_known_default() != Some(443) || !url.username().is_empty()
        || url.password().is_some() || url.query().is_some() || url.fragment().is_some()
        || (url.path() != "/" && !url.path().is_empty()) {
        return Err(VerifyError::Policy { reason: "Prem evidence/credentials require the canonical HTTPS gateway root".into() });
    }
    Ok("https://gateway.prem.io".into())
}
fn attestation_url(base: &str, endpoint: &str, model: Option<&str>, nonce: Option<&str>) -> String {
    let mut url = reqwest::Url::parse(base).expect("validated canonical base or local test URL");
    url.set_path(&format!("/attestation/{endpoint}"));
    { let mut query = url.query_pairs_mut();
      if let Some(model) = model { query.append_pair("model", model); }
      if let Some(nonce) = nonce { query.append_pair("nonce", nonce); }
    }
    url.to_string()
}
async fn fetch_evidence(client: &reqwest::Client, key: Option<&str>, url: &str, kind: &str, limit: u64)
    -> Result<CapturedResponse, VerifyError> {
    let mut request = client.get(url);
    if let Some(key) = key { request = request.bearer_auth(key); }
    let response = request.send().await.map_err(|e| VerifyError::Network { reason: format!("{kind}: {e}") })?;
    let status = response.status(); let headers = response.headers().clone();
    let leaf = response.extensions().get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate()).map(|der| der.to_vec());
    let spki = leaf.as_ref().and_then(|der| crate::tls::certificate_public_key_fp(der).ok());
    if let Some(leaf) = leaf {
        crate::evidence::record_bytes("prem-same-response-tls-leaf", "application/pkix-cert", Some(url), &leaf,
            BTreeMap::from([("scope".into(), "response-only; not inference-route proof".into())]));
    }
    let observation = PremResponseObservation {
        source_url: url.into(), http_status: status.as_u16(),
        session_header_present: headers.contains_key("x-session-id"), same_response_tls_spki: spki,
    };
    let body = crate::evidence::bounded_response_body(response, limit).await?;
    crate::evidence::record_http_response(kind, url, status.as_u16(), &headers, &body);
    if let Ok(json) = serde_json::to_string(&observation) {
        crate::evidence::record_text("prem-response-binding-observation", "application/json", Some(url), &json, BTreeMap::new());
    }
    if !status.is_success() {
        return Err(VerifyError::Network { reason: format!("{kind} HTTP {status}; response artifact retained, not proof API is absent") });
    }
    Ok(CapturedResponse { body, observation })
}
fn stage_error(result: &mut PremVerification, stage: &str, error: VerifyError) {
    let message = format!("{stage}: {error}");
    if error.is_transient() { result.transient_errors.push(message); }
    else { result.verification_errors.push(message); }
}
fn nonce_binds_full_challenge(report_data: &str, nonce: &[u8; 64]) -> bool {
    hex::decode(report_data).is_ok_and(|bytes| bytes.as_slice() == nonce)
}

async fn published_policy_currency(client: &reqwest::Client) -> Vec<PremAssuranceCheck> {
    let reference: Value = serde_json::from_str(include_str!("../../attestation-verifier/policies/prem/tdx-reference.json"))
        .expect("checked-in published reference JSON");
    let mut checks = Vec::new();
    for (name, hash_field) in [("tdx", "source_sha256"), ("nvidia", "nvidia_policy_sha256")] {
        let url = format!("https://raw.githubusercontent.com/prem-research/confidential-policies/main/{name}/policy.rego");
        // No Prem credentials are sent to GitHub.
        let fetched = fetch_evidence(client, None, &url, &format!("prem-current-{name}-policy"), 256 * 1024).await;
        checks.push(policy_currency_check(&url, reference[hash_field].as_str().unwrap_or(""),
            fetched.as_ref().map(|response| response.body.as_slice()).map_err(ToString::to_string)));
    }
    checks
}
fn policy_currency_check(url: &str, pinned: &str, fetched: Result<&[u8], String>) -> PremAssuranceCheck {
    let (status, reason, observed) = match fetched {
        Ok(body) => {
            let hash = hex::encode(Sha256::digest(body));
            if !hex::decode(pinned).is_ok_and(|bytes| bytes.len() == 32) {
                ("unproven", format!("{url}: invalid pinned SHA-256; current policy cannot be appraised"), Some(hash))
            } else if hash.eq_ignore_ascii_case(pinned) {
                ("verified", format!("{url}: current published policy matches pinned SHA-256 {pinned}"), Some(hash))
            } else {
                ("drift", format!("{url}: published policy drift; pinned SHA-256 {pinned}, observed SHA-256 {hash}; pinned appraisal remains in force"), Some(hash))
            }
        }
        Err(error) => ("unproven", format!("{url}: current published policy unavailable: {error}"), None),
    };
    PremAssuranceCheck { check: "published_policy_current".into(), status: status.into(), reason,
        evidence_urls: vec![url.into()], pinned_sha256: Some(pinned.into()), observed_sha256: observed }
}

#[derive(Clone, Deserialize)]
struct PremTdxReference {
    source_url: String,
    tee_tcb_svn_min: [u8; 16],
    tdattributes_allowed: [u8; 8],
    tdattributes_required: [u8; 8],
    xfam_allowed: [u8; 8],
}
fn appraise_published_tdx_invariants(td: &crate::tdx::TdxVerificationResult, policy: &crate::policy::TdxPolicy)
    -> Result<(), VerifyError> {
    let reference: PremTdxReference = serde_json::from_str(include_str!("../../attestation-verifier/policies/prem/tdx-reference.json"))
        .map_err(|error| VerifyError::Policy { reason: format!("Invalid Prem TDX reference policy: {error}") })?;
    appraise_tdx_with_reference(td, policy, &reference)
}
fn appraise_tdx_with_reference(td: &crate::tdx::TdxVerificationResult, policy: &crate::policy::TdxPolicy,
    reference: &PremTdxReference) -> Result<(), VerifyError> {
    let bad = |field: &str| VerifyError::Policy { reason: format!("Prem published TDX invariant rejected: {field} ({})", reference.source_url) };
    let decode = |value: &str, len: usize| hex::decode(value).ok().filter(|v| v.len() == len);
    let attrs: [u8; 8] = decode(&td.td_attributes, 8).and_then(|v| v.try_into().ok()).ok_or_else(|| bad("TDATTRIBUTES width"))?;
    let xfam: [u8; 8] = decode(&td.xfam, 8).and_then(|v| v.try_into().ok()).ok_or_else(|| bad("XFAM width"))?;
    if attrs[0] & 1 != 0 { return Err(bad("DEBUG must be off")); }
    crate::tdx::check_required_td_attributes(&attrs, &reference.tdattributes_required)?;
    for (got, mask) in [(&attrs, reference.tdattributes_allowed), (&xfam, reference.xfam_allowed)] {
        if got.iter().zip(mask).any(|(v, mask)| *v & !mask != 0) { return Err(bad("allowed attribute/XFAM mask")); }
    }
    let svn = decode(&td.tee_tcb_svn, 16).ok_or_else(|| bad("TCB SVN width"))?;
    let configured = policy.minimum_tee_tcb_svn_bytes().map_err(|_| bad("configured SVN"))?;
    if svn.iter().zip(reference.tee_tcb_svn_min).zip(configured)
        .any(|((actual, floor), configured)| *actual < floor || *actual < configured) { return Err(bad("component-wise TCB SVN floor")); }
    for (name, value, width) in [
        ("MRSIGNERSEAM", &td.mr_signer_seam, 48), ("SEAMATTRIBUTES", &td.seam_attributes, 8),
        ("MRCONFIGID", &td.mr_config_id, 48), ("MROWNER", &td.mr_owner, 48), ("MROWNERCONFIG", &td.mr_owner_config, 48),
    ] {
        if decode(value, width).is_none_or(|v| v.iter().any(|b| *b != 0)) { return Err(bad(name)); }
    }
    Ok(())
}
fn workload_comparison(td: &crate::tdx::TdxVerificationResult) -> Vec<PremMeasurement> {
    let reference: Value = serde_json::from_str(include_str!("../../attestation-verifier/policies/prem/tdx-reference.json"))
        .expect("checked-in published baseline JSON");
    [("mrtd", &td.mr_td), ("mrseam", &td.mr_seam), ("rtmr0", &td.rtmr0),
        ("rtmr1", &td.rtmr1), ("rtmr2", &td.rtmr2), ("rtmr3", &td.rtmr3)]
        .into_iter().map(|(name, observed)| {
            let baseline = reference["documented_baseline"][name].as_str().unwrap_or("").to_string();
            PremMeasurement { field: name.into(), observed: observed.clone(),
                matches_documented_baseline: !baseline.is_empty() && observed.eq_ignore_ascii_case(&baseline),
                documented_baseline: baseline, approved_workload_binding: false }
        }).collect()
}
fn assurance_checks(details: &PremCheckDetails) -> Vec<PremAssuranceCheck> {
    let urls: Vec<String> = details.responses.iter().map(|r| r.source_url.clone()).collect();
    let session_observed = details.responses.iter().any(|r| r.session_header_present);
    [
        ("cpu_hardware_tcb_and_published_policy", if details.cpu_verified { "verified" } else { "unproven" }, "Shared manufacturer verification plus fresh full report-data echo and published TDX invariants; failures/outages are retained separately.".to_string()),
        ("returned_gpu_evidence", if details.gpu_verified { "verified" } else { "unproven" }, "Every returned detached GPU requires NVIDIA signature, issuer/time/nonce, set/digest and full NRAS security claims. Missing evidence/502 never passes.".into()),
        ("workload_measurements", "unproven", "Observed MRTD/MRSEAM/RTMRs are compared with the published illustrative baseline; it is explicitly unpinned, not a release/model-approved reference. Mismatches are recorded, not silently whitelisted.".into()),
        ("tdx_key_or_tls_commitment", if details.cpu_module == "tdx" && details.cpu_nonce_match { "not_exposed" } else { "unproven" }, "This TDX endpoint echoes all 64 verifier-challenge bytes in report_data; it exposes no separate attested key/certificate commitment. Cloudflare TLS is not an enclave key.".into()),
        ("model_and_inference_route", "unproven", format!("x-session-id header observed={session_observed}; header presence and a model query are not signed routing proof. No inference was sent and no same-inference-connection binding was exposed.")),
        ("cpu_to_gpu_binding", "unproven", "CPU quote and GPU EAT are independent requests with independent nonces, with no joint cryptographic statement.".into()),
        ("exact_serving_gpu_set", "unproven", "EAT set equality covers every declared/returned GPU, not the complete physical serving inventory or scheduler/request assignment.".into()),
    ].into_iter().map(|(check, status, reason)| PremAssuranceCheck { check: check.into(), status: status.into(), reason, evidence_urls: urls.clone(), pinned_sha256: None, observed_sha256: None }).collect()
}

#[cfg(test)]
#[path = "prem_tests.rs"]
mod tests;
