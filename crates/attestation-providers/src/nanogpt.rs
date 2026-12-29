//! NanoGPT TEE attestation verification.
//! Responses come in three shapes: Tinfoil format, dstack two-layer, relayed Chutes evidence.

use base64::Engine;
use flate2::read::GzDecoder;
use rand::Rng;
use serde::Deserialize;
use std::io::Read;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::chutes::{chutes_expected_report_data, ChutesE2eInstancesResponse};
use crate::error::VerifyError;
use crate::policy::Policy;

const NANOGPT_RETRY_LIMIT: u8 = 3;
const TINFOIL_NONCE_UNSUPPORTED: &str = "Fresh nonce-bound attestation is not available for Tinfoil via this endpoint. Use the official Tinfoil verification flow for freshness guarantees.";
const REDPILL_ACI_DOMAIN: &str = "api.redpill.ai";

const CHUTES_PUBLIC_LIST_URL: &str = "https://api.chutes.ai/chutes/?limit=500&include_public=true";
const CHUTES_PUBLIC_LIST_MAX_BYTES: u64 = 4 * 1024 * 1024;
const CHUTES_PUBLIC_LIST_MAX_ITEMS: usize = 5000;
const CHUTES_E2E_INSTANCES_URL: &str = "https://api.chutes.ai/e2e/instances";
const CHUTES_EVIDENCE_MAX_ITEMS: usize = 32;

type RedpillAciCache = Mutex<Option<Result<crate::aci::EndpointVerification, String>>>;
static REDPILL_ACI_VERIFICATION: OnceLock<RedpillAciCache> = OnceLock::new();

type ChutesPublicListCache = Mutex<Option<Result<Vec<ChutesPublicChute>, String>>>;
static CHUTES_PUBLIC_LIST: OnceLock<ChutesPublicListCache> = OnceLock::new();

#[derive(Debug, serde::Serialize)]
pub struct NanogptTinfoilResult {
    pub model: String,
    pub format: String,
    pub tdx: Option<crate::tdx::TdxVerificationResult>,
    pub snp: Option<crate::snp::SnpVerificationResult>,
    pub tls_fingerprint: Option<String>,
    pub tls_matches_attested_key: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_endpoint: Option<crate::tls::TlsEndpoint>,
    pub source_url: String,
}

pub type NanogptDstackResult = crate::venice::DstackVerificationResult;

#[derive(Debug, serde::Serialize)]
pub enum NanogptGpuAppraisal {
    NotAttempted,
    Verified,
    Unavailable(String),
    Rejected(String),
}

#[derive(Debug, serde::Serialize)]
pub struct NanogptChutesEvidenceResult {
    pub model: String,
    pub chute_name: Option<String>,
    pub chute_id: Option<String>,
    pub instance_id: String,
    pub evidence_count: usize,
    pub processed_count: usize,
    pub gpu_evidence_count: usize,
    pub tdx: Option<crate::tdx::TdxVerificationResult>,
    pub nvidia: Option<crate::nvidia::NvidiaVerificationResult>,
    pub gpu_appraisal: NanogptGpuAppraisal,
    pub report_data_binds_nonce: Option<bool>,
    /// Whether the quote binds `sha256(item.nonce || item.e2e_pubkey)` for the provider's own
    /// nonce. True still proves nothing about the verifier's challenge.
    pub own_nonce_binding: Option<bool>,
    pub e2ee_public_key: Option<String>,
    pub e2ee_key_algo: Option<String>,
    pub source_url: String,
}

#[derive(Debug, serde::Serialize)]
pub enum NanogptResult {
    Tinfoil(Box<NanogptTinfoilResult>),
    Dstack(Box<NanogptDstackResult>),
    ChutesEvidence(Box<NanogptChutesEvidenceResult>),
}

#[derive(Debug, Deserialize)]
struct TinfoilFormatResponse {
    format: String,
    body: String,
}

#[derive(Debug, Deserialize)]
struct DstackFormatResponse {
    #[allow(dead_code)]
    attestation_type: Option<String>,
    signing_address: Option<String>,
    #[allow(dead_code)]
    signing_algo: Option<String>,
    signing_public_key: Option<String>,
    intel_quote: Option<String>,
    nvidia_payload: Option<String>,
    request_nonce: Option<String>,
    #[serde(rename = "nonce")]
    nonce: Option<String>,
    info: Option<CommonInfo>,
    compose_manager_attestation: Option<ComposeManagerAttestation>,
    #[allow(dead_code)]
    gateway_attestation: Option<GatewayAttestation>,
    model_attestations: Option<Vec<ModelAttestation>>,
    all_attestations: Option<Vec<ModelAttestation>>,
}

#[derive(Debug, Deserialize)]
struct GatewayAttestation {
    #[allow(dead_code)]
    signing_address: Option<String>,
    #[allow(dead_code)]
    signing_algo: Option<String>,
    #[allow(dead_code)]
    intel_quote: Option<String>,
    #[allow(dead_code)]
    event_log: Option<serde_json::Value>,
    #[allow(dead_code)]
    report_data: Option<String>,
    #[allow(dead_code)]
    request_nonce: Option<String>,
    #[allow(dead_code)]
    info: Option<serde_json::Value>,
    #[allow(dead_code)]
    vpc: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ModelAttestation {
    model_name: Option<String>,
    #[allow(dead_code)]
    signing_address: Option<String>,
    #[allow(dead_code)]
    signing_algo: Option<String>,
    #[allow(dead_code)]
    signing_public_key: Option<String>,
    request_nonce: Option<String>,
    #[serde(rename = "nonce")]
    nonce: Option<String>,
    intel_quote: Option<String>,
    nvidia_payload: Option<String>,
    #[allow(dead_code)]
    gpu_evidence: Option<Vec<serde_json::Value>>,
    #[allow(dead_code)]
    event_log: Option<serde_json::Value>,
    info: Option<CommonInfo>,
    compose_manager_attestation: Option<ComposeManagerAttestation>,
    #[allow(dead_code)]
    ohttp_attestation: Option<serde_json::Value>,
    #[allow(dead_code)]
    ohttp_key_config: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct CommonInfo {
    app_name: Option<String>,
    app_id: Option<String>,
    #[allow(dead_code)]
    #[serde(rename = "app_cert")]
    _app_cert: Option<String>,
    #[allow(dead_code)]
    tcb_info: Option<serde_json::Value>,
    #[allow(dead_code)]
    compose_hash: Option<String>,
    #[allow(dead_code)]
    os_image_hash: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct ComposeManagerAttestation {
    actions: Option<serde_json::Value>,
    actions_hash: Option<String>,
    #[allow(dead_code)]
    nonce: Option<String>,
    #[allow(dead_code)]
    quote: Option<String>,
    #[allow(dead_code)]
    report_data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChutesEvidenceRelayResponse {
    evidence: Vec<ChutesEvidenceRelayItem>,
    #[serde(default)]
    #[allow(dead_code)]
    failed_instance_ids: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    excluded_instance_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ChutesEvidenceRelayItem {
    #[allow(dead_code)]
    tee_type: Option<String>,
    quote: String,
    #[serde(default)]
    gpu_evidence: Vec<serde_json::Value>,
    instance_id: String,
    #[serde(flatten)]
    bound: crate::chutes::ChutesQuoteBoundEvidence,
}

#[derive(Debug, Clone, Deserialize)]
struct ChutesPublicChute {
    chute_id: String,
    name: String,
    #[serde(default)]
    tee: bool,
}

#[derive(Debug, Deserialize)]
struct ChutesPublicListResponse {
    items: Vec<ChutesPublicChute>,
}

pub async fn verify(
    model: &str,
    api_key: &str,
    chutes_api_key: Option<&str>,
    policy: &Policy,
) -> Result<NanogptResult, VerifyError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // Never follow redirects on a credential-bearing request.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;

    let mut nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut nonce);
    let nonce = hex::encode(nonce);
    let url = nanogpt_attestation_url(model, &nonce);
    let mut source_url = url.clone();

    log::info!("[nanogpt] Fetching attestation for {} from {}", model, url);

    let mut resp = fetch_nanogpt_attestation(&client, &url, api_key, model).await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let headers = resp.headers().clone();
        let body_bytes = crate::evidence::bounded_response_body(resp, 256 * 1024)
            .await
            .unwrap_or_default();
        crate::evidence::record_http_response(
            "provider-http-error-response",
            &source_url,
            status.as_u16(),
            &headers,
            &body_bytes,
        );
        let body = String::from_utf8_lossy(&body_bytes);
        if should_retry_without_nonce(status, &body) {
            source_url = nanogpt_static_attestation_url(model);
            log::info!(
                "[nanogpt] {} requires the static Tinfoil attestation flow",
                model
            );
            resp = fetch_nanogpt_attestation(&client, &source_url, api_key, model).await?;
        } else {
            let excerpt = body.chars().take(200).collect::<String>();
            return Err(VerifyError::Network {
                reason: format!("NanoGPT {} returned HTTP {}: {}", model, status, excerpt),
            });
        }
    }

    if !resp.status().is_success() {
        let status = resp.status();
        let headers = resp.headers().clone();
        let body_bytes = crate::evidence::bounded_response_body(resp, 256 * 1024)
            .await
            .unwrap_or_default();
        crate::evidence::record_http_response(
            "provider-http-error-response",
            &source_url,
            status.as_u16(),
            &headers,
            &body_bytes,
        );
        let body = String::from_utf8_lossy(&body_bytes);
        let excerpt = body.chars().take(200).collect::<String>();
        return Err(VerifyError::Network {
            reason: format!("NanoGPT {} returned HTTP {}: {}", model, status, excerpt),
        });
    }

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, 8 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Decode {
            reason: format!("Failed to read NanoGPT response for {}: {}", model, e),
        })?;
    crate::evidence::record_http_response(
        "provider-attestation-response",
        &source_url,
        status,
        &headers,
        &body,
    );
    let raw: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| VerifyError::Decode {
            reason: format!("Invalid JSON from NanoGPT for {}: {}", model, e),
        })?;

    if raw.get("model_attestations").is_some()
        || raw.get("gateway_attestation").is_some()
        || raw.get("all_attestations").is_some()
        || raw.get("intel_quote").is_some()
    {
        verify_dstack(model, raw, &source_url, &nonce, policy).await
    } else if raw.get("format").is_some() && raw.get("body").is_some() {
        let tinfoil_result = verify_tinfoil_format(model, raw, &source_url, policy).await?;
        Ok(NanogptResult::Tinfoil(Box::new(tinfoil_result)))
    } else if is_chutes_evidence_relay(&raw) {
        let chutes_result = verify_chutes_evidence_relay(
            model,
            raw,
            &source_url,
            &nonce,
            &client,
            chutes_api_key,
            policy,
        )
        .await?;
        Ok(NanogptResult::ChutesEvidence(Box::new(chutes_result)))
    } else if raw.get("error").is_some() {
        Err(VerifyError::Network {
            reason: format!(
                "NanoGPT error for {}: {}",
                model,
                raw["error"].as_str().unwrap_or("unknown")
            ),
        })
    } else {
        Err(unknown_shape_error(model, &raw))
    }
}

fn nanogpt_attestation_url(model: &str, nonce: &str) -> String {
    format!(
        "https://api.nano-gpt.com/v1/tee/attestation?model={}&nonce={}",
        urlencoding::encode(model),
        nonce
    )
}

fn nanogpt_static_attestation_url(model: &str) -> String {
    format!(
        "https://api.nano-gpt.com/v1/tee/attestation?model={}",
        urlencoding::encode(model)
    )
}

fn should_retry_without_nonce(status: reqwest::StatusCode, body: &str) -> bool {
    if status != reqwest::StatusCode::BAD_REQUEST {
        return false;
    }

    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|payload| payload.get("error")?.as_str().map(str::to_owned))
        .is_some_and(|message| message == TINFOIL_NONCE_UNSUPPORTED)
}

fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
            | reqwest::StatusCode::TOO_MANY_REQUESTS,
    )
}

async fn fetch_nanogpt_attestation(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    model: &str,
) -> Result<reqwest::Response, VerifyError> {
    let mut attempt = 0u8;
    let mut delay = Duration::from_millis(250);

    loop {
        let resp = client
            .get(url)
            .header("Authorization", format!("Bearer {}", api_key))
            .send()
            .await
            .map_err(|e| VerifyError::Network {
                reason: format!("NanoGPT {}: {}", model, e),
            })?;

        if resp.status().is_success() {
            return Ok(resp);
        }

        if is_retryable_status(resp.status()) && attempt < NANOGPT_RETRY_LIMIT {
            tokio::time::sleep(delay).await;
            attempt += 1;
            delay = delay.saturating_mul(2);
            continue;
        }

        return Ok(resp);
    }
}

async fn verify_tinfoil_format(
    model: &str,
    raw: serde_json::Value,
    source_url: &str,
    policy: &Policy,
) -> Result<NanogptTinfoilResult, VerifyError> {
    let doc: TinfoilFormatResponse =
        serde_json::from_value(raw).map_err(|e| VerifyError::Decode {
            reason: format!(
                "Failed to parse Tinfoil-format response for {}: {}",
                model, e
            ),
        })?;

    let report_blob = decode_body(&doc.body)?;

    let backend_id = format!("nanogpt-{}", model.replace('/', "-"));

    let (tdx, snp, tls_fingerprint, tls_matches, tls_endpoint) = match doc.format.as_str() {
        "https://tinfoil.sh/predicate/tdx-guest/v2" => {
            let tdx = crate::tdx::verify_tdx_quote(&report_blob, None, &backend_id, &policy.tdx)
                .await
                .map_err(VerifyError::hardware_appraisal)?;

            let (fp, matches, endpoint) =
                match crate::tls::fetch_tls_leaf_capture("api.nano-gpt.com", "public-api").await {
                    Ok(capture) => {
                        let fp = crate::tls::certificate_public_key_fp(&capture.leaf_der).ok();
                        let attested = tdx.report_data.get(..64);
                        (
                            fp.clone(),
                            attested.map(|a| fp.as_deref() == Some(a)),
                            Some(capture.endpoint),
                        )
                    }
                    Err(_) => (None, None, None),
                };

            (Some(tdx), None, fp, matches, endpoint)
        }
        "https://tinfoil.sh/predicate/sev-snp-guest/v2" => {
            let snp = crate::snp::verify_snp_report(
                &report_blob,
                None,
                &backend_id,
                &policy.snp,
                None,
                crate::tinfoil::tinfoil_platform_endorsement(&policy.snp).await,
            )
            .await
            .map_err(VerifyError::hardware_appraisal)?;

            let (fp, matches, endpoint) =
                match crate::tls::fetch_tls_leaf_capture("api.nano-gpt.com", "public-api").await {
                    Ok(capture) => {
                        let fp = crate::tls::certificate_public_key_fp(&capture.leaf_der).ok();
                        let attested = snp.report_data.get(..64);
                        (
                            fp.clone(),
                            attested.map(|a| fp.as_deref() == Some(a)),
                            Some(capture.endpoint),
                        )
                    }
                    Err(_) => (None, None, None),
                };

            (None, Some(snp), fp, matches, endpoint)
        }
        other => {
            return Err(VerifyError::Decode {
                reason: format!(
                    "Unknown NanoGPT attestation format for {}: {}",
                    model, other
                ),
            })
        }
    };

    Ok(NanogptTinfoilResult {
        model: model.to_string(),
        format: doc.format,
        tdx,
        snp,
        tls_fingerprint,
        tls_matches_attested_key: tls_matches,
        tls_endpoint,
        source_url: source_url.to_string(),
    })
}

/// NanoGPT documents that RedPill-served models list Chutes instances bound to the provider's
/// own nonce, so a nonce mismatch in this shape is expected and is not a replay.
fn is_chutes_own_nonce_instances(raw: &serde_json::Value) -> bool {
    if raw.get("attestation_type").and_then(|v| v.as_str()) != Some("chutes") {
        return false;
    }
    raw.get("all_attestations")
        .and_then(|v| v.as_array())
        .is_some_and(|items| {
            // Only the first (appraised) instance must publish its E2E key; some omit it.
            !items.is_empty()
                && items.iter().all(|item| {
                    ["nonce", "intel_quote"].iter().all(|key| {
                        item.get(key)
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|value| !value.trim().is_empty())
                    })
                })
                && ["nonce", "e2e_pubkey", "intel_quote"].iter().all(|key| {
                    items[0]
                        .get(key)
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|value| !value.trim().is_empty())
                })
        })
}

#[derive(Debug, Deserialize)]
struct ChutesOwnNonceResponse {
    #[serde(default)]
    all_attestations: Vec<ChutesOwnNonceItem>,
}

#[derive(Debug, Deserialize)]
struct ChutesOwnNonceItem {
    instance_id: Option<String>,
    nonce: Option<String>,
    e2e_pubkey: Option<String>,
    #[serde(alias = "quote_b64")]
    intel_quote: Option<String>,
    #[serde(default)]
    gpu_evidence: Vec<serde_json::Value>,
    #[serde(flatten)]
    bound: crate::chutes::ChutesQuoteBoundEvidence,
}

async fn verify_chutes_own_nonce_instances(
    model: &str,
    raw: serde_json::Value,
    source_url: &str,
    policy: &Policy,
) -> Result<NanogptChutesEvidenceResult, VerifyError> {
    let doc: ChutesOwnNonceResponse =
        serde_json::from_value(raw).map_err(|e| VerifyError::Decode {
            reason: format!(
                "Failed to parse relayed Chutes instances for {}: {}",
                model, e
            ),
        })?;
    let evidence_count = doc.all_attestations.len();
    if evidence_count == 0 {
        return Err(VerifyError::EvidenceIncomplete {
            reason: format!(
                "Relayed Chutes instances for {} contained no evidence items",
                model
            ),
        });
    }
    let items: Vec<ChutesOwnNonceItem> = doc
        .all_attestations
        .into_iter()
        .take(CHUTES_EVIDENCE_MAX_ITEMS)
        .collect();
    let chosen = &items[0];
    let nonce_hex = chosen.nonce.clone().unwrap_or_default();
    let e2e_pubkey = chosen.e2e_pubkey.clone().unwrap_or_default();
    let instance_id = chosen.instance_id.clone().unwrap_or_default();

    let backend_id = format!("nanogpt-{}", model.replace('/', "-"));
    let quote_bytes = crate::tdx::decode_quote(chosen.intel_quote.as_deref().unwrap_or_default())?;
    let tdx = crate::tdx::verify_tdx_quote(&quote_bytes, None, &backend_id, &policy.tdx)
        .await
        .map_err(VerifyError::hardware_appraisal)?;

    let own_nonce_binding = chosen.bound.binds(&tdx, &nonce_hex, &e2e_pubkey);

    let (gpu_appraisal, nvidia) = if chosen.gpu_evidence.is_empty() {
        (NanogptGpuAppraisal::NotAttempted, None)
    } else {
        let expected_report_data = chutes_expected_report_data(&nonce_hex, &e2e_pubkey);
        let payload = serde_json::json!({ "evidence_list": chosen.gpu_evidence }).to_string();
        match crate::nvidia::verify_nvidia(
            &payload,
            &expected_report_data,
            &format!("chutes-{instance_id}"),
        )
        .await
        {
            Ok(result) => (NanogptGpuAppraisal::Verified, Some(result)),
            Err(e) if e.is_transient() => {
                log::warn!(
                    "[nanogpt] NVIDIA verification unavailable for relayed Chutes instance {instance_id}: {}",
                    e
                );
                (NanogptGpuAppraisal::Unavailable(e.to_string()), None)
            }
            Err(e) => (NanogptGpuAppraisal::Rejected(e.to_string()), None),
        }
    };

    let upstream_key_found = !e2e_pubkey.is_empty();
    Ok(NanogptChutesEvidenceResult {
        model: model.to_string(),
        chute_name: None,
        chute_id: None,
        instance_id,
        evidence_count,
        processed_count: items.len(),
        gpu_evidence_count: chosen.gpu_evidence.len(),
        tdx: Some(tdx),
        nvidia,
        gpu_appraisal,
        // The quote binds only the provider's nonce, so freshness is not proven.
        report_data_binds_nonce: None,
        own_nonce_binding: Some(own_nonce_binding),
        e2ee_public_key: upstream_key_found.then_some(e2e_pubkey),
        e2ee_key_algo: upstream_key_found.then(|| "ML-KEM-768".to_string()),
        source_url: source_url.to_string(),
    })
}

async fn verify_dstack(
    model: &str,
    raw: serde_json::Value,
    source_url: &str,
    expected_nonce: &str,
    policy: &Policy,
) -> Result<NanogptResult, VerifyError> {
    let aci_report = serde_json::from_value::<crate::aci::AttestationReport>(raw.clone())
        .ok()
        .filter(|report| report.api_version == "aci/1");
    let relays_chutes_own_nonce = is_chutes_own_nonce_instances(&raw);
    if relays_chutes_own_nonce {
        let relayed_nonce = ["request_nonce", "nonce"]
            .iter()
            .find_map(|key| raw.get(key).and_then(serde_json::Value::as_str))
            .or_else(|| {
                raw.get("all_attestations")
                    .and_then(|value| value.as_array())
                    .and_then(|items| items.first())
                    .and_then(|item| {
                        ["request_nonce", "nonce"]
                            .iter()
                            .find_map(|key| item.get(key).and_then(serde_json::Value::as_str))
                    })
            });
        if relayed_nonce.is_some_and(|actual| !actual.eq_ignore_ascii_case(expected_nonce)) {
            log::info!(
                "[nanogpt] {} relays Chutes instances bound to the provider's own nonce",
                model
            );
            return Ok(NanogptResult::ChutesEvidence(Box::new(
                verify_chutes_own_nonce_instances(model, raw, source_url, policy).await?,
            )));
        }
    }
    let gateway_report = crate::venice::is_gateway_quote(&raw);
    let dstack: DstackFormatResponse =
        serde_json::from_value(raw).map_err(|e| VerifyError::Decode {
            reason: format!(
                "Failed to parse dstack-format response for {}: {}",
                model, e
            ),
        })?;

    let ma = first_model_attestation(&dstack);
    let quotes_gateway = gateway_report && dstack.intel_quote.is_some();

    let intel_quote = dstack
        .intel_quote
        .clone()
        .or_else(|| ma.and_then(|m| m.intel_quote.clone()));
    let nvidia_payload = dstack
        .nvidia_payload
        .clone()
        .or_else(|| ma.and_then(|m| m.nvidia_payload.clone()));
    let response_nonce = dstack
        .request_nonce
        .clone()
        .or_else(|| dstack.nonce.clone())
        .or_else(|| ma.and_then(|m| m.request_nonce.clone()))
        .or_else(|| ma.and_then(|m| m.nonce.clone()));
    if let Some(actual) = response_nonce.as_deref() {
        if !actual.eq_ignore_ascii_case(expected_nonce) {
            return Err(VerifyError::NonceMismatch {
                expected: expected_nonce.to_string(),
                actual: actual.to_string(),
            });
        }
    }

    let info = dstack
        .info
        .as_ref()
        .or_else(|| ma.and_then(|m| m.info.as_ref()));
    let app_name = info.and_then(|i| i.app_name.clone());
    let app_id = info.and_then(|i| i.app_id.clone());
    let signing_address = dstack
        .signing_address
        .clone()
        .or_else(|| ma.and_then(|m| m.signing_address.clone()));
    let signing_public_key = dstack
        .signing_public_key
        .clone()
        .or_else(|| ma.and_then(|m| m.signing_public_key.clone()));
    let signing_algo = dstack
        .signing_algo
        .clone()
        .or_else(|| ma.and_then(|m| m.signing_algo.clone()));

    let tcb_info = info.and_then(|i| i.tcb_info.clone());

    let cm = dstack
        .compose_manager_attestation
        .clone()
        .or_else(|| ma.and_then(|m| m.compose_manager_attestation.clone()));

    let backend_id = format!("nanogpt-{}", model.replace('/', "-"));

    let tdx_result = if let Some(quote_hex) = &intel_quote {
        let quote_bytes = crate::tdx::decode_quote(quote_hex)?;
        Some(
            crate::tdx::verify_tdx_quote(&quote_bytes, None, &backend_id, &policy.tdx)
                .await
                .map_err(VerifyError::hardware_appraisal)?,
        )
    } else {
        None
    };

    let gpu_evidence_present = nvidia_payload
        .as_deref()
        .map(crate::nvidia::payload_has_gpu_evidence);
    let nvidia_result = match &nvidia_payload {
        Some(payload) => {
            match crate::nvidia::verify_nvidia(payload, expected_nonce, &backend_id).await {
                Ok(r) => Some(r),
                Err(e) => {
                    log::warn!("[nanogpt] NVIDIA verification failed for {}: {}", model, e);
                    None
                }
            }
        }
        None => None,
    };

    let compose_hash_vs_tcb =
        crate::venice::verify_tcb_compose_hash(&tcb_info, tdx_result.as_ref());

    let compose_hash_valid = verify_compose_hash(&cm);

    let images_verified = verify_images_against_registry(&tcb_info).await;

    let last_action = cm
        .as_ref()
        .and_then(|c| c.actions.as_ref()?.as_array()?.last().cloned());

    let (tls_fingerprint, tls_matches, tls_endpoint) = match &tdx_result {
        Some(tdx) => {
            let attested_fp = tdx.report_data.get(..64);
            match crate::tls::fetch_tls_leaf_capture("api.nano-gpt.com", "public-api").await {
                Ok(capture) => {
                    let fp = crate::tls::certificate_public_key_fp(&capture.leaf_der).ok();
                    (
                        fp.clone(),
                        attested_fp.map(|a| fp.as_deref() == Some(a)),
                        Some(capture.endpoint),
                    )
                }
                Err(_) => (None, None, None),
            }
        }
        None => (None, None, None),
    };

    let (binds_signer, binds_nonce) = match &tdx_result {
        Some(tdx) => {
            let rd = &tdx.report_data;
            let signer_match = signing_address.as_ref().map(|addr| {
                let addr_hex = addr.trim_start_matches("0x").to_lowercase();
                rd.len() >= addr_hex.len() && rd[..addr_hex.len()] == addr_hex
            });
            let nonce_match = if expected_nonce.is_empty() || signing_address.is_none() {
                None
            } else {
                Some(rd.len() >= 128 && rd[64..128].eq_ignore_ascii_case(expected_nonce))
            };
            (signer_match, nonce_match)
        }
        None => (None, None),
    };

    let route_correlation = if binds_signer == Some(true) && binds_nonce == Some(true) {
        match (
            aci_report.as_ref(),
            signing_public_key.as_deref(),
            signing_address.as_deref(),
        ) {
            (Some(report), Some(public_key), Some(address)) => {
                match verified_redpill_aci(policy).await {
                    Ok(verified)
                        if correlate_redpill_aci_route(report, &verified, public_key, address) =>
                    {
                        Some(verified)
                    }
                    Ok(_) => {
                        log::warn!(
                            "[nanogpt] ACI keyset for {} did not correlate with Redpill",
                            model
                        );
                        None
                    }
                    Err(error) => {
                        log::warn!(
                            "[nanogpt] Redpill ACI route corroboration unavailable for {}: {}",
                            model,
                            error
                        );
                        None
                    }
                }
            }
            _ => None,
        }
    } else {
        None
    };

    let (compose_images, rtmr0, mrtd, os_image_hash) = extract_tcb_details(&tcb_info);

    Ok(NanogptResult::Dstack(Box::new(NanogptDstackResult {
        provider_slug: "nanogpt".to_string(),
        chutes_format: false,
        model: ma
            .and_then(|m| m.model_name.clone())
            .unwrap_or_else(|| model.to_string()),
        upstream_model: model.to_string(),
        tee_hardware: String::new(),
        tee_provider: String::new(),
        tdx: tdx_result,
        nvidia: nvidia_result,
        compose_hash_valid,
        compose_hash_vs_tcb,
        // The compose-manager quote is not appraised on this path.
        compose_manager_quote_verified: None,
        compose_manager_report_data_bound: None,
        compose_manager_same_td: None,
        images_verified,
        last_deploy_tag: last_action
            .as_ref()
            .and_then(|a| a.get("tag")?.as_str().map(|s| s.to_string())),
        last_deploy_commit: last_action
            .as_ref()
            .and_then(|a| a.get("commit")?.as_str().map(|s| s.to_string())),
        app_name,
        app_id,
        tls_fingerprint,
        tls_matches_attested_key: tls_matches,
        tls_endpoint,
        snp: None,
        dstack_report_data_bound: None,
        dstack_host_data_bound: None,
        report_data_binds_signer: binds_signer,
        channel_key_unproven: None,
        report_data_binds_nonce: binds_nonce,
        compose_images,
        compose_images_provenance: None,
        compose_files: None,
        gpu_evidence_present,
        rtmr0,
        mrtd,
        os_image_hash,
        signing_public_key,
        signing_algo,
        e2ee_public_key: None,
        e2ee_key_algo: None,
        upstream_router: route_correlation.as_ref().map(|_| "redpill".to_string()),
        upstream_router_identity_verified: route_correlation.as_ref().map(|_| true),
        upstream_tls_domain: route_correlation
            .as_ref()
            .map(|verified| verified.tls_domain.clone()),
        upstream_workload_id: route_correlation
            .as_ref()
            .map(|verified| verified.workload_id.clone()),
        tinfoil_router: None,
        extra_incomplete_reasons: Vec::new(),
        quotes_gateway,
        source_url: source_url.to_string(),
    })))
}

fn is_chutes_evidence_relay(raw: &serde_json::Value) -> bool {
    raw.get("evidence")
        .and_then(|value| value.as_array())
        .and_then(|items| items.first())
        .is_some_and(|item| {
            item.get("quote").is_some_and(serde_json::Value::is_string)
                && item
                    .get("instance_id")
                    .is_some_and(serde_json::Value::is_string)
        })
}

pub fn unknown_shape_error(model: &str, raw: &serde_json::Value) -> VerifyError {
    VerifyError::EvidenceIncomplete {
        reason: format!(
            "Unknown NanoGPT response shape for {}: keys={:?}",
            model,
            raw.as_object().map(|o| o.keys().collect::<Vec<_>>())
        ),
    }
}

fn normalize_nanogpt_model_for_chutes(model: &str) -> String {
    let stripped = model
        .strip_prefix("TEE/")
        .or_else(|| model.strip_prefix("tee/"))
        .unwrap_or(model);
    let stripped = stripped
        .strip_suffix(":thinking")
        .or_else(|| stripped.strip_suffix("-thinking"))
        .unwrap_or(stripped);
    stripped.to_ascii_lowercase()
}

fn normalize_chute_name(name: &str) -> String {
    let lowered = name.trim().to_ascii_lowercase();
    let without_org = lowered
        .split_once('/')
        .map(|(_, rest)| rest)
        .unwrap_or(lowered.as_str());
    without_org
        .strip_suffix("-tee")
        .unwrap_or(without_org)
        .to_string()
}

fn match_chutes_chute<'a>(
    model: &str,
    chutes: &'a [ChutesPublicChute],
) -> Option<&'a ChutesPublicChute> {
    let normalized_model = normalize_nanogpt_model_for_chutes(model);
    let mut matches = chutes
        .iter()
        .filter(|chute| chute.tee && normalize_chute_name(&chute.name) == normalized_model);
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn chutes_public_list_cache() -> &'static Mutex<Option<Result<Vec<ChutesPublicChute>, String>>> {
    CHUTES_PUBLIC_LIST.get_or_init(|| Mutex::new(None))
}

async fn chutes_public_list(client: &reqwest::Client) -> Result<Vec<ChutesPublicChute>, String> {
    if let Some(cached) = chutes_public_list_cache()
        .lock()
        .map_err(|_| "Chutes public list cache is poisoned".to_string())?
        .clone()
    {
        return cached;
    }

    let fetched = fetch_chutes_public_list(client).await;
    let mut guard = chutes_public_list_cache()
        .lock()
        .map_err(|_| "Chutes public list cache is poisoned".to_string())?;
    *guard = Some(fetched.clone());
    fetched
}

async fn fetch_chutes_public_list(
    client: &reqwest::Client,
) -> Result<Vec<ChutesPublicChute>, String> {
    let resp = client
        .get(CHUTES_PUBLIC_LIST_URL)
        .header("User-Agent", "attestation-verifier")
        .send()
        .await
        .map_err(|e| format!("Chutes public list fetch failed: {}", e))?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, CHUTES_PUBLIC_LIST_MAX_BYTES)
        .await
        .map_err(|e| format!("Chutes public list read failed: {}", e))?;
    crate::evidence::record_http_response(
        "provider-catalog-response",
        CHUTES_PUBLIC_LIST_URL,
        status,
        &headers,
        &body,
    );
    if !(200..300).contains(&status) {
        return Err(format!("Chutes public list returned HTTP {}", status));
    }
    let list: ChutesPublicListResponse = serde_json::from_slice(&body)
        .map_err(|e| format!("Chutes public list returned invalid JSON: {}", e))?;
    if list.items.len() > CHUTES_PUBLIC_LIST_MAX_ITEMS {
        return Err(format!(
            "Chutes public list returned {} items; refusing lists above {}",
            list.items.len(),
            CHUTES_PUBLIC_LIST_MAX_ITEMS
        ));
    }
    Ok(list.items)
}

async fn chutes_e2e_pubkeys(
    client: &reqwest::Client,
    chute_id: &str,
    api_key: &str,
) -> Option<std::collections::HashMap<String, String>> {
    let url = format!("{}/{}", CHUTES_E2E_INSTANCES_URL, chute_id);
    let resp = client
        .get(&url)
        .bearer_auth(api_key)
        .header("User-Agent", "attestation-verifier")
        .send()
        .await;
    match resp {
        Ok(resp) if resp.status().is_success() => {
            match crate::evidence::decode_captured_json::<ChutesE2eInstancesResponse>(
                resp,
                &url,
                "provider-route-response",
            )
            .await
            {
                Ok(body) => Some(
                    body.instances
                        .into_iter()
                        .map(|instance| (instance.instance_id, instance.e2e_pubkey))
                        .collect(),
                ),
                Err(e) => {
                    log::warn!(
                        "[nanogpt] Chutes E2E instances returned invalid JSON for {}: {}",
                        chute_id,
                        e
                    );
                    None
                }
            }
        }
        Ok(resp) => {
            let status = crate::evidence::record_http_error_response(
                resp,
                &url,
                "provider-http-error-response",
            )
            .await;
            log::warn!(
                "[nanogpt] Chutes E2E instances returned HTTP {} for {}",
                status,
                chute_id
            );
            None
        }
        Err(e) => {
            log::warn!(
                "[nanogpt] Chutes E2E instances fetch failed for {}: {}",
                chute_id,
                e
            );
            None
        }
    }
}

async fn verify_chutes_evidence_relay(
    model: &str,
    raw: serde_json::Value,
    source_url: &str,
    expected_nonce: &str,
    client: &reqwest::Client,
    chutes_api_key: Option<&str>,
    policy: &Policy,
) -> Result<NanogptChutesEvidenceResult, VerifyError> {
    let doc: ChutesEvidenceRelayResponse =
        serde_json::from_value(raw).map_err(|e| VerifyError::Decode {
            reason: format!("Failed to parse Chutes evidence relay for {}: {}", model, e),
        })?;

    let evidence_count = doc.evidence.len();
    if evidence_count == 0 {
        return Err(VerifyError::EvidenceIncomplete {
            reason: format!(
                "Chutes evidence relay for {} contained no evidence items",
                model
            ),
        });
    }
    let items: Vec<ChutesEvidenceRelayItem> = doc
        .evidence
        .into_iter()
        .take(CHUTES_EVIDENCE_MAX_ITEMS)
        .collect();

    let quote_named_chute_id = items
        .iter()
        .find_map(|item| item.bound.workload.as_ref())
        .map(|workload| workload.chute_id.clone());
    let chute = match chutes_public_list(client).await {
        Ok(list) => match_chutes_chute(model, &list)
            .or_else(|| {
                quote_named_chute_id
                    .as_deref()
                    .and_then(|id| list.iter().find(|chute| chute.chute_id == id))
            })
            .cloned(),
        Err(e) => {
            log::info!(
                "[nanogpt] Chute resolution unavailable for {}: {}",
                model,
                e
            );
            None
        }
    };
    let chute_id = chute
        .as_ref()
        .map(|chute| chute.chute_id.clone())
        .or(quote_named_chute_id);

    // The relayed evidence omits the E2E keys that Chutes binds into report_data.
    let pubkeys = match (chute_id.as_deref(), chutes_api_key) {
        (Some(chute_id), Some(key)) if !key.is_empty() => {
            chutes_e2e_pubkeys(client, chute_id, key).await
        }
        _ => None,
    };

    let chosen = items
        .iter()
        .find(|item| {
            pubkeys
                .as_ref()
                .is_some_and(|keys| keys.contains_key(&item.instance_id))
        })
        .unwrap_or(&items[0]);
    let e2e_pubkey = pubkeys
        .as_ref()
        .and_then(|keys| keys.get(&chosen.instance_id))
        .cloned();

    let backend_id = format!("nanogpt-{}", model.replace('/', "-"));
    let quote_bytes = crate::tdx::decode_quote(&chosen.quote)?;
    let tdx = crate::tdx::verify_tdx_quote(&quote_bytes, None, &backend_id, &policy.tdx)
        .await
        .map_err(VerifyError::hardware_appraisal)?;

    let report_data_binds_nonce = e2e_pubkey
        .as_deref()
        .map(|key| chosen.bound.binds(&tdx, expected_nonce, key));
    let (gpu_appraisal, nvidia) = match e2e_pubkey.as_deref() {
        Some(key) if !chosen.gpu_evidence.is_empty() => {
            let expected_report_data = chutes_expected_report_data(expected_nonce, key);
            let payload = serde_json::json!({ "evidence_list": chosen.gpu_evidence }).to_string();
            match crate::nvidia::verify_nvidia(
                &payload,
                &expected_report_data,
                &format!("chutes-{}", chosen.instance_id),
            )
            .await
            {
                Ok(result) => (NanogptGpuAppraisal::Verified, Some(result)),
                Err(e) if e.is_transient() => {
                    log::warn!(
                        "[nanogpt] NVIDIA verification unavailable for chute instance {}: {}",
                        chosen.instance_id,
                        e
                    );
                    (NanogptGpuAppraisal::Unavailable(e.to_string()), None)
                }
                Err(e) => (NanogptGpuAppraisal::Rejected(e.to_string()), None),
            }
        }
        _ => (NanogptGpuAppraisal::NotAttempted, None),
    };

    let e2ee_key_algo = e2e_pubkey.as_ref().map(|_| "ML-KEM-768".to_string());

    Ok(NanogptChutesEvidenceResult {
        model: model.to_string(),
        chute_name: chute.as_ref().map(|chute| chute.name.clone()),
        chute_id,
        instance_id: chosen.instance_id.clone(),
        evidence_count,
        processed_count: items.len(),
        gpu_evidence_count: chosen.gpu_evidence.len(),
        tdx: Some(tdx),
        nvidia,
        gpu_appraisal,
        report_data_binds_nonce,
        own_nonce_binding: None,
        e2ee_public_key: e2e_pubkey,
        e2ee_key_algo,
        source_url: source_url.to_string(),
    })
}

fn decode_body(body: &str) -> Result<Vec<u8>, VerifyError> {
    const MAX_BODY_B64_LEN: usize = 8 * 1024 * 1024;
    const MAX_DECOMPRESSED_LEN: usize = 16 * 1024 * 1024;
    if body.len() > MAX_BODY_B64_LEN {
        return Err(VerifyError::Decode {
            reason: format!("NanoGPT attestation body exceeds the {MAX_BODY_B64_LEN}-byte limit"),
        });
    }
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Invalid base64 in NanoGPT attestation body: {}", e),
        })?;

    let mut decoder = GzDecoder::new(compressed.as_slice());
    let mut out = Vec::new();
    let mut limited = decoder.by_ref().take(MAX_DECOMPRESSED_LEN as u64 + 1);
    limited
        .read_to_end(&mut out)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Invalid gzip in NanoGPT attestation body: {}", e),
        })?;
    if out.len() > MAX_DECOMPRESSED_LEN {
        return Err(VerifyError::Decode {
            reason: format!(
                "NanoGPT attestation body expands beyond the {MAX_DECOMPRESSED_LEN}-byte limit"
            ),
        });
    }

    Ok(out)
}

fn redpill_aci_cache() -> &'static Mutex<Option<Result<crate::aci::EndpointVerification, String>>> {
    REDPILL_ACI_VERIFICATION.get_or_init(|| Mutex::new(None))
}

async fn verified_redpill_aci(policy: &Policy) -> Result<crate::aci::EndpointVerification, String> {
    if let Some(cached) = redpill_aci_cache()
        .lock()
        .map_err(|_| "Redpill ACI cache is poisoned".to_string())?
        .clone()
    {
        return cached;
    }

    let mut nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut nonce);
    let nonce = hex::encode(nonce);
    let url = format!("https://{REDPILL_ACI_DOMAIN}/v1/aci/attestation?nonce={nonce}");
    let verified = crate::aci::verify_endpoint(
        &url,
        REDPILL_ACI_DOMAIN,
        &nonce,
        "redpill-aci-router",
        policy,
    )
    .await
    .map_err(|error| error.to_string());

    *redpill_aci_cache()
        .lock()
        .map_err(|_| "Redpill ACI cache is poisoned".to_string())? = Some(verified.clone());
    verified
}

fn correlate_redpill_aci_route(
    report: &crate::aci::AttestationReport,
    verified: &crate::aci::EndpointVerification,
    signing_public_key: &str,
    signing_address: &str,
) -> bool {
    report.workload_id == verified.workload_id
        && report.workload_keyset_digest == verified.workload_keyset_digest
        && crate::aci::workload_keyset_digest(&report.attestation.workload_keyset)
            .is_ok_and(|digest| digest == verified.workload_keyset_digest)
        && crate::aci::legacy_signer_matches_keyset(
            &report.attestation.workload_keyset,
            signing_public_key,
            signing_address,
        )
        && verified.tls_matches_live_endpoint
        && verified.tls_domain == REDPILL_ACI_DOMAIN
}

fn first_model_attestation(dstack: &DstackFormatResponse) -> Option<&ModelAttestation> {
    dstack
        .model_attestations
        .as_ref()
        .and_then(|v| v.first())
        .or_else(|| dstack.all_attestations.as_ref().and_then(|v| v.first()))
}

fn verify_compose_hash(cm: &Option<ComposeManagerAttestation>) -> Option<bool> {
    let cm = cm.as_ref()?;
    crate::venice::compose_actions_hash_valid(cm.actions.as_ref()?, cm.actions_hash.as_deref()?)
}

async fn verify_images_against_registry(tcb_info: &Option<serde_json::Value>) -> Option<bool> {
    let tcb = tcb_info.as_ref()?;
    let compose_str = tcb.get("app_compose")?.as_str()?;
    let compose: serde_json::Value = serde_json::from_str(compose_str).ok()?;
    let dcf = compose.get("docker_compose_file")?.as_str()?;

    let images = crate::tinfoil::extract_config_images(dcf);
    if images.is_empty() {
        return None;
    }
    if !crate::tinfoil::all_images_are_digest_pinned(&images) {
        return Some(false);
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;

    let mut all_ok = true;
    for img in &images {
        match crate::registry::verify_image_digest(&client, img).await {
            Some(true) => {}
            _ => {
                log::warn!("[registry] Image NOT found: {}", img);
                all_ok = false;
            }
        }
    }

    Some(all_ok)
}

fn extract_tcb_details(
    tcb_info: &Option<serde_json::Value>,
) -> (
    Option<Vec<String>>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let tcb = match tcb_info {
        Some(v) => v,
        None => return (None, None, None, None),
    };

    let compose_images = tcb
        .get("app_compose")
        .and_then(|c| c.as_str())
        .and_then(|compose_json| {
            let compose: serde_json::Value = serde_json::from_str(compose_json).ok()?;
            let dcf = compose.get("docker_compose_file")?.as_str()?;
            let mut images = Vec::new();
            for line in dcf.lines() {
                let line = line.trim();
                if line.contains("image:") {
                    if let Some(idx) = line.find("image:") {
                        let rest = line[idx + 6..].trim();
                        let img = crate::registry::clean_image_ref(rest);
                        if !img.is_empty() {
                            images.push(img);
                        }
                    }
                }
            }
            if images.is_empty() {
                None
            } else {
                Some(images)
            }
        });

    let rtmr0 = tcb
        .get("rtmr0")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let mrtd = tcb
        .get("mrtd")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let os_image_hash = tcb
        .get("os_image_hash")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    (compose_images, rtmr0, mrtd, os_image_hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn attestation_url_includes_verifier_nonce() {
        let nonce = "ab".repeat(32);
        let url = nanogpt_attestation_url("TEE/glm-5.2", &nonce);

        assert!(url.contains("model=TEE%2Fglm-5.2"));
        assert!(url.contains(&format!("nonce={nonce}")));
    }

    #[test]
    fn only_explicit_tinfoil_nonce_rejection_uses_static_fallback() {
        let tinfoil_error = serde_json::json!({
            "error": "Fresh nonce-bound attestation is not available for Tinfoil via this endpoint. Use the official Tinfoil verification flow for freshness guarantees."
        })
        .to_string();

        assert!(should_retry_without_nonce(
            reqwest::StatusCode::BAD_REQUEST,
            &tinfoil_error
        ));
        assert!(!should_retry_without_nonce(
            reqwest::StatusCode::BAD_REQUEST,
            r#"{"error":"invalid model"}"#
        ));
        assert!(!should_retry_without_nonce(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            &tinfoil_error
        ));
    }

    fn chutes_own_nonce_fixture() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/nanogpt/nanogpt-deepseek-v3.2-redpill-chutes-own-nonce.json",
        ))
        .unwrap()
    }

    #[test]
    fn chutes_own_nonce_relay_shape_is_detected_precisely() {
        let raw = chutes_own_nonce_fixture();
        assert!(is_chutes_own_nonce_instances(&raw));

        let mut other = raw.clone();
        other.as_object_mut().unwrap().remove("attestation_type");
        assert!(!is_chutes_own_nonce_instances(&other));

        let mut partial = raw.clone();
        partial["all_attestations"][0]
            .as_object_mut()
            .unwrap()
            .remove("intel_quote");
        assert!(!is_chutes_own_nonce_instances(&partial));

        let mut later_keyless = chutes_own_nonce_fixture();
        later_keyless["all_attestations"][2]["e2e_pubkey"] = serde_json::Value::Null;
        assert!(is_chutes_own_nonce_instances(&later_keyless));
        let mut first_keyless = chutes_own_nonce_fixture();
        first_keyless["all_attestations"][0]["e2e_pubkey"] = serde_json::Value::Null;
        assert!(!is_chutes_own_nonce_instances(&first_keyless));

        let dstack_shape = json!({
            "model_attestations": [{
                "model_name": "deepseek-v3.2",
                "nonce": "aa",
                "intel_quote": "0011"
            }]
        });
        assert!(!is_chutes_own_nonce_instances(&dstack_shape));
    }

    #[test]
    fn real_relayed_instance_quote_binds_its_own_nonce_and_e2e_key() {
        let raw = chutes_own_nonce_fixture();
        let item = &raw["all_attestations"][0];
        let nonce = item["nonce"].as_str().unwrap();
        let pubkey = item["e2e_pubkey"].as_str().unwrap();
        let quote_bytes = crate::tdx::decode_quote(item["intel_quote"].as_str().unwrap()).unwrap();
        let quote = dcap_qvl::quote::Quote::parse(&quote_bytes).unwrap();
        let report_data = match &quote.report {
            dcap_qvl::quote::Report::TD10(td) => td.report_data[..].to_vec(),
            dcap_qvl::quote::Report::TD15(td) => td.base.report_data[..].to_vec(),
            _ => panic!("relayed instance quote must be a TD10/TD15 report"),
        };
        let tdx = crate::tdx::TdxVerificationResult {
            report_data: hex::encode(&report_data[..64.min(report_data.len())]),
            ..Default::default()
        };
        let legacy = crate::chutes::ChutesQuoteBoundEvidence::default();
        assert!(legacy.binds(&tdx, nonce, pubkey));
        assert!(!legacy.binds(&tdx, &"11".repeat(32), pubkey));
        let verifier_nonce = "aa35219bfa02f1a4c3a19b09b366a805990a11d5a0dc832a61aabb29124be52e";
        assert_ne!(nonce, verifier_nonce);
        assert!(!legacy.binds(&tdx, verifier_nonce, pubkey));
    }

    #[test]
    fn parses_flat_all_attestations_response() {
        let dstack: DstackFormatResponse = serde_json::from_value(json!({
            "attestation_type": "redpill",
            "nonce": "abc123",
            "all_attestations": [
                {
                    "instance_id": "worker-1",
                    "nonce": "abc123",
                    "intel_quote": "001122",
                    "gpu_evidence": [{}]
                }
            ]
        }))
        .unwrap();

        let nested = dstack
            .all_attestations
            .as_ref()
            .and_then(|attestations| attestations.first())
            .unwrap();

        assert_eq!(dstack.nonce.as_deref(), Some("abc123"));
        assert_eq!(nested.nonce.as_deref(), Some("abc123"));
        assert_eq!(nested.intel_quote.as_deref(), Some("001122"));
    }

    #[test]
    fn oversized_base64_body_is_rejected_before_decode() {
        let huge = "A".repeat(9 * 1024 * 1024);
        let err = decode_body(&huge).expect_err("oversized base64 must be rejected");
        assert!(err.to_string().contains("limit"));
    }

    #[test]
    fn gzip_bomb_is_rejected_by_decompression_bound() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&vec![0u8; 32 * 1024 * 1024]).unwrap();
        let compressed = enc.finish().unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(&compressed);
        let err = decode_body(&body).expect_err("gzip bomb must be rejected");
        assert!(err.to_string().contains("expands beyond"));
    }

    #[test]
    fn chutes_evidence_relay_shape_is_detected_and_parsed() {
        let raw: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/nanogpt/nanogpt-chutes-evidence-shape.json"
        ))
        .unwrap();

        assert!(is_chutes_evidence_relay(&raw), "real relayed shape");
        assert!(!is_chutes_evidence_relay(
            &json!({"format": "x", "body": "y"})
        ));
        assert!(!is_chutes_evidence_relay(&json!({
            "all_attestations": [{"instance_id": "a", "intel_quote": "0011"}]
        })));
        assert!(!is_chutes_evidence_relay(&json!({"evidence": []})));
        assert!(!is_chutes_evidence_relay(
            &json!({"evidence": {"quote": "x"}})
        ));
        assert!(!is_chutes_evidence_relay(&json!({"unrelated": true})));

        let doc: ChutesEvidenceRelayResponse =
            serde_json::from_value(raw).expect("captured relay must deserialize");
        assert_eq!(doc.evidence.len(), 1);
        let item = &doc.evidence[0];
        assert_eq!(item.tee_type.as_deref(), Some("tdx"));
        assert_eq!(item.instance_id, "5b610c42-3c57-4c1e-bc27-93bc8e6b554e");
        assert!(!item.quote.is_empty());
        assert!(!item.gpu_evidence.is_empty());
        assert!(crate::tdx::decode_quote(&item.quote).is_ok());
    }

    fn public_chutes() -> Vec<ChutesPublicChute> {
        [
            ("chute-glm51", "zai-org/GLM-5.1-TEE", true),
            ("chute-glm52", "zai-org/GLM-5.2-TEE", true),
            ("chute-kimi26", "moonshotai/Kimi-K2.6-TEE", true),
            ("chute-kimi3", "moonshotai/Kimi-K3-TEE", true),
            ("chute-gemma", "google/gemma-4-31B-turbo-TEE", true),
            ("chute-glm51-plain", "zai-org/GLM-5.1", false),
        ]
        .into_iter()
        .map(|(chute_id, name, tee)| ChutesPublicChute {
            chute_id: chute_id.to_string(),
            name: name.to_string(),
            tee,
        })
        .collect()
    }

    #[test]
    fn nanogpt_models_resolve_to_exactly_one_tee_chute() {
        let chutes = public_chutes();
        let resolve =
            |model: &str| match_chutes_chute(model, &chutes).map(|chute| chute.name.clone());

        assert_eq!(
            resolve("TEE/glm-5.1"),
            Some("zai-org/GLM-5.1-TEE".to_string())
        );
        assert_eq!(
            resolve("TEE/glm-5.2:thinking"),
            Some("zai-org/GLM-5.2-TEE".to_string())
        );
        assert_eq!(
            resolve("glm-5.2-thinking"),
            Some("zai-org/GLM-5.2-TEE".to_string())
        );
        assert_eq!(
            resolve("TEE/kimi-k3"),
            Some("moonshotai/Kimi-K3-TEE".to_string())
        );
        assert_eq!(resolve("TEE/gpt-oss-120b"), None);
        let only_plain = vec![ChutesPublicChute {
            chute_id: "plain".into(),
            name: "zai-org/GLM-5.1".into(),
            tee: false,
        }];
        assert!(match_chutes_chute("TEE/glm-5.1", &only_plain).is_none());
    }

    #[test]
    fn ambiguous_chute_matches_resolve_to_nothing() {
        let chutes = vec![
            ChutesPublicChute {
                chute_id: "a".into(),
                name: "zai-org/GLM-5.1-TEE".into(),
                tee: true,
            },
            ChutesPublicChute {
                chute_id: "b".into(),
                name: "other-org/glm-5.1-TEE".into(),
                tee: true,
            },
        ];
        assert!(match_chutes_chute("TEE/glm-5.1", &chutes).is_none());
    }

    #[test]
    fn chutes_binding_helper_matches_real_captured_sample() {
        let sample: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/nanogpt/chutes-binding-sample.json"
        ))
        .unwrap();
        let nonce = sample["nonce"].as_str().unwrap();
        let pubkey = sample["e2e_pubkey"].as_str().unwrap();
        let quote_bytes = crate::tdx::decode_quote(sample["intel_quote"].as_str().unwrap())
            .expect("sample quote must decode");
        let quote = dcap_qvl::quote::Quote::parse(&quote_bytes).unwrap();
        let td = match &quote.report {
            dcap_qvl::quote::Report::TD10(td) => td,
            dcap_qvl::quote::Report::TD15(td) => &td.base,
            _ => panic!("expected recorded TDX quote"),
        };
        let tdx = crate::tdx::TdxVerificationResult {
            report_data: hex::encode(td.report_data),
            ..Default::default()
        };

        let legacy = crate::chutes::ChutesQuoteBoundEvidence::default();
        assert!(
            legacy.binds(&tdx, nonce, pubkey),
            "real sample must satisfy the Chutes binding formula"
        );
        assert!(
            !legacy.binds(&tdx, &"00".repeat(32), pubkey),
            "a different nonce must not bind"
        );
        assert!(!legacy.binds(&tdx, nonce, "not-the-pubkey"));
    }

    #[test]
    fn unknown_nanogpt_shape_is_evidence_incomplete_not_a_trust_failure() {
        let raw = json!({"some": "future", "shape": 3});
        let error = unknown_shape_error("TEE/future-model", &raw);

        assert!(matches!(error, VerifyError::EvidenceIncomplete { .. }));
        assert!(!error.is_transient());
        assert!(error.to_string().contains("Unknown NanoGPT response shape"));
    }
}
