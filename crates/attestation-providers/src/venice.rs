//! dstack-based attestation verification (Venice, Redpill, NEAR AI).
//! The provider's own `server_verification` and `verified` fields are ignored.

use rand::Rng;
use serde::Deserialize;
use sha2::Digest;
use sha3::Keccak256;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::time::{sleep, Duration};

use crate::error::VerifyError;
use crate::policy::Policy;

const VENICE_RETRY_LIMIT: u8 = 3;
const VENICE_MIN_REQUEST_INTERVAL_MS: u64 = 6500;
const PROVIDER_HTTP_TIMEOUT_SECS: u64 = 30;
/// NEAR report GETs take 30-37 s for slow models and fail as unreachable at the shared 30 s.
const NEAR_HTTP_TIMEOUT_SECS: u64 = 90;

static VENICE_RATE_LIMIT_UNTIL_UNIX: AtomicU64 = AtomicU64::new(0);
static VENICE_LAST_REQUEST_MS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    // Thread-local: other tests share the atomics above.
    static SKIP_VENICE_THROTTLES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn now_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn venice_rate_limit_backoff() -> Option<Duration> {
    #[cfg(test)]
    if SKIP_VENICE_THROTTLES.with(|flag| flag.get()) {
        return None;
    }
    let blocked_until = VENICE_RATE_LIMIT_UNTIL_UNIX.load(Ordering::Relaxed);
    let now = now_unix_seconds();
    if blocked_until > now {
        Some(Duration::from_secs(blocked_until.saturating_sub(now)))
    } else {
        None
    }
}

fn update_venice_rate_limit(headers: &reqwest::header::HeaderMap) {
    let reset = headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());

    let reset_at = if let Some(reset_at) = reset {
        reset_at
    } else {
        let wait = headers
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(15);
        now_unix_seconds().saturating_add(wait)
    };

    VENICE_RATE_LIMIT_UNTIL_UNIX
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
            Some(old.max(reset_at))
        })
        .ok();
}

async fn enforce_venice_request_spacing() {
    #[cfg(test)]
    if SKIP_VENICE_THROTTLES.with(|flag| flag.get()) {
        return;
    }
    let now = now_unix_millis();
    let last = VENICE_LAST_REQUEST_MS.load(Ordering::Relaxed);
    let next = last.saturating_add(VENICE_MIN_REQUEST_INTERVAL_MS);
    if next > now {
        sleep(Duration::from_millis(next - now)).await;
    }
    VENICE_LAST_REQUEST_MS.store(now_unix_millis(), Ordering::Relaxed);
}

#[derive(Debug, serde::Serialize)]
pub struct DstackVerificationResult {
    pub provider_slug: String,
    /// Set only by the Chutes verifier, never copied from provider labels.
    #[serde(skip)]
    pub chutes_format: bool,
    pub model: String,
    /// Provider-stated backend model label; not an attested model identity.
    pub upstream_model: String,
    pub tee_hardware: String,
    pub tee_provider: String,
    pub tdx: Option<crate::tdx::TdxVerificationResult>,
    pub snp: Option<crate::snp::SnpVerificationResult>,
    pub nvidia: Option<crate::nvidia::NvidiaVerificationResult>,
    pub compose_hash_valid: Option<bool>,
    pub compose_hash_vs_tcb: Option<bool>,
    pub images_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_manager_quote_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_manager_report_data_bound: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_manager_same_td: Option<bool>,
    pub last_deploy_tag: Option<String>,
    pub last_deploy_commit: Option<String>,
    pub app_name: Option<String>,
    /// Provider-disclosed deployment metadata; not proof of an operator.
    pub app_id: Option<String>,
    pub tls_fingerprint: Option<String>,
    pub tls_matches_attested_key: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_endpoint: Option<crate::tls::TlsEndpoint>,
    pub report_data_binds_signer: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_key_unproven: Option<String>,
    pub report_data_binds_nonce: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dstack_report_data_bound: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dstack_host_data_bound: Option<bool>,
    pub compose_images: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_images_provenance: Option<crate::ghattest::ComposeImagesProvenance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_files: Option<ComposeFilesReplay>,
    pub gpu_evidence_present: Option<bool>,
    pub rtmr0: Option<String>,
    pub mrtd: Option<String>,
    pub os_image_hash: Option<String>,
    pub signing_public_key: Option<String>,
    pub signing_algo: Option<String>,
    pub e2ee_public_key: Option<String>,
    pub e2ee_key_algo: Option<String>,
    pub upstream_router: Option<String>,
    pub upstream_router_identity_verified: Option<bool>,
    pub upstream_tls_domain: Option<String>,
    pub upstream_workload_id: Option<String>,
    /// The model backend behind the router is not independently verified here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tinfoil_router: Option<UpstreamTinfoilRouter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_incomplete_reasons: Vec<String>,
    pub quotes_gateway: bool,
    pub source_url: String,
}

#[derive(Debug, Deserialize)]
struct VeniceResponse {
    model: Option<String>,
    upstream_model: Option<String>,
    tee_hardware: Option<String>,
    tee_provider: Option<String>,
    intel_quote: Option<String>,
    nvidia_payload: Option<String>,
    request_nonce: Option<String>,
    nonce: Option<String>,
    signing_address: Option<String>,
    signing_public_key: Option<String>,
    signing_algo: Option<String>,
    info: Option<CommonInfo>,
    compose_manager_attestation: Option<ComposeManagerAttestation>,
    #[allow(dead_code)]
    server_verification: Option<serde_json::Value>,
    #[allow(dead_code)]
    verified: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct TwoLayerResponse {
    gateway_attestation: Option<GatewayAttestation>,
    model_attestations: Option<Vec<ModelAttestation>>,
}

#[derive(Debug, Deserialize)]
struct FlatResponse {
    signing_address: Option<String>,
    #[allow(dead_code)]
    signing_algo: Option<String>,
    intel_quote: Option<String>,
    nvidia_payload: Option<String>,
    request_nonce: Option<String>,
    #[serde(rename = "nonce")]
    nonce: Option<String>,
    info: Option<CommonInfo>,
    compose_manager_attestation: Option<ComposeManagerAttestation>,
    all_attestations: Option<Vec<RedpillAllAttestation>>,
    #[allow(dead_code)]
    event_log: Option<serde_json::Value>,
    #[allow(dead_code)]
    vm_config: Option<serde_json::Value>,
    #[allow(dead_code)]
    quote: Option<String>,
    #[allow(dead_code)]
    signing_public_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RedpillAllAttestation {
    request_nonce: Option<String>,
    #[serde(rename = "nonce")]
    nonce: Option<String>,
    intel_quote: Option<String>,
    nvidia_payload: Option<String>,
    signing_address: Option<String>,
    info: Option<CommonInfo>,
    compose_manager_attestation: Option<ComposeManagerAttestation>,
    #[allow(dead_code)]
    e2e_pubkey: Option<String>,
    #[allow(dead_code)]
    gpu_evidence: Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Deserialize)]
struct GatewayAttestation {
    signing_address: Option<String>,
    signing_algo: Option<String>,
    intel_quote: Option<String>,
    #[allow(dead_code)]
    event_log: Option<serde_json::Value>,
    #[allow(dead_code)]
    report_data: Option<String>,
    request_nonce: Option<String>,
    #[serde(rename = "nonce")]
    nonce: Option<String>,
    /// SHA-256 of the gateway certificate's SPKI.
    tls_cert_fingerprint: Option<String>,
    #[allow(dead_code)]
    info: Option<serde_json::Value>,
    #[allow(dead_code)]
    vpc: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ModelAttestation {
    model_name: Option<String>,
    /// NEAR's Tinfoil-backed attestations name the upstream provider here
    /// (e.g. "tinfoil") instead of returning a dstack model quote.
    provider: Option<String>,
    model: Option<String>,
    signing_address: Option<String>,
    signing_algo: Option<String>,
    signing_public_key: Option<String>,
    request_nonce: Option<String>,
    #[serde(rename = "nonce")]
    nonce: Option<String>,
    intel_quote: Option<String>,
    nvidia_payload: Option<String>,
    dstack_attestation: Option<String>,
    /// SHA-256 of the model proxy's SPKI. Only checked as bound in report_data, never against a
    /// peer certificate: the model proxy is not the endpoint we connect to.
    tls_cert_fingerprint: Option<String>,
    #[allow(dead_code)]
    gpu_evidence: Option<Vec<serde_json::Value>>,
    router: Option<serde_json::Value>,
    #[allow(dead_code)]
    event_log: Option<serde_json::Value>,
    info: Option<CommonInfo>,
    compose_manager_attestation: Option<ComposeManagerAttestation>,
    #[allow(dead_code)]
    ohttp_attestation: Option<serde_json::Value>,
    #[allow(dead_code)]
    ohttp_key_config: Option<serde_json::Value>,
    #[allow(dead_code)]
    server_verification: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct CommonInfo {
    app_name: Option<String>,
    app_id: Option<String>,
    #[allow(dead_code)]
    tcb_info: Option<serde_json::Value>,
    #[serde(rename = "app_cert")]
    #[allow(dead_code)]
    _app_cert: Option<String>,
    #[allow(dead_code)]
    compose_hash: Option<String>,
    #[allow(dead_code)]
    vm_config: Option<serde_json::Value>,
    instance_id: Option<String>,
    #[allow(dead_code)]
    device_id: Option<String>,
    #[allow(dead_code)]
    mr_aggregated: Option<String>,
    #[allow(dead_code)]
    os_image_hash: Option<String>,
    #[allow(dead_code)]
    key_provider_info: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ComposeManagerAttestation {
    actions: Option<serde_json::Value>,
    actions_hash: Option<String>,
    #[allow(dead_code)]
    nonce: Option<String>,
    quote: Option<String>,
    #[allow(dead_code)]
    report_data: Option<String>,
    #[allow(dead_code)]
    vm_config: Option<serde_json::Value>,
    #[allow(dead_code)]
    event_log: Option<serde_json::Value>,
    #[allow(dead_code)]
    tcb_info: Option<serde_json::Value>,
}

/// Upstream router document relayed by NEAR for Tinfoil-backed models. `tag` and `measurement`
/// are provider-stated labels and are never trusted.
#[derive(Debug, Clone)]
pub(crate) struct TinfoilRouterEvidence {
    format: String,
    report_b64: String,
    vcek_b64: Option<String>,
    tag: Option<String>,
    measurement: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct UpstreamTinfoilRouter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snp: Option<crate::snp::SnpVerificationResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tdx: Option<crate::tdx::TdxVerificationResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub error_is_transient: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measurement: Option<String>,
}

/// The router's `verified`/`trust` self-claims are deliberately not read.
fn near_tinfoil_router_evidence(ma: &ModelAttestation) -> Option<TinfoilRouterEvidence> {
    if !ma
        .provider
        .as_deref()?
        .trim()
        .eq_ignore_ascii_case("tinfoil")
    {
        return None;
    }
    let router = ma.router.as_ref()?;
    let text = |key: &str| {
        router
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    Some(TinfoilRouterEvidence {
        format: text("format")?,
        report_b64: text("report_b64")?,
        vcek_b64: text("vcek_b64"),
        tag: text("tag"),
        measurement: text("measurement"),
    })
}

#[derive(Debug)]
struct DstackEnvelope {
    platform: DstackPlatform,
    report_data: [u8; 64],
}

#[derive(Debug)]
enum DstackPlatform {
    Tdx { quote: Vec<u8> },
    Snp {
        report: Vec<u8>,
        cert_chain: Vec<Vec<u8>>,
        mr_config: String,
    },
}

#[derive(Debug)]
pub(crate) struct SnpDstackEvidence {
    report: Vec<u8>,
    cert_chain: Vec<Vec<u8>>,
    mr_config: String,
    stack_report_data: [u8; 64],
}

impl SnpDstackEvidence {
    fn embedded_vcek(&self) -> Option<Vec<u8>> {
        match self.cert_chain.as_slice() {
            [] => None,
            [table] => parse_ghcb_certificate_table(table)
                .ok()
                .and_then(|(_, vcek)| vcek)
                .map(|vcek| certificate_der(&vcek)),
            [_, vcek] => Some(certificate_der(vcek)),
            _ => None,
        }
    }
}

fn certificate_der(input: &[u8]) -> Vec<u8> {
    if let Ok(text) = std::str::from_utf8(input) {
        let trimmed = text.trim();
        if let Some((body, _)) = trimmed
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .and_then(|rest| rest.split_once("-----END CERTIFICATE-----"))
        {
            let compact: String = body.split_ascii_whitespace().collect();
            if let Ok(der) = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                compact.as_bytes(),
            ) {
                return der;
            }
        }
    }
    input.to_vec()
}

fn validate_dstack_snp_cert_chain(chain: &[Vec<u8>]) -> Result<(), VerifyError> {
    match chain {
        [] => Ok(()),
        [table] => parse_ghcb_certificate_table(table)
            .map(|_| ())
            .map_err(|reason| VerifyError::Decode {
                reason: format!("dstack SNP certificate table: {reason}"),
            }),
        [_, _] => Ok(()),
        _ => Err(VerifyError::Decode {
            reason: "invalid SNP certificate chain".to_string(),
        }),
    }
}

fn parse_ghcb_certificate_table(
    table: &[u8],
) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>), String> {
    const VCEK_GUID: u128 = 0x63da758d_e664_4564_adc5_f4b93be8accd;
    const ASK_GUID: u128 = 0x4ab7b379_bbac_4fe4_a02f_05aef327c782;
    let mut ask: Option<Vec<u8>> = None;
    let mut vcek: Option<Vec<u8>> = None;
    let mut first_cert = table.len();
    let mut seen: std::collections::BTreeSet<u128> = std::collections::BTreeSet::new();
    for (index, entry) in table.as_chunks::<24>().0.iter().enumerate() {
        if (index + 1) * 24 > first_cert {
            return Err("overlapping SNP certificate table".to_string());
        }
        let guid = u128::from_be_bytes(entry[..16].try_into().expect("16 bytes"));
        if guid == 0 {
            if entry[16..] != [0u8; 8] {
                return Err("invalid SNP certificate terminator".to_string());
            }
            return Ok((ask, vcek));
        }
        if !seen.insert(guid) {
            return Err("duplicate SNP certificate".to_string());
        }
        let offset = u32::from_le_bytes(entry[16..20].try_into().expect("4 bytes")) as usize;
        let size = u32::from_le_bytes(entry[20..24].try_into().expect("4 bytes")) as usize;
        first_cert = first_cert.min(offset);
        let data = table
            .get(offset..)
            .and_then(|rest| rest.get(..size))
            .filter(|data| !data.is_empty())
            .ok_or_else(|| "invalid SNP certificate range".to_string())?;
        match guid {
            ASK_GUID => ask = Some(data.to_vec()),
            VCEK_GUID => vcek = Some(data.to_vec()),
            _ => {}
        }
    }
    Err("unterminated SNP certificate table".to_string())
}

const MAX_DSTACK_EVIDENCE: usize = 10 << 20;

fn decode_dstack_attestation(encoded: &str) -> Result<DstackEnvelope, VerifyError> {
    let trimmed = encoded.trim();
    if trimmed.len() > MAX_DSTACK_EVIDENCE * 2 {
        return Err(VerifyError::Decode {
            reason: "oversized dstack attestation".to_string(),
        });
    }
    let bytes = hex::decode(trimmed).map_err(|_| VerifyError::Decode {
        reason: "dstack attestation is not valid hex".to_string(),
    })?;
    decode_dstack_envelope(&bytes)
}

fn decode_dstack_envelope(bytes: &[u8]) -> Result<DstackEnvelope, VerifyError> {
    let [first, second, rest @ ..] = bytes else {
        return Err(VerifyError::Decode {
            reason: "dstack attestation truncated before the platform tag".to_string(),
        });
    };
    if *first != 0 {
        return Err(VerifyError::Decode {
            reason: if matches!(*first, 0x80..=0x8f | 0xde | 0xdf) {
                "dstack attestation uses the MessagePack envelope, which this \
                 verifier does not support (expected the SCALE form)"
                    .to_string()
            } else {
                "unsupported dstack attestation encoding".to_string()
            },
        });
    }
    let mut cursor = ScaleCursor::new(rest);
    let platform = match *second {
        0 => {
            let quote = cursor.vec()?;
            let event_log_len = cursor.compact()?;
            for _ in 0..event_log_len {
                skip_platform_event(&mut cursor)?;
            }
            DstackPlatform::Tdx { quote }
        }
        3 => {
            let report = cursor.vec()?;
            let cert_chain = cursor.vec_vec()?;
            let mr_config = cursor.string()?;
            validate_dstack_snp_cert_chain(&cert_chain)?;
            let version = report
                .get(..4)
                .map(|header| u32::from_le_bytes(header.try_into().expect("4 bytes")))
                .unwrap_or(0);
            if version != 5 {
                return Err(VerifyError::Decode {
                    reason: format!(
                        "unsupported dstack SNP report version {version}: expected 5"
                    ),
                });
            }
            let vmpl = report_le_u32(&report, 0x30).unwrap_or(u32::MAX);
            if vmpl != 0 {
                return Err(VerifyError::Decode {
                    reason: format!("dstack SNP report requested at VMPL {vmpl}, expected 0"),
                });
            }
            let sig_algo = report_le_u32(&report, 0x34).unwrap_or(u32::MAX);
            if sig_algo != 1 {
                return Err(VerifyError::Decode {
                    reason: format!(
                        "dstack SNP report signature algorithm {sig_algo}, expected ECC (1)"
                    ),
                });
            }
            DstackPlatform::Snp {
                report,
                cert_chain,
                mr_config,
            }
        }
        other => {
            return Err(VerifyError::Decode {
                reason: format!("unsupported dstack SCALE platform tag {other}"),
            });
        }
    };
    let runtime_events = cursor.compact()?;
    for _ in 0..runtime_events {
        skip_runtime_event(&mut cursor)?;
    }
    let report_data = cursor.fixed64()?;
    let _config = cursor.string()?;
    cursor.require_exhausted()?;
    Ok(DstackEnvelope {
        platform,
        report_data,
    })
}

struct ScaleCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ScaleCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], VerifyError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| VerifyError::Decode {
                reason: "dstack attestation length overflow".to_string(),
            })?;
        if end > self.data.len() {
            return Err(VerifyError::Decode {
                reason: format!(
                    "dstack attestation truncated: needed {end} bytes, have {}",
                    self.data.len()
                ),
            });
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn compact(&mut self) -> Result<usize, VerifyError> {
        let first = *self
            .data
            .get(self.pos)
            .ok_or_else(|| VerifyError::Decode {
                reason: "dstack attestation truncated inside a compact integer".to_string(),
            })?;
        match first & 0b11 {
            0 => {
                self.pos += 1;
                Ok((first >> 2) as usize)
            }
            1 => {
                let raw = u16::from_le_bytes(
                    self.take(2)?.try_into().expect("2 bytes"),
                );
                Ok((raw >> 2) as usize)
            }
            2 => {
                let raw = u32::from_le_bytes(
                    self.take(4)?.try_into().expect("4 bytes"),
                );
                Ok((raw >> 2) as usize)
            }
            // SCALE's big-integer mode starts at 2^30, beyond `MAX_DSTACK_EVIDENCE`.
            _ => Err(VerifyError::Decode {
                reason: "dstack attestation compact integer exceeds the size cap".to_string(),
            }),
        }
    }

    fn vec(&mut self) -> Result<Vec<u8>, VerifyError> {
        let len = self.compact()?;
        Ok(self.take(len)?.to_vec())
    }

    fn vec_vec(&mut self) -> Result<Vec<Vec<u8>>, VerifyError> {
        let count = self.compact()?;
        let mut items = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            items.push(self.vec()?);
        }
        Ok(items)
    }

    fn string(&mut self) -> Result<String, VerifyError> {
        let bytes = self.vec()?;
        String::from_utf8(bytes).map_err(|_| VerifyError::Decode {
            reason: "dstack attestation string is not valid UTF-8".to_string(),
        })
    }

    fn fixed64(&mut self) -> Result<[u8; 64], VerifyError> {
        let bytes = self.take(64)?;
        Ok(bytes.try_into().expect("64 bytes"))
    }

    fn le_u32(&mut self) -> Result<u32, VerifyError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }

    fn require_exhausted(&self) -> Result<(), VerifyError> {
        if self.pos != self.data.len() {
            return Err(VerifyError::Decode {
                reason: format!(
                    "trailing SCALE data: {} unconsumed bytes",
                    self.data.len() - self.pos
                ),
            });
        }
        Ok(())
    }
}

fn skip_platform_event(cursor: &mut ScaleCursor) -> Result<(), VerifyError> {
    let _imr = cursor.le_u32()?;
    let _event_type = cursor.le_u32()?;
    let _digest = cursor.vec()?;
    let _event = cursor.string()?;
    let _payload = cursor.vec()?;
    Ok(())
}

fn skip_runtime_event(cursor: &mut ScaleCursor) -> Result<(), VerifyError> {
    let _event = cursor.string()?;
    let _payload = cursor.vec()?;
    Ok(())
}

fn dstack_expected_host_data(mr_config: &str) -> [u8; 32] {
    let mut digest = sha2::Sha256::new();
    digest.update(b"dstack-mr-config-v3:\0");
    digest.update(mr_config.as_bytes());
    digest.finalize().into()
}

fn report_le_u32(report: &[u8], offset: usize) -> Option<u32> {
    report
        .get(offset..offset + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_le_bytes)
}

#[derive(Debug)]
pub struct NormalizedAttestation {
    pub intel_quote: Option<String>,
    nvidia_payload: Option<String>,
    pub(crate) snp_evidence: Option<SnpDstackEvidence>,
    pub aci_report: Option<crate::aci::AttestationReport>,
    chutes_response: Option<serde_json::Value>,
    pub aci_keyset_uncredited_reason: Option<String>,
    quotes_gateway: bool,
    pub(crate) tinfoil_router: Option<TinfoilRouterEvidence>,
    pub(crate) nonce: String,
    model_name: Option<String>,
    upstream_model: Option<String>,
    tee_hardware: Option<String>,
    tee_provider: Option<String>,
    app_name: Option<String>,
    app_id: Option<String>,
    compose_manager_attestation: Option<ComposeManagerAttestation>,
    pub(crate) signing_address: Option<String>,
    pub(crate) signing_public_key: Option<String>,
    pub(crate) signing_algo: Option<String>,
    pub(crate) tcb_info: Option<serde_json::Value>,
    #[allow(dead_code)]
    server_verification: Option<serde_json::Value>,
    pub(crate) tls_cert_fingerprint: Option<String>,
    tls_capture: Option<crate::tls::TlsLeafCapture>,
}

pub async fn verify_venice(
    model: &str,
    api_url: &str,
    policy: &Policy,
) -> Result<DstackVerificationResult, VerifyError> {
    let nonce = hex::encode(rand_nonce());
    let url = format!(
        "{}/api/v1/tee/attestation?model={}&nonce={}",
        api_url.trim_end_matches('/'),
        model,
        nonce
    );
    let normalized = fetch_and_normalize_venice(model, &url, &nonce).await?;
    verify_normalized("venice", Some(&nonce), &normalized, &url, policy).await
}

pub async fn verify_redpill(
    model: &str,
    policy: &Policy,
) -> Result<DstackVerificationResult, VerifyError> {
    let nonce = hex::encode(rand_nonce());
    let url = redpill_attestation_url(model, &nonce);
    let resp = http_get(&url, None).await?;
    if let Some(err) = unavailable_model_error("Redpill", model, &resp.json) {
        return Err(err);
    }
    // Redpill resells Chutes-hosted models. Those return a Chutes-format envelope with no dstack
    // compose manifest, so they take a separate path.
    if resp.json.get("attestation_type").and_then(|v| v.as_str()) == Some("chutes") {
        log::info!("[redpill] {} routes via Chutes-format attestation", model);
        return verify_redpill_chutes(
            "redpill",
            model,
            &url,
            &nonce,
            resp.json,
            resp.tls_capture.map(|c| c.endpoint),
            policy,
        )
        .await;
    }
    let normalized = normalize_redpill_response(model, &nonce, &resp.json, resp.tls_capture)?;
    verify_normalized("redpill", Some(&nonce), &normalized, &url, policy).await
}

fn redpill_attestation_url(model: &str, nonce: &str) -> String {
    format!(
        "https://api.redpill.ai/v1/attestation/report?model={}&nonce={}",
        model, nonce
    )
}

#[derive(Debug, Deserialize)]
struct RedpillChutesAttestation {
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

#[derive(Debug, Deserialize)]
struct RedpillChutesResponse {
    #[allow(dead_code)]
    attestation_type: Option<String>,
    #[serde(default)]
    all_attestations: Vec<RedpillChutesAttestation>,
}

fn redpill_chutes_report_data_binds(
    tdx: &crate::tdx::TdxVerificationResult,
    nonce_hex: &str,
    e2e_pubkey: &str,
    bound: &crate::chutes::ChutesQuoteBoundEvidence,
) -> bool {
    // The preimage has no delimiter, so require a 64-char hex nonce to keep it unambiguous.
    if e2e_pubkey.is_empty() || nonce_hex.len() != 64 || hex::decode(nonce_hex).is_err() {
        return false;
    }
    bound.binds(tdx, nonce_hex, e2e_pubkey)
}

fn redpill_chutes_binding_is_fresh(
    tdx: &crate::tdx::TdxVerificationResult,
    response_nonce: &str,
    expected_nonce: &str,
    e2e_pubkey: &str,
    bound: &crate::chutes::ChutesQuoteBoundEvidence,
) -> bool {
    response_nonce.eq_ignore_ascii_case(expected_nonce)
        && redpill_chutes_report_data_binds(tdx, response_nonce, e2e_pubkey, bound)
}

async fn verify_redpill_chutes_gpu_evidence(
    gpu_evidence: &[serde_json::Value],
    expected_report_data: &str,
    backend_id: &str,
) -> Option<crate::nvidia::NvidiaVerificationResult> {
    if gpu_evidence.is_empty() {
        return None;
    }

    let payload = serde_json::json!({ "evidence_list": gpu_evidence }).to_string();
    match crate::nvidia::verify_nvidia(&payload, expected_report_data, backend_id).await {
        Ok(result) => Some(result),
        Err(e) => {
            log::warn!(
                "[redpill/chutes] NVIDIA verification failed for {}: {}",
                backend_id,
                e
            );
            None
        }
    }
}

type RedpillChutesCandidate = (
    crate::tdx::TdxVerificationResult,
    bool,
    bool,
    bool,
    Option<crate::nvidia::NvidiaVerificationResult>,
    String,
    String,
    Option<String>,
);

/// Ranks instances of one response; the order they arrive in must not decide
/// which gates pass.
fn redpill_chutes_score(
    binds_nonce: bool,
    binds_key: bool,
    gpu_verified: bool,
    has_gpu: bool,
    channel_proven: bool,
) -> u8 {
    (binds_nonce as u8) * 16
        + (binds_key as u8) * 8
        + (gpu_verified as u8) * 4
        + (channel_proven as u8) * 2
        + (has_gpu as u8)
}

async fn verify_redpill_chutes(
    provider_slug: &str,
    model: &str,
    url: &str,
    expected_nonce: &str,
    resp: serde_json::Value,
    tls_endpoint: Option<crate::tls::TlsEndpoint>,
    policy: &Policy,
) -> Result<DstackVerificationResult, VerifyError> {
    // A parse failure is bad evidence, not an outage: carry on with no attestations, not an Err.
    let parsed: RedpillChutesResponse =
        serde_json::from_value(resp).unwrap_or_else(|_| RedpillChutesResponse {
            attestation_type: None,
            all_attestations: Vec::new(),
        });

    let mut best: Option<RedpillChutesCandidate> = None;
    let mut appraisal_error = None;
    let mut settled = false;
    for att in parsed.all_attestations {
        let Some(quote_str) = att.intel_quote.as_deref() else {
            continue;
        };
        let quote_bytes = match crate::tdx::decode_quote(quote_str) {
            Ok(b) => b,
            Err(e) => {
                appraisal_error = Some(e);
                continue;
            }
        };
        let tdx = match crate::tdx::verify_tdx_quote(&quote_bytes, None, provider_slug, &policy.tdx)
            .await
        {
            Ok(tdx) => tdx,
            Err(e) if !e.is_transient() => return Err(e.hardware_appraisal()),
            Err(e) => {
                appraisal_error = Some(e);
                continue;
            }
        };
        // A fully-verifying instance cannot be beaten, but a rejected quote
        // above still counts wherever it stands in the response.
        if settled {
            continue;
        }
        let nonce_hex = att.nonce.clone().unwrap_or_default();
        let e2e_pubkey = att.e2e_pubkey.clone().unwrap_or_default();
        let binds_key = redpill_chutes_report_data_binds(&tdx, &nonce_hex, &e2e_pubkey, &att.bound);
        let binds_nonce = redpill_chutes_binding_is_fresh(
            &tdx,
            &nonce_hex,
            expected_nonce,
            &e2e_pubkey,
            &att.bound,
        );
        let has_gpu = !att.gpu_evidence.is_empty();
        let instance_id = att.instance_id.clone().unwrap_or_default();
        let nvidia = if binds_key && has_gpu {
            let expected_report_data =
                crate::chutes::chutes_expected_report_data(&nonce_hex, &e2e_pubkey);
            verify_redpill_chutes_gpu_evidence(
                &att.gpu_evidence,
                &expected_report_data,
                &format!("redpill-chutes-{instance_id}"),
            )
            .await
        } else {
            None
        };
        let gpu_verified = nvidia.is_some();
        let channel_key_unproven = binds_key
            .then(|| att.bound.channel_key_unproven(&tdx, &policy.chutes))
            .flatten();
        let channel_proven = binds_key && channel_key_unproven.is_none();
        let score = redpill_chutes_score(binds_nonce, binds_key, gpu_verified, has_gpu, channel_proven);
        let best_score = best
            .as_ref()
            .map(|(_, key, nonce, gpu, n, _, _, unproven)| {
                redpill_chutes_score(*nonce, *key, n.is_some(), *gpu, *key && unproven.is_none())
            })
            .unwrap_or(0);
        if best.is_none() || score > best_score {
            best = Some((
                tdx,
                binds_key,
                binds_nonce,
                has_gpu,
                nvidia,
                instance_id,
                e2e_pubkey,
                channel_key_unproven,
            ));
        }
        settled = binds_nonce && gpu_verified && channel_proven;
    }

    if best.is_none() {
        if let Some(error) = appraisal_error {
            return Err(error);
        }
    }

    let (
        tdx,
        binds_key,
        binds_nonce,
        has_gpu,
        nvidia,
        instance_id,
        e2e_pubkey,
        channel_key_unproven,
    ) = match best {
        Some((tdx, key, nonce, gpu, nvidia, instance_id, e2e_pubkey, unproven)) => (
            Some(tdx),
            key,
            nonce,
            gpu,
            nvidia,
            instance_id,
            e2e_pubkey,
            unproven,
        ),
        None => (
            None,
            false,
            false,
            false,
            None,
            String::new(),
            String::new(),
            None,
        ),
    };

    let e2ee_public_key = (!e2e_pubkey.is_empty()).then_some(e2e_pubkey);
    let e2ee_key_algo = e2ee_public_key.as_ref().map(|_| "ML-KEM-768".to_string());

    Ok(DstackVerificationResult {
        provider_slug: provider_slug.to_string(),
        chutes_format: true,
        model: model.to_string(),
        upstream_model: String::new(),
        tee_hardware: "tdx".to_string(),
        tee_provider: "chutes".to_string(),
        tdx,
        nvidia,
        compose_hash_valid: None,
        compose_hash_vs_tcb: None,
        compose_manager_quote_verified: None,
        compose_manager_report_data_bound: None,
        compose_manager_same_td: None,
        images_verified: None,
        last_deploy_tag: None,
        last_deploy_commit: None,
        app_name: None,
        app_id: if instance_id.is_empty() {
            None
        } else {
            Some(instance_id.clone())
        },
        tls_fingerprint: None,
        tls_matches_attested_key: None,
        tls_endpoint,
        // With application-level E2EE, the E2EE key binding stands as the signer binding.
        report_data_binds_signer: Some(binds_key),
        channel_key_unproven,
        report_data_binds_nonce: Some(binds_nonce),
        compose_images: None,
        compose_images_provenance: None,
        compose_files: None,
        gpu_evidence_present: Some(has_gpu),
        rtmr0: None,
        mrtd: None,
        os_image_hash: None,
        signing_public_key: None,
        signing_algo: None,
        e2ee_public_key,
        e2ee_key_algo,
        upstream_router: Some("chutes".to_string()),
        upstream_router_identity_verified: Some(true),
        upstream_tls_domain: None,
        upstream_workload_id: None,
        tinfoil_router: None,
        snp: None,
        dstack_report_data_bound: None,
        dstack_host_data_bound: None,
        extra_incomplete_reasons: Vec::new(),
        quotes_gateway: false,
        source_url: url.to_string(),
    })
}

pub async fn verify_near(
    model: &str,
    api_key: Option<&str>,
    policy: &Policy,
) -> Result<NearModelVerification, VerifyError> {
    let nonce = hex::encode(rand_nonce());
    let url = near_attestation_url(model, &nonce, true);
    let headers: [(&str, &str); 1] = [("x-no-aliasing", "true")];
    let (fetched, source_url) = match fetch_and_normalize_near(
        model,
        &url,
        &nonce,
        api_key,
        &headers,
        NEAR_PROVIDER_PROBE_RETRIES,
    )
    .await
    {
        Ok(report) => (report, url),
        Err(VerifyError::Network { reason }) if reason.contains("HTTP 503") => {
            // Models resold through another attestation provider answer 503 to `provider=near`.
            let fallback_url = near_attestation_url(model, &nonce, false);
            let report = fetch_and_normalize_near(
                model,
                &fallback_url,
                &nonce,
                api_key,
                &headers,
                VENICE_RETRY_LIMIT,
            )
            .await?;
            (report, fallback_url)
        }
        Err(e) => return Err(e),
    };
    Ok(verify_near_report(fetched, &nonce, &source_url, policy).await)
}

async fn verify_near_report(
    fetched: NearFetchedReport,
    expected_nonce: &str,
    source_url: &str,
    policy: &Policy,
) -> NearModelVerification {
    if let Some(norm) = fetched.tinfoil_norm {
        // The quote appraisal cannot prove that the connection which served the report is the
        // attested gateway.
        let (tls_bound, tls_not_evaluated) =
            near_gateway_tls_binding(norm.tls_cert_fingerprint.as_deref(), norm.tls_capture.as_ref());
        let result = verify_normalized("near", Some(expected_nonce), &norm, source_url, policy).await;
        return NearModelVerification {
            candidates: vec![NearCandidateOutcome {
                index: 0,
                instance_id: None,
                result,
            }],
            // `quote_verified` stays unset: the quote verdict belongs to the appraisal above.
            gateway: Some(NearGatewayVerification {
                tls_bound,
                not_evaluated_reason: tls_not_evaluated,
                ..Default::default()
            }),
        };
    }

    // A disagreement is recorded, not failed: each candidate's key is still proven against its
    // own quote, but a client must not assume one shared key.
    let signer_disagreement = near_signer_disagreement_note(&fetched.candidates);

    let mut candidates = Vec::new();
    for candidate in fetched.candidates {
        let result = match candidate.result {
            Ok(mut norm) => {
                norm.tls_capture = fetched.tls_capture.clone();
                verify_normalized("near", Some(expected_nonce), &norm, source_url, policy).await
            }
            Err(e) => Err(e),
        };
        candidates.push(NearCandidateOutcome {
            index: candidate.index,
            instance_id: candidate.instance_id,
            result,
        });
    }

    if let Some(note) = signer_disagreement {
        for outcome in &mut candidates {
            if let Ok(result) = &mut outcome.result {
                result.extra_incomplete_reasons.push(note.clone());
            }
        }
    }

    let backend_id = format!(
        "near-{}-gateway",
        fetched.model.unwrap_or_default()
    );
    let gateway = verify_near_gateway(
        fetched.gateway.as_ref(),
        fetched.tls_capture.as_ref(),
        expected_nonce,
        &backend_id,
        policy,
    )
    .await;

    NearModelVerification {
        candidates,
        gateway: Some(gateway),
    }
}

/// A failed `provider=near` request is a deterministic routing answer; retrying cannot change it.
const NEAR_PROVIDER_PROBE_RETRIES: u8 = 0;

/// `include_tls_fingerprint=true` switches the quote's signer binding to the hash form.
fn near_attestation_url(model: &str, nonce: &str, provider_near: bool) -> String {
    let provider = if provider_near {
        "&provider=near"
    } else {
        ""
    };
    format!(
        "https://cloud-api.near.ai/v1/attestation/report?model={model}{provider}\
&include_tls_fingerprint=true&signing_algo=ed25519&nonce={nonce}"
    )
}

#[derive(Debug)]
pub struct NearCandidateOutcome {
    pub index: usize,
    pub instance_id: Option<String>,
    pub result: Result<DstackVerificationResult, VerifyError>,
}

#[derive(Debug)]
pub struct NearModelVerification {
    pub candidates: Vec<NearCandidateOutcome>,
    /// `None` on the Tinfoil-backed path.
    pub gateway: Option<NearGatewayVerification>,
}

/// Missing or unparseable evidence is recorded as not evaluated, never as a failure or a success.
#[derive(Debug, Default)]
pub struct NearGatewayVerification {
    /// `Some(false)`: the quote failed appraisal or does not bind its signer/nonce/compose.
    /// `None`: not evaluated.
    pub quote_verified: Option<bool>,
    /// SHA-256(SPKI) of the captured leaf == `tls_cert_fingerprint`. `None`: not evaluated.
    pub tls_bound: Option<bool>,
    pub not_evaluated_reason: Option<String>,
    pub rejection_reason: Option<String>,
}

fn rand_nonce() -> [u8; 32] {
    let mut buf = [0u8; 32];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut buf);
    buf
}

async fn fetch_and_normalize_venice(
    model: &str,
    url: &str,
    expected_nonce: &str,
) -> Result<NormalizedAttestation, VerifyError> {
    let fetched = http_get(url, None).await?;
    if let Some(err) = unavailable_model_error("Venice", model, &fetched.json) {
        return Err(err);
    }
    let aci = preflight_aci_report(&fetched.json, "Venice", model, expected_nonce)?;
    let aci_report = aci.report;
    let venice: VeniceResponse = serde_json::from_value(fetched.json.clone())
        .map_err(|e| response_schema_error(&fetched.json, "Venice", e))?;
    require_returned_model("Venice", model, venice.model.as_deref())?;
    let response_nonce = venice.request_nonce.or(venice.nonce);

    let nonce = if aci_report.is_some() {
        expected_nonce.to_string()
    } else {
        require_response_nonce("Venice", response_nonce, expected_nonce)?
    };

    Ok(NormalizedAttestation {
        chutes_response: None,
        aci_report,
        aci_keyset_uncredited_reason: aci.legacy_fallback_reason,
        quotes_gateway: aci.quotes_gateway,
        tinfoil_router: None,
        snp_evidence: None,
        intel_quote: venice.intel_quote,
        nvidia_payload: venice.nvidia_payload,
        nonce,
        model_name: Some(model.to_string()),
        upstream_model: venice.upstream_model,
        tee_hardware: venice.tee_hardware,
        tee_provider: venice.tee_provider,
        app_name: venice.info.as_ref().and_then(|i| i.app_name.clone()),
        app_id: venice.info.as_ref().and_then(|i| i.app_id.clone()),
        compose_manager_attestation: venice.compose_manager_attestation,
        signing_address: venice.signing_address,
        signing_public_key: venice.signing_public_key,
        signing_algo: venice.signing_algo,
        tcb_info: venice.info.and_then(|i| i.tcb_info),
        server_verification: venice.server_verification,
        tls_cert_fingerprint: None,
        tls_capture: fetched.tls_capture,
    })
}

fn normalize_redpill_response(
    model: &str,
    expected_nonce: &str,
    resp: &serde_json::Value,
    tls_capture: Option<crate::tls::TlsLeafCapture>,
) -> Result<NormalizedAttestation, VerifyError> {
    let aci = preflight_aci_report(resp, "Redpill", model, expected_nonce)?;
    let aci_report = aci.report;
    if resp.get("gateway_attestation").is_some() || resp.get("model_attestations").is_some() {
        let two_layer: TwoLayerResponse = serde_json::from_value(resp.clone())
            .map_err(|e| response_schema_error(resp, "Redpill two-layer", e))?;

        let ga = two_layer.gateway_attestation.as_ref();
        let ma = two_layer
            .model_attestations
            .as_ref()
            .and_then(|m| m.first());
        if ma.is_none() {
            return Err(VerifyError::Network {
                reason: format!(
                    "Redpill model unavailable: no model attestation returned for {}",
                    model
                ),
            });
        }

        require_returned_model("Redpill", model, ma.and_then(|m| m.model_name.as_deref()))?;
        let response_nonce = ma
            .and_then(|m| m.request_nonce.clone())
            .or_else(|| ma.and_then(|m| m.nonce.clone()))
            .or_else(|| ga.and_then(|g| g.request_nonce.clone()))
            .or_else(|| ga.and_then(|g| g.nonce.clone()));

        return Ok(NormalizedAttestation {
            chutes_response: None,
            aci_report,
            aci_keyset_uncredited_reason: aci.legacy_fallback_reason,
            quotes_gateway: ma.is_none_or(|m| m.intel_quote.is_none()),
            tinfoil_router: None,
            snp_evidence: None,
            intel_quote: ma
                .and_then(|m| m.intel_quote.clone())
                .or_else(|| ga.and_then(|g| g.intel_quote.clone())),
            nvidia_payload: ma.and_then(|m| m.nvidia_payload.clone()),
            nonce: response_nonce.unwrap_or_default(),
            model_name: Some(model.to_string()),
            upstream_model: ma.and_then(|m| m.model_name.clone()),
            tee_hardware: None,
            tee_provider: None,
            app_name: ma.and_then(|m| m.info.as_ref()?.app_name.clone()),
            app_id: ma.and_then(|m| m.info.as_ref()?.app_id.clone()),
            compose_manager_attestation: ma.and_then(|m| m.compose_manager_attestation.clone()),
            signing_address: ma.and_then(|m| m.signing_address.clone()),
            signing_public_key: ma.and_then(|m| m.signing_public_key.clone()),
            signing_algo: ma.and_then(|m| m.signing_algo.clone()),
            tcb_info: ma.and_then(|m| m.info.as_ref()?.tcb_info.clone()),
            server_verification: ma.and_then(|m| m.server_verification.clone()),
            tls_cert_fingerprint: None,
            tls_capture,
        });
    }

    let flat: FlatResponse = serde_json::from_value(resp.clone())
        .map_err(|e| response_schema_error(resp, "Redpill", e))?;
    let nested_attestation = flat
        .all_attestations
        .as_ref()
        .and_then(|attestations| attestations.first());
    let response_nonce = response_nonce_from_flat(&flat, nested_attestation);

    let compose_manager_attestation = flat
        .compose_manager_attestation
        .clone()
        .or_else(|| nested_attestation.and_then(|m| m.compose_manager_attestation.clone()));
    let info = flat
        .info
        .as_ref()
        .and_then(|i| i.tcb_info.as_ref())
        .cloned();
    let nested_info =
        nested_attestation.and_then(|m| m.info.as_ref().and_then(|i| i.tcb_info.as_ref()).cloned());
    let tcb_info = info.or(nested_info);
    let app_name = flat
        .info
        .as_ref()
        .and_then(|i| i.app_name.clone())
        .or_else(|| {
            nested_attestation.and_then(|m| m.info.as_ref().and_then(|i| i.app_name.clone()))
        });
    let app_id = flat
        .info
        .as_ref()
        .and_then(|i| i.app_id.clone())
        .or_else(|| {
            nested_attestation.and_then(|m| m.info.as_ref().and_then(|i| i.app_id.clone()))
        });
    let signing_address = flat
        .signing_address
        .or_else(|| nested_attestation.and_then(|m| m.signing_address.clone()));
    let intel_quote = flat
        .intel_quote
        .or_else(|| nested_attestation.and_then(|m| m.intel_quote.clone()));
    let nvidia_payload = flat
        .nvidia_payload
        .or_else(|| nested_attestation.and_then(|m| m.nvidia_payload.clone()));

    Ok(NormalizedAttestation {
        chutes_response: None,
        aci_report,
        aci_keyset_uncredited_reason: aci.legacy_fallback_reason,
        quotes_gateway: aci.quotes_gateway,
        tinfoil_router: None,
        snp_evidence: None,
        intel_quote,
        nvidia_payload,
        nonce: response_nonce.unwrap_or_default(),
        model_name: Some(model.to_string()),
        upstream_model: None,
        tee_hardware: None,
        tee_provider: None,
        app_name,
        app_id,
        compose_manager_attestation,
        signing_address,
        signing_public_key: flat.signing_public_key,
        signing_algo: flat.signing_algo,
        tcb_info,
        server_verification: None,
        tls_cert_fingerprint: None,
        tls_capture,
    })
}

fn response_nonce_from_flat(
    flat: &FlatResponse,
    nested: Option<&RedpillAllAttestation>,
) -> Option<String> {
    flat.request_nonce
        .as_ref()
        .or(flat.nonce.as_ref())
        .cloned()
        .or_else(|| nested.and_then(|m| m.request_nonce.clone()))
        .or_else(|| nested.and_then(|m| m.nonce.clone()))
}

#[derive(Debug)]
pub(crate) struct NearFetchedReport {
    tinfoil_norm: Option<NormalizedAttestation>,
    candidates: Vec<NearCandidateNorm>,
    gateway: Option<GatewayAttestation>,
    model: Option<String>,
    tls_capture: Option<crate::tls::TlsLeafCapture>,
}

#[derive(Debug)]
pub(crate) struct NearCandidateNorm {
    index: usize,
    instance_id: Option<String>,
    result: Result<NormalizedAttestation, VerifyError>,
}

async fn fetch_and_normalize_near(
    model: &str,
    url: &str,
    expected_nonce: &str,
    api_key: Option<&str>,
    extra_headers: &[(&str, &str)],
    retry_limit: u8,
) -> Result<NearFetchedReport, VerifyError> {
    let fetched = http_get_with_headers_timed(
        url,
        api_key,
        extra_headers,
        retry_limit,
        std::time::Duration::from_secs(NEAR_HTTP_TIMEOUT_SECS),
    )
    .await?;
    if let Some(err) = unavailable_model_error("NEAR AI", model, &fetched.json) {
        return Err(err);
    }
    let aci = preflight_aci_report(&fetched.json, "NEAR AI", model, expected_nonce)?;
    let aci_report = aci.report;
    let flat_response = fetched.json.get("model_attestations").is_none()
        && fetched.json.get("quote_b64").is_some();
    let response = if flat_response {
        serde_json::json!({"model_attestations": [&fetched.json]})
    } else {
        fetched.json.clone()
    };
    let two_layer: TwoLayerResponse = serde_json::from_value(response)
        .map_err(|e| response_schema_error(&fetched.json, "NEAR AI", e))?;

    let ma_list = two_layer.model_attestations.as_deref().unwrap_or_default();
    if ma_list.is_empty() {
        return Err(VerifyError::Network {
            reason: format!(
                "NEAR AI model unavailable: no model attestation returned for {}",
                model
            ),
        });
    }

    // Tinfoil-backed models carry no dstack model quote and no model-level nonce. The gateway
    // quote is NEAR's own evidence; the router report is appraised separately.
    let ma = ma_list.first();
    if let Some(router) = ma.and_then(near_tinfoil_router_evidence) {
        require_returned_model("NEAR AI", model, ma.and_then(|m| m.model.as_deref()))?;
        let gateway = two_layer.gateway_attestation.as_ref();
        let gateway_nonce = gateway
            .and_then(|g| g.request_nonce.clone())
            .or_else(|| gateway.and_then(|g| g.nonce.clone()));
        // The gateway nonce is the only freshness signal for NEAR's own quote.
        let nonce = require_response_nonce("NEAR AI", gateway_nonce, expected_nonce)?;
        return Ok(NearFetchedReport {
            tinfoil_norm: Some(NormalizedAttestation {
                chutes_response: None,
                aci_report,
                aci_keyset_uncredited_reason: aci.legacy_fallback_reason,
                quotes_gateway: aci.quotes_gateway,
                tinfoil_router: Some(router),
                snp_evidence: None,
                intel_quote: gateway.and_then(|g| g.intel_quote.clone()),
                nvidia_payload: None,
                nonce,
                model_name: Some(model.to_string()),
                upstream_model: ma.and_then(|m| m.model.clone()),
                tee_hardware: None,
                tee_provider: ma.and_then(|m| m.provider.clone()),
                app_name: None,
                app_id: None,
                compose_manager_attestation: None,
                signing_address: gateway.and_then(|g| g.signing_address.clone()),
                signing_public_key: None,
                signing_algo: gateway.and_then(|g| g.signing_algo.clone()),
                tcb_info: None,
                server_verification: None,
                tls_cert_fingerprint: gateway.and_then(|g| g.tls_cert_fingerprint.clone()),
                tls_capture: fetched.tls_capture,
            }),
            candidates: Vec::new(),
            gateway: None,
            model: Some(model.to_string()),
            tls_capture: None,
        });
    }

    let raw_candidates: Vec<&serde_json::Value> = if flat_response {
        vec![&fetched.json]
    } else {
        fetched
            .json
            .get("model_attestations")
            .and_then(|v| v.as_array())
            .map(|items| items.iter().collect())
            .unwrap_or_default()
    };
    let mut candidates = Vec::with_capacity(ma_list.len());
    for (index, ma) in ma_list.iter().enumerate() {
        let result = near_candidate_normalize(
            model,
            ma,
            raw_candidates.get(index).copied(),
            expected_nonce,
            // The top-level ACI report credits the first candidate only; later ones never inherit it.
            if index == 0 {
                (aci_report.clone(), aci.legacy_fallback_reason.clone())
            } else {
                (None, aci.legacy_fallback_reason.clone())
            },
        );
        candidates.push(NearCandidateNorm {
            index,
            instance_id: ma.info.as_ref().and_then(|i| i.instance_id.clone()),
            result,
        });
    }

    Ok(NearFetchedReport {
        tinfoil_norm: None,
        candidates,
        gateway: two_layer.gateway_attestation,
        model: Some(model.to_string()),
        tls_capture: fetched.tls_capture,
    })
}

fn near_candidate_normalize(
    model: &str,
    ma: &ModelAttestation,
    raw: Option<&serde_json::Value>,
    expected_nonce: &str,
    aci: (Option<crate::aci::AttestationReport>, Option<String>),
) -> Result<NormalizedAttestation, VerifyError> {
    require_returned_model("NEAR AI", model, ma.model_name.as_deref())?;

    let chutes_response = raw
        .and_then(|raw| raw.get("quote_b64"))
        .and_then(|v| v.as_str())
        .map(|_| serde_json::json!({"all_attestations": [raw]}));

    let response_nonce = ma.request_nonce.clone().or_else(|| ma.nonce.clone());
    let nonce = require_response_nonce("NEAR AI", response_nonce, expected_nonce)?;

    let (intel_quote, snp_evidence) =
        match ma.intel_quote.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
            Some(quote) => (Some(quote.to_string()), None),
            None => match ma.dstack_attestation.as_deref().map(str::trim).filter(|a| !a.is_empty()) {
                Some(encoded) => match decode_dstack_attestation(encoded)? {
                    DstackEnvelope {
                        platform: DstackPlatform::Tdx { quote },
                        report_data: _,
                    } => (Some(hex::encode(quote)), None),
                    DstackEnvelope {
                        platform:
                            DstackPlatform::Snp {
                                report,
                                cert_chain,
                                mr_config,
                            },
                        report_data: stack_report_data,
                    } => (
                        None,
                        Some(SnpDstackEvidence {
                            report,
                            cert_chain,
                            mr_config,
                            stack_report_data,
                        }),
                    ),
                },
                None => (None, None),
            },
        };

    Ok(NormalizedAttestation {
        chutes_response,
        aci_report: aci.0,
        aci_keyset_uncredited_reason: aci.1,
        quotes_gateway: false,
        tinfoil_router: None,
        intel_quote,
        snp_evidence,
        nvidia_payload: ma.nvidia_payload.clone(),
        nonce,
        model_name: ma.model_name.clone().or(Some(model.to_string())),
        upstream_model: None,
        tee_hardware: None,
        tee_provider: None,
        app_name: ma.info.as_ref().and_then(|i| i.app_name.clone()),
        app_id: ma.info.as_ref().and_then(|i| i.app_id.clone()),
        compose_manager_attestation: ma.compose_manager_attestation.clone(),
        signing_address: ma.signing_address.clone(),
        signing_public_key: ma.signing_public_key.clone(),
        signing_algo: ma.signing_algo.clone(),
        tcb_info: ma.info.as_ref().and_then(|i| i.tcb_info.clone()),
        server_verification: None,
        tls_cert_fingerprint: ma.tls_cert_fingerprint.clone(),
        tls_capture: None,
    })
}

fn near_signer_disagreement_note(candidates: &[NearCandidateNorm]) -> Option<String> {
    let mut distinct: Vec<(&str, &str, &str)> = Vec::new();
    for candidate in candidates {
        let Ok(norm) = &candidate.result else { continue };
        let identity = (
            norm.signing_algo.as_deref().unwrap_or(""),
            norm.signing_address.as_deref().unwrap_or(""),
            norm.signing_public_key.as_deref().unwrap_or(""),
        );
        // Chutes-format candidates claim no signing identity and cannot disagree.
        if identity == ("", "", "") {
            continue;
        }
        if !distinct.contains(&identity) {
            distinct.push(identity);
        }
    }
    (distinct.len() > 1).then(|| {
        format!(
            "NEAR model attestation candidates disagree on the signing identity \
             (signing_algo/signing_address/signing_public_key): {} distinct \
             identities across {} candidates; each candidate's own key was \
             checked against its own quote separately",
            distinct.len(),
            candidates.len()
        )
    })
}

fn near_gateway_tls_binding(
    fingerprint: Option<&str>,
    capture: Option<&crate::tls::TlsLeafCapture>,
) -> (Option<bool>, Option<String>) {
    let Some(fingerprint) = fingerprint.map(str::trim).filter(|f| !f.is_empty()) else {
        return (
            None,
            Some(
                "the NEAR gateway TLS binding was not evaluated: the gateway \
                 attestation carries no tls_cert_fingerprint"
                    .to_string(),
            ),
        );
    };
    let Some(capture) = capture else {
        return (
            None,
            Some(
                "the NEAR gateway TLS binding was not evaluated: no TLS leaf \
                 was captured on the connection that returned the report"
                    .to_string(),
            ),
        );
    };
    let peer_fp = match crate::tls::certificate_public_key_fp(&capture.leaf_der) {
        Ok(fp) => fp,
        Err(e) => {
            return (
                None,
                Some(format!(
                    "the NEAR gateway TLS binding was not evaluated: the captured \
                     leaf could not be parsed ({e:?})"
                )),
            )
        }
    };
    let fingerprint = fingerprint
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    (Some(peer_fp == fingerprint), None)
}

async fn verify_near_gateway(
    gateway: Option<&GatewayAttestation>,
    tls_capture: Option<&crate::tls::TlsLeafCapture>,
    expected_nonce: &str,
    backend_id: &str,
    policy: &Policy,
) -> NearGatewayVerification {
    let mut out = NearGatewayVerification::default();
    let Some(gateway) = gateway else {
        out.not_evaluated_reason = Some(
            "the NEAR gateway attestation was not evaluated: the report carries \
             no gateway_attestation"
                .to_string(),
        );
        return out;
    };

    let reject = |out: &mut NearGatewayVerification, reason: String| {
        out.quote_verified = Some(false);
        out.rejection_reason = Some(reason);
    };
    let finish = |mut out: NearGatewayVerification| -> NearGatewayVerification {
        let (tls_bound, not_evaluated) =
            near_gateway_tls_binding(gateway.tls_cert_fingerprint.as_deref(), tls_capture);
        out.tls_bound = tls_bound;
        if let Some(reason) = not_evaluated {
            out.not_evaluated_reason = match out.not_evaluated_reason.take() {
                Some(existing) => Some(format!("{existing}; {reason}")),
                None => Some(reason),
            };
        }
        out
    };

    let tdx = match gateway.intel_quote.as_deref().map(crate::tdx::decode_quote) {
        None => {
            out.not_evaluated_reason = Some(
                "the NEAR gateway quote was not evaluated: the gateway attestation \
                 carries no intel_quote"
                    .to_string(),
            );
            return finish(out);
        }
        Some(Err(e)) => {
            out.not_evaluated_reason = Some(format!(
                "the NEAR gateway quote was not evaluated: it could not be decoded ({e})"
            ));
            return finish(out);
        }
        Some(Ok(quote_bytes)) => {
            match crate::tdx::verify_tdx_quote(&quote_bytes, None, backend_id, &policy.tdx).await {
                Ok(tdx) => tdx,
                Err(e) => {
                    log::warn!("[near] gateway quote appraisal failed: {}", e);
                    if e.is_transient() {
                        out.not_evaluated_reason = Some(format!(
                            "the NEAR gateway quote was not evaluated: {}",
                            e
                        ));
                    } else {
                        reject(
                            &mut out,
                            format!("the gateway TDX quote failed appraisal: {}", e),
                        );
                    }
                    return finish(out);
                }
            }
        }
    };

    if let Some(echo) = gateway
        .request_nonce
        .as_deref()
        .or(gateway.nonce.as_deref())
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        if !echo.eq_ignore_ascii_case(expected_nonce) {
            reject(
                &mut out,
                "the gateway attestation echoes a request_nonce that is not the \
                 verifier challenge"
                    .to_string(),
            );
            return finish(out);
        }
    }

    let (binds_signer, binds_nonce) = near_report_data_binding_checks(
        &tdx.report_data,
        gateway.signing_algo.as_deref(),
        gateway.signing_address.as_deref(),
        gateway.tls_cert_fingerprint.as_deref(),
        Some(expected_nonce),
    );
    match (binds_signer, binds_nonce) {
        (Some(false), _) | (_, Some(false)) => {
            reject(
                &mut out,
                "the gateway quote's report_data does not bind the gateway signer \
                 and the verifier nonce (hash form with tls_cert_fingerprint)"
                    .to_string(),
            );
            return finish(out);
        }
        (None, _) | (_, None) => {
            out.quote_verified = None;
            out.not_evaluated_reason = Some(
                "the NEAR gateway signer/nonce binding was not evaluated: the \
                 signing identity or fingerprint could not be decoded"
                    .to_string(),
            );
        }
        (Some(true), Some(true)) => {
            out.quote_verified = Some(true);
        }
    }

    let tcb_info = gateway
        .info
        .as_ref()
        .and_then(|info| info.get("tcb_info"))
        .cloned();
    if verify_tcb_compose_hash(&tcb_info, Some(&tdx)) == Some(false) {
        reject(
            &mut out,
            "the gateway quote's MRCONFIGID does not match the disclosed \
             app_compose"
                .to_string(),
        );
        return finish(out);
    }

    finish(out)
}

fn response_schema_error(
    raw: &serde_json::Value,
    provider: &str,
    error: serde_json::Error,
) -> VerifyError {
    let reason = format!("Failed to parse {provider} response: {error}");
    if raw["api_version"] == "aci/1" {
        VerifyError::EvidenceIncomplete {
            reason: format!(
                "{reason}; ACI wrapper schema is unsupported; appraisal was not evaluated"
            ),
        }
    } else {
        VerifyError::Decode { reason }
    }
}

struct AciPreflight {
    report: Option<crate::aci::AttestationReport>,
    legacy_fallback_reason: Option<String>,
    quotes_gateway: bool,
}

/// An aggregator's quote is its own, whatever model was asked for; it does not cover the GPU
/// evidence merged in from the model's machine.
pub(crate) fn is_gateway_quote(raw: &serde_json::Value) -> bool {
    raw["api_version"].as_str() == Some("aci/1")
        && raw["service_capabilities"]["serving"].as_str() == Some("aggregator")
}

/// Model and nonce claims are checked in every scope before schema classification, so a
/// matching alias cannot hide a contradictory one.
fn preflight_aci_report(
    raw: &serde_json::Value,
    provider: &str,
    model: &str,
    expected_nonce: &str,
) -> Result<AciPreflight, VerifyError> {
    if raw.get("api_version").and_then(serde_json::Value::as_str) != Some("aci/1") {
        return Ok(AciPreflight {
            report: None,
            legacy_fallback_reason: None,
            quotes_gateway: false,
        });
    }
    let quotes_gateway = is_gateway_quote(raw);
    let mut scopes = vec![(raw, true)];
    for collection in ["model_attestations", "all_attestations"] {
        if let Some(selected) = raw
            .get(collection)
            .and_then(|v| v.as_array())
            .and_then(|v| v.first())
        {
            scopes.push((selected, true));
        }
    }
    if let Some(gateway) = raw.get("gateway_attestation") {
        scopes.push((gateway, false));
    }
    for (scope, check_model) in scopes {
        if check_model {
            for key in ["model", "model_name"] {
                require_returned_model(provider, model, scope.get(key).and_then(|v| v.as_str()))?;
            }
        }
        for key in ["request_nonce", "nonce"] {
            if let Some(nonce) = scope.get(key).and_then(|v| v.as_str()) {
                require_response_nonce(provider, Some(nonce.to_string()), expected_nonce)?;
            }
        }
    }
    match parse_aci_report(raw) {
        Ok(report) => Ok(AciPreflight {
            report,
            legacy_fallback_reason: None,
            quotes_gateway,
        }),
        Err(error) => {
            // A draft ACI envelope that also carries a legacy dstack quote is appraised as
            // legacy; its ACI keyset stays uncredited.
            let has_legacy_quote = raw
                .get("intel_quote")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|quote| !quote.trim().is_empty());
            if has_legacy_quote {
                Ok(AciPreflight {
                    report: None,
                    legacy_fallback_reason: Some(format!(
                        "{provider}'s report uses an ACI format this check does not \
                         appraise as a whole. Only the quote in it was checked, against one \
                         signing address and the nonce; the other keys the report \
                         lists and its workload were not verified"
                    )),
                    quotes_gateway,
                })
            } else {
                Err(error)
            }
        }
    }
}

fn parse_aci_report(
    raw: &serde_json::Value,
) -> Result<Option<crate::aci::AttestationReport>, VerifyError> {
    if raw.get("api_version").and_then(|v| v.as_str()) != Some("aci/1") {
        return Ok(None);
    }
    // Schema completeness only, not appraisal. Do not default missing signed fields.
    let report: crate::aci::AttestationReport = serde_json::from_value(raw.clone()).map_err(|e| {
        VerifyError::EvidenceIncomplete {
            reason: format!(
                "Unsupported or incomplete ACI schema: {e}; required contract includes \
                 workload_id, workload_keyset_digest, workload_identity, keyset_epoch, \
                 vendor, keyset_endorsement, freshness and quote evidence; \
                 hardware/TCB, nonce, channel, workload, source and route appraisal were not evaluated"
            ),
        }
    })?;
    for field in ["quote", "quote_report_data"] {
        if report
            .attestation
            .evidence
            .get(field)
            .and_then(serde_json::Value::as_str)
            .is_none()
        {
            return Err(VerifyError::EvidenceIncomplete {
                reason: format!(
                    "ACI evidence.{field} is missing or not a string; appraisal was not evaluated"
                ),
            });
        }
    }
    Ok(Some(report))
}

fn require_response_nonce(
    provider: &str,
    response_nonce: Option<String>,
    expected_nonce: &str,
) -> Result<String, VerifyError> {
    let actual = response_nonce.ok_or_else(|| VerifyError::NonceMismatch {
        expected: expected_nonce.to_string(),
        actual: format!("missing {} response nonce", provider),
    })?;
    if actual != expected_nonce {
        return Err(VerifyError::NonceMismatch {
            expected: expected_nonce.to_string(),
            actual,
        });
    }
    Ok(actual)
}

const MAX_PROVIDER_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// `tls_capture` is the leaf served on the connection that returned `json`. A leaf from a
/// separate connection is inconclusive, so only this capture is used for the binding.
struct FetchedResponse {
    json: serde_json::Value,
    tls_capture: Option<crate::tls::TlsLeafCapture>,
}

async fn http_get(url: &str, bearer_token: Option<&str>) -> Result<FetchedResponse, VerifyError> {
    http_get_with_headers(url, bearer_token, &[], VENICE_RETRY_LIMIT).await
}

async fn http_get_with_headers(
    url: &str,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    retry_limit: u8,
) -> Result<FetchedResponse, VerifyError> {
    http_get_with_headers_timed(
        url,
        bearer_token,
        extra_headers,
        retry_limit,
        std::time::Duration::from_secs(PROVIDER_HTTP_TIMEOUT_SECS),
    )
    .await
}

async fn http_get_with_headers_timed(
    url: &str,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    retry_limit: u8,
    timeout: std::time::Duration,
) -> Result<FetchedResponse, VerifyError> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .tls_info(true)
        // Never follow redirects: a redirected leaf or response must not be attributed to the
        // requested endpoint, and bearer credentials must not leave the origin.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;

    if let Some(backoff) = venice_rate_limit_backoff() {
        sleep(backoff).await;
    }

    let mut attempt = 0u8;
    let mut delay = Duration::from_millis(250);
    loop {
        enforce_venice_request_spacing().await;
        log::info!("[dstack] GET {} (attempt {})", url, attempt + 1);
        let mut request = client.get(url);
        if let Some(token) = bearer_token {
            request = request.bearer_auth(token);
        }
        for (name, value) in extra_headers {
            request = request.header(*name, *value);
        }
        let resp = request.send().await.map_err(|e| VerifyError::Network {
            reason: format!("Request failed: {}", e),
        })?;

        if resp.status().is_success() {
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let peer_der = resp
                .extensions()
                .get::<reqwest::tls::TlsInfo>()
                .and_then(|info| info.peer_certificate().map(|c| c.to_vec()));
            let tls_capture = url
                .strip_prefix("https://")
                .and_then(|rest| rest.split('/').next())
                .zip(peer_der)
                .map(|(authority, leaf_der)| crate::tls::TlsLeafCapture {
                    leaf_der,
                    endpoint: crate::tls::TlsEndpoint {
                        host: authority.to_string(),
                        port: crate::tls::split_host_port(authority).1,
                        sni: crate::tls::split_host_port(authority).0,
                        route_scope: "public-api".to_string(),
                    },
                    captured_at: chrono::Utc::now().to_rfc3339(),
                });
            let body = crate::evidence::bounded_response_body(resp, MAX_PROVIDER_BODY_BYTES)
                .await
                .map_err(|e| VerifyError::Decode {
                    reason: format!("Failed to read response: {}", e),
                })?;
            crate::evidence::record_http_response(
                "provider-attestation-response",
                url,
                status,
                &headers,
                &body,
            );
            let json = serde_json::from_slice(&body).map_err(|e| VerifyError::Decode {
                reason: format!("Failed to parse response: {}", e),
            })?;
            return Ok(FetchedResponse { json, tls_capture });
        }

        if is_retryable_provider_status(resp.status()) && attempt < retry_limit {
            let retry_after = if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
                || resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE
            {
                update_venice_rate_limit(resp.headers());
                venice_rate_limit_backoff()
            } else {
                None
            };

            let delay_to_wait = retry_after.unwrap_or(delay).max(delay);
            log::warn!(
                "[dstack] {} retrying in {:?} after {}",
                url,
                delay_to_wait,
                resp.status()
            );

            sleep(delay_to_wait).await;
            attempt += 1;
            delay *= 2;
            continue;
        }

        let status = resp.status();
        let headers = resp.headers().clone();
        let body = crate::evidence::bounded_response_body(resp, 256 * 1024)
            .await
            .unwrap_or_default();
        crate::evidence::record_http_response(
            "provider-http-error-response",
            url,
            status.as_u16(),
            &headers,
            &body,
        );
        return Err(VerifyError::Network {
            reason: format!("HTTP {}", status),
        });
    }
}

fn is_retryable_provider_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
    )
}

fn unavailable_model_error(
    provider: &str,
    model: &str,
    payload: &serde_json::Value,
) -> Option<VerifyError> {
    let message = ["error", "message", "detail", "details", "code"]
        .iter()
        .filter_map(|key| payload.get(*key))
        .filter_map(json_text)
        .collect::<Vec<_>>()
        .join(" ");

    if message.is_empty() {
        return None;
    }

    let lower = message.to_ascii_lowercase();
    let unavailable = [
        "unavailable",
        "not available",
        "not found",
        "does not exist",
        "no such model",
        "unknown model",
        "unsupported model",
        "model is not",
    ]
    .iter()
    .any(|needle| lower.contains(needle));

    if unavailable {
        Some(VerifyError::Network {
            reason: format!("{} model unavailable for {}: {}", provider, model, message),
        })
    } else {
        None
    }
}

/// Reviewed upstream model-name mappings: `(requested_source_id, returned_id)`.
/// Never add a mapping without a reviewed upstream equivalence.
const REVIEWED_MODEL_MAPPINGS: &[(&str, &str)] = &[];

/// A missing claim passes (the request URL names the model); a present mismatch is rejected.
fn require_returned_model(
    provider: &str,
    requested: &str,
    returned: Option<&str>,
) -> Result<(), VerifyError> {
    let Some(returned) = returned.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(());
    };
    if returned == requested {
        return Ok(());
    }
    if REVIEWED_MODEL_MAPPINGS
        .iter()
        .any(|(req, ret)| *req == requested && *ret == returned)
    {
        return Ok(());
    }
    Err(VerifyError::Policy {
        reason: format!(
            "{provider} returned attestation for model '{returned}', not the requested '{requested}'"
        ),
    })
}

fn json_text(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Array(items) => {
            let joined = items
                .iter()
                .filter_map(json_text)
                .collect::<Vec<_>>()
                .join(" ");
            (!joined.is_empty()).then_some(joined)
        }
        serde_json::Value::Object(map) => {
            let joined = map
                .values()
                .filter_map(json_text)
                .collect::<Vec<_>>()
                .join(" ");
            (!joined.is_empty()).then_some(joined)
        }
        serde_json::Value::Null => None,
    }
}

async fn verify_normalized(
    provider_slug: &str,
    expected_nonce: Option<&str>,
    norm: &NormalizedAttestation,
    source_url: &str,
    policy: &Policy,
) -> Result<DstackVerificationResult, VerifyError> {
    if let Some(response) = &norm.chutes_response {
        return verify_redpill_chutes(
            provider_slug,
            norm.model_name.as_deref().unwrap_or_default(),
            source_url,
            expected_nonce.unwrap_or_default(),
            response.clone(),
            norm.tls_capture
                .as_ref()
                .map(|capture| capture.endpoint.clone()),
            policy,
        )
        .await;
    }
    let backend_id = format!(
        "{}-{}",
        provider_slug,
        norm.model_name.as_deref().unwrap_or("?")
    );

    let aci_verified = if let Some(report) = &norm.aci_report {
        Some(
            crate::aci::verify_report(
                report,
                expected_nonce.unwrap_or_default(),
                &backend_id,
                policy,
            )
            .await?,
        )
    } else {
        None
    };
    let tdx_result = if let Some((_, tdx)) = aci_verified {
        Some(tdx)
    } else if let Some(quote_hex) = &norm.intel_quote {
        let quote_bytes = crate::tdx::decode_quote(quote_hex)?;
        Some(
            crate::tdx::verify_tdx_quote(&quote_bytes, None, &backend_id, &policy.tdx)
                .await
                .map_err(VerifyError::hardware_appraisal)?,
        )
    } else {
        None
    };

    let (snp_result, dstack_report_data_bound, dstack_host_data_bound) =
        match norm.snp_evidence.as_ref() {
            Some(evidence) => {
                let report = crate::snp::parse_report(&evidence.report)
                    .map_err(VerifyError::hardware_appraisal)?;
                let stack_bound = Some(report.report_data == evidence.stack_report_data);
                let host_bound =
                    Some(dstack_expected_host_data(&evidence.mr_config) == report.host_data);
                let vcek = evidence.embedded_vcek();
                let result = crate::snp::verify_snp_report(
                    &evidence.report,
                    vcek.as_deref(),
                    &backend_id,
                    &policy.snp,
                    None,
                    crate::snp::PlatformEndorsement::NotApplicable,
                )
                .await
                .map_err(VerifyError::hardware_appraisal)?;
                (Some(result), stack_bound, host_bound)
            }
            None => (None, None, None),
        };

    let gpu_evidence_present = norm
        .nvidia_payload
        .as_deref()
        .map(crate::nvidia::payload_has_gpu_evidence);
    let nvidia_nonce = nvidia_expected_nonce(expected_nonce, &norm.nonce);
    let nvidia_result = match &norm.nvidia_payload {
        Some(payload) => {
            match crate::nvidia::verify_nvidia(payload, nvidia_nonce, &backend_id).await {
                Ok(r) => Some(r),
                Err(e) => {
                    log::warn!("[{}] NVIDIA verification failed: {}", provider_slug, e);
                    None
                }
            }
        }
        None => None,
    };

    let compose_hash_vs_tcb = match (tdx_result.as_ref(), norm.snp_evidence.as_ref()) {
        (Some(tdx), _) => verify_tcb_compose_hash(&norm.tcb_info, Some(tdx)),
        (None, Some(evidence)) => {
            verify_snp_compose_hash(&norm.tcb_info, evidence, dstack_host_data_bound == Some(true))
        }
        (None, None) => None,
    };

    let compose_hash_valid = verify_compose_hash(&norm.compose_manager_attestation);

    let mut compose_manager_quote_verified = None;
    let mut compose_manager_report_data_bound = None;
    let mut compose_manager_same_td = None;
    if let (Some(model_tdx), Some(cm)) = (
        tdx_result.as_ref(),
        norm.compose_manager_attestation.as_ref(),
    ) {
        if let Some(cm_quote_hex) = cm.quote.as_deref() {
            let cm_backend_id = format!("{backend_id}-compose-manager");
            match crate::tdx::decode_quote(cm_quote_hex) {
                Ok(cm_quote_bytes) => {
                    match crate::tdx::verify_tdx_quote(
                        &cm_quote_bytes,
                        None,
                        &cm_backend_id,
                        &policy.tdx,
                    )
                    .await
                    {
                        Ok(cm_tdx) => {
                            compose_manager_quote_verified = Some(true);
                            compose_manager_same_td =
                                Some(same_td_measurements(model_tdx, &cm_tdx));
                            compose_manager_report_data_bound =
                                compose_manager_report_data_binds(
                                    &cm_tdx.report_data,
                                    cm.actions_hash.as_deref(),
                                    expected_nonce,
                                );
                        }
                        Err(e) => {
                            // A rejected appraisal still carries authenticated measurements.
                            let cm_tdx = match e.rejected_evidence() {
                                Some(crate::error::RejectedEvidence::Tdx(t)) => Some(t),
                                _ => None,
                            };
                            log::warn!(
                                "[{}] compose-manager quote appraisal failed: {}",
                                provider_slug,
                                e
                            );
                            compose_manager_quote_verified = if e.is_transient() {
                                None
                            } else {
                                Some(false)
                            };
                            if let Some(cm_tdx) = cm_tdx {
                                compose_manager_same_td =
                                    Some(same_td_measurements(model_tdx, cm_tdx));
                                compose_manager_report_data_bound =
                                    compose_manager_report_data_binds(
                                        &cm_tdx.report_data,
                                        cm.actions_hash.as_deref(),
                                        expected_nonce,
                                    );
                            }
                        }
                    }
                }
                Err(e) => {
                    log::warn!(
                        "[{}] compose-manager quote undecodable: {}",
                        provider_slug,
                        e
                    );
                    compose_manager_quote_verified = Some(false);
                }
            }
        }
    }

    let images_verified = verify_images_against_registry(&norm.tcb_info).await;

    let last_action = norm
        .compose_manager_attestation
        .as_ref()
        .and_then(|cm| cm.actions.as_ref()?.as_array()?.last());

    let (tls_fingerprint, tls_matches, tls_endpoint, tls_binding_note) = match (
        &tdx_result,
        &snp_result,
    ) {
        (Some(tdx), _) if norm.aci_report.is_none() => legacy_tls_binding(
            &tdx.report_data,
            norm.tls_capture.as_ref(),
            legacy_tls_comparison_not_applicable(provider_slug, norm),
        ),
        (None, Some(snp)) if norm.aci_report.is_none() => legacy_tls_binding(
            &snp.report_data,
            norm.tls_capture.as_ref(),
            legacy_tls_comparison_not_applicable(provider_slug, norm),
        ),
        _ => (None, None, None, None),
    };

    let (binds_signer, binds_nonce) = if let Some(tdx) = tdx_result.as_ref() {
        if norm.aci_report.is_some() {
            let report = norm.aci_report.as_ref().unwrap();
            let signer = norm
                .signing_public_key
                .as_deref()
                .zip(norm.signing_address.as_deref())
                .map(|(key, address)| {
                    crate::aci::legacy_signer_matches_keyset(
                        &report.attestation.workload_keyset,
                        key,
                        address,
                    )
                });
            (signer, Some(true))
        } else {
            let (signer, nonce) = if provider_slug == "near" {
                near_report_data_binding_checks(
                    &tdx.report_data,
                    norm.signing_algo.as_deref(),
                    norm.signing_address.as_deref(),
                    norm.tls_cert_fingerprint.as_deref(),
                    expected_nonce,
                )
            } else {
                report_data_binding_checks(
                    &tdx.report_data,
                    norm.signing_address.as_deref(),
                    expected_nonce,
                )
            };
            (signer_key_binding(norm, signer), nonce)
        }
    } else if let Some(snp) = snp_result.as_ref() {
        let (signer, nonce) = if provider_slug == "near" {
            near_report_data_binding_checks(
                &snp.report_data,
                norm.signing_algo.as_deref(),
                norm.signing_address.as_deref(),
                norm.tls_cert_fingerprint.as_deref(),
                expected_nonce,
            )
        } else {
            report_data_binding_checks(
                &snp.report_data,
                norm.signing_address.as_deref(),
                expected_nonce,
            )
        };
        (signer_key_binding(norm, signer), nonce)
    } else {
        (None, None)
    };

    let (base_compose, rtmr0, mrtd, os_image_hash) = extract_tcb_details(&norm.tcb_info);
    let compose_images = base_compose.as_ref().and_then(|base| {
        if base.images.is_empty() {
            None
        } else {
            Some(base.images.clone())
        }
    });

    let compose_files = match norm.compose_manager_attestation.as_ref() {
        Some(cm) => {
            let mut replay = replay_compose_actions(cm.actions.as_ref());
            replay.files = resolve_active_compose_files(
                replay.files,
                &policy.image_provenance.compose_files_repository,
            )
            .await;
            Some(replay)
        }
        None => None,
    };
    let mut active_images = base_compose
        .as_ref()
        .map(|base| base.images.clone())
        .unwrap_or_default();
    for file in compose_files.iter().flat_map(|replay| replay.files.iter()) {
        for image in &file.images {
            if !active_images.contains(image) {
                active_images.push(image.clone());
            }
        }
    }
    let mut compose_images_provenance = match active_images.as_slice() {
        [] => None,
        images => Some(
            crate::ghattest::resolve_compose_image_provenance(
                images,
                &policy.image_provenance,
            )
            .await,
        ),
    };
    let mut unpinned_entries = base_compose_uncovered_entries(base_compose.as_ref());
    let mut unpinned: Vec<(String, Vec<String>)> = Vec::new();
    for file in compose_files
        .iter()
        .flat_map(|replay| replay.files.iter())
    {
        let version = format!("{} at {}", file.file, file.commit);
        for service in &file.unpinned_services {
            match unpinned.iter_mut().find(|(name, _)| name == service) {
                Some((_, versions)) => {
                    if !versions.contains(&version) {
                        versions.push(version.clone());
                    }
                }
                None => unpinned.push((service.clone(), vec![version.clone()])),
            }
        }
    }
    unpinned_entries.extend(unpinned.into_iter().map(|(service, versions)| {
        crate::ghattest::ComposeImageProvenance {
            image: service,
            basis: None,
            repository: None,
            commit: None,
            workflow: None,
            note: None,
            reason: Some(format!(
                "service's image is not pinned by a sha256 digest (required by {})",
                versions.join(", ")
            )),
        }
    }));
    if !unpinned_entries.is_empty() {
        let mut images = compose_images_provenance
            .map(|report| report.images)
            .unwrap_or_default();
        images.extend(unpinned_entries);
        compose_images_provenance =
            Some(crate::ghattest::ComposeImagesProvenance::from_images(images));
    }

    // A draft ACI keyset is not bound to the quote, so its signing public key is not reported.
    let signing_public_key = credited_signing_key(provider_slug, norm, binds_signer);

    let tinfoil_router = match &norm.tinfoil_router {
        Some(evidence) => {
            let router_backend_id = format!("{backend_id}-tinfoil-router");
            let appraisal = crate::tinfoil::verify_relayed_router_report(
                &evidence.format,
                &evidence.report_b64,
                evidence.vcek_b64.as_deref(),
                &router_backend_id,
                policy,
            )
            .await;
            Some(match appraisal {
                Ok(crate_appraisal) => {
                    let mut router = UpstreamTinfoilRouter {
                        snp: None,
                        tdx: None,
                        error: None,
                        error_is_transient: false,
                        tag: evidence.tag.clone(),
                        measurement: evidence.measurement.clone(),
                    };
                    match crate_appraisal {
                        crate::tinfoil::RelayedRouterReport::Snp(snp) => router.snp = Some(snp),
                        crate::tinfoil::RelayedRouterReport::Tdx(tdx) => router.tdx = Some(tdx),
                    }
                    router
                }
                Err(error) => UpstreamTinfoilRouter {
                    snp: None,
                    tdx: None,
                    error: Some(error.to_string()),
                    error_is_transient: error.is_transient(),
                    tag: evidence.tag.clone(),
                    measurement: evidence.measurement.clone(),
                },
            })
        }
        None => None,
    };

    Ok(DstackVerificationResult {
        provider_slug: provider_slug.to_string(),
        chutes_format: false,
        model: norm.model_name.clone().unwrap_or_default(),
        upstream_model: norm.upstream_model.clone().unwrap_or_default(),
        tee_hardware: norm.tee_hardware.clone().unwrap_or_default(),
        tee_provider: norm.tee_provider.clone().unwrap_or_default(),
        tdx: tdx_result,
        nvidia: nvidia_result,
        compose_hash_valid,
        compose_hash_vs_tcb,
        images_verified,
        compose_manager_quote_verified,
        compose_manager_report_data_bound,
        compose_manager_same_td,
        last_deploy_tag: last_action.and_then(|a| a.get("tag")?.as_str().map(|s| s.to_string())),
        last_deploy_commit: last_action
            .and_then(|a| a.get("commit")?.as_str().map(|s| s.to_string())),
        app_name: norm.app_name.clone(),
        app_id: norm.app_id.clone(),
        tls_fingerprint,
        tls_matches_attested_key: tls_matches,
        tls_endpoint,
        snp: snp_result,
        dstack_report_data_bound,
        dstack_host_data_bound,
        report_data_binds_signer: binds_signer,
        channel_key_unproven: None,
        report_data_binds_nonce: binds_nonce,
        compose_images,
        compose_images_provenance,
        compose_files,
        gpu_evidence_present,
        rtmr0,
        mrtd,
        os_image_hash,
        signing_public_key,
        signing_algo: norm.signing_algo.clone(),
        e2ee_public_key: None,
        e2ee_key_algo: None,
        upstream_router: norm.tinfoil_router.as_ref().map(|_| "tinfoil".to_string()),
        upstream_router_identity_verified: None,
        upstream_tls_domain: None,
        // Reached only after verify_report accepted this ACI report.
        upstream_workload_id: norm
            .aci_report
            .as_ref()
            .map(|report| report.workload_id.clone()),
        tinfoil_router,
        extra_incomplete_reasons: norm
            .aci_keyset_uncredited_reason
            .iter()
            .cloned()
            .chain(tls_binding_note)
            .collect(),
        quotes_gateway: norm.quotes_gateway,
        source_url: source_url.to_string(),
    })
}

fn credited_signing_key(
    provider_slug: &str,
    norm: &NormalizedAttestation,
    binds_signer: Option<bool>,
) -> Option<String> {
    // Redpill's address is an Ethereum one. Read as Ed25519, the padded address
    // would pass as a key nobody holds, so only a bound ECDSA key counts there,
    // however the report labels itself.
    let credited = if provider_slug == "redpill" {
        binds_signer == Some(true)
            && norm.signing_algo.as_deref().is_some_and(|algo| algo.eq_ignore_ascii_case("ecdsa"))
    } else {
        !(venice_relays_gateway(provider_slug, norm)
            || norm.quotes_gateway
            || norm.aci_keyset_uncredited_reason.is_some())
    };
    let padded_address = |key: &String| {
        !norm.signing_algo.as_deref().is_some_and(|algo| algo.eq_ignore_ascii_case("ecdsa"))
            && hex::decode(key.trim().trim_start_matches("0x"))
                .is_ok_and(|key| key.len() == 32 && key[20..].iter().all(|byte| *byte == 0))
    };
    norm.signing_public_key
        .clone()
        .filter(|key| credited && !padded_address(key))
}

/// Venice's `-p` models are served through another operator's gateway.
fn venice_relays_gateway(provider_slug: &str, norm: &NormalizedAttestation) -> bool {
    provider_slug == "venice"
        && norm.model_name.as_deref().is_some_and(|model| model.ends_with("-p"))
}

fn nvidia_expected_nonce<'a>(expected_nonce: Option<&'a str>, response_nonce: &'a str) -> &'a str {
    expected_nonce
        .filter(|nonce| !nonce.is_empty())
        .unwrap_or(response_nonce)
}

/// Draft-ACI fallbacks and the NEAR Tinfoil-backed gateway quote bind the padded signing
/// address in report_data, not a TLS key.
fn legacy_report_binds_signing_address(norm: &NormalizedAttestation) -> bool {
    norm.aci_keyset_uncredited_reason.is_some() || norm.tinfoil_router.is_some()
}

fn legacy_tls_comparison_not_applicable(provider_slug: &str, norm: &NormalizedAttestation) -> bool {
    legacy_report_binds_signing_address(norm)
        || provider_slug == "near"
        || venice_relays_gateway(provider_slug, norm)
        || (provider_slug == "redpill" && norm.signing_address.is_some())
}

/// Returns (fingerprint, matches, endpoint, not-applicable note). The first 32 bytes of
/// report_data are the attested TLS key fingerprint. When the layout binds the signing identity
/// instead, no match or mismatch is claimed: a false would wrongly fail the channel gate.
pub fn legacy_tls_binding(
    report_data: &str,
    capture: Option<&crate::tls::TlsLeafCapture>,
    binds_signing_address: bool,
) -> (
    Option<String>,
    Option<bool>,
    Option<crate::tls::TlsEndpoint>,
    Option<String>,
) {
    let Some(capture) = capture else {
        return (None, None, None, None);
    };
    let fp = crate::tls::certificate_public_key_fp(&capture.leaf_der).ok();
    if binds_signing_address {
        return (
            fp,
            None,
            Some(capture.endpoint.clone()),
            Some(
                "report_data binds the signing identity, not a TLS key, in this \
                 layout (draft-ACI fallback, NEAR Tinfoil-backed gateway quote, \
                 or NEAR model report); the captured gateway certificate can \
                 neither match nor mismatch it"
                    .to_string(),
            ),
        );
    }
    let attested_fp = report_data.get(..64);
    (
        fp.clone(),
        attested_fp.map(|a| fp.as_deref() == Some(a)),
        Some(capture.endpoint.clone()),
        None,
    )
}

fn report_data_binding_checks(
    report_data: &str,
    signing_address: Option<&str>,
    expected_nonce: Option<&str>,
) -> (Option<bool>, Option<bool>) {
    let signer_match = signing_address.map(|addr| {
        let addr_hex = addr.trim_start_matches("0x").to_lowercase();
        report_data.len() >= addr_hex.len() && report_data[..addr_hex.len()] == addr_hex
    });

    let nonce_match = expected_nonce
        .filter(|expected| !expected.is_empty())
        .map(|expected| report_data.len() >= 128 && &report_data[64..128] == expected);

    (signer_match, nonce_match)
}

fn near_report_data_binding_checks(
    report_data: &str,
    signing_algo: Option<&str>,
    signing_address: Option<&str>,
    tls_cert_fingerprint: Option<&str>,
    expected_nonce: Option<&str>,
) -> (Option<bool>, Option<bool>) {
    let Some(fingerprint) = tls_cert_fingerprint
        .map(str::trim)
        .filter(|f| !f.is_empty())
    else {
        return report_data_binding_checks(report_data, signing_address, expected_nonce);
    };

    let nonce_match = expected_nonce
        .filter(|expected| !expected.is_empty())
        .map(|expected| {
            report_data.len() >= 128
                && report_data[64..128].eq_ignore_ascii_case(expected)
        });

    let signer_match = (|| {
        let algo = signing_algo?.trim().to_ascii_lowercase();
        let expected_len = match algo.as_str() {
            "ed25519" => 32usize,
            "ecdsa" => 20usize,
            // Identities are never compared across algorithms.
            _ => return None,
        };
        let identity = decode_near_hex(signing_address?)?;
        if identity.len() != expected_len {
            return None;
        }
        let fingerprint = decode_near_hex(fingerprint)?;
        if fingerprint.len() != 32 {
            return None;
        }
        let report_data = hex::decode(report_data).ok()?;
        if report_data.len() < 64 {
            return None;
        }
        let mut material = identity;
        material.extend_from_slice(&fingerprint);
        let expected = sha2::Sha256::digest(&material);
        Some(report_data[..32] == expected[..])
    })();

    (signer_match, nonce_match)
}

fn decode_near_hex(value: &str) -> Option<Vec<u8>> {
    let trimmed = value.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.is_empty() || stripped.len() % 2 != 0 {
        return None;
    }
    hex::decode(stripped).ok()
}

pub fn signing_key_matches_address(
    algo: Option<&str>,
    key: Option<&str>,
    address: Option<&str>,
) -> Option<bool> {
    let algo = algo?.trim().to_ascii_lowercase();
    let key = decode_near_hex(key?)?;
    let address = decode_near_hex(address?)?;
    match algo.as_str() {
        "ed25519" => match (
            <[u8; 32]>::try_from(key.as_slice()),
            <[u8; 32]>::try_from(address.as_slice()),
        ) {
            (Ok(key), Ok(address)) => Some(key == address),
            _ => None,
        },
        "ecdsa" => {
            let point = match key.len() {
                64 => {
                    let mut prefixed = Vec::with_capacity(65);
                    prefixed.push(0x04);
                    prefixed.extend_from_slice(&key);
                    prefixed
                }
                65 if key[0] == 0x04 => key,
                _ => return None,
            };
            k256::ecdsa::VerifyingKey::from_sec1_bytes(&point).ok()?;
            if address.len() != 20 {
                return None;
            }
            let digest = Keccak256::digest(&point[1..]);
            Some(address.as_slice() == &digest[12..])
        }
        _ => None,
    }
}

fn signer_key_binding(
    norm: &NormalizedAttestation,
    report_signer: Option<bool>,
) -> Option<bool> {
    if norm.tinfoil_router.is_some() || norm.signing_public_key.is_none() {
        return report_signer;
    }
    match signing_key_matches_address(
        norm.signing_algo.as_deref(),
        norm.signing_public_key.as_deref(),
        norm.signing_address.as_deref(),
    ) {
        Some(true) => report_signer,
        Some(false) => Some(false),
        None => match report_signer {
            Some(true) => None,
            other => other,
        },
    }
}

/// report_data is `actions_hash || request nonce` (observed on NEAR). `None` means not
/// evaluated; undecodable hex is a proven mismatch.
fn compose_manager_report_data_binds(
    report_data_hex: &str,
    actions_hash_hex: Option<&str>,
    expected_nonce: Option<&str>,
) -> Option<bool> {
    let actions_hash_hex = actions_hash_hex?;
    let expected_nonce = expected_nonce.filter(|n| !n.is_empty())?;
    let (Ok(report_data), Ok(actions_hash), Ok(nonce)) = (
        hex::decode(report_data_hex),
        hex::decode(actions_hash_hex),
        hex::decode(expected_nonce),
    ) else {
        return Some(false);
    };
    let mut expected = actions_hash;
    expected.extend_from_slice(&nonce);
    Some(report_data == expected)
}

/// `mr_td` alone only identifies the TD at build time. Runtime measurements and owner fields
/// are also compared so the actions list is bound to the exact guest state.
fn same_td_measurements(
    model: &crate::tdx::TdxVerificationResult,
    compose_manager: &crate::tdx::TdxVerificationResult,
) -> bool {
    model.mr_td == compose_manager.mr_td
        && model.mr_config_id == compose_manager.mr_config_id
        && model.mr_owner == compose_manager.mr_owner
        && model.mr_owner_config == compose_manager.mr_owner_config
        && model.rtmr0 == compose_manager.rtmr0
        && model.rtmr1 == compose_manager.rtmr1
        && model.rtmr2 == compose_manager.rtmr2
        && model.rtmr3 == compose_manager.rtmr3
        && model.mr_seam == compose_manager.mr_seam
        && model.mr_signer_seam == compose_manager.mr_signer_seam
        && model.tee_tcb_svn == compose_manager.tee_tcb_svn
        && model.td_attributes == compose_manager.td_attributes
        && model.xfam == compose_manager.xfam
        && model.seam_attributes == compose_manager.seam_attributes
}

/// The provider hashes `actions` as Python
/// `json.dumps(actions, separators=(',', ':'), sort_keys=True)`.
pub(crate) fn compose_actions_hash_valid(
    actions: &serde_json::Value,
    claimed_hash: &str,
) -> Option<bool> {
    let canonical = match serde_json::to_string(&sorted_json(actions)) {
        Ok(s) => s,
        Err(_) => return Some(false),
    };

    let computed = hex::encode(sha2::Sha256::digest(canonical.as_bytes()));
    if computed == claimed_hash {
        return Some(true);
    }

    // Python's default `ensure_ascii` escaping and float reprs differ from serde_json, so a
    // mismatch on such values is inconclusive, not a proven failure.
    if contains_noncanonical_scalar(actions) {
        log::warn!(
            "compose actions hash mismatch with non-ASCII or non-integer values; \
             cannot distinguish serialization difference from a real mismatch"
        );
        None
    } else {
        Some(false)
    }
}

fn verify_compose_hash(cm: &Option<ComposeManagerAttestation>) -> Option<bool> {
    let cm = cm.as_ref()?;
    compose_actions_hash_valid(cm.actions.as_ref()?, cm.actions_hash.as_deref()?)
}
/// `file_sha256` comes from the same log entry only; a version without one never verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedVersion {
    commit: String,
    file_sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct ServiceReplay {
    running: RecordedVersion,
    staged: Vec<RecordedVersion>,
}

/// `default` covers every service that no entry names individually.
#[derive(Debug, Default)]
struct FileReplay {
    default: Option<ServiceReplay>,
    services: std::collections::BTreeMap<String, Option<ServiceReplay>>,
    staged: Vec<RecordedVersion>,
}

impl FileReplay {
    fn service_is_active(&self, service: &str) -> bool {
        match self.services.get(service) {
            Some(state) => state.is_some(),
            None => self.default.is_some(),
        }
    }

    fn has_active_service(&self) -> bool {
        self.default.is_some() || self.services.values().any(|s| s.is_some())
    }

    fn required_versions(&self) -> Vec<RecordedVersion> {
        let mut versions: Vec<RecordedVersion> = Vec::new();
        let push = |versions: &mut Vec<RecordedVersion>, v: &RecordedVersion| {
            if !versions.contains(v) {
                versions.push(v.clone());
            }
        };
        if let Some(default) = &self.default {
            push(&mut versions, &default.running);
            for staged in &default.staged {
                push(&mut versions, staged);
            }
        }
        for state in self.services.values().flatten() {
            push(&mut versions, &state.running);
            for staged in &state.staged {
                push(&mut versions, staged);
            }
        }
        for staged in &self.staged {
            push(&mut versions, staged);
        }
        versions
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ActiveComposeFile {
    pub file: String,
    pub commit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    pub verified: bool,
    pub images: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unpinned_services: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ComposeFilesReplay {
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<String>,
    pub files: Vec<ActiveComposeFile>,
}

/// `compose_stage` adds a required version without replacing the running one. Apart from the
/// two known no-op kinds, an entry that cannot be replayed marks the log incomplete.
pub(crate) fn replay_compose_actions(
    actions: Option<&serde_json::Value>,
) -> ComposeFilesReplay {
    let mut files: std::collections::BTreeMap<String, FileReplay> =
        std::collections::BTreeMap::new();
    let mut file_order: Vec<String> = Vec::new();
    let mut incomplete_reason: Option<String> = None;

    for entry in actions.and_then(|a| a.as_array()).into_iter().flatten() {
        let action = entry.get("action").and_then(|a| a.as_str()).unwrap_or("");
        if matches!(action, "compose_manager_started" | "docker_restart") {
            continue;
        }
        let file = entry.get("file").and_then(|f| f.as_str());
        if !matches!(action, "compose_up" | "compose_stage" | "compose_down") {
            if incomplete_reason.is_none() {
                let what = if action.is_empty() {
                    "an unnamed action".to_string()
                } else {
                    format!("the {action} action")
                };
                incomplete_reason = Some(match file {
                    Some(file) => format!(
                        "the actions log is not a complete launch history: {what} for {file} cannot be replayed"
                    ),
                    None => format!(
                        "the actions log is not a complete launch history: {what} cannot be replayed"
                    ),
                });
            }
            continue;
        }
        let Some(file) = file else {
            if incomplete_reason.is_none() {
                incomplete_reason = Some(format!(
                    "the actions log is not a complete launch history: the {action} entry does not name a compose file"
                ));
            }
            continue;
        };
        // A malformed `services` value marks the log incomplete; it must not widen to the file.
        let services = match entry.get("services") {
            None => None,
            Some(serde_json::Value::Array(list))
                if !list.is_empty() && list.iter().all(|s| s.is_string()) =>
            {
                Some(
                    list.iter()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect::<Vec<String>>(),
                )
            }
            Some(_) => {
                if incomplete_reason.is_none() {
                    incomplete_reason = Some(format!(
                        "the actions log is not a complete launch history for {file}: the {action} entry's services list is malformed"
                    ));
                }
                continue;
            }
        };
        let version = RecordedVersion {
            commit: entry
                .get("commit")
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .to_string(),
            file_sha256: entry
                .get("file_sha256")
                .and_then(|s| s.as_str())
                .map(str::to_string),
        };
        let state = files
            .entry(file.to_string())
            .or_insert_with(|| {
                file_order.push(file.to_string());
                FileReplay::default()
            });
        match action {
            "compose_up" => {
                let replay = ServiceReplay {
                    running: version,
                    staged: Vec::new(),
                };
                match services {
                    None => {
                        // An unscoped up restarts the whole file: per-service state is dropped.
                        state.services.clear();
                        state.default = Some(replay);
                        state.staged.clear();
                    }
                    Some(names) => {
                        for name in names {
                            state.services.insert(name, Some(replay.clone()));
                        }
                    }
                }
            }
            "compose_stage" => match services {
                None => {
                    if state.has_active_service() {
                        state.staged.push(version);
                    }
                }
                Some(names) => {
                    for name in names {
                        if state.service_is_active(&name) {
                            if !state.services.contains_key(&name) {
                                let default = state.default.clone();
                                state.services.insert(name.clone(), default);
                            }
                            if let Some(Some(service)) = state.services.get_mut(&name) {
                                service.staged.push(version.clone());
                            }
                        }
                    }
                }
            },
            "compose_down" => match services {
                None => {
                    if state.has_active_service() {
                        state.default = None;
                        state.services.clear();
                        state.staged.clear();
                    } else if incomplete_reason.is_none() {
                        incomplete_reason = Some(format!(
                            "the actions log is not a complete launch history for {file}"
                        ));
                    }
                }
                Some(names) => {
                    for name in names {
                        if state.service_is_active(&name) {
                            state.services.insert(name, None);
                        } else if incomplete_reason.is_none() {
                            incomplete_reason = Some(format!(
                                "the actions log is not a complete launch history for {file}"
                            ));
                        }
                    }
                }
            },
            _ => unreachable!("non-compose action kinds return early"),
        }
    }

    let mut active_files = Vec::new();
    for file in &file_order {
        let state = &files[file];
        if !state.has_active_service() {
            continue;
        }
        for version in state.required_versions() {
            let reason = if version.file_sha256.is_none() {
                Some("compose file hash not recorded".to_string())
            } else {
                None
            };
            active_files.push(ActiveComposeFile {
                file: file.clone(),
                commit: version.commit,
                file_sha256: version.file_sha256,
                verified: false,
                images: Vec::new(),
                unpinned_services: Vec::new(),
                reason,
            });
        }
    }
    if incomplete_reason.is_none() && active_files.is_empty() {
        incomplete_reason = Some(
            "no active compose file was identified from the actions log".to_string(),
        );
    }
    ComposeFilesReplay {
        complete: incomplete_reason.is_none(),
        incomplete_reason,
        files: active_files,
    }
}

const MAX_COMPOSE_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Overall bound for all compose-file fetches: the version count comes from the provider's
/// log, so per-request timeouts alone do not bound the check.
const COMPOSE_FILES_RESOLVE_TIMEOUT: Duration = Duration::from_secs(20);

pub(crate) trait ComposeFileFetch {
    async fn fetch(&self, commit: &str, file: &str) -> Result<Vec<u8>, String>;
}

pub(crate) struct GithubComposeFiles {
    client: reqwest::Client,
    github_repository: String,
}

impl GithubComposeFiles {
    fn new(github_repository: &str) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("compose file HTTP client unavailable: {e}"))?;
        Ok(Self {
            client,
            github_repository: github_repository.to_string(),
        })
    }
}

impl ComposeFileFetch for GithubComposeFiles {
    async fn fetch(&self, commit: &str, file: &str) -> Result<Vec<u8>, String> {
        let key = (
            self.github_repository.clone(),
            commit.to_string(),
            file.to_string(),
        );
        if let Some(cached) = COMPOSE_FILE_CACHE
            .lock()
            .ok()
            .and_then(|cache| cache.get(&key).cloned())
        {
            return Ok(cached);
        }
        let url = format!(
            "https://raw.githubusercontent.com/{}/{commit}/{file}",
            self.github_repository
        );
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("compose file fetch failed: {e}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "compose file fetch returned HTTP {}",
                response.status()
            ));
        }
        let body =
            crate::evidence::bounded_response_body(response, MAX_COMPOSE_FILE_BYTES)
                .await
                .map_err(|e| format!("compose file body read failed: {e}"))?;
        if let Ok(mut cache) = COMPOSE_FILE_CACHE.lock() {
            if cache.len() >= 64 {
                cache.clear();
            }
            cache.insert(key, body.clone());
        }
        Ok(body)
    }
}

static COMPOSE_FILE_CACHE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(String, String, String), Vec<u8>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

async fn resolve_active_compose_files(
    files: Vec<ActiveComposeFile>,
    github_repository: &str,
) -> Vec<ActiveComposeFile> {
    match GithubComposeFiles::new(github_repository) {
        Ok(fetcher) => {
            resolve_compose_files_with(files, &fetcher, COMPOSE_FILES_RESOLVE_TIMEOUT).await
        }
        Err(reason) => files
            .into_iter()
            .map(|mut f| {
                if f.reason.is_none() {
                    f.reason = Some(reason.clone());
                }
                f
            })
            .collect(),
    }
}

pub(crate) async fn resolve_compose_files_with(
    mut files: Vec<ActiveComposeFile>,
    fetcher: &impl ComposeFileFetch,
    bound: Duration,
) -> Vec<ActiveComposeFile> {
    /// Commit and path come from the provider and go into a URL: only a full SHA and a plain
    /// relative ASCII path are fetched.
    fn fetchable(f: &ActiveComposeFile) -> bool {
        f.commit.len() == 40
            && f.commit.chars().all(|c| c.is_ascii_hexdigit())
            && !f.file.is_empty()
            && !f.file.starts_with('/')
            && !f.file.contains("..")
            && f.file.is_ascii()
    }

    let mut needed: Vec<(String, String)> = Vec::new();
    for f in &files {
        if f.file_sha256.is_some() && fetchable(f) {
            let key = (f.commit.clone(), f.file.clone());
            if !needed.contains(&key) {
                needed.push(key);
            }
        }
    }

    let mut fetched: std::collections::HashMap<(String, String), Result<Vec<u8>, String>> =
        std::collections::HashMap::new();
    let _ = tokio::time::timeout(bound, async {
        for (commit, file) in &needed {
            let outcome = fetcher.fetch(commit, file).await;
            fetched.insert((commit.clone(), file.clone()), outcome);
        }
    })
    .await;

    for f in files.iter_mut() {
        let Some(expected) = f.file_sha256.clone() else {
            f.reason = Some("compose file hash not recorded".to_string());
            continue;
        };
        if !fetchable(f) {
            f.reason = Some("compose file commit or path is not fetchable".to_string());
            continue;
        }
        match fetched.get(&(f.commit.clone(), f.file.clone())) {
            Some(Ok(bytes)) => match verify_compose_file_bytes(bytes, &expected) {
                Ok((images, unpinned)) => {
                    f.images = images;
                    f.unpinned_services = unpinned;
                    f.verified = true;
                    f.reason = None;
                }
                Err(reason) => {
                    f.reason = Some(reason);
                }
            },
            Some(Err(reason)) => f.reason = Some(reason.clone()),
            None => {
                f.reason = Some(
                    "compose file was not resolved before the resolve bound".to_string(),
                )
            }
        }
    }
    files
}

/// Returns (digest-pinned images, services whose image is absent or not digest-pinned).
pub(crate) fn verify_compose_file_bytes(
    bytes: &[u8],
    expected_sha256: &str,
) -> Result<(Vec<String>, Vec<String>), String> {
    let digest = hex::encode(sha2::Sha256::digest(bytes));
    if digest != expected_sha256 {
        return Err(format!(
            "compose file bytes hash to {digest}, not the recorded {expected_sha256}"
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "compose file is not UTF-8".to_string())?;
    let services = compose_service_images(text)?;
    Ok(split_pinned_services(services))
}

/// Resolves `<<` as docker compose does; a mapping's own keys win.
fn resolve_merge(map: &mut serde_norway::Mapping) -> Result<(), String> {
    use serde_norway::Value;
    if map.keys().any(|key| matches!(key, Value::Tagged(_))) {
        return Err("compose file uses a tagged key".to_string());
    }
    let operands = match map.remove("<<") {
        None => return Ok(()),
        Some(Value::Sequence(operands)) => operands,
        Some(operand) => vec![operand],
    };
    for operand in operands {
        let Value::Mapping(mut operand) = operand else {
            return Err("compose file has an invalid merge key".to_string());
        };
        resolve_merge(&mut operand)?;
        for (key, child) in operand {
            map.entry(key).or_insert(child);
        }
    }
    Ok(())
}

fn resolve_service_merges(document: &mut serde_norway::Value) -> Result<(), String> {
    use serde_norway::Value;
    let Value::Mapping(top) = document else {
        return Ok(());
    };
    resolve_merge(top)?;
    let Some(Value::Mapping(services)) = top.get_mut("services") else {
        return Ok(());
    };
    resolve_merge(services)?;
    for (_, service) in services.iter_mut() {
        if let Value::Mapping(service) = service {
            resolve_merge(service)?;
        }
    }
    Ok(())
}

/// Unparseable YAML, no services, no `image:` key, or a top-level include/extends is an error:
/// an evidence gap must not read as an empty image set.
fn compose_service_images(
    text: &str,
) -> Result<Vec<(String, Option<String>)>, String> {
    // Our parser drops binary tags, while compose decodes them: a key could
    // then read differently here than where it runs.
    let escaped_tag = text.split('!').skip(1).any(|rest| {
        rest.split_whitespace().next().is_some_and(|tag| tag.contains('%'))
    });
    if escaped_tag || ["!!binary", "2002:", "%TAG"].iter().any(|tag| text.contains(tag)) {
        return Err("compose file uses YAML tags this check does not decode".to_string());
    }
    let mut document: serde_norway::Value = serde_norway::from_str(text)
        .map_err(|e| format!("compose file does not parse: {e}"))?;
    resolve_service_merges(&mut document)?;
    let serde_norway::Value::Mapping(top) = &document else {
        return Err("compose file has no services map".to_string());
    };
    if top
        .iter()
        .any(|(key, _)| matches!(key.as_str(), Some("include" | "extends")))
    {
        return Err(
            "compose file delegates to another document (include/extends)".to_string()
        );
    }
    let services = top
        .iter()
        .find(|(key, _)| key.as_str() == Some("services"))
        .and_then(|(_, value)| match value {
            serde_norway::Value::Mapping(map) if !map.is_empty() => Some(map),
            _ => None,
        });
    let Some(services) = services else {
        return Err("compose file has no services map".to_string());
    };
    let mut parsed = Vec::with_capacity(services.len());
    let mut any_image_key = false;
    for (name, spec) in services {
        let declared = match spec {
            // `as_str` would see through a tag, and `image: !reset x` runs
            // no x: only a plain string, or `!override` of one, names the image.
            serde_norway::Value::Mapping(map) => match map.get("image") {
                Some(serde_norway::Value::String(image)) => Some(image.as_str()),
                Some(serde_norway::Value::Tagged(image)) if image.tag == "!override" => {
                    image.value.as_str()
                }
                _ => None,
            },
            _ => None,
        };
        any_image_key |= declared.is_some();
        let Some(name) = name.as_str() else {
            parsed.push((format!("non-string service key {name:?}"), None));
            continue;
        };
        let image = declared.and_then(|value| {
            let value = value.trim();
            // `${VAR}` is substituted at deploy time, so the text is not a verifiable pin.
            if value.contains("${") {
                None
            } else {
                Some(crate::registry::clean_image_ref(value))
            }
        });
        parsed.push((name.to_string(), image));
    }
    if !any_image_key {
        return Err("compose file services declare no images".to_string());
    }
    Ok(parsed)
}

fn sorted_json(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (k.clone(), sorted_json(v)))
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_iter()
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(sorted_json).collect()),
        _ => v.clone(),
    }
}

fn contains_noncanonical_scalar(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    match v {
        Value::String(s) => !s.is_ascii(),
        Value::Number(n) => !(n.is_i64() || n.is_u64()),
        Value::Array(a) => a.iter().any(contains_noncanonical_scalar),
        Value::Object(m) => m
            .iter()
            .any(|(key, value)| !key.is_ascii() || contains_noncanonical_scalar(value)),
        _ => false,
    }
}

pub(crate) struct BaseComposeDetails {
    pub images: Vec<String>,
    pub unpinned_services: Vec<String>,
    /// When set, `images` came from a line scan and must not back a verified gate.
    pub parse_error: Option<String>,
}

fn split_pinned_services(
    services: Vec<(String, Option<String>)>,
) -> (Vec<String>, Vec<String>) {
    let mut images = Vec::new();
    let mut unpinned = Vec::new();
    for (service, image) in services {
        match image {
            Some(image)
                if crate::registry::parse_image_digest_ref(&image).is_ok() =>
            {
                images.push(image)
            }
            _ => unpinned.push(service),
        }
    }
    (images, unpinned)
}

/// A line scan misses quoted keys, next-line values, merge keys and build-only services, so
/// it is only the fallback on a parse failure, and the error is recorded with it.
fn base_compose_details(dcf: &str) -> BaseComposeDetails {
    match compose_service_images(dcf) {
        Ok(services) => {
            let (images, unpinned_services) = split_pinned_services(services);
            BaseComposeDetails {
                images,
                unpinned_services,
                parse_error: None,
            }
        }
        Err(parse_error) => {
            let mut images = Vec::new();
            for line in dcf.lines() {
                let line = line.trim();
                if let Some(idx) = line.find("image:") {
                    let rest = line[idx + 6..].trim();
                    let img = crate::registry::clean_image_ref(rest);
                    if !img.is_empty() {
                        images.push(img);
                    }
                }
            }
            BaseComposeDetails {
                images,
                unpinned_services: Vec::new(),
                parse_error: Some(parse_error),
            }
        }
    }
}

fn base_compose_uncovered_entries(
    base: Option<&BaseComposeDetails>,
) -> Vec<crate::ghattest::ComposeImageProvenance> {
    let mut entries: Vec<crate::ghattest::ComposeImageProvenance> = Vec::new();
    if let Some(base) = base {
        entries.extend(base.unpinned_services.iter().map(|service| {
            crate::ghattest::ComposeImageProvenance {
                image: service.clone(),
                basis: None,
                repository: None,
                commit: None,
                workflow: None,
                note: None,
                reason: Some(
                    "base compose service's image is not pinned by a sha256 digest".to_string(),
                ),
            }
        }));
        if let Some(parse_error) = base.parse_error.as_ref() {
            entries.push(crate::ghattest::ComposeImageProvenance {
                image: "base docker_compose_file".to_string(),
                basis: None,
                repository: None,
                commit: None,
                workflow: None,
                note: None,
                reason: Some(format!(
                    "base compose file did not parse ({parse_error}); its images were extracted by a line scan and cannot back a verified gate"
                )),
            });
        }
    }
    entries
}

fn extract_tcb_details(
    tcb_info: &Option<serde_json::Value>,
) -> (
    Option<BaseComposeDetails>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let tcb = match tcb_info {
        Some(v) => v,
        None => return (None, None, None, None),
    };

    let base_compose = tcb
        .get("app_compose")
        .and_then(|c| c.as_str())
        .and_then(|compose_json| {
            let compose: serde_json::Value = serde_json::from_str(compose_json).ok()?;
            let dcf = compose.get("docker_compose_file")?.as_str()?;
            Some(base_compose_details(dcf))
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

    (base_compose, rtmr0, mrtd, os_image_hash)
}

/// tcb_info is provider JSON: it is trusted only once its mrtd/rtmr0 equal the verified
/// quote's. `None` means nothing to bind against; `Some(false)` is a binding or hash mismatch.
pub(crate) fn verify_tcb_compose_hash(
    tcb_info: &Option<serde_json::Value>,
    tdx: Option<&crate::tdx::TdxVerificationResult>,
) -> Option<bool> {
    let tcb = tcb_info.as_ref()?;
    let tdx = tdx?;

    let claimed_mrtd = tcb.get("mrtd").and_then(|v| v.as_str()).unwrap_or("");
    let claimed_rtmr0 = tcb.get("rtmr0").and_then(|v| v.as_str()).unwrap_or("");
    if claimed_mrtd.is_empty() || claimed_rtmr0.is_empty() {
        return None;
    }
    if claimed_mrtd != tdx.mr_td || claimed_rtmr0 != tdx.rtmr0 {
        log::warn!(
            "[tcb] tcb_info measurements do not match the verified quote \
             (mrtd {} vs {}, rtmr0 {} vs {}); refusing to trust tcb_info compose_hash",
            claimed_mrtd,
            tdx.mr_td,
            claimed_rtmr0,
            tdx.rtmr0,
        );
        return Some(false);
    }

    // dstack encodes MRCONFIGID as 0x01 || sha256(app_compose) || zero padding.
    let claimed = tcb.get("compose_hash")?.as_str()?;
    let compose = tcb.get("app_compose")?.as_str()?;
    let digest = sha2::Sha256::digest(compose.as_bytes());
    let computed = hex::encode(digest);
    let mr_config_id = match hex::decode(&tdx.mr_config_id) {
        Ok(value) if value.len() == 48 => value,
        _ => return Some(false),
    };
    let config_binds_compose = mr_config_id[0] == 1
        && mr_config_id[1..33] == digest[..]
        && mr_config_id[33..].iter().all(|byte| *byte == 0);

    Some(computed == claimed && config_binds_compose)
}

fn verify_snp_compose_hash(
    tcb_info: &Option<serde_json::Value>,
    evidence: &SnpDstackEvidence,
    host_data_bound: bool,
) -> Option<bool> {
    if !host_data_bound {
        return None;
    }
    let mr_config: serde_json::Value = match serde_json::from_str(&evidence.mr_config) {
        Ok(value) => value,
        Err(_) => return Some(false),
    };
    let version = mr_config.get("version").and_then(|v| v.as_u64());
    let key_provider = mr_config.get("key_provider").and_then(|v| v.as_str());
    let compose_hash = mr_config
        .get("compose_hash")
        .and_then(|v| hex::decode(v.as_str()?.trim_start_matches("0x")).ok())
        .filter(|hash| hash.len() == 32);
    if version != Some(3) || !key_provider.is_some_and(|p| p.eq_ignore_ascii_case("kms")) {
        return Some(false);
    }
    let Some(compose_hash) = compose_hash else {
        return Some(false);
    };

    let tcb = tcb_info.as_ref()?;
    let compose = tcb.get("app_compose").and_then(|c| c.as_str())?;
    Some(sha2::Sha256::digest(compose.as_bytes())[..] == compose_hash[..])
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
#[cfg(any(test, feature = "test-util"))]
pub mod test_util {
    use super::*;

    pub(crate) fn serve_json_once(body: serde_json::Value) -> std::net::SocketAddr {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = serde_json::to_vec(&body).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 8192];
                let _ = stream.read(&mut buf);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&payload);
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        addr
    }

    pub async fn captured_venice_aci_draft() -> NormalizedAttestation {
        let raw: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/venice-aci1-run3131.json"))
                .unwrap();
        let model = raw["model"].as_str().unwrap().to_string();
        let nonce = raw["nonce"].as_str().unwrap().to_string();
        let addr = serve_json_once(raw);
        fetch_and_normalize_venice(&model, &format!("http://{addr}/attestation"), &nonce)
            .await
            .expect("draft ACI envelope with a legacy quote falls back to legacy appraisal")
    }
    pub fn aci_schema_gap_errors() -> Vec<VerifyError> {
        let mut errors = Vec::new();
        let mut raw: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/venice-aci1-run3131.json"))
                .unwrap();
        for claims in [true, false] {
            raw["verified"] = serde_json::json!(claims);
            raw["server_verification"] = serde_json::json!({"verified": claims});
            let error = parse_aci_report(&raw).unwrap_err();
            assert!(
                matches!(error, VerifyError::EvidenceIncomplete { .. }),
                "{error}"
            );
            errors.push(error);
        }

        let (report, _, _) = crate::aci::test_util::fixture("nonce");
        let mut strict = serde_json::to_value(report).unwrap();
        strict["attestation"]["evidence"]["quote"] = serde_json::json!("AQID");
        strict["attestation"]["evidence"]["quote_report_data"] = serde_json::json!("00");
        let parsed = parse_aci_report(&strict).unwrap().unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), strict);
        for path in [
            "/workload_id",
            "/workload_keyset_digest",
            "/attestation/vendor",
            "/attestation/workload_keyset/workload_identity",
            "/attestation/workload_keyset/keyset_epoch",
            "/attestation/keyset_endorsement",
            "/attestation/freshness",
            "/attestation/evidence/quote",
            "/attestation/evidence/quote_report_data",
        ] {
            for wrong_type in [false, true] {
                let mut malformed = strict.clone();
                if wrong_type {
                    *malformed.pointer_mut(path).unwrap() = serde_json::json!(false);
                } else {
                    let (parent, field) = path.rsplit_once('/').unwrap();
                    malformed
                        .pointer_mut(parent)
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove(field);
                }
                malformed["intel_quote"] = serde_json::json!("AQID");
                malformed["verified"] = serde_json::json!(true);
                let error = parse_aci_report(&malformed).unwrap_err();
                assert!(
                    matches!(error, VerifyError::EvidenceIncomplete { .. }),
                    "{path}: {error}"
                );
                errors.push(error);
            }
        }
        raw["attestation"]["vendor"] = serde_json::json!("intel");
        let error = parse_aci_report(&raw).unwrap_err();
        assert!(matches!(error, VerifyError::EvidenceIncomplete { .. }));
        errors.push(error);
        raw["attestation"]["workload_keyset"]["receipt_signing_keys"] = serde_json::json!([{}]);
        let error = parse_aci_report(&raw).unwrap_err();
        assert!(matches!(error, VerifyError::EvidenceIncomplete { .. }));
        errors.push(error);
        errors
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::test_util::{
        aci_schema_gap_errors, captured_venice_aci_draft, serve_json_once,
    };
    use super::*;

    #[test]
    fn nonce_is_generated_from_os_randomness() {
        let nonce = rand_nonce();

        assert_eq!(nonce.len(), 32);
        assert!(nonce.iter().any(|b| *b != 0));
    }

    #[test]
    fn response_nonce_must_match_generated_nonce() {
        let expected = "ab".repeat(32);

        assert_eq!(
            require_response_nonce("provider", Some(expected.clone()), &expected).unwrap(),
            expected
        );

        let mismatch =
            require_response_nonce("provider", Some("cd".repeat(32)), &expected).unwrap_err();
        assert!(mismatch.to_string().contains("Nonce mismatch"));

        let missing = require_response_nonce("provider", None, &expected).unwrap_err();
        assert!(missing
            .to_string()
            .contains("missing provider response nonce"));
    }

    #[test]
    fn venice_response_accepts_top_level_nonce_alias() {
        let expected = "ab".repeat(32);
        let response: VeniceResponse = serde_json::from_value(serde_json::json!({
            "nonce": expected
        }))
        .unwrap();

        assert_eq!(response.nonce.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn model_attestation_accepts_nonce_alias() {
        let expected = "cd".repeat(32);
        let response: ModelAttestation = serde_json::from_value(serde_json::json!({
            "nonce": expected
        }))
        .unwrap();

        assert_eq!(response.nonce.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn redpill_attestation_url_includes_verifier_nonce() {
        let url = redpill_attestation_url("phala/qwen", "ab".repeat(32).as_str());

        assert!(url.contains("model=phala/qwen"));
        assert!(url.contains(&format!("nonce={}", "ab".repeat(32))));
    }

    #[test]
    fn nvidia_nonce_prefers_the_verifier_challenge() {
        let expected = "ab".repeat(32);

        assert_eq!(nvidia_expected_nonce(Some(&expected), ""), expected);
    }

    #[test]
    fn draft_aci_fallback_tls_capture_is_not_applicable_never_false() {
        let capture = crate::tls::TlsLeafCapture {
            leaf_der: include_bytes!("../tests/fixtures/tls/a.cert.der").to_vec(),
            endpoint: crate::tls::TlsEndpoint {
                host: "api.venice.ai".to_string(),
                port: 443,
                sni: "api.venice.ai".to_string(),
                route_scope: "public-api".to_string(),
            },
            captured_at: "2026-11-09T00:00:00Z".to_string(),
        };
        let report_data = format!("{}{}", "11".repeat(32), "22".repeat(32));
        let fp = crate::tls::certificate_public_key_fp(&capture.leaf_der).unwrap();
        assert_ne!(fp, report_data[..64], "capture must not match report_data");

        let (fingerprint, matches, endpoint, note) =
            legacy_tls_binding(&report_data, Some(&capture), false);
        assert_eq!(matches, Some(false));
        assert_eq!(fingerprint.as_deref(), Some(fp.as_str()));
        assert!(endpoint.is_some());
        assert!(note.is_none());

        let (fingerprint, matches, endpoint, note) =
            legacy_tls_binding(&report_data, Some(&capture), true);
        assert_eq!(matches, None);
        assert_eq!(fingerprint.as_deref(), Some(fp.as_str()));
        assert!(endpoint.is_some());
        assert!(note
            .as_deref()
            .is_some_and(|note| note.contains("draft-ACI fallback")));

        let (fingerprint, matches, endpoint, note) = legacy_tls_binding(&report_data, None, true);
        assert_eq!(fingerprint, None);
        assert_eq!(matches, None);
        assert!(endpoint.is_none());
        assert_eq!(note, None);
    }

    #[test]
    fn missing_signer_binding_is_not_verified() {
        let report_data = format!("{}{}", "11".repeat(32), "22".repeat(32));
        let (signer, nonce) =
            report_data_binding_checks(&report_data, None, Some(&"22".repeat(32)));

        assert_eq!(signer, None);
        assert_eq!(nonce, Some(true));
    }

    #[test]
    fn bad_gateway_and_unavailable_are_retryable() {
        assert!(is_retryable_provider_status(
            reqwest::StatusCode::BAD_GATEWAY
        ));
        assert!(is_retryable_provider_status(
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        ));
    }

    #[test]
    fn unavailable_model_payload_is_transient() {
        let payload = serde_json::json!({
            "error": "model phala/missing-model is currently unavailable"
        });

        let err = unavailable_model_error("Redpill", "phala/missing-model", &payload)
            .expect("provider unavailable model payload should be classified");

        assert!(err.is_transient());
        assert!(err.to_string().contains("model unavailable"));
    }

    #[test]
    fn redpill_chutes_report_data_binding_matches_chutes_scheme() {
        let nonce_hex = "a".repeat(64);
        let e2e_pubkey = "pubkey-value";
        let expected = hex::encode(sha2::Sha256::digest(
            format!("{nonce_hex}{e2e_pubkey}").as_bytes(),
        ));
        let mut report_data = hex::decode(&expected).unwrap();
        report_data.resize(64, 0);
        let tdx = crate::tdx::TdxVerificationResult {
            tee_tcb_svn: String::new(),
            mr_seam: String::new(),
            mr_signer_seam: String::new(),
            td_attributes: String::new(),
            xfam: String::new(),
            mr_td: String::new(),
            mr_config_id: String::new(),
            report_data: hex::encode(&report_data),
            rtmr0: String::new(),
            rtmr1: String::new(),
            rtmr2: String::new(),
            rtmr3: String::new(),
            tcb_level: String::new(),
            ..Default::default()
        };

        let legacy = crate::chutes::ChutesQuoteBoundEvidence::default();
        assert!(redpill_chutes_report_data_binds(
            &tdx, &nonce_hex, e2e_pubkey, &legacy
        ));
        assert!(!redpill_chutes_report_data_binds(
            &tdx,
            &nonce_hex,
            "wrong-pubkey",
            &legacy
        ));
        assert!(!redpill_chutes_report_data_binds(&tdx, "", e2e_pubkey, &legacy));
    }

    #[test]
    fn redpill_chutes_binding_rejects_provider_nonce_that_is_not_our_challenge() {
        let verifier_nonce = "11".repeat(32);
        let provider_nonce = "22".repeat(32);
        let e2e_pubkey = "ml-kem-key";
        let expected = crate::chutes::chutes_expected_report_data(&provider_nonce, e2e_pubkey);
        let tdx = crate::tdx::TdxVerificationResult {
            tee_tcb_svn: String::new(),
            mr_seam: String::new(),
            mr_signer_seam: String::new(),
            td_attributes: String::new(),
            xfam: String::new(),
            mr_td: String::new(),
            mr_config_id: String::new(),
            report_data: format!("{}{}", expected, "00".repeat(32)),
            rtmr0: String::new(),
            rtmr1: String::new(),
            rtmr2: String::new(),
            rtmr3: String::new(),
            tcb_level: String::new(),
            ..Default::default()
        };

        assert!(!redpill_chutes_binding_is_fresh(
            &tdx,
            &provider_nonce,
            &verifier_nonce,
            e2e_pubkey,
            &crate::chutes::ChutesQuoteBoundEvidence::default(),
        ));
    }

    fn tcb_info_json(mrtd: &str, rtmr0: &str, app_compose: &str) -> serde_json::Value {
        let compose_hash = hex::encode(sha2::Sha256::digest(app_compose.as_bytes()));
        serde_json::json!({
            "mrtd": mrtd,
            "rtmr0": rtmr0,
            "app_compose": app_compose,
            "compose_hash": compose_hash,
        })
    }

    fn compose_mr_config_id(app_compose: &str) -> String {
        let mut mr_config_id = [0u8; 48];
        mr_config_id[0] = 1;
        mr_config_id[1..33].copy_from_slice(&sha2::Sha256::digest(app_compose.as_bytes()));
        hex::encode(mr_config_id)
    }

    fn quote_measurements(
        mr_td: &str,
        rtmr0: &str,
        mr_config_id: String,
    ) -> crate::tdx::TdxVerificationResult {
        crate::tdx::TdxVerificationResult {
            tee_tcb_svn: String::new(),
            mr_seam: String::new(),
            mr_signer_seam: String::new(),
            td_attributes: String::new(),
            xfam: String::new(),
            mr_td: mr_td.to_string(),
            mr_config_id,
            report_data: String::new(),
            rtmr0: rtmr0.to_string(),
            rtmr1: String::new(),
            rtmr2: String::new(),
            rtmr3: String::new(),
            tcb_level: String::new(),
            ..Default::default()
        }
    }

    #[test]
    fn tcb_compose_hash_verifies_when_measurements_match() {
        let compose = "{\"image\":\"app:1\"}";
        let tcb = tcb_info_json(&"a1".repeat(24), &"b2".repeat(24), compose);
        let tdx = quote_measurements(
            &"a1".repeat(24),
            &"b2".repeat(24),
            compose_mr_config_id(compose),
        );
        assert_eq!(verify_tcb_compose_hash(&Some(tcb), Some(&tdx)), Some(true));
    }

    #[test]
    fn tcb_compose_hash_rejects_provider_json_not_bound_by_mr_config_id() {
        let compose = "{\"image\":\"attacker.example/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}";
        let tcb = tcb_info_json(&"a1".repeat(24), &"b2".repeat(24), compose);
        let tdx = quote_measurements(&"a1".repeat(24), &"b2".repeat(24), "00".repeat(48));

        assert_eq!(verify_tcb_compose_hash(&Some(tcb), Some(&tdx)), Some(false));
    }

    #[test]
    fn tcb_compose_hash_rejected_when_measurements_do_not_match_quote() {
        let tcb = tcb_info_json(
            &"deadbeef".repeat(6),
            &"b2".repeat(24),
            "{\"image\":\"app:1\"}",
        );
        let tdx = quote_measurements(
            &"a1".repeat(24),
            &"b2".repeat(24),
            compose_mr_config_id("{\"image\":\"app:1\"}"),
        );
        assert_eq!(verify_tcb_compose_hash(&Some(tcb), Some(&tdx)), Some(false));
    }

    #[test]
    fn tcb_compose_hash_rejected_when_compose_hash_inconsistent_even_if_bound() {
        let mut tcb = tcb_info_json(&"a1".repeat(24), &"b2".repeat(24), "{}");
        tcb["compose_hash"] = serde_json::json!("00".repeat(32));
        let tdx = quote_measurements(
            &"a1".repeat(24),
            &"b2".repeat(24),
            compose_mr_config_id("{}"),
        );
        assert_eq!(verify_tcb_compose_hash(&Some(tcb), Some(&tdx)), Some(false));
    }

    #[test]
    fn tcb_compose_hash_returns_none_without_measurements_or_quote() {
        let tcb = tcb_info_json(&"a1".repeat(24), &"b2".repeat(24), "{}");
        assert_eq!(verify_tcb_compose_hash(&Some(tcb), None), None);
        let tcb = serde_json::json!({ "app_compose": "{}", "compose_hash": "00".repeat(32) });
        let tdx = quote_measurements("x", "y", compose_mr_config_id("{}"));
        assert_eq!(verify_tcb_compose_hash(&Some(tcb), Some(&tdx)), None);
        assert_eq!(verify_tcb_compose_hash(&None, Some(&tdx)), None);
    }


    fn serve_json_once_capturing_request(
        body: serde_json::Value,
    ) -> (std::net::SocketAddr, std::sync::mpsc::Receiver<String>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = serde_json::to_vec(&body).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = tx.send(head);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&payload);
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        (addr, rx)
    }

    fn near_tls_binding_fixture() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/fixtures/near/near-tls-binding.json"))
            .unwrap()
    }


    #[tokio::test]
    async fn venice_aci_draft_with_legacy_quote_falls_back_to_legacy_appraisal() {
        let raw: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/venice/venice-p-glm53-aci-draft.json"
        ))
        .unwrap();
        let model = raw["model"].as_str().unwrap().to_string();
        let nonce = raw["nonce"].as_str().unwrap().to_string();
        let addr = serve_json_once(raw.clone());
        let norm =
            fetch_and_normalize_venice(&model, &format!("http://{addr}/attestation"), &nonce)
                .await
                .expect(
                    "draft ACI envelope with a legacy quote falls back to the legacy appraisal",
                );
        assert!(norm.aci_report.is_none(), "no strict ACI credit");
        assert!(norm.intel_quote.is_some(), "legacy quote is appraised");
        assert_eq!(norm.nonce, nonce);
        let reason = norm.aci_keyset_uncredited_reason.as_deref().unwrap();
        assert!(reason.contains("workload were not verified"), "{reason}");
        assert!(norm.quotes_gateway, "the report describes itself as an aggregator");

        assert_eq!(signer_key_binding(&norm, Some(true)), Some(true));
        assert_eq!(credited_signing_key("redpill", &norm, Some(true)), norm.signing_public_key);
        assert_eq!(credited_signing_key("redpill", &norm, None), None);
        assert_eq!(credited_signing_key("venice", &norm, Some(true)), None);
        let mut norm = norm;
        norm.quotes_gateway = false;
        norm.aci_keyset_uncredited_reason = None;
        assert_eq!(credited_signing_key("venice", &norm, Some(true)), None);
        assert!(legacy_tls_comparison_not_applicable("venice", &norm));

        let genuine_key = norm.signing_public_key.replace(near_signer_pair("ecdsa").0);
        assert_eq!(signer_key_binding(&norm, Some(true)), Some(false));
        norm.signing_public_key = genuine_key;
        norm.signing_algo = None;
        assert_eq!(signer_key_binding(&norm, Some(true)), None);

        let address = norm.signing_address.clone().unwrap();
        let padded = format!("{}{}", address.trim_start_matches("0x"), "0".repeat(24));
        norm.quotes_gateway = true;
        norm.signing_algo = Some("ed25519".to_string());
        norm.signing_address = Some(padded.clone());
        norm.signing_public_key = Some(padded);
        for labelled in [true, false] {
            norm.quotes_gateway = labelled;
            assert_eq!(credited_signing_key("redpill", &norm, Some(true)), None);
        }
        norm.model_name = Some("e2ee-other-model".to_string());
        assert_eq!(credited_signing_key("venice", &norm, Some(true)), None);

        let addr = serve_json_once(raw);
        let error = fetch_and_normalize_venice(
            &model,
            &format!("http://{addr}/attestation"),
            "wrong-verifier-nonce",
        )
        .await
        .expect_err("a mismatched response nonce is a real failure");
        assert!(
            matches!(error, VerifyError::NonceMismatch { .. }),
            "{error}"
        );
    }

    #[tokio::test]
    async fn aci_draft_without_legacy_quote_still_hard_stops() {
        let mut raw: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/venice/venice-p-glm53-aci-draft.json"
        ))
        .unwrap();
        raw.as_object_mut().unwrap().remove("intel_quote");
        let model = raw["model"].as_str().unwrap().to_string();
        let nonce = raw["nonce"].as_str().unwrap().to_string();
        let addr = serve_json_once(raw);
        let error =
            fetch_and_normalize_venice(&model, &format!("http://{addr}/attestation"), &nonce)
                .await
                .expect_err("no legacy quote to fall back to keeps the schema gap");
        assert!(
            matches!(error, VerifyError::EvidenceIncomplete { .. }),
            "{error}"
        );
    }

    #[tokio::test]
    async fn near_snp_dstack_candidate_normalizes_without_the_legacy_quote_error() {
        let raw: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-deepseek-v4-1-flash-1214-snp.json"
        ))
        .unwrap();
        let model = "deepseek-ai/DeepSeek-V4.1-Flash-1214";
        let nonce = raw["model_attestations"][0]["request_nonce"]
            .as_str()
            .unwrap()
            .to_string();
        let addr = serve_json_once(raw.clone());
        let report = fetch_and_normalize_near(
            model,
            &format!("http://{addr}/attestation"),
            &nonce,
            None,
            &[],
            VENICE_RETRY_LIMIT,
        )
        .await
        .expect("the SEV-SNP dstack candidate normalizes");
        assert!(report.candidates.len() == 1);
        let norm = report.candidates[0].result.as_ref().unwrap();
        assert!(
            norm.intel_quote.is_none(),
            "the empty intel_quote must not reach the TDX decoder anymore"
        );
        let evidence = norm.snp_evidence.as_ref().expect("SEV-SNP evidence");
        let envelope =
            decode_dstack_attestation(&raw["model_attestations"][0]["dstack_attestation"]
                .as_str().unwrap())
            .unwrap();
        let DstackPlatform::Snp {
            report,
            cert_chain,
            mr_config,
        } = &envelope.platform
        else {
            panic!("expected the SNP platform")
        };
        assert_eq!(evidence.report, *report);
        assert_eq!(evidence.cert_chain, *cert_chain);
        assert_eq!(evidence.mr_config, *mr_config);
        assert_eq!(
            evidence.embedded_vcek().as_deref(),
            Some(&include_bytes!("../tests/fixtures/near/near-snp-vcek.der")[..])
        );
        let expected = format!(
            "{}{}",
            raw["model_attestations"][0]["signing_address"].as_str().unwrap(),
            nonce
        );
        assert_eq!(hex::encode(evidence.stack_report_data), expected);

        let mut broken = raw.clone();
        broken["model_attestations"][0]["dstack_attestation"] =
            serde_json::json!("0003zz");
        let addr = serve_json_once(broken);
        let error = fetch_and_normalize_near(
            model,
            &format!("http://{addr}/attestation"),
            &nonce,
            None,
            &[],
            VENICE_RETRY_LIMIT,
        )
        .await
        .expect("the report itself still normalizes");
        let error = error.candidates[0]
            .result
            .as_ref()
            .expect_err("the corrupted envelope fails this candidate")
            .to_string();
        assert!(error.contains("dstack"), "{error}");
    }

    #[test]
    fn dstack_snp_kds_form_envelope_has_no_embedded_vcek() {
        let raw: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-deepseek-v4-1-flash-1214-dstack-kds-form.json"
        ))
        .unwrap();
        let envelope =
            decode_dstack_attestation(raw["dstack_attestation"].as_str().unwrap()).unwrap();
        let DstackPlatform::Snp {
            report,
            cert_chain,
            mr_config,
        } = envelope.platform
        else {
            panic!("expected the SNP platform")
        };
        assert!(cert_chain.is_empty(), "the live report serves no chain");
        assert_eq!(report.len(), 1184);
        let evidence = SnpDstackEvidence {
            report,
            cert_chain,
            mr_config,
            stack_report_data: envelope.report_data,
        };
        assert!(
            evidence.embedded_vcek().is_none(),
            "an empty chain must leave the VCEK to the AMD KDS fetch"
        );
    }

    fn scale_compact(len: usize) -> Vec<u8> {
        match len {
            0..=63 => vec![(len as u8) << 2],
            64..=16383 => ((len as u16) << 2 | 1).to_le_bytes().to_vec(),
            _ => (((len as u32) << 2) | 2).to_le_bytes().to_vec(),
        }
    }

    fn scale_vec(bytes: &[u8]) -> Vec<u8> {
        let mut out = scale_compact(bytes.len());
        out.extend_from_slice(bytes);
        out
    }

    fn scale_le_u32(value: u32) -> Vec<u8> {
        value.to_le_bytes().to_vec()
    }

    fn encode_dstack_envelope(
        report: &[u8],
        cert_chain: &[Vec<u8>],
        mr_config: &str,
        report_data: &[u8; 64],
    ) -> String {
        let mut out = vec![0u8, 3];
        out.extend_from_slice(&scale_vec(report));
        out.extend_from_slice(&scale_compact(cert_chain.len()));
        for cert in cert_chain {
            out.extend_from_slice(&scale_vec(cert));
        }
        out.extend_from_slice(&scale_vec(mr_config.as_bytes()));
        out.extend_from_slice(&scale_compact(0)); // runtime events
        out.extend_from_slice(report_data);
        out.extend_from_slice(&scale_vec(b"")); // config, skipped by the decoder
        hex::encode(out)
    }

    #[test]
    fn dstack_tdx_platform_and_runtime_events_decode() {
        let quote = vec![0xaau8; 48];
        let mut envelope = vec![0u8, 0];
        envelope.extend_from_slice(&scale_vec(&quote));
        envelope.extend_from_slice(&scale_compact(1));
        envelope.extend_from_slice(&scale_le_u32(3));
        envelope.extend_from_slice(&scale_le_u32(0x0800_0001));
        envelope.extend_from_slice(&scale_vec(&[0x44u8; 48]));
        envelope.extend_from_slice(&scale_vec(b"system-ready"));
        envelope.extend_from_slice(&scale_vec(b""));
        envelope.extend_from_slice(&scale_compact(1));
        envelope.extend_from_slice(&scale_vec(b"compose-hash"));
        envelope.extend_from_slice(&scale_vec(&[0x22u8; 32]));
        let report_data = [0x11u8; 64];
        envelope.extend_from_slice(&report_data);
        envelope.extend_from_slice(&scale_vec(b"config"));

        let decoded = decode_dstack_attestation(&hex::encode(&envelope))
            .expect("the TDX-platform envelope decodes");
        let DstackPlatform::Tdx { quote: decoded_quote } = decoded.platform else {
            panic!("expected the TDX platform")
        };
        assert_eq!(decoded_quote, quote);
        assert_eq!(decoded.report_data, report_data);

        let digest_len_offset = 2 + 1 + quote.len() + 1 + 4 + 4;
        let mut bad = envelope.clone();
        assert_eq!(bad[digest_len_offset], 48 << 2);
        bad[digest_len_offset] = 0; // compact(0) instead of compact(48)
        let result = decode_dstack_attestation(&hex::encode(&bad));
        assert!(
            result.is_err(),
            "a corrupted event_log must not decode as a valid envelope"
        );
    }

    fn fixture_snp_parts() -> (
        Vec<u8>,
        Vec<Vec<u8>>,
        String,
        [u8; 64],
        serde_json::Value,
    ) {
        let raw: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-deepseek-v4-1-flash-1214-snp.json"
        ))
        .unwrap();
        let ma = &raw["model_attestations"][0];
        let envelope =
            decode_dstack_attestation(ma["dstack_attestation"].as_str().unwrap()).unwrap();
        let DstackPlatform::Snp {
            report,
            cert_chain,
            mr_config,
        } = envelope.platform
        else {
            panic!("expected the SNP platform")
        };
        (report, cert_chain, mr_config, envelope.report_data, raw)
    }

    #[test]
    fn dstack_snp_bindings_hold_on_the_live_capture() {
        let (report, _chain, mr_config, stack_report_data, raw) = fixture_snp_parts();
        let parsed = crate::snp::parse_report(&report).unwrap();
        assert_eq!(parsed.report_data[..], stack_report_data[..]);
        assert_eq!(
            dstack_expected_host_data(&mr_config),
            parsed.host_data[..]
        );
        let ma = &raw["model_attestations"][0];
        let (signer, nonce) = near_report_data_binding_checks(
            &hex::encode(parsed.report_data),
            ma["signing_algo"].as_str(),
            ma["signing_address"].as_str(),
            None,
            Some(ma["request_nonce"].as_str().unwrap()),
        );
        assert_eq!((signer, nonce), (Some(true), Some(true)));
        assert_eq!(
            signing_key_matches_address(
                ma["signing_algo"].as_str(),
                ma["signing_public_key"].as_str(),
                ma["signing_address"].as_str(),
            ),
            Some(true)
        );
    }

    #[test]
    fn dstack_snp_binding_tampering_is_a_proven_mismatch() {
        let (report, chain, mr_config, stack_report_data, _raw) = fixture_snp_parts();
        let parsed = crate::snp::parse_report(&report).unwrap();

        let mut wrong_stack = stack_report_data;
        wrong_stack[0] ^= 1;
        assert_ne!(parsed.report_data[..], wrong_stack[..]);

        let tampered_config = format!("{mr_config} ");
        assert_ne!(
            dstack_expected_host_data(&tampered_config),
            parsed.host_data[..]
        );
        let rebuilt =
            encode_dstack_envelope(&report, &chain, &tampered_config, &stack_report_data);
        let decoded = decode_dstack_attestation(&rebuilt).unwrap();
        let DstackPlatform::Snp {
            mr_config: decoded_config,
            ..
        } = decoded.platform
        else {
            panic!("expected the SNP platform")
        };
        assert_eq!(decoded_config, tampered_config);
        assert_ne!(
            dstack_expected_host_data(&decoded_config),
            parsed.host_data[..]
        );
    }

    #[test]
    fn dstack_snp_compose_hash_credits_only_bound_mr_config() {
        let (report, _chain, mr_config, _stack, raw) = fixture_snp_parts();
        let parsed = crate::snp::parse_report(&report).unwrap();
        let evidence = SnpDstackEvidence {
            report: report.clone(),
            cert_chain: Vec::new(),
            mr_config: mr_config.clone(),
            stack_report_data: [0u8; 64],
        };
        let tcb_info = raw["model_attestations"][0]["info"]["tcb_info"].clone();
        let host_bound = dstack_expected_host_data(&mr_config) == parsed.host_data[..];

        assert_eq!(
            verify_snp_compose_hash(&Some(tcb_info.clone()), &evidence, host_bound),
            Some(true)
        );
        let mut tampered = tcb_info.clone();
        let mut compose =
            tampered["app_compose"].as_str().unwrap().to_string();
        compose.push(' ');
        tampered["app_compose"] = serde_json::json!(compose);
        assert_eq!(
            verify_snp_compose_hash(&Some(tampered), &evidence, host_bound),
            Some(false)
        );
        assert_eq!(
            verify_snp_compose_hash(&Some(tcb_info), &evidence, false),
            None
        );
        for malformed in [
            serde_json::json!({"version": 2, "key_provider": "kms", "compose_hash": "ab".repeat(32)}).to_string(),
            serde_json::json!({"version": 3, "key_provider": "none", "compose_hash": "ab".repeat(32)}).to_string(),
            serde_json::json!({"version": 3, "key_provider": "kms", "compose_hash": "ab".repeat(31)}).to_string(),
            serde_json::json!({"version": 3, "key_provider": "kms"}).to_string(),
        ] {
            let description = malformed.clone();
            let bad = SnpDstackEvidence {
                report: report.clone(),
                cert_chain: Vec::new(),
                mr_config: malformed,
                stack_report_data: [0u8; 64],
            };
            assert_eq!(
                verify_snp_compose_hash(&Some(raw["model_attestations"][0]["info"]["tcb_info"].clone()), &bad, true),
                Some(false),
                "mr-config {description} must not be credited"
            );
        }
    }

    #[test]
    fn dstack_envelope_rejects_structural_violations() {
        let (report, chain, mr_config, stack_report_data, _raw) = fixture_snp_parts();
        let good =
            encode_dstack_envelope(&report, &chain, &mr_config, &stack_report_data);
        decode_dstack_attestation(&good).expect("the rebuilt envelope decodes");

        let trailing = format!("{good}00");
        let err = decode_dstack_attestation(&trailing).unwrap_err().to_string();
        assert!(err.contains("trailing"), "{err}");

        let mut unknown = good.clone();
        unknown.replace_range(2..4, "02");
        let err = decode_dstack_attestation(&unknown).unwrap_err().to_string();
        assert!(err.contains("unsupported dstack SCALE platform tag 2"), "{err}");

        let msgpack = format!("83{}", &good[2..]);
        let err = decode_dstack_attestation(&msgpack).unwrap_err().to_string();
        assert!(err.contains("MessagePack"), "{err}");

        let err = decode_dstack_attestation("zz").unwrap_err().to_string();
        assert!(err.contains("not valid hex"), "{err}");

        let mut v4_report = report.clone();
        v4_report[0] = 4;
        let err = decode_dstack_attestation(&encode_dstack_envelope(
            &v4_report,
            &chain,
            &mr_config,
            &stack_report_data,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("unsupported dstack SNP report version 4"), "{err}");

        let mut vmpl_report = report.clone();
        vmpl_report[0x30] = 2;
        let err = decode_dstack_attestation(&encode_dstack_envelope(
            &vmpl_report,
            &chain,
            &mr_config,
            &stack_report_data,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("VMPL 2"), "{err}");

        let mut algo_report = report.clone();
        algo_report[0x34] = 2;
        let err = decode_dstack_attestation(&encode_dstack_envelope(
            &algo_report,
            &chain,
            &mr_config,
            &stack_report_data,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("signature algorithm 2"), "{err}");

        let mut long_chain = chain.clone();
        long_chain.push(Vec::new());
        let err = decode_dstack_attestation(&encode_dstack_envelope(
            &report,
            &long_chain,
            &mr_config,
            &stack_report_data,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("invalid SNP certificate chain"), "{err}");

        let err = decode_dstack_attestation(&encode_dstack_envelope(
            &report,
            &[vec![0xde, 0xad, 0xbe, 0xef]],
            &mr_config,
            &stack_report_data,
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("certificate table"), "{err}");
    }

    #[test]
    fn dstack_ghcb_certificate_table_extracts_the_vcek() {
        let vcek = include_bytes!("../tests/fixtures/near/near-snp-vcek.der");
        let ask = vec![0x11u8; 16];
        let mut table = Vec::new();
        let vcek_guid: u128 = 0x63da758d_e664_4564_adc5_f4b93be8accd;
        let ask_guid: u128 = 0x4ab7b379_bbac_4fe4_a02f_05aef327c782;
        let ask_offset = 72; // two entries + terminator
        let vcek_offset = ask_offset + ask.len();
        table.extend_from_slice(&ask_guid.to_be_bytes());
        table.extend_from_slice(&(ask_offset as u32).to_le_bytes());
        table.extend_from_slice(&((ask.len() as u32).to_le_bytes()));
        table.extend_from_slice(&vcek_guid.to_be_bytes());
        table.extend_from_slice(&(vcek_offset as u32).to_le_bytes());
        table.extend_from_slice(&((vcek.len() as u32).to_le_bytes()));
        table.extend_from_slice(&[0u8; 16]); // terminator
        table.extend_from_slice(&[0u8; 8]);
        table.extend_from_slice(&ask);
        table.extend_from_slice(vcek);
        let (extracted_ask, extracted_vcek) =
            parse_ghcb_certificate_table(&table).expect("the table parses");
        assert_eq!(extracted_ask.as_deref(), Some(&ask[..]));
        assert_eq!(extracted_vcek.as_deref(), Some(&vcek[..]));
        let mut unterminated = table.clone();
        unterminated[16 * 2 + 16..16 * 2 + 24].copy_from_slice(&[0xff; 8]);
        assert!(parse_ghcb_certificate_table(&unterminated).is_err());
    }

    #[test]
    fn dstack_snp_evidence_uses_the_certificate_der_forms() {
        let vcek = include_bytes!("../tests/fixtures/near/near-snp-vcek.der");
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, vcek)
        );
        assert_eq!(certificate_der(pem.as_bytes()), vcek.to_vec());
        assert_eq!(certificate_der(vcek), vcek.to_vec());
        assert_eq!(certificate_der(b"not a cert"), b"not a cert".to_vec());
    }

    #[tokio::test]
    #[ignore = "live network: AMD KDS CRL fetch"]
    async fn live_near_snp_dstack_report_verifies_and_tampering_fails() {
        let (report, chain, _mr_config, stack_report_data, _raw) = fixture_snp_parts();
        let policy = Policy::default();
        for vcek in [chain.get(1).cloned(), None] {
            let result = crate::snp::verify_snp_report(
                &report,
                vcek.as_deref(),
                "near:live-snp-dstack-check",
                &policy.snp,
                None,
                crate::snp::PlatformEndorsement::NotApplicable,
            )
            .await
            .expect("the live AMD report verifies");
            assert_eq!(result.report_data, hex::encode(stack_report_data));
            assert_eq!(
                result.measurement,
                hex::encode(crate::snp::parse_report(&report).unwrap().measurement)
            );
            assert!(!result.debug_allowed);
            assert!(result.tcb_not_proven_reason.is_some());
        }

        let mut tampered = report.clone();
        tampered[0x100] ^= 1;
        let error = crate::snp::verify_snp_report(
            &tampered,
            chain.get(1).map(Vec::as_slice),
            "near:live-snp-dstack-check",
            &policy.snp,
            None,
            crate::snp::PlatformEndorsement::NotApplicable,
        )
        .await
        .expect_err("a tampered report cannot verify");
        assert!(!error.is_transient(), "{error}");
    }

    #[tokio::test]
    async fn near_tinfoil_backed_model_appraises_gateway_and_relays_router_report() {
        let raw: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-glm-5.3-tinfoil-backed.json"
        ))
        .unwrap();
        let model = "z-ai/glm-5.3";
        let nonce = raw["gateway_attestation"]["request_nonce"]
            .as_str()
            .unwrap()
            .to_string();
        let addr = serve_json_once(raw.clone());
        let report =
            fetch_and_normalize_near(
            model,
            &format!("http://{addr}/attestation"),
            &nonce,
            None,
            &[],
            VENICE_RETRY_LIMIT,
        )
                .await
                .expect("tinfoil-backed model normalizes through the gateway attestation");
        let norm = report.tinfoil_norm.as_ref().expect("tinfoil path");
        assert!(report.candidates.is_empty(), "no candidate path");
        assert!(norm.intel_quote.is_some(), "gateway quote is appraised");
        assert!(norm.signing_address.is_some());
        assert_eq!(norm.nonce, nonce);
        assert_eq!(norm.tee_provider.as_deref(), Some("tinfoil"));
        let router = norm.tinfoil_router.as_ref().unwrap();
        assert_eq!(
            router.format.as_str(),
            "https://tinfoil.sh/predicate/sev-snp-guest/v2"
        );
        assert_eq!(router.tag.as_deref(), Some("v0.0.171"));
        let decoded = crate::tinfoil::decode_body(&router.report_b64).unwrap();
        assert_eq!(
            decoded.as_slice(),
            &include_bytes!("../tests/fixtures/snp/near-tinfoil-router-report.bin")[..]
        );

        let addr = serve_json_once(raw);
        let error = fetch_and_normalize_near(
            model,
            &format!("http://{addr}/attestation"),
            "wrong-verifier-nonce",
            None,
            &[],
            VENICE_RETRY_LIMIT,
        )
        .await
        .expect_err("a mismatched gateway nonce is a real failure");
        assert!(
            matches!(error, VerifyError::NonceMismatch { .. }),
            "{error}"
        );
    }

    #[tokio::test]
    async fn signing_address_report_layouts_are_not_applicable_for_tls_binding() {
        let raw: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-glm-5.3-tinfoil-backed.json"
        ))
        .unwrap();
        let nonce = raw["gateway_attestation"]["request_nonce"]
            .as_str()
            .unwrap()
            .to_string();
        let addr = serve_json_once(raw);
        let report = fetch_and_normalize_near(
            "z-ai/glm-5.3",
            &format!("http://{addr}/attestation"),
            &nonce,
            None,
            &[],
            VENICE_RETRY_LIMIT,
        )
        .await
        .unwrap();
        let norm = report.tinfoil_norm.as_ref().expect("tinfoil path");
        assert!(norm.tinfoil_router.is_some(), "gateway layout is detected");
        assert!(legacy_report_binds_signing_address(norm));
        assert!(legacy_tls_comparison_not_applicable("near", norm));

        let norm = captured_venice_aci_draft().await;
        assert!(
            norm.aci_keyset_uncredited_reason.is_some(),
            "draft-ACI fallback is detected"
        );
        assert!(legacy_report_binds_signing_address(&norm));
        assert!(legacy_tls_comparison_not_applicable("venice", &norm));
    }

    #[tokio::test]
    async fn real_aci_envelope_does_not_mask_model_or_nonce_mismatch() {
        let raw: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/venice-aci1-run3131.json"))
                .unwrap();
        let model = raw["model"].as_str().unwrap();
        let nonce = raw["nonce"].as_str().unwrap();
        for (requested_model, expected_nonce, mismatch) in [
            ("wrong-model", nonce, "model"),
            (model, "wrong-nonce", "nonce"),
        ] {
            let addr = serve_json_once(raw.clone());
            let error = fetch_and_normalize_venice(
                requested_model,
                &format!("http://{addr}/attestation"),
                expected_nonce,
            )
            .await
            .map(|_| ())
            .expect_err("mismatch must be rejected");
            match mismatch {
                "model" => assert!(matches!(error, VerifyError::Policy { .. }), "{error}"),
                _ => assert!(
                    matches!(error, VerifyError::NonceMismatch { .. }),
                    "{error}"
                ),
            }
        }
    }

    #[test]
    fn aci_wrapper_schema_errors_do_not_change_legacy_error_classification() {
        let mut raw: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/venice-aci1-run3131.json"))
                .unwrap();
        raw["intel_quote"] = serde_json::json!(false);
        let error = serde_json::from_value::<VeniceResponse>(raw.clone()).unwrap_err();
        assert!(matches!(
            response_schema_error(&raw, "Venice", error),
            VerifyError::EvidenceIncomplete { .. }
        ));
        raw.as_object_mut().unwrap().remove("api_version");
        let error = serde_json::from_value::<VeniceResponse>(raw.clone()).unwrap_err();
        assert!(matches!(
            response_schema_error(&raw, "Venice", error),
            VerifyError::Decode { .. }
        ));
    }

    #[tokio::test]
    async fn aci_schema_gaps_precede_legacy_dto_errors_in_every_caller() {
        let raw: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/venice-aci1-run3131.json"))
                .unwrap();
        let model = raw["model"].as_str().unwrap();
        let nonce = raw["nonce"].as_str().unwrap();
        let mut flat = raw.clone();
        flat["intel_quote"] = serde_json::json!(false);
        let mut nested = raw.clone();
        nested["model_attestations"] = serde_json::json!([
            {"model_name": model, "nonce": nonce, "intel_quote": false}
        ]);
        let address = serve_json_once(flat.clone());
        let venice =
            fetch_and_normalize_venice(model, &format!("http://{address}/attestation"), nonce)
                .await
                .map(|_| ())
                .unwrap_err();
        let redpill_flat = normalize_redpill_response(model, nonce, &flat, None)
            .map(|_| ())
            .unwrap_err();
        let redpill_nested = normalize_redpill_response(model, nonce, &nested, None)
            .map(|_| ())
            .unwrap_err();
        let address = serve_json_once(nested);
        let near =
            fetch_and_normalize_near(
                model,
                &format!("http://{address}/attestation"),
                nonce,
                None,
                &[],
                VENICE_RETRY_LIMIT,
            )
                .await
                .map(|_| ())
                .unwrap_err();
        for error in [venice, redpill_flat, redpill_nested, near] {
            assert!(
                matches!(error, VerifyError::EvidenceIncomplete { .. }),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn aci_conflicting_nonce_aliases_are_rejected_in_every_caller() {
        let raw: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/venice-aci1-run3131.json"))
                .unwrap();
        let model = raw["model"].as_str().unwrap();
        let nonce = raw["nonce"].as_str().unwrap();
        let mut flat = raw.clone();
        flat["request_nonce"] = serde_json::json!(nonce);
        flat["nonce"] = serde_json::json!("wrong-nonce");
        let mut nested = raw.clone();
        nested["model_attestations"] = serde_json::json!([
            {"model_name": model, "request_nonce": nonce, "nonce": "wrong-nonce"}
        ]);
        let address = serve_json_once(flat.clone());
        let venice =
            fetch_and_normalize_venice(model, &format!("http://{address}/attestation"), nonce)
                .await
                .map(|_| ())
                .unwrap_err();
        let redpill_flat = normalize_redpill_response(model, nonce, &flat, None)
            .map(|_| ())
            .unwrap_err();
        let redpill_nested = normalize_redpill_response(model, nonce, &nested, None)
            .map(|_| ())
            .unwrap_err();
        let address = serve_json_once(nested);
        let near =
            fetch_and_normalize_near(
                model,
                &format!("http://{address}/attestation"),
                nonce,
                None,
                &[],
                VENICE_RETRY_LIMIT,
            )
                .await
                .map(|_| ())
                .unwrap_err();
        for error in [venice, redpill_flat, redpill_nested, near] {
            assert!(
                matches!(error, VerifyError::NonceMismatch { .. }),
                "{error}"
            );
        }
    }

    #[tokio::test]
    async fn redpill_aci_gap_does_not_mask_present_contradictions() {
        let raw: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/venice-aci1-run3131.json"))
                .unwrap();
        let model = raw["model"].as_str().unwrap();
        let nonce = raw["nonce"].as_str().unwrap();
        let mut errors = Vec::new();
        for (returned_model, returned_nonce, nested) in [
            ("wrong-model", Some(nonce), true),
            (model, Some("wrong-nonce"), true),
            (model, Some("wrong-nonce"), false),
        ] {
            let mut response = raw.clone();
            response.as_object_mut().unwrap().remove("nonce");
            if nested {
                response["model_attestations"] =
                    serde_json::json!([{"model_name": returned_model, "nonce": returned_nonce}]);
            } else {
                response["nonce"] = serde_json::json!(returned_nonce);
            }
            let result = match normalize_redpill_response(model, nonce, &response, None) {
                Ok(norm) => {
                    verify_normalized(
                        "redpill",
                        Some(nonce),
                        &norm,
                        "https://example.invalid",
                        &Policy::default(),
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            errors.push(result.expect_err("contradictory response cannot pass"));
        }
        assert!(
            matches!(errors[0], VerifyError::Policy { .. })
                && matches!(errors[1], VerifyError::NonceMismatch { .. })
                && matches!(errors[2], VerifyError::NonceMismatch { .. }),
            "{errors:?}"
        );

        let mut response = raw.clone();
        response.as_object_mut().unwrap().remove("nonce");
        response["model_attestations"] = serde_json::json!([{ "model_name": model }]);
        let norm = normalize_redpill_response(model, nonce, &response, None)
            .expect("draft envelope with a legacy quote falls back to legacy appraisal");
        assert!(norm.aci_report.is_none());
        assert!(norm.intel_quote.is_none());
        assert!(norm
            .aci_keyset_uncredited_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("workload were not verified")));
    }

    #[tokio::test]
    async fn near_aci_gap_does_not_mask_present_contradictions() {
        let raw: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/venice-aci1-run3131.json"))
                .unwrap();
        let model = raw["model"].as_str().unwrap();
        let nonce = raw["nonce"].as_str().unwrap();
        let mut errors = Vec::new();
        for (returned_model, returned_nonce) in [
            ("wrong-model", Some(nonce)),
            (model, Some("wrong-nonce")),
            (model, None),
        ] {
            let mut response = raw.clone();
            response["model_attestations"] =
                serde_json::json!([{"model_name": returned_model, "nonce": returned_nonce}]);
            let addr = serve_json_once(response);
            let error = match fetch_and_normalize_near(
                model,
                &format!("http://{addr}/attestation"),
                nonce,
                None,
                &[],
                VENICE_RETRY_LIMIT,
            )
            .await
            {
                Err(e) => e,
                Ok(report) => report
                    .candidates
                    .first()
                    .and_then(|candidate| candidate.result.as_ref().err())
                    .cloned()
                    .expect("incomplete or contradictory response cannot pass"),
            };
            errors.push(error);
        }
        assert!(
            matches!(errors[0], VerifyError::Policy { .. })
                && matches!(errors[1], VerifyError::NonceMismatch { .. })
                && matches!(errors[2], VerifyError::NonceMismatch { .. }),
            "{errors:?}"
        );
    }

    #[test]
    fn aci_schema_gap_is_typed_without_trusting_server_claims() {
        for error in aci_schema_gap_errors() {
            assert!(
                matches!(error, VerifyError::EvidenceIncomplete { .. }),
                "{error}"
            );
        }
    }



    #[test]
    fn aci_quote_schema_gaps_are_incomplete_before_crypto() {
        let (report, _, _) = crate::aci::test_util::fixture("nonce");
        let mut raw = serde_json::to_value(report).unwrap();
        raw["attestation"]["evidence"]["quote"] = serde_json::json!("AQID");
        raw["attestation"]["evidence"]["quote_report_data"] = serde_json::json!("00");
        for field in ["quote", "quote_report_data"] {
            for replacement in [None, Some(serde_json::json!(false))] {
                let mut incomplete = raw.clone();
                let evidence = incomplete["attestation"]["evidence"]
                    .as_object_mut()
                    .unwrap();
                if let Some(value) = replacement {
                    evidence.insert(field.into(), value);
                } else {
                    evidence.remove(field);
                }
                assert!(
                    matches!(
                        parse_aci_report(&incomplete),
                        Err(VerifyError::EvidenceIncomplete { .. })
                    ),
                    "{field}"
                );
            }
        }
    }

    #[tokio::test]
    async fn routing_strict_aci_bad_endorsement_is_not_downgraded_to_schema_gap() {
        let (mut report, _, _) = crate::aci::test_util::fixture("expected-nonce");
        report.attestation.keyset_endorsement.value_hex = "00".repeat(64);
        let mut raw = serde_json::to_value(report).unwrap();
        raw["attestation"]["evidence"]["quote"] = serde_json::json!("AQID");
        raw["attestation"]["evidence"]["quote_report_data"] = serde_json::json!("00");
        raw["intel_quote"] = serde_json::json!("AQID");
        raw["verified"] = serde_json::json!(true);
        let addr = serve_json_once(raw.clone());
        let url = format!("http://{addr}/attestation");
        let venice = fetch_and_normalize_venice("model", &url, "expected-nonce")
            .await
            .unwrap();
        let redpill = normalize_redpill_response("model", "expected-nonce", &raw, None).unwrap();
        for (provider, norm) in [("venice", venice), ("redpill", redpill)] {
            let error = verify_normalized(
                provider,
                Some("expected-nonce"),
                &norm,
                &url,
                &Policy::default(),
            )
            .await
            .expect_err("bad endorsement must remain a failure");
            assert!(matches!(error, VerifyError::Policy { .. }), "{error}");
            assert!(error
                .to_string()
                .contains("ACI keyset endorsement signature verification failed"));
        }
    }

    #[tokio::test]
    async fn routing_near_chutes_quote_b64_reaches_existing_quote_verifier() {
        let nonce = "ab".repeat(32);
        let addr = serve_json_once(serde_json::json!({
            "model_attestations": [{"model_name": "near-model", "nonce": nonce,
                "quote_b64": "AQID", "e2e_pubkey": "key", "gpu_evidence": []}]
        }));
        let url = format!("http://{addr}/v1/attestation/report");
        let report = fetch_and_normalize_near(
                "near-model",
                &url,
                &nonce,
                None,
                &[],
                VENICE_RETRY_LIMIT,
            )
            .await
            .unwrap();
        assert_eq!(report.candidates.len(), 1, "one chutes-format candidate");
        let norm = report
            .candidates
            .first()
            .and_then(|candidate| candidate.result.as_ref().ok())
            .expect("the candidate normalizes");
        let result = verify_normalized("near", Some(&nonce), norm, &url, &Policy::default()).await;
        assert!(
            result.is_err(),
            "a malformed Chutes quote must reach quote appraisal, not become absent intel_quote"
        );
    }

    #[tokio::test]
    async fn routing_venice_and_redpill_aci_reports_reuse_nonce_keyset_validation() {
        let (report, _, _) = crate::aci::test_util::fixture("original-nonce");
        let mut raw = serde_json::to_value(report).unwrap();
        raw["attestation"]["evidence"]["quote"] = serde_json::json!("AQID");
        raw["attestation"]["evidence"]["quote_report_data"] = serde_json::json!("00");
        let addr = serve_json_once(raw.clone());
        let url = format!("http://{addr}/attestation");
        let venice = fetch_and_normalize_venice("venice-p-model", &url, "wrong-nonce")
            .await
            .unwrap();
        let redpill =
            normalize_redpill_response("redpill-model", "wrong-nonce", &raw, None).unwrap();
        for (provider, norm) in [("venice", venice), ("redpill", redpill)] {
            let err = verify_normalized(
                provider,
                Some("wrong-nonce"),
                &norm,
                &url,
                &Policy::default(),
            )
            .await
            .expect_err("ACI nonce/keyset validation must reject replay");
            assert!(err
                .to_string()
                .contains("ACI report_data does not bind the expected nonce and keyset"));
        }
    }

    #[tokio::test]
    async fn routing_aci_marker_does_not_fall_through_legacy_nonce_checks() {
        let nonce = "ab".repeat(32);
        let addr = serve_json_once(serde_json::json!({
            "model": "venice-p-model", "api_version": "aci/1"
        }));
        let url = format!("http://{addr}/api/v1/tee/attestation");
        let err = fetch_and_normalize_venice("venice-p-model", &url, &nonce)
            .await
            .map(|_| ())
            .expect_err("incomplete ACI report must be rejected");
        assert!(
            matches!(err, VerifyError::EvidenceIncomplete { .. }),
            "{err}"
        );
        assert!(err.to_string().contains("ACI"));
    }

    #[tokio::test]
    async fn routing_absent_compose_manager_hash_is_not_proven() {
        for resp in [
            serde_json::json!({"nonce": "ab".repeat(32)}),
            serde_json::json!({"compose_manager_attestation": {}}),
            serde_json::json!({"compose_manager_attestation": {"actions": []}}),
            serde_json::json!({"compose_manager_attestation": {"actions_hash": "00".repeat(32)}}),
        ] {
            let norm = normalize_redpill_response("model", &"ab".repeat(32), &resp, None).unwrap();
            let result = verify_normalized(
                "redpill",
                Some(&"ab".repeat(32)),
                &norm,
                "https://example.invalid",
                &Policy::default(),
            )
            .await
            .unwrap();
            assert!(
                serde_json::to_value(result).unwrap()["compose_hash_valid"].is_null(),
                "{resp}"
            );
        }
    }

    #[tokio::test]
    async fn routing_venice_storefront_id_accepts_provider_stated_backend() {
        let nonce = "ab".repeat(32);
        let addr = serve_json_once(serde_json::json!({
            "model": "e2ee-llama", "upstream_model": "meta-llama/Llama",
            "nonce": nonce
        }));
        let url = format!("http://{addr}/api/v1/tee/attestation");
        let normalized = fetch_and_normalize_venice("e2ee-llama", &url, &nonce)
            .await
            .expect("backend label is not the storefront identity");
        assert_eq!(normalized.model_name.as_deref(), Some("e2ee-llama"));
        assert_eq!(
            normalized.upstream_model.as_deref(),
            Some("meta-llama/Llama")
        );
    }

    #[tokio::test]
    async fn venice_returned_model_must_match_the_requested_source_id() {
        let nonce = "ab".repeat(32);
        let addr = serve_json_once(serde_json::json!({
            "model": "attacker-controlled-model",
            "nonce": nonce,
            "intel_quote": null
        }));
        let url = format!(
            "http://127.0.0.1:{}/api/v1/tee/attestation?model=e2ee-llama&nonce={nonce}",
            addr.port()
        );
        let result = fetch_and_normalize_venice("e2ee-llama", &url, &nonce).await;
        assert!(
            result.is_err(),
            "mismatched returned model identity must be rejected"
        );
    }

    #[test]
    fn redpill_model_attestation_identity_must_match_requested_model() {
        let nonce = "cd".repeat(32);
        let resp = serde_json::json!({
            "gateway_attestation": {"nonce": nonce},
            "model_attestations": [{"model_name": "attacker-model", "nonce": nonce}]
        });
        let result = normalize_redpill_response("phala/qwen", &nonce, &resp, None);
        assert!(
            result.is_err(),
            "unreviewed upstream model identity must be rejected"
        );
    }

    #[tokio::test]
    async fn near_returned_model_name_must_match_requested_model() {
        let nonce = "ef".repeat(32);
        let addr = serve_json_once(serde_json::json!({
            "model_attestations": [{
                "model_name": "attacker-model",
                "nonce": nonce
            }]
        }));
        let url = format!("http://127.0.0.1:{}/v1/attestation/report", addr.port());
        let report = fetch_and_normalize_near(
            "qwen/qwen3",
            &url,
            &nonce,
            None,
            &[],
            VENICE_RETRY_LIMIT,
        )
        .await
        .expect("the report fetches; the rejection belongs to the candidate");
        let error = report
            .candidates
            .first()
            .and_then(|candidate| candidate.result.as_ref().err())
            .expect("mismatched returned model identity must be rejected");
        assert!(matches!(error, VerifyError::Policy { .. }), "{error}");
    }

    #[test]
    fn near_attestation_url_selects_provider_and_tls_fingerprint() {
        let nonce = "ab".repeat(32);
        let url = near_attestation_url("z-ai/glm-5.3-flash", &nonce, true);
        assert!(url.contains("model=z-ai/glm-5.3-flash"), "{url}");
        assert!(url.contains("provider=near"), "{url}");
        assert!(url.contains("include_tls_fingerprint=true"), "{url}");
        assert!(url.contains("signing_algo=ed25519"), "{url}");
        assert!(url.contains(&format!("nonce={nonce}")), "{url}");
        let fallback = near_attestation_url("z-ai/glm-5.3-flash", &nonce, false);
        assert!(!fallback.contains("provider="), "{fallback}");
        assert!(
            fallback.contains("include_tls_fingerprint=true"),
            "{fallback}"
        );
    }

    #[tokio::test]
    async fn near_report_request_carries_the_new_parameters_on_the_wire() {
        let nonce = "ab".repeat(32);
        let (addr, rx) = serve_json_once_capturing_request(serde_json::json!({
            "model_attestations": [{"model_name": "near-model", "nonce": nonce}]
        }));
        let url = near_attestation_url("near-model", &nonce, true)
            .replacen("https://cloud-api.near.ai", &format!("http://{addr}"), 1);
        let _report = fetch_and_normalize_near(
            "near-model",
            &url,
            &nonce,
            None,
            &[("x-no-aliasing", "true")],
            VENICE_RETRY_LIMIT,
        )
        .await
        .expect("request with extra headers fetches");
        let head = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("request head captured");
        assert!(head.starts_with("GET /v1/attestation/report?"), "{head}");
        assert!(head.contains("provider=near"), "{head}");
        assert!(head.contains("include_tls_fingerprint=true"), "{head}");
        assert!(head.contains("signing_algo=ed25519"), "{head}");
        assert!(
            head.to_ascii_lowercase().contains("x-no-aliasing: true"),
            "{head}"
        );
    }

    #[test]
    fn near_hash_form_binding_matches_live_capture() {
        let fixture = near_tls_binding_fixture();
        let nonce = fixture["nonce"].as_str().unwrap();
        for scope in ["gateway", "candidate"] {
            let report = &fixture[scope];
            let (signer, nonce_match) = near_report_data_binding_checks(
                report["report_data"].as_str().unwrap(),
                Some(report["signing_algo"].as_str().unwrap()),
                Some(report["signing_address"].as_str().unwrap()),
                Some(report["tls_cert_fingerprint"].as_str().unwrap()),
                Some(nonce),
            );
            assert_eq!(signer, Some(true), "{scope} signer");
            assert_eq!(nonce_match, Some(true), "{scope} nonce");
            let fingerprint =
                format!("0x{}", report["tls_cert_fingerprint"].as_str().unwrap().to_uppercase());
            let (signer, _) = near_report_data_binding_checks(
                report["report_data"].as_str().unwrap(),
                Some(report["signing_algo"].as_str().unwrap()),
                Some(report["signing_address"].as_str().unwrap()),
                Some(&fingerprint),
                Some(nonce),
            );
            assert_eq!(signer, Some(true), "{scope} case-insensitive");
        }
    }

    #[test]
    fn near_hash_form_binding_mismatch_is_a_proven_failure() {
        let fixture = near_tls_binding_fixture();
        let nonce = fixture["nonce"].as_str().unwrap();
        let report = &fixture["candidate"];
        let other = fixture["gateway"]["tls_cert_fingerprint"].as_str().unwrap();
        let (signer, nonce_match) = near_report_data_binding_checks(
            report["report_data"].as_str().unwrap(),
            Some(report["signing_algo"].as_str().unwrap()),
            Some(report["signing_address"].as_str().unwrap()),
            Some(other),
            Some(nonce),
        );
        assert_eq!(signer, Some(false));
        assert_eq!(nonce_match, Some(true));
        let (signer, nonce_match) = near_report_data_binding_checks(
            report["report_data"].as_str().unwrap(),
            Some(report["signing_algo"].as_str().unwrap()),
            Some(report["signing_address"].as_str().unwrap()),
            Some(report["tls_cert_fingerprint"].as_str().unwrap()),
            Some(&"cd".repeat(32)),
        );
        assert_eq!(signer, Some(true));
        assert_eq!(nonce_match, Some(false));
    }

    #[test]
    fn near_hash_form_rejects_the_raw_form_when_a_fingerprint_is_present() {
        let fixture = near_tls_binding_fixture();
        let nonce = fixture["nonce"].as_str().unwrap();
        let report = &fixture["candidate"];
        let address = report["signing_address"].as_str().unwrap();
        let mut raw_form = address.to_string();
        while raw_form.len() < 64 {
            raw_form.push('0');
        }
        raw_form.push_str(nonce);
        assert_eq!(raw_form.len(), 128);
        let (signer, nonce_match) = near_report_data_binding_checks(
            &raw_form,
            Some(report["signing_algo"].as_str().unwrap()),
            Some(address),
            Some(report["tls_cert_fingerprint"].as_str().unwrap()),
            Some(nonce),
        );
        assert_eq!(signer, Some(false), "the raw form must be rejected");
        assert_eq!(nonce_match, Some(true));
    }

    #[test]
    fn near_binding_without_fingerprint_keeps_the_raw_form() {
        let fixture = near_tls_binding_fixture();
        let nonce = fixture["nonce"].as_str().unwrap();
        let report = &fixture["candidate"];
        let address = report["signing_address"].as_str().unwrap();
        let mut raw_form = address.to_string();
        raw_form.push_str(nonce);
        let (signer, nonce_match) = near_report_data_binding_checks(
            &raw_form,
            Some(report["signing_algo"].as_str().unwrap()),
            Some(address),
            None,
            Some(nonce),
        );
        assert_eq!(signer, Some(true));
        assert_eq!(nonce_match, Some(true));
        let (signer, _) = near_report_data_binding_checks(
            &raw_form,
            Some(report["signing_algo"].as_str().unwrap()),
            Some(address),
            Some(""),
            Some(nonce),
        );
        assert_eq!(signer, Some(true));
    }

    #[test]
    fn near_hash_form_undecodable_material_is_undecidable() {
        let fixture = near_tls_binding_fixture();
        let nonce = fixture["nonce"].as_str().unwrap();
        let report = &fixture["candidate"];
        let report_data = report["report_data"].as_str().unwrap();
        let algo = Some(report["signing_algo"].as_str().unwrap());
        let address = Some(report["signing_address"].as_str().unwrap());
        let fingerprint = report["tls_cert_fingerprint"].as_str().unwrap();
        let (signer, binds) = near_report_data_binding_checks(
            report_data,
            Some("rsa"),
            address,
            Some(fingerprint),
            Some(nonce),
        );
        assert_eq!((signer, binds), (None, Some(true)));
        let (signer, _) = near_report_data_binding_checks(
            report_data,
            Some("ecdsa"),
            address,
            Some(fingerprint),
            Some(nonce),
        );
        assert_eq!(signer, None);
        for bad in ["zz".to_string(), "0x1234".to_string(), "ab".repeat(16)] {
            let (signer, _) = near_report_data_binding_checks(
                report_data,
                algo,
                address,
                Some(bad.as_str()),
                Some(nonce),
            );
            assert_eq!(signer, None, "{bad}");
        }
        let (signer, _) =
            near_report_data_binding_checks(report_data, algo, None, Some(fingerprint), Some(nonce));
        assert_eq!(signer, None);
    }

    #[test]
    fn near_gateway_tls_binding_match_mismatch_and_missing_evidence() {
        let a = include_bytes!("../tests/fixtures/tls/a.cert.der");
        let b = include_bytes!("../tests/fixtures/tls/b.cert.der");
        let fp_a = crate::tls::certificate_public_key_fp(a).unwrap();
        let fp_b = crate::tls::certificate_public_key_fp(b).unwrap();
        assert_ne!(fp_a, fp_b);
        let capture = |der: &[u8]| crate::tls::TlsLeafCapture {
            leaf_der: der.to_vec(),
            endpoint: crate::tls::TlsEndpoint {
                host: "cloud-api.near.ai".to_string(),
                port: 443,
                sni: "cloud-api.near.ai".to_string(),
                route_scope: "public-api".to_string(),
            },
            captured_at: "2026-12-05T00:00:00Z".to_string(),
        };

        let (bound, note) = near_gateway_tls_binding(Some(&fp_a), Some(&capture(a)));
        assert_eq!(bound, Some(true));
        assert_eq!(note, None);

        let (bound, note) = near_gateway_tls_binding(Some(&fp_a), Some(&capture(b)));
        assert_eq!(bound, Some(false));
        assert_eq!(note, None);

        let (bound, note) = near_gateway_tls_binding(Some(&fp_a), None);
        assert_eq!(bound, None);
        assert!(note.unwrap().contains("no TLS leaf"), "note");

        let (bound, note) = near_gateway_tls_binding(None, Some(&capture(a)));
        assert_eq!(bound, None);
        assert!(note.unwrap().contains("no tls_cert_fingerprint"), "note");

        let (bound, note) = near_gateway_tls_binding(Some(&fp_a), Some(&capture(b"not a cert")));
        assert_eq!(bound, None);
        assert!(note.unwrap().contains("could not be parsed"), "note");
    }

    #[test]
    fn near_model_report_is_not_applicable_for_tls_binding() {
        let norm = near_norm_base();
        assert!(legacy_tls_comparison_not_applicable("near", &norm));
        assert!(!legacy_tls_comparison_not_applicable("venice", &norm));
        let capture = crate::tls::TlsLeafCapture {
            leaf_der: include_bytes!("../tests/fixtures/tls/a.cert.der").to_vec(),
            endpoint: crate::tls::TlsEndpoint {
                host: "cloud-api.near.ai".to_string(),
                port: 443,
                sni: "cloud-api.near.ai".to_string(),
                route_scope: "public-api".to_string(),
            },
            captured_at: "2026-12-05T00:00:00Z".to_string(),
        };
        let report_data = format!("{}{}", "11".repeat(32), "22".repeat(32));
        let (fingerprint, matches, endpoint, note) = legacy_tls_binding(
            &report_data,
            Some(&capture),
            legacy_tls_comparison_not_applicable("near", &norm),
        );
        assert_eq!(matches, None, "no unearned Some(false) for a signer layout");
        assert!(fingerprint.is_some(), "the capture is still recorded");
        assert!(endpoint.is_some());
        assert!(
            note.as_deref().unwrap().contains("NEAR model report"),
            "{note:?}"
        );
    }

    #[tokio::test]
    async fn near_report_verifies_every_candidate_not_just_the_first() {
        let nonce = "ab".repeat(32);
        let report = serde_json::json!({
            "model_attestations": [
                {"model_name": "near-model", "nonce": nonce, "intel_quote": "AQID",
                 "info": {"instance_id": "inst-0"}},
                {"model_name": "near-model", "nonce": nonce, "intel_quote": "AQID",
                 "info": {"instance_id": "inst-1"}},
            ]
        });
        let addr = serve_json_once(report);
        let url = format!("http://{addr}/v1/attestation/report");
        let fetched = fetch_and_normalize_near(
            "near-model",
            &url,
            &nonce,
            None,
            &[],
            VENICE_RETRY_LIMIT,
        )
        .await
        .unwrap();
        assert_eq!(fetched.candidates.len(), 2);
        assert_eq!(
            fetched.candidates[1].instance_id.as_deref(),
            Some("inst-1")
        );

        let verification = verify_near_report(fetched, &nonce, &url, &Policy::default()).await;
        assert_eq!(verification.candidates.len(), 2);
        for (index, outcome) in verification.candidates.iter().enumerate() {
            let error = outcome
                .result
                .as_ref()
                .err()
                .unwrap_or_else(|| panic!("candidate {index} must reach quote appraisal"));
            assert!(
                matches!(error, VerifyError::Decode { .. }),
                "candidate {index}: {error}"
            );
        }
        assert_eq!(
            verification.candidates[1].instance_id.as_deref(),
            Some("inst-1")
        );
        let gateway = verification.gateway.as_ref().expect("gateway verification ran");
        assert_eq!(gateway.quote_verified, None);
        assert!(gateway.not_evaluated_reason.is_some());
        assert_eq!(gateway.tls_bound, None);
    }

    #[tokio::test]
    async fn near_candidate_nonce_mismatch_is_that_candidates_failure() {
        let nonce = "ab".repeat(32);
        let report = serde_json::json!({
            "model_attestations": [
                {"model_name": "near-model", "nonce": nonce},
                {"model_name": "near-model", "nonce": "cd".repeat(32)},
            ]
        });
        let addr = serve_json_once(report);
        let url = format!("http://{addr}/v1/attestation/report");
        let fetched = fetch_and_normalize_near(
            "near-model",
            &url,
            &nonce,
            None,
            &[],
            VENICE_RETRY_LIMIT,
        )
        .await
        .unwrap();
        assert!(fetched.candidates[0].result.is_ok());
        let error = fetched.candidates[1]
            .result
            .as_ref()
            .err()
            .expect("candidate 1's nonce mismatch is its own failure");
        assert!(
            matches!(error, VerifyError::NonceMismatch { .. }),
            "{error}"
        );
    }

    /// Public signer keys captured from a live NEAR attestation report (z-ai/glm-5.3-flash).
    const NEAR_SIGNER_KEYS: &str =
        include_str!("../tests/fixtures/near/near-signer-keys.json");

    fn near_signer_pair(algo: &str) -> (String, String) {
        let keys: serde_json::Value = serde_json::from_str(NEAR_SIGNER_KEYS).unwrap();
        let entry = &keys[algo];
        (
            entry["signing_public_key"].as_str().unwrap().to_string(),
            entry["signing_address"].as_str().unwrap().to_string(),
        )
    }

    #[test]
    fn near_ed25519_signing_key_matches_attested_address() {
        let (key, address) = near_signer_pair("ed25519");
        assert_eq!(
            signing_key_matches_address(Some("ed25519"), Some(&key), Some(&address)),
            Some(true)
        );
        let prefixed = format!("0x{}", key.to_uppercase());
        assert_eq!(
            signing_key_matches_address(Some("ed25519"), Some(&prefixed), Some(&address)),
            Some(true)
        );
    }

    #[test]
    fn near_ed25519_signing_key_mismatch_is_a_proven_failure() {
        let (_, address) = near_signer_pair("ed25519");
        let substituted = "11".repeat(32);
        assert_eq!(
            signing_key_matches_address(Some("ed25519"), Some(&substituted), Some(&address)),
            Some(false)
        );
    }

    #[test]
    fn near_ecdsa_signing_key_matches_attested_address() {
        let (key, address) = near_signer_pair("ecdsa");
        assert_eq!(
            signing_key_matches_address(Some("ecdsa"), Some(&key), Some(&address)),
            Some(true)
        );
        let prefixed = format!("04{}", key);
        assert_eq!(
            signing_key_matches_address(Some("ecdsa"), Some(&prefixed), Some(&address)),
            Some(true)
        );
    }

    #[test]
    fn near_ecdsa_signing_key_mismatch_is_a_proven_failure() {
        let identity = k256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let substituted = hex::encode(
            identity
                .verifying_key()
                .to_sec1_point(false)
                .as_bytes(),
        );
        let (_, live_address) = near_signer_pair("ecdsa");
        assert_eq!(
            signing_key_matches_address(Some("ecdsa"), Some(&substituted), Some(&live_address)),
            Some(false)
        );
    }

    #[test]
    fn near_signing_key_unknown_algo_or_malformed_hex_is_undecidable() {
        let (key, address) = near_signer_pair("ed25519");
        assert_eq!(
            signing_key_matches_address(Some("rsa"), Some(&key), Some(&address)),
            None
        );
        assert_eq!(signing_key_matches_address(None, Some(&key), Some(&address)), None);
        assert_eq!(
            signing_key_matches_address(Some("ed25519"), Some("zz"), Some(&address)),
            None
        );
        assert_eq!(
            signing_key_matches_address(Some("ed25519"), Some("abc"), Some(&address)),
            None
        );
        assert_eq!(signing_key_matches_address(Some("ed25519"), None, Some(&address)), None);
        assert_eq!(signing_key_matches_address(Some("ed25519"), Some(&key), None), None);
        let garbage = "00".repeat(64);
        let (_, ecdsa_address) = near_signer_pair("ecdsa");
        assert_eq!(
            signing_key_matches_address(Some("ecdsa"), Some(&garbage), Some(&ecdsa_address)),
            None
        );
    }

    #[test]
    fn signer_key_binding_combines_report_binding_with_key_derivation() {
        let (key, address) = near_signer_pair("ed25519");
        let near_norm = |algo: Option<&str>, key: Option<&str>| NormalizedAttestation {
            signing_algo: algo.map(str::to_string),
            signing_public_key: key.map(str::to_string),
            signing_address: Some(address.clone()),
            tinfoil_router: None,
            snp_evidence: None,
            ..near_norm_base()
        };
        assert_eq!(
            signer_key_binding(&near_norm(Some("ed25519"), Some(&key)), Some(true)),
            Some(true)
        );
        assert_eq!(
            signer_key_binding(&near_norm(Some("ed25519"), Some(&"11".repeat(32))),
                Some(true)
            ),
            Some(false)
        );
        assert_eq!(
            signer_key_binding(&near_norm(None, Some(&key)), Some(true)),
            None
        );
        assert_eq!(
            signer_key_binding(&near_norm(None, Some(&key)), Some(false)),
            Some(false)
        );
        assert_eq!(signer_key_binding(&near_norm(Some("ed25519"), None), Some(true)), Some(true));
    }

    fn near_norm_base() -> NormalizedAttestation {
        NormalizedAttestation {
            chutes_response: None,
            aci_report: None,
            aci_keyset_uncredited_reason: None,
            quotes_gateway: false,
            tinfoil_router: None,
            snp_evidence: None,
            intel_quote: None,
            nvidia_payload: None,
            nonce: String::new(),
            model_name: None,
            upstream_model: None,
            tee_hardware: None,
            tee_provider: None,
            app_name: None,
            app_id: None,
            compose_manager_attestation: None,
            signing_address: None,
            signing_public_key: None,
            signing_algo: None,
            tcb_info: None,
            server_verification: None,
            tls_cert_fingerprint: None,
            tls_capture: None,
        }
    }

    #[tokio::test]
    async fn oversized_attestation_response_body_is_rejected() {
        let big = "A".repeat(17 * 1024 * 1024);
        let addr = serve_json_once(serde_json::json!({ "pad": big }));
        let url = format!("http://127.0.0.1:{}/", addr.port());
        let result = http_get(&url, None).await;
        assert!(result.is_err(), "oversized body must error");
    }

    #[test]
    fn near_report_fetch_gets_90s_while_shared_provider_timeout_stays_30s() {
        assert_eq!(NEAR_HTTP_TIMEOUT_SECS, 90);
        assert_eq!(PROVIDER_HTTP_TIMEOUT_SECS, 30);
    }

    fn serve_hanging_http() -> std::net::SocketAddr {
        use std::io::Read as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 8192];
                let _ = stream.read(&mut buf);
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        });
        addr
    }

    #[tokio::test]
    async fn timed_http_get_fails_fast_on_a_hanging_endpoint() {
        SKIP_VENICE_THROTTLES.with(|flag| flag.set(true));
        struct ResetSkip;
        impl Drop for ResetSkip {
            fn drop(&mut self) {
                SKIP_VENICE_THROTTLES.with(|flag| flag.set(false));
            }
        }
        let _reset = ResetSkip;
        let addr = serve_hanging_http();
        let url = format!("http://127.0.0.1:{}/attestation", addr.port());
        let start = std::time::Instant::now();
        let result = http_get_with_headers_timed(
            &url,
            None,
            &[],
            VENICE_RETRY_LIMIT,
            std::time::Duration::from_millis(200),
        )
        .await;
        let elapsed = start.elapsed();
        let err = result.err().expect("hanging endpoint must time out");
        assert!(
            matches!(err, VerifyError::Network { .. }),
            "transport timeout must surface as a Network error, got {:?}",
            err
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "200 ms timeout must fail fast, took {:?}",
            elapsed
        );
    }

    #[test]
    fn compose_hash_matches_sorted_key_canonical_form() {
        // Captured from a live NEAR report with quote and event_log stripped.
        let cm: ComposeManagerAttestation = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-compose-manager-attestation.json"
        ))
        .unwrap();
        assert_eq!(verify_compose_hash(&Some(cm)), Some(true));
    }

    #[test]
    fn compose_hash_tolerates_separators_inside_strings() {
        // sha256('[{"b":2,"msg":"x: y, z"}]') computed with
        // json.dumps(separators=(',',':'), sort_keys=True).
        let cm: ComposeManagerAttestation = serde_json::from_value(serde_json::json!({
            "actions": [{"msg": "x: y, z", "b": 2}],
            "actions_hash": "da6bd844ed4135750b6a09e3c87714d23e37bb8f06a02caf64e45a987e50d483"
        }))
        .unwrap();
        assert_eq!(verify_compose_hash(&Some(cm)), Some(true));
    }

    #[test]
    fn compose_hash_is_independent_of_served_key_order() {
        // sha256('[{"alpha":2,"mid":[3],"zeta":1}]').
        let mut action = serde_json::Map::new();
        action.insert("zeta".into(), serde_json::json!(1));
        action.insert("alpha".into(), serde_json::json!(2));
        action.insert("mid".into(), serde_json::json!([3]));
        let cm: ComposeManagerAttestation = serde_json::from_value(serde_json::json!({
            "actions": [serde_json::Value::Object(action)],
            "actions_hash": "3b507269785f5650dd1911b052d416896e3b69a58113f2870168b64233308afd"
        }))
        .unwrap();
        assert_eq!(verify_compose_hash(&Some(cm)), Some(true));
    }

    #[test]
    fn compose_hash_non_ascii_mismatch_is_inconclusive() {
        for actions in [
            serde_json::json!([{"msg": "héllo"}]),
            serde_json::json!([{"clé": "value"}]),
        ] {
            let cm: ComposeManagerAttestation = serde_json::from_value(serde_json::json!({
                "actions": actions,
                "actions_hash": "00".repeat(32)
            }))
            .unwrap();
            assert_eq!(verify_compose_hash(&Some(cm)), None);
        }
    }

    #[test]
    fn compose_hash_ascii_mismatch_is_proven_failure() {
        let cm: ComposeManagerAttestation = serde_json::from_value(serde_json::json!({
            "actions": [{"msg": "hello"}],
            "actions_hash": "00".repeat(32)
        }))
        .unwrap();
        assert_eq!(verify_compose_hash(&Some(cm)), Some(false));
    }


    #[test]
    fn compose_manager_report_data_binds_actions_hash_and_nonce() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-compose-manager-binding.json"
        ))
        .unwrap();
        let cm_tdx: crate::tdx::TdxVerificationResult =
            serde_json::from_value(fixture["compose_manager_tdx"].clone()).unwrap();
        let cm = &fixture["compose_manager_attestation"];
        assert_eq!(
            compose_manager_report_data_binds(
                &cm_tdx.report_data,
                cm["actions_hash"].as_str(),
                cm["nonce"].as_str()
            ),
            Some(true)
        );
    }

    #[test]
    fn compose_manager_report_data_rejects_other_nonce() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-compose-manager-binding.json"
        ))
        .unwrap();
        let cm_tdx: crate::tdx::TdxVerificationResult =
            serde_json::from_value(fixture["compose_manager_tdx"].clone()).unwrap();
        let cm = &fixture["compose_manager_attestation"];
        assert_eq!(
            compose_manager_report_data_binds(
                &cm_tdx.report_data,
                cm["actions_hash"].as_str(),
                Some(&"ff".repeat(32))
            ),
            Some(false)
        );
    }

    #[test]
    fn compose_manager_report_data_malformed_is_proven_mismatch() {
        let hash = "00".repeat(32);
        let nonce = "ab".repeat(32);
        assert_eq!(
            compose_manager_report_data_binds("00", Some(&hash), Some(&nonce)),
            Some(false)
        );
        assert_eq!(
            compose_manager_report_data_binds("zz".repeat(64).as_str(), Some(&hash), Some(&nonce)),
            Some(false)
        );
    }

    #[test]
    fn compose_manager_report_data_missing_inputs_not_evaluated() {
        assert_eq!(
            compose_manager_report_data_binds(&"00".repeat(64), None, Some(&"ab".repeat(32))),
            None
        );
        assert_eq!(
            compose_manager_report_data_binds(&"00".repeat(64), Some(&"00".repeat(32)), None),
            None
        );
        assert_eq!(
            compose_manager_report_data_binds(
                &"00".repeat(64),
                Some(&"00".repeat(32)),
                Some("")
            ),
            None
        );
    }

    #[test]
    fn compose_manager_same_td_holds_on_live_capture() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-compose-manager-binding.json"
        ))
        .unwrap();
        let model: crate::tdx::TdxVerificationResult =
            serde_json::from_value(fixture["model_tdx"].clone()).unwrap();
        let cm: crate::tdx::TdxVerificationResult =
            serde_json::from_value(fixture["compose_manager_tdx"].clone()).unwrap();
        assert!(same_td_measurements(&model, &cm));
    }

    #[test]
    fn compose_manager_same_td_fails_on_any_measurement_drift() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/near/near-compose-manager-binding.json"
        ))
        .unwrap();
        let model: crate::tdx::TdxVerificationResult =
            serde_json::from_value(fixture["model_tdx"].clone()).unwrap();
        let cm: crate::tdx::TdxVerificationResult =
            serde_json::from_value(fixture["compose_manager_tdx"].clone()).unwrap();
        let mutations: [(&str, fn(&mut crate::tdx::TdxVerificationResult)); 3] = [
            ("mr_td", |t| t.mr_td = "00".repeat(48)),
            ("rtmr2", |t| t.rtmr2 = "00".repeat(48)),
            ("mr_config_id", |t| t.mr_config_id = "00".repeat(48)),
        ];
        for (label, mutate) in mutations {
            let mut other = cm.clone();
            mutate(&mut other);
            assert!(!same_td_measurements(&model, &other), "{label}");
        }
    }

    #[tokio::test]
    async fn routing_absent_compose_manager_quote_is_not_evaluated() {
        for resp in [
            serde_json::json!({"nonce": "ab".repeat(32)}),
            serde_json::json!({"compose_manager_attestation": {"actions": []}}),
        ] {
            let norm = normalize_redpill_response("model", &"ab".repeat(32), &resp, None).unwrap();
            let result = verify_normalized(
                "redpill",
                Some(&"ab".repeat(32)),
                &norm,
                "https://example.invalid",
                &Policy::default(),
            )
            .await
            .unwrap();
            let value = serde_json::to_value(result).unwrap();
            assert!(value["compose_manager_quote_verified"].is_null(), "{resp}");
            assert!(value["compose_manager_report_data_bound"].is_null(), "{resp}");
            assert!(value["compose_manager_same_td"].is_null(), "{resp}");
        }
    }

    /// Compose-manager actions log recorded on a live NEAR check.
    const NEAR_ACTIONS: &str =
        include_str!("../tests/fixtures/near/compose-manager-actions.json");

    /// Excerpt of the live `prod/pack-small-models.yaml`, keeping one service per image.
    const COMPOSE_FILE_EXCERPT: &str = include_str!(
        "../tests/fixtures/near/compose-prod-pack-small-models-excerpt.yaml"
    );

    #[test]
    fn live_actions_log_replays_incomplete_with_every_active_version() {
        let actions: serde_json::Value = serde_json::from_str(NEAR_ACTIONS).unwrap();
        let replay = replay_compose_actions(Some(&actions));
        assert!(!replay.complete, "the live log is not a launch history");
        assert!(replay
            .incomplete_reason
            .as_deref()
            .is_some_and(|r| r.contains("pack-small-models.yaml")));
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
                    .any(|(file, c)| *file == "prod/pack-small-models.yaml"
                        && c.starts_with(commit)),
                "commit {commit} still serves a running or staged service: {versions:?}"
            );
        }
        assert!(replay.files.iter().all(|f| f.file_sha256.is_some()));
    }

    #[test]
    fn scoped_down_leaves_other_services_active() {
        let commit = "ab".repeat(20);
        let actions = serde_json::json!([
            {
                "action": "compose_up", "commit": commit,
                "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
                "services": ["a", "b"],
            },
            {
                "action": "compose_down", "commit": commit,
                "file": "prod/m.yaml", "services": ["a"],
            },
        ]);
        let replay = replay_compose_actions(Some(&actions));
        assert!(replay.complete);
        assert_eq!(replay.files.len(), 1);
        assert_eq!(replay.files[0].file, "prod/m.yaml");
        assert_eq!(replay.files[0].commit, commit);
    }

    #[test]
    fn unscoped_up_then_scoped_down_keeps_the_file_active() {
        let commit = "ab".repeat(20);
        let actions = serde_json::json!([
            {
                "action": "compose_up", "commit": commit,
                "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
            },
            {
                "action": "compose_down", "commit": commit,
                "file": "prod/m.yaml", "services": ["one"],
            },
        ]);
        let replay = replay_compose_actions(Some(&actions));
        assert!(replay.complete);
        assert_eq!(replay.files.len(), 1);
    }

    #[test]
    fn stage_adds_a_second_required_version() {
        let running = "ab".repeat(20);
        let staged = "cd".repeat(20);
        let actions = serde_json::json!([
            {
                "action": "compose_up", "commit": running,
                "file": "prod/m.yaml", "file_sha256": "11".repeat(32),
            },
            {
                "action": "compose_stage", "commit": staged,
                "file": "prod/m.yaml", "file_sha256": "22".repeat(32),
                "services": ["model"],
            },
        ]);
        let replay = replay_compose_actions(Some(&actions));
        assert!(replay.complete);
        let versions: Vec<&str> = replay
            .files
            .iter()
            .map(|f| f.commit.as_str())
            .collect();
        assert_eq!(versions.len(), 2);
        assert!(versions.contains(&running.as_str()));
        assert!(versions.contains(&staged.as_str()));
        assert!(replay.files.iter().all(|f| f.reason.is_none()));
    }

    #[test]
    fn stage_then_up_is_complete() {
        let running = "ab".repeat(20);
        let staged = "cd".repeat(20);
        let actions = serde_json::json!([
            {
                "action": "compose_stage", "commit": staged,
                "file": "prod/m.yaml", "file_sha256": "22".repeat(32),
                "services": ["model"],
            },
            {
                "action": "compose_up", "commit": running,
                "file": "prod/m.yaml", "file_sha256": "11".repeat(32),
                "services": ["model"],
            },
        ]);
        let replay = replay_compose_actions(Some(&actions));
        assert!(replay.complete);
        assert_eq!(replay.files.len(), 1);
        assert_eq!(replay.files[0].commit, running);
    }

    #[test]
    fn unknown_action_kind_with_a_file_is_incomplete() {
        let commit = "ab".repeat(20);
        let actions = serde_json::json!([
            {
                "action": "compose_up", "commit": commit,
                "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
            },
            {
                "action": "compose_recreate", "commit": commit,
                "file": "prod/m.yaml", "services": ["model"],
            },
            {"action": "compose_manager_started"},
            {"action": "docker_restart"},
        ]);
        let replay = replay_compose_actions(Some(&actions));
        assert!(!replay.complete);
        assert!(replay
            .incomplete_reason
            .as_deref()
            .is_some_and(|r| r.contains("compose_recreate")));
    }

    #[test]
    fn compose_action_without_a_file_is_incomplete() {
        let commit = "ab".repeat(20);
        for entry in [
            serde_json::json!({"action": "compose_up", "commit": commit}),
            serde_json::json!({"action": "compose_down", "commit": commit, "file": 7}),
            serde_json::json!({"action": "compose_stage", "commit": commit, "file": null}),
        ] {
            let actions = serde_json::json!([
                {
                    "action": "compose_up", "commit": commit,
                    "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
                },
                entry,
            ]);
            let replay = replay_compose_actions(Some(&actions));
            assert!(!replay.complete, "{entry}");
            assert!(replay
                .incomplete_reason
                .as_deref()
                .is_some_and(|r| r.contains("does not name a compose file")));
        }
    }

    #[test]
    fn unknown_fileless_action_is_incomplete() {
        let commit = "ab".repeat(20);
        let actions = serde_json::json!([
            {
                "action": "compose_up", "commit": commit,
                "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
            },
            {"action": "compose_recreate", "commit": commit},
        ]);
        let replay = replay_compose_actions(Some(&actions));
        assert!(!replay.complete);
        assert!(replay
            .incomplete_reason
            .as_deref()
            .is_some_and(|r| r.contains("compose_recreate")));

        let actions = serde_json::json!([
            {"action": "compose_manager_started"},
            {"action": "docker_restart"},
            {
                "action": "compose_up", "commit": commit,
                "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
            },
        ]);
        let replay = replay_compose_actions(Some(&actions));
        assert!(replay.complete);
        assert_eq!(replay.files.len(), 1);
    }


    #[test]
    fn malformed_services_list_is_incomplete_not_unscoped() {
        let commit = "ab".repeat(20);
        for services in [
            serde_json::json!([]),
            serde_json::json!("a"),
            serde_json::json!(["a", 7]),
        ] {
            let actions = serde_json::json!([
                {
                    "action": "compose_up", "commit": commit,
                    "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
                    "services": ["a", "b"],
                },
                {
                    "action": "compose_down", "commit": commit,
                    "file": "prod/m.yaml", "services": services,
                },
            ]);
            let replay = replay_compose_actions(Some(&actions));
            assert!(!replay.complete, "services {services}");
            assert_eq!(replay.files.len(), 1, "services {services}");
        }
    }

    #[test]
    fn unscoped_up_clears_named_services() {
        let commit = "ab".repeat(20);
        let actions = serde_json::json!([
            {
                "action": "compose_up", "commit": commit,
                "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
                "services": ["a"],
            },
            {
                "action": "compose_up", "commit": commit,
                "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
            },
            {
                "action": "compose_down", "commit": commit,
                "file": "prod/m.yaml", "services": ["a"],
            },
        ]);
        let replay = replay_compose_actions(Some(&actions));
        assert!(replay.complete);
        assert_eq!(replay.files.len(), 1);
    }

    #[test]
    fn down_of_a_never_upped_service_is_incomplete() {
        let commit = "ab".repeat(20);
        for actions in [
            serde_json::json!([
                {
                    "action": "compose_up", "commit": commit,
                    "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
                    "services": ["a"],
                },
                {
                    "action": "compose_down", "commit": commit,
                    "file": "prod/m.yaml", "services": ["never-upped"],
                },
            ]),
            serde_json::json!([
                {
                    "action": "compose_down", "commit": commit,
                    "file": "prod/other.yaml", "services": ["a"],
                },
            ]),
        ] {
            let replay = replay_compose_actions(Some(&actions));
            assert!(!replay.complete, "{actions}");
            assert!(replay
                .incomplete_reason
                .as_deref()
                .is_some_and(|r| r.contains("not a complete launch history")));
        }
    }

    #[test]
    fn empty_active_set_is_incomplete() {
        let commit = "ab".repeat(20);
        for actions in [
            serde_json::json!([
                {
                    "action": "compose_up", "commit": commit,
                    "file": "prod/m.yaml", "file_sha256": "cd".repeat(32),
                    "services": ["a"],
                },
                {
                    "action": "compose_down", "commit": commit,
                    "file": "prod/m.yaml",
                },
            ]),
            serde_json::json!([]),
        ] {
            let replay = replay_compose_actions(Some(&actions));
            assert!(!replay.complete, "{actions}");
            assert!(replay.files.is_empty());
            assert!(replay
                .incomplete_reason
                .as_deref()
                .is_some_and(|r| r.contains("no active compose file")));
        }
    }

    #[test]
    fn actions_replay_without_file_sha256_is_not_covered() {
        let commit = "ab".repeat(20);
        let actions = serde_json::json!([
            {
                "action": "compose_up",
                "commit": commit,
                "file": "prod/hash-then-none.yaml",
                "file_sha256": "cd".repeat(32),
                "services": ["a"],
            },
            {
                "action": "compose_up",
                "commit": "ef".repeat(20),
                "file": "prod/hash-then-none.yaml",
                "services": ["b"],
            },
        ]);
        let replay = replay_compose_actions(Some(&actions));
        assert!(replay.complete);
        assert_eq!(replay.files.len(), 2);
        let missing = replay
            .files
            .iter()
            .find(|f| f.file_sha256.is_none())
            .expect("the second up has no hash of its own");
        assert_eq!(missing.commit, "ef".repeat(20));
        assert!(missing.reason.is_some(), "named as not covered");
    }

    #[test]
    fn a_service_inherits_its_image_through_a_merge_key() {
        let a = format!("docker.io/org/a@sha256:{}", "a".repeat(64));
        let b = format!("docker.io/org/b@sha256:{}", "b".repeat(64));
        let details = base_compose_details(&format!(
            "x-base: &base\n  image: {a}\nservices:\n  inherits:\n    <<: *base\n  \
             overrides:\n    <<: *base\n    image: {b}\n  overrides-unpinned:\n    \
             <<: *base\n    image: org/c:latest\n"
        ));
        assert_eq!(details.parse_error, None);
        assert_eq!(details.images, [a, b]);
        assert_eq!(details.unpinned_services, ["overrides-unpinned"]);
    }

    #[test]
    fn a_merge_never_credits_an_image_compose_would_not_run() {
        let pinned = format!("org/app@sha256:{}", "a".repeat(64));
        let nested = base_compose_details(&format!(
            "x-base: &base\n  image: org/app:latest\nx-derived: &derived\n  <<: *base\n\
             x-pinned: &pinned\n  image: {pinned}\nservices:\n  app:\n    \
             <<: [*derived, *pinned]\n"
        ));
        assert_eq!(nested.unpinned_services, ["app"]);
        assert!(nested.images.is_empty());
        let reset = base_compose_details(&format!(
            "x-base: &base\n  image: !reset {pinned}\nservices:\n  app:\n    <<: *base\n    \
             build: .\n  other:\n    image: {pinned}\n"
        ));
        assert_eq!(reset.unpinned_services, ["app"]);
        assert_eq!(reset.images, [pinned.clone()]);
        let tagged = format!(
            "x-base: &base\n  image: {pinned}\nservices:\n  app:\n    <<: *base\n    \
             TAGGED: org/app:latest\n"
        );
        for key in ["!custom image", "!!binary aW1hZ2U=", "!!%62inary aW1hZ2U="] {
            let tagged = base_compose_details(&tagged.replace("TAGGED", key));
            assert!(tagged.parse_error.is_some(), "{key}");
            assert!(!base_compose_uncovered_entries(Some(&tagged)).is_empty());
        }
        let replaced = base_compose_details(&format!(
            "services:\n  app:\n    image: !override {pinned}\n"
        ));
        assert_eq!(replaced.images, [pinned.clone()]);
        assert!(replaced.parse_error.is_none());
        let data = base_compose_details(&format!(
            "x-note:\n  \"<<\": left shift\nservices:\n  app:\n    image: {pinned}\n"
        ));
        assert_eq!(data.images, [pinned]);
        assert!(data.parse_error.is_none());
    }

    #[test]
    fn base_compose_parse_finds_quoted_and_next_line_images() {
        let digest = "9e596d26590907ed433eb53c83c4016038025d4e004b15922786ba85c8957264";
        let text = format!(
            "services:\n  quoted:\n    \"image\": nginx@sha256:{digest}\n  next-line:\n    image:\n      alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc\n"
        );
        let base = base_compose_details(&text);
        assert!(base.parse_error.is_none(), "{:?}", base.parse_error);
        assert_eq!(base.images.len(), 2, "{:?}", base.images);
        assert!(base.unpinned_services.is_empty());
        assert!(base_compose_uncovered_entries(Some(&base)).is_empty());
    }

    #[test]
    fn base_compose_build_only_service_is_an_uncovered_entry() {
        let digest = "9e596d26590907ed433eb53c83c4016038025d4e004b15922786ba85c8957264";
        let text = format!(
            "services:\n  app:\n    image: nginx@sha256:{digest}\n  builder:\n    build: .\n"
        );
        let base = base_compose_details(&text);
        assert!(base.parse_error.is_none(), "{:?}", base.parse_error);
        assert_eq!(base.images.len(), 1, "{:?}", base.images);
        assert_eq!(base.unpinned_services, vec!["builder".to_string()]);
        let entries = base_compose_uncovered_entries(Some(&base));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].image, "builder");
        assert!(entries[0].basis.is_none());
        assert!(entries[0].reason.is_some());
    }

    #[test]
    fn base_compose_parse_failure_is_an_uncovered_entry() {
        let text = "services: [\n    image: nginx@sha256:9e596d26590907ed433eb53c83c4016038025d4e004b15922786ba85c8957264";
        let base = base_compose_details(text);
        assert!(base.parse_error.is_some());
        let entries = base_compose_uncovered_entries(Some(&base));
        assert!(entries.iter().any(|e| {
            e.image == "base docker_compose_file"
                && e.basis.is_none()
                && e.reason.is_some()
        }));
    }

    #[test]
    fn compose_file_must_hash_to_the_recorded_sha256() {
        let good = hex::encode(sha2::Sha256::digest(COMPOSE_FILE_EXCERPT.as_bytes()));
        let (images, unpinned) =
            verify_compose_file_bytes(COMPOSE_FILE_EXCERPT.as_bytes(), &good)
                .expect("matching bytes verify");
        assert!(images.contains(&"docker.io/nearaidev/sglang@sha256:2321e3c217f0757fe285187d28553183f051b8d1ceccb0deb6a7459c43ed3a45".to_string()));
        assert_eq!(images.len(), 12);
        assert_eq!(unpinned, vec!["privacy-filter".to_string()]);

        assert!(verify_compose_file_bytes(b"services: {}", &good).is_err());
    }

    #[test]
    fn unparseable_or_imageless_compose_file_is_not_covered() {
        let digest = |bytes: &[u8]| hex::encode(sha2::Sha256::digest(bytes));
        for bytes in [
            &b"services: ["[..],
            b"version: '3'".as_slice(),
            b"services: {}".as_slice(),
            b"services:\n  builder:\n    build: .".as_slice(),
            b"include:\n  - other.yaml\nservices:\n  web:\n    image: nginx@sha256:9e596d26590907ed433eb53c83c4016038025d4e004b15922786ba85c8957264".as_slice(),
            b"extends:\n  file: base.yaml\nservices:\n  web:\n    image: nginx@sha256:9e596d26590907ed433eb53c83c4016038025d4e004b15922786ba85c8957264".as_slice(),
        ] {
            assert!(
                verify_compose_file_bytes(bytes, &digest(bytes)).is_err(),
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    #[test]
    fn variable_or_nonstring_service_is_unpinned() {
        let digest = "9e596d26590907ed433eb53c83c4016038025d4e004b15922786ba85c8957264";
        let text = format!(
            "services:\n  pinned:\n    image: nginx@sha256:{digest}\n  var-default:\n    image: \"${{WEB_IMAGE:-alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}}\"\n  var-only:\n    image: \"${{APP_IMAGE}}\"\n  123:\n    image: alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc\n"
        );
        let sha = hex::encode(sha2::Sha256::digest(text.as_bytes()));
        let (images, unpinned) =
            verify_compose_file_bytes(text.as_bytes(), &sha).expect("the file verifies");
        assert_eq!(images.len(), 1, "{images:?}");
        assert!(images.iter().all(|i| !i.contains("${")));
        assert_eq!(unpinned.len(), 3, "{unpinned:?}");
        assert!(unpinned.iter().any(|s| s == "var-default"));
        assert!(unpinned.iter().any(|s| s == "var-only"));
        assert!(unpinned.iter().any(|s| s.contains("123")));
    }

    struct StubComposeFetch {
        calls: std::cell::Cell<usize>,
        bytes: Vec<u8>,
        fail: bool,
    }

    impl ComposeFileFetch for StubComposeFetch {
        async fn fetch(&self, _commit: &str, _file: &str) -> Result<Vec<u8>, String> {
            self.calls.set(self.calls.get() + 1);
            if self.fail {
                return Err("stub fetch failure".to_string());
            }
            Ok(self.bytes.clone())
        }
    }

    fn required_version(commit: &str, sha: Option<String>) -> ActiveComposeFile {
        ActiveComposeFile {
            file: "prod/m.yaml".to_string(),
            commit: commit.to_string(),
            file_sha256: sha,
            verified: false,
            images: Vec::new(),
            unpinned_services: Vec::new(),
            reason: None,
        }
    }

    #[tokio::test]
    async fn compose_file_resolution_fails_closed() {
        let commit = "ab".repeat(20);
        let sha = hex::encode(sha2::Sha256::digest(COMPOSE_FILE_EXCERPT.as_bytes()));

        let fetcher = StubComposeFetch {
            calls: std::cell::Cell::new(0),
            bytes: COMPOSE_FILE_EXCERPT.as_bytes().to_vec(),
            fail: false,
        };
        let files = resolve_compose_files_with(
            vec![
                required_version(&commit, Some(sha.clone())),
                required_version(&commit, Some(sha.clone())),
            ],
            &fetcher,
            Duration::from_secs(30),
        )
        .await;
        assert_eq!(fetcher.calls.get(), 1, "fetched once per (commit, file)");
        assert!(files.iter().all(|f| f.verified));
        assert!(files[0].images.iter().any(|i| i.contains("nearaidev/vllm")));
        assert_eq!(files[0].unpinned_services, vec!["privacy-filter".to_string()]);

        for (commit_or_file, field) in [("not-a-commit", "commit"), ("../outside.yaml", "file")] {
            let mut bad = required_version(&commit, Some(sha.clone()));
            if field == "commit" {
                bad.commit = commit_or_file.to_string();
            } else {
                bad.file = commit_or_file.to_string();
            }
            let calls_before = fetcher.calls.get();
            let files = resolve_compose_files_with(vec![bad], &fetcher, Duration::from_secs(30)).await;
            assert!(!files[0].verified);
            assert!(files[0].reason.is_some());
            assert_eq!(fetcher.calls.get(), calls_before, "{field} is never fetched");
        }

        let failing = StubComposeFetch {
            calls: std::cell::Cell::new(0),
            bytes: Vec::new(),
            fail: true,
        };
        let files =
            resolve_compose_files_with(vec![required_version(&commit, Some(sha))], &failing, Duration::from_secs(30))
                .await;
        assert!(!files[0].verified);
        assert!(files[0].reason.is_some());
    }

    #[test]
    fn redpill_chutes_prefers_an_instance_with_a_proven_channel() {
        let score = |gpu, has_gpu, channel| redpill_chutes_score(true, true, gpu, has_gpu, channel);
        assert!(score(true, true, true) > score(true, true, false));
        assert!(score(false, false, true) > score(false, true, false));
        assert!(score(true, true, false) > score(false, true, true));
    }
}
