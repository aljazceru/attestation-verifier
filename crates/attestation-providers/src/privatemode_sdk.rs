//! Privatemode attestation verification.
//!
//! All cryptographic checks are implemented here from the wire format and
//! the AMD SEV-SNP specifications. The report checks follow go-sev-guest's
//! `abi` and `validate` packages (Apache-2.0, see THIRD-PARTY.md).
//!
//! The sealed application channel is observed but never claimed as verified E2EE: its KEM/AEAD
//! payload layer is closed-source Wasm. The provider stays `tee-only`.

use attestation_core::snp_coordinator as core_coordinator;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::Rng;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::sync::LazyLock;

use crate::error::VerifyError;
use crate::snp::{self, SnpVerificationResult};

pub const PRIVATEMODE_MANIFEST_URL: &str =
    "https://cdn.confidential.cloud/privatemode/v2/manifest.json";
pub const PRIVATEMODE_PUBLIC_REPO: &str = "edgelesssys/privatemode-public";
const PRIVATEMODE_RELEASE_ASSET: &str = "manifest.json";
pub const PRIVATEMODE_API_BASE: &str = "https://api.privatemode.ai";

const ATTEST_PATH: &str = "/privatemode/v1/attest";
const SECRET_PATH: &str = "/privatemode/v1/secret";
const MODELS_PATH: &str = "/v1/models";

const ALLOWED_HOSTS: &[&str] = &["cdn.confidential.cloud", "api.privatemode.ai"];
const MANIFEST_RELEASE_CACHE_BOUND: usize = 32;
const MANIFEST_RELEASE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_MANIFEST_BYTES: usize = 1 << 20;
const MAX_ATTEST_DOC_BYTES: usize = 64 << 20;
const MANIFEST_RETRY_BACKOFF_MS: u64 = 750;
const MAX_SECRET_BYTES: usize = 1 << 20;
const MAX_MODELS_BYTES: usize = 4 << 20;
const SNP_NONCE_LEN: usize = 32;
const SECRET_CLIENT_KEY_LEN: usize = 1216;
const HTTP_TIMEOUT_SECS: u64 = 30;

const OID_RAW_SNP_REPORT: &[u64] = &[1, 3, 9901, 2, 1];
const OID_RAW_TDX_REPORT: &[u64] = &[1, 3, 9901, 2, 2];

fn ensure_allowed_url(url: &str) -> Result<(), VerifyError> {
    let parsed = reqwest::Url::parse(url).map_err(|e| VerifyError::Network {
        reason: format!("invalid URL {url}: {e}"),
    })?;
    let host = parsed.host_str().unwrap_or_default();
    if parsed.scheme() != "https" || !ALLOWED_HOSTS.contains(&host) {
        return Err(VerifyError::Network {
            reason: format!("URL {url} is not on the Privatemode endpoint allowlist"),
        });
    }
    Ok(())
}

pub struct HttpResponse {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: Vec<u8>,
}

pub trait PrivatemodeTransport {
    fn get(
        &self,
        url: &str,
        bearer: Option<&str>,
    ) -> impl Future<Output = Result<HttpResponse, VerifyError>> + Send;

    fn post_json(
        &self,
        url: &str,
        bearer: Option<&str>,
        body: &serde_json::Value,
    ) -> impl Future<Output = Result<HttpResponse, VerifyError>> + Send;
}

pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    pub fn new() -> Result<Self, VerifyError> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(HTTP_TIMEOUT_SECS))
            // Redirects would bypass ensure_allowed_url and could carry the Bearer credential
            // off the allowlist.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| VerifyError::Network {
                reason: format!("building HTTP client failed: {e}"),
            })?;
        Ok(Self { client })
    }
}

impl PrivatemodeTransport for ReqwestTransport {
    async fn get(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse, VerifyError> {
        ensure_allowed_url(url)?;
        let mut req = self
            .client
            .get(url)
            .header("User-Agent", "attestation-verifier");
        if let Some(key) = bearer {
            req = req.header("Authorization", format!("Bearer {key}"));
        }
        send(req).await
    }

    async fn post_json(
        &self,
        url: &str,
        bearer: Option<&str>,
        body: &serde_json::Value,
    ) -> Result<HttpResponse, VerifyError> {
        ensure_allowed_url(url)?;
        let mut req = self
            .client
            .post(url)
            .header("User-Agent", "attestation-verifier")
            .header("privatemode-version", "v1.56.0")
            .json(body);
        if let Some(key) = bearer {
            req = req.header("Authorization", format!("Bearer {key}"));
        }
        send(req).await
    }
}

async fn send(req: reqwest::RequestBuilder) -> Result<HttpResponse, VerifyError> {
    let resp = req.send().await.map_err(|e| VerifyError::Network {
        reason: format!("request failed: {e}"),
    })?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, 8 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("reading response body failed: {e}"),
        })?;
    Ok(HttpResponse {
        status,
        headers,
        body: body.to_vec(),
    })
}

struct EmbeddedCerts {
    vcek: Vec<u8>,
    ask: Vec<u8>,
    ark: Vec<u8>,
    /// From the `extras` map: the hosted coordinator ships an AMD CRL under an undocumented key.
    extras_crls: Vec<Vec<u8>>,
}

fn parse_attestation_proto(data: &[u8]) -> Result<(Vec<u8>, EmbeddedCerts), VerifyError> {
    let parsed = core_coordinator::parse_attestation(data).map_err(|e| VerifyError::Decode {
        reason: e.to_string(),
    })?;
    Ok((
        parsed.report,
        EmbeddedCerts {
            vcek: parsed.vcek_der,
            ask: parsed.ask_der,
            ark: parsed.ark_der,
            extras_crls: parsed.extras_crl_blobs,
        },
    ))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    core_coordinator::sha256(bytes)
}

pub fn transition_digest(manifests: &[Vec<u8>]) -> [u8; 32] {
    core_coordinator::transition_digest(manifests)
}

pub fn construct_report_data(
    nonce: &[u8],
    transition: &[u8; 32],
    root_ca: &[u8],
    mesh_ca: &[u8],
) -> [u8; 64] {
    core_coordinator::expected_report_data(
        nonce,
        transition,
        &core_coordinator::sha256(root_ca),
        &core_coordinator::sha256(mesh_ca),
    )
}

#[cfg(test)]
fn vcpu_sig_for_product(product: &str) -> Option<u32> {
    core_coordinator::vcpu_sig_for_product(product)
}

fn measurement_matches_entry(
    measurement: &[u8; 48],
    seed_hex: &str,
    ap_eip_hex: &str,
    product: &str,
) -> bool {
    core_coordinator::measurement_matches_entry(measurement, seed_hex, ap_eip_hex, product)
}

#[derive(Debug, serde::Deserialize)]
struct ManifestSnpEntry {
    #[serde(rename = "ProductName")]
    product_name: String,
    #[serde(rename = "TrustedMeasurement")]
    trusted_measurement: String,
    #[serde(rename = "APEIP", default)]
    ap_eip: String,
    #[serde(rename = "MinimumTCB")]
    minimum_tcb: ManifestTcb,
    #[serde(rename = "GuestPolicy", default)]
    guest_policy: ManifestGuestPolicy,
    #[serde(rename = "PlatformInfo", default)]
    platform_info: ManifestPlatformInfo,
    #[serde(rename = "MinimumMitigationVector", default)]
    minimum_mitigation_vector: u64,
    #[serde(rename = "AllowedChipIDs", default)]
    allowed_chip_ids: Vec<String>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct ManifestTcb {
    #[serde(rename = "BootloaderVersion")]
    bootloader: u8,
    #[serde(rename = "TEEVersion")]
    tee: u8,
    #[serde(rename = "SNPVersion")]
    snp: u8,
    #[serde(rename = "MicrocodeVersion")]
    microcode: u8,
}

#[derive(Debug, Default, serde::Deserialize)]
struct ManifestGuestPolicy {
    #[serde(rename = "ABIMinor")]
    abi_minor: u8,
    #[serde(rename = "ABIMajor")]
    abi_major: u8,
    #[serde(rename = "SMT", default)]
    smt: bool,
    #[serde(rename = "MigrateMA", default)]
    migrate_ma: bool,
    #[serde(rename = "Debug", default)]
    debug: bool,
    #[serde(rename = "SingleSocket", default)]
    single_socket: bool,
    #[serde(rename = "CXLAllowed", default)]
    cxl_allowed: bool,
    #[serde(rename = "MemAES256XTS", default)]
    mem_aes256_xts: bool,
    #[serde(rename = "RAPLDis", default)]
    rapl_dis: bool,
    #[serde(rename = "CipherTextHidingDRAM", default)]
    cipher_text_hiding_dram: bool,
    #[serde(rename = "PageSwapDisable", default)]
    page_swap_disable: bool,
}

#[derive(Debug, Default, serde::Deserialize)]
struct ManifestPlatformInfo {
    #[serde(rename = "SMTEnabled", default)]
    smt_enabled: bool,
    #[serde(rename = "TSMEEnabled", default)]
    tsme_enabled: bool,
    #[serde(rename = "ECCEnabled", default)]
    ecc_enabled: bool,
    #[serde(rename = "RAPLDisabled", default)]
    rapl_disabled: bool,
    #[serde(rename = "CiphertextHidingDRAMEnabled", default)]
    ciphertext_hiding_dram_enabled: bool,
    #[serde(rename = "AliasCheckComplete", default)]
    alias_check_complete: bool,
    #[serde(rename = "TIOEnabled", default)]
    tio_enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrivatemodeSdkEvidence {
    pub protocol: String,
    pub attestation_type: String,
    pub contrast_version: Option<String>,
    pub coordinator_generation: Option<String>,
    pub quote_verified: bool,
    pub amd_roots_anchored: bool,
    pub platform_identity_verified: bool,
    pub tcb_satisfied: bool,
    pub guest_policy_satisfied: bool,
    pub platform_info_satisfied: bool,
    pub mitigation_vectors_satisfied: bool,
    pub measurement_matches_manifest: bool,
    pub report_data_binds_nonce: bool,
    pub manifest_active_match: bool,
    pub manifest_history_depth: usize,
    pub policy_hashes_match: bool,
    pub host_data_binds_policy: bool,
    pub mesh_cert_chain_verified: bool,
    pub mesh_cert_validity_ok: bool,
    pub mesh_cert_san_authorized: bool,
    pub handshake_signature_verified: bool,
    pub channel_binding_observed: bool,
    pub api_models_fetched: bool,
    pub manifest_release_tag: Option<String>,
    pub manifest_release_sha256: Option<String>,
}

impl PrivatemodeSdkEvidence {
    pub fn hardware_verified(&self) -> bool {
        self.quote_verified
            && self.amd_roots_anchored
            && self.platform_identity_verified
            && self.tcb_satisfied
            && self.measurement_matches_manifest
            && self.manifest_active_match
            && self.report_data_binds_nonce
            && self.mitigation_vectors_satisfied
    }

    pub fn workload_verified(&self) -> bool {
        self.hardware_verified()
            && self.guest_policy_satisfied
            && self.platform_info_satisfied
            && self.policy_hashes_match
            && self.host_data_binds_policy
    }
}

pub struct PrivatemodeVerification {
    pub evidence: PrivatemodeSdkEvidence,
    pub snp: Option<SnpVerificationResult>,
    pub manifest_pinned_measurements: Vec<String>,
    pub manifest_workloads: Vec<String>,
    pub served_models: Option<Vec<String>>,
    pub models_error: Option<String>,
    pub secret_error: Option<String>,
    /// Set when the first attempt hit a manifest rotation and the retry matched.
    pub manifest_mismatch: Option<String>,
    pub manifest_sha256: String,
    pub manifest_release_unmatched: bool,
    pub version: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct AttestEnvelope {
    #[serde(rename = "AttestationDoc")]
    attestation_doc: String,
}

#[derive(Debug, serde::Deserialize)]
struct AttestationResponse {
    #[serde(default)]
    version: Option<String>,
    raw_attestation_doc: String,
    #[serde(default)]
    attestation_type: Vec<u64>,
    #[serde(default)]
    manifests: Vec<String>,
    #[serde(default)]
    policies: Vec<String>,
    #[serde(default)]
    root_ca: String,
    #[serde(default)]
    mesh_ca: String,
}

#[derive(Debug, serde::Deserialize)]
struct SecretResponse {
    #[serde(rename = "EncapsulatedKey")]
    encapsulated_key: String,
    #[serde(rename = "Signature")]
    signature: String,
    #[serde(rename = "MeshCert")]
    mesh_cert: String,
}

fn select_snp_entry<'a>(
    entries: &'a [ManifestSnpEntry],
    generation: &str,
) -> Result<&'a ManifestSnpEntry, VerifyError> {
    entries
        .iter()
        .find(|e| e.product_name.eq_ignore_ascii_case(generation))
        .ok_or_else(|| VerifyError::Policy {
            reason: format!("manifest has no SNP reference values for product {generation}"),
        })
}

/// go-sev-guest `validatePolicy`: the manifest's guest policy is a capability maximum.
fn validate_guest_policy(
    report_policy: u64,
    required: &ManifestGuestPolicy,
) -> Result<(), VerifyError> {
    let minor = (report_policy & 0xff) as u8;
    let major = ((report_policy >> 8) & 0xff) as u8;
    let bit = |n: u8| (report_policy & (1u64 << n)) != 0;
    let policy_err = |msg: String| VerifyError::Policy { reason: msg };
    if (major, minor) < (required.abi_major, required.abi_minor) {
        return Err(policy_err(format!(
            "SNP guest policy: report ABI {major}.{minor} below required {}.{}",
            required.abi_major, required.abi_minor
        )));
    }
    if !required.migrate_ma && bit(18) {
        return Err(policy_err(
            "SNP guest policy: unauthorized migration-agent capability".into(),
        ));
    }
    if !required.debug && bit(19) {
        return Err(policy_err(
            "SNP guest policy: unauthorized debug capability".into(),
        ));
    }
    if !required.smt && bit(16) {
        return Err(policy_err(
            "SNP guest policy: unauthorized SMT capability".into(),
        ));
    }
    if required.single_socket && !bit(20) {
        return Err(policy_err(
            "SNP guest policy: required single-socket restriction not present".into(),
        ));
    }
    if !required.cxl_allowed && bit(21) {
        return Err(policy_err(
            "SNP guest policy: unauthorized CXL capability".into(),
        ));
    }
    if required.mem_aes256_xts && !bit(22) {
        return Err(policy_err(
            "SNP guest policy: required AES-256-XTS memory encryption absent".into(),
        ));
    }
    if required.rapl_dis && !bit(23) {
        return Err(policy_err(
            "SNP guest policy: required RAPL disable absent".into(),
        ));
    }
    if required.cipher_text_hiding_dram && !bit(24) {
        return Err(policy_err(
            "SNP guest policy: required DRAM ciphertext hiding absent".into(),
        ));
    }
    if required.page_swap_disable && !bit(25) {
        return Err(policy_err(
            "SNP guest policy: required page-swap disable absent".into(),
        ));
    }
    Ok(())
}

/// Follows go-sev-guest `validatePlatformInfo`.
fn validate_platform_info(
    report_info: u64,
    required: &ManifestPlatformInfo,
) -> Result<(), VerifyError> {
    let bit = |n: u8| (report_info & (1u64 << n)) != 0;
    let info_err = |msg: &str| VerifyError::Policy {
        reason: format!("SNP platform info: {msg}"),
    };
    if report_info & (1 << 6) != 0 {
        return Err(info_err("reserved bit 6 set"));
    }
    if bit(0) && !required.smt_enabled {
        return Err(info_err("unauthorized SMT enabled"));
    }
    if bit(1) && !required.tsme_enabled {
        return Err(info_err("unauthorized TSME enabled"));
    }
    if !bit(2) && required.ecc_enabled {
        return Err(info_err("required ECC not enabled"));
    }
    if !bit(3) && required.rapl_disabled {
        return Err(info_err("required RAPL disable not in effect"));
    }
    if !bit(4) && required.ciphertext_hiding_dram_enabled {
        return Err(info_err("required DRAM ciphertext hiding not enforced"));
    }
    if !bit(5) && required.alias_check_complete {
        return Err(info_err("required memory alias check not complete"));
    }
    if bit(7) && !required.tio_enabled {
        return Err(info_err("unauthorized SEV-TIO enabled"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct TcbParts {
    /// Present only on Turin, in reports and VCEKs alike.
    pub(crate) fmc: Option<u8>,
    pub(crate) bootloader: u8,
    pub(crate) tee: u8,
    pub(crate) snp: u8,
    pub(crate) microcode: u8,
}

impl TcbParts {
    pub(crate) fn from_sev(tcb: sev::firmware::host::TcbVersion) -> Self {
        Self {
            fmc: tcb.fmc,
            bootloader: crate::snp::svn(tcb.bootloader),
            tee: tcb.tee,
            snp: tcb.snp,
            microcode: crate::snp::svn(tcb.microcode),
        }
    }
}

pub(crate) fn tcb_le(a: &TcbParts, b: &TcbParts) -> bool {
    a.fmc <= b.fmc
        && a.bootloader <= b.bootloader
        && a.tee <= b.tee
        && a.snp <= b.snp
        && a.microcode <= b.microcode
}

pub(crate) fn tcb_eq(a: &TcbParts, b: &TcbParts) -> bool {
    a.fmc == b.fmc
        && a.bootloader == b.bootloader
        && a.tee == b.tee
        && a.snp == b.snp
        && a.microcode == b.microcode
}

pub(crate) fn describe_tcb(p: &TcbParts) -> String {
    match p.fmc {
        Some(fmc) => format!(
            "fmc={} bl={} tee={} snp={} ucode={}",
            fmc, p.bootloader, p.tee, p.snp, p.microcode
        ),
        None => format!(
            "bl={} tee={} snp={} ucode={}",
            p.bootloader, p.tee, p.snp, p.microcode
        ),
    }
}

/// AMD VCEK x509 extension OIDs under 1.3.6.1.4.1.3704.1.*.
pub(crate) fn vcek_extension<'a>(
    cert: &'a x509_parser::certificate::X509Certificate<'a>,
    suffix: &[u64],
) -> Option<&'a [u8]> {
    let mut oid_parts = vec![1u64, 3, 6, 1, 4, 1, 3704, 1];
    oid_parts.extend_from_slice(suffix);
    let oid = x509_parser::asn1_rs::Oid::from(&oid_parts).ok()?;
    cert.get_extension_unique(&oid)
        .ok()
        .flatten()
        .map(|ext| ext.value)
}

fn parse_octet_wrapped_int(value: &[u8]) -> Option<u8> {
    // AMD SPL extensions are DER INTEGER (0x02 0x01 <byte>).
    if value.len() == 3 && value[0] == 0x02 && value[1] == 0x01 {
        Some(value[2])
    } else {
        None
    }
}

pub(crate) fn vcek_tcb(vcek: &x509_parser::certificate::X509Certificate) -> Option<TcbParts> {
    Some(TcbParts {
        // fmcSPL is present only on Turin VCEKs, so it is optional.
        fmc: vcek_extension(vcek, &[3, 9]).and_then(parse_octet_wrapped_int),
        bootloader: vcek_extension(vcek, &[3, 1]).and_then(parse_octet_wrapped_int)?,
        tee: vcek_extension(vcek, &[3, 2]).and_then(parse_octet_wrapped_int)?,
        snp: vcek_extension(vcek, &[3, 3]).and_then(parse_octet_wrapped_int)?,
        microcode: vcek_extension(vcek, &[3, 8]).and_then(parse_octet_wrapped_int)?,
    })
}

pub(crate) fn vcek_hwid(vcek: &x509_parser::certificate::X509Certificate) -> Option<Vec<u8>> {
    let value = vcek_extension(vcek, &[4])?;
    // The chip id, with or without a DER OCTET STRING header: 64 bytes on Milan/Genoa, the
    // leading 8 bytes on Turin.
    if (value.len() == 66 && value[0] == 0x04 && value[1] == 0x40)
        || (value.len() == 10 && value[0] == 0x04 && value[1] == 0x08)
    {
        Some(value[2..].to_vec())
    } else if value.len() == 64 || value.len() == 8 {
        Some(value.to_vec())
    } else {
        None
    }
}

/// Follows go-sev-guest `validateTcb`.
fn validate_tcb(
    report: &sev::firmware::guest::AttestationReport,
    cert_tcb: &TcbParts,
    minimum: &ManifestTcb,
) -> Result<(), VerifyError> {
    let reported = TcbParts::from_sev(report.reported_tcb);
    let current = TcbParts::from_sev(report.current_tcb);
    let committed = TcbParts::from_sev(report.committed_tcb);
    let launch = TcbParts::from_sev(report.launch_tcb);
    let min = TcbParts {
        fmc: None,
        bootloader: minimum.bootloader,
        tee: minimum.tee,
        snp: minimum.snp,
        microcode: minimum.microcode,
    };
    let err = |msg: String| VerifyError::Policy { reason: msg };

    if !tcb_le(&committed, &current) {
        return Err(err(format!(
            "committed TCB {} exceeds current TCB {}",
            describe_tcb(&committed),
            describe_tcb(&current)
        )));
    }
    if !tcb_le(&min, &launch) {
        return Err(err(format!(
            "launch TCB {} below manifest minimum {}",
            describe_tcb(&launch),
            describe_tcb(&min)
        )));
    }
    if !tcb_eq(&reported, cert_tcb) {
        return Err(err(format!(
            "reported TCB {} does not match VCEK cert TCB {}",
            describe_tcb(&reported),
            describe_tcb(cert_tcb)
        )));
    }
    if !tcb_le(cert_tcb, &current) {
        return Err(err(format!(
            "VCEK cert TCB {} exceeds current TCB {}",
            describe_tcb(cert_tcb),
            describe_tcb(&current)
        )));
    }
    if !tcb_le(&min, &reported) {
        return Err(err(format!(
            "reported TCB {} below manifest minimum {}",
            describe_tcb(&reported),
            describe_tcb(&min)
        )));
    }
    Ok(())
}

struct ChannelBinding {
    mesh_cert_chain_verified: bool,
    mesh_cert_validity_ok: bool,
    mesh_cert_san_authorized: bool,
    handshake_signature_verified: bool,
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, VerifyError> {
    let mut b64_body = String::new();
    let mut in_block = false;
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            in_block = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if in_block {
            b64_body.push_str(line);
        }
    }
    let der = B64.decode(b64_body).map_err(|e| VerifyError::Decode {
        reason: format!("invalid PEM base64: {e}"),
    })?;
    if der.is_empty() {
        return Err(VerifyError::Decode {
            reason: "empty PEM block".to_string(),
        });
    }
    Ok(der)
}

fn verify_secret_response(
    secret: &SecretResponse,
    client_public_key: &[u8],
    mesh_ca_pem: &[u8],
    manifest: &serde_json::Value,
) -> Result<ChannelBinding, VerifyError> {
    let enc_key = B64
        .decode(secret.encapsulated_key.trim())
        .map_err(|e| VerifyError::Decode {
            reason: format!("EncapsulatedKey is not base64: {e}"),
        })?;
    let signature = B64
        .decode(secret.signature.trim())
        .map_err(|e| VerifyError::Decode {
            reason: format!("Signature is not base64: {e}"),
        })?;
    // MeshCert is base64 DER (observed on the wire); accept PEM too.
    let mesh_cert_blob = B64
        .decode(secret.mesh_cert.trim())
        .map_err(|e| VerifyError::Decode {
            reason: format!("MeshCert is not base64: {e}"),
        })?;
    let mesh_cert_der = if mesh_cert_blob.starts_with(b"-----") {
        pem_to_der(
            std::str::from_utf8(&mesh_cert_blob).map_err(|e| VerifyError::Decode {
                reason: format!("MeshCert is not UTF-8 PEM: {e}"),
            })?,
        )?
    } else {
        mesh_cert_blob
    };
    let mesh_ca_der =
        pem_to_der(
            std::str::from_utf8(mesh_ca_pem).map_err(|e| VerifyError::Decode {
                reason: format!("mesh_ca is not UTF-8 PEM: {e}"),
            })?,
        )?;

    let (_, mesh_cert) = x509_parser::parse_x509_certificate(&mesh_cert_der).map_err(|e| {
        VerifyError::Certificate {
            reason: format!("MeshCert parse failed: {e}"),
        }
    })?;
    let (_, mesh_ca) = x509_parser::parse_x509_certificate(&mesh_ca_der).map_err(|e| {
        VerifyError::Certificate {
            reason: format!("mesh CA parse failed: {e}"),
        }
    })?;

    let chain_ok = mesh_cert
        .verify_signature(Some(mesh_ca.public_key()))
        .is_ok();

    let now = x509_parser::time::ASN1Time::now();
    let validity_ok =
        mesh_cert.validity().not_before <= now && now <= mesh_cert.validity().not_after;
    let ca_false = mesh_cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|bc| !bc.value.ca)
        .unwrap_or(false);
    let server_auth_eku = mesh_cert
        .extended_key_usage()
        .ok()
        .flatten()
        .map(|eku| eku.value.server_auth)
        .unwrap_or(false);

    // Only the SANs of the manifest's secret-service policy entry authorize the leaf, not the
    // union of all policies.
    let manifest_sans: std::collections::HashSet<String> = manifest
        .get("Policies")
        .and_then(|p| p.as_object())
        .and_then(|policies| {
            policies.values().find_map(|pol| {
                let is_secret_service = pol
                    .get("WorkloadSecretID")
                    .and_then(|id| id.as_str())
                    .is_some_and(|id| id.rsplit('/').next() == Some("secret-service"));
                is_secret_service.then(|| {
                    pol.get("SANs")
                        .and_then(|s| s.as_array())
                        .map(|sans| {
                            sans.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default()
                })
            })
        })
        .unwrap_or_default();
    let cert_sans: Vec<String> = mesh_cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    x509_parser::extensions::GeneralName::DNSName(dns) => Some(dns.to_string()),
                    x509_parser::extensions::GeneralName::URI(uri) => Some(uri.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let san_authorized = !manifest_sans.is_empty()
        && !cert_sans.is_empty()
        && cert_sans.iter().all(|san| {
            manifest_sans.iter().any(|allowed| {
                allowed == "*"
                    || san == allowed
                    || (allowed.starts_with("*.") && san.ends_with(&allowed[1..]))
            })
        });

    let mut transcript = Vec::with_capacity(client_public_key.len() + enc_key.len());
    transcript.extend_from_slice(client_public_key);
    transcript.extend_from_slice(&enc_key);
    let sig_ok = verify_ecdsa_p256_der(
        mesh_cert.public_key().subject_public_key.data.as_ref(),
        &transcript,
        &signature,
    );

    Ok(ChannelBinding {
        mesh_cert_chain_verified: chain_ok && ca_false && server_auth_eku,
        mesh_cert_validity_ok: validity_ok,
        mesh_cert_san_authorized: san_authorized,
        handshake_signature_verified: sig_ok,
    })
}

fn verify_ecdsa_p256_der(spki_sec1_point: &[u8], msg: &[u8], der_sig: &[u8]) -> bool {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    let key = match VerifyingKey::from_sec1_bytes(spki_sec1_point) {
        Ok(key) => key,
        Err(e) => {
            log::debug!("[privatemode] P-256 key parse failed: {e}");
            return false;
        }
    };
    let sig = match Signature::from_der(der_sig) {
        Ok(sig) => sig,
        Err(e) => {
            log::debug!("[privatemode] ECDSA DER sig parse failed: {e}");
            return false;
        }
    };
    match key.verify(msg, &sig) {
        Ok(()) => true,
        Err(e) => {
            log::debug!("[privatemode] handshake signature verify failed: {e}");
            false
        }
    }
}

pub async fn verify<T: PrivatemodeTransport>(
    transport: &T,
    api_key: &str,
    record: bool,
) -> Result<PrivatemodeVerification, VerifyError> {
    verify_and_resolve(
        transport,
        api_key,
        record,
        new_nonce,
        generate_client_key,
        MANIFEST_RELEASE_TIMEOUT,
        resolve_manifest_release_tag,
    )
    .await
}

async fn verify_and_resolve<T, F, Fut>(
    transport: &T,
    api_key: &str,
    record: bool,
    nonce_fn: impl Fn() -> [u8; SNP_NONCE_LEN],
    key_fn: impl Fn() -> Vec<u8>,
    resolve_timeout: std::time::Duration,
    resolve: F,
) -> Result<PrivatemodeVerification, VerifyError>
where
    T: PrivatemodeTransport,
    F: FnOnce(String, std::time::Duration) -> Fut,
    Fut: Future<Output = ManifestRelease>,
{
    let mut result = verify_with_retry(transport, api_key, record, nonce_fn, key_fn).await?;
    let release = match tokio::time::timeout(
        resolve_timeout,
        resolve(result.manifest_sha256.clone(), resolve_timeout),
    )
    .await
    {
        Ok(release) => release,
        Err(_elapsed) => ManifestRelease::Unresolved,
    };
    match release {
        ManifestRelease::Matched { tag } => {
            result.evidence.manifest_release_tag = Some(tag);
            result.evidence.manifest_release_sha256 = Some(result.manifest_sha256.clone());
        }
        ManifestRelease::NoMatch => result.manifest_release_unmatched = true,
        ManifestRelease::Unresolved => {}
    }
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ManifestRelease {
    Matched { tag: String },
    NoMatch,
    Unresolved,
}

static MANIFEST_RELEASE_CACHE: LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, ManifestRelease>>,
> = LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

async fn resolve_manifest_release_tag(
    manifest_sha256: String,
    timeout: std::time::Duration,
) -> ManifestRelease {
    if let Some(cached) = MANIFEST_RELEASE_CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.get(&manifest_sha256).cloned())
    {
        record_manifest_release_pin_marker(&cached);
        return cached;
    }
    let resolved =
        match tokio::time::timeout(timeout, resolve_manifest_release_uncached(&manifest_sha256))
            .await
        {
            Ok(release) => release,
            Err(_) => {
                log::warn!(
                    "[privatemode] manifest release resolution timed out; manifest pin unresolved"
                );
                ManifestRelease::Unresolved
            }
        };
    if let Ok(mut cache) = MANIFEST_RELEASE_CACHE.lock() {
        if cache.len() >= MANIFEST_RELEASE_CACHE_BOUND {
            cache.clear();
        }
        cache.insert(manifest_sha256, resolved.clone());
    }
    resolved
}

fn record_manifest_release_pin_marker(release: &ManifestRelease) {
    crate::evidence::record_text(
        "manifest-release-pin",
        "text/plain",
        Some(&format!(
            "https://github.com/{}/releases",
            PRIVATEMODE_PUBLIC_REPO
        )),
        match release {
            ManifestRelease::Matched { tag } => format!("matched {tag}"),
            ManifestRelease::NoMatch => "no-match".to_string(),
            ManifestRelease::Unresolved => "unresolved".to_string(),
        }
        .as_str(),
        std::collections::BTreeMap::new(),
    );
}

async fn resolve_manifest_release_uncached(manifest_sha256: &str) -> ManifestRelease {
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(e) => {
            log::warn!("[privatemode] GitHub client init failed ({e}); manifest pin unresolved");
            return ManifestRelease::Unresolved;
        }
    };
    let list = crate::tinfoil::fetch_release_candidate_tags_for_assets(
        &client,
        PRIVATEMODE_PUBLIC_REPO,
        None,
        &[PRIVATEMODE_RELEASE_ASSET],
    )
    .await;
    resolve_manifest_release(manifest_sha256, list, PRIVATEMODE_PUBLIC_REPO, |tag| {
        async move { fetch_manifest_release_asset_sha256(PRIVATEMODE_PUBLIC_REPO, &tag).await }
    })
    .await
}

/// `Ok(None)` means the asset is absent. Any other download failure is `Err`, never a non-match.
async fn fetch_manifest_release_asset_sha256(
    repo: &str,
    tag: &str,
) -> Result<Option<String>, VerifyError> {
    if !crate::tinfoil::is_safe_release_tag(tag) {
        return Ok(None);
    }
    let url = format!(
        "https://github.com/{}/releases/download/{}/{}",
        repo,
        tag.replace('+', "%2B"),
        PRIVATEMODE_RELEASE_ASSET
    );
    crate::tinfoil::fetch_github_release_bytes_optional(
        &url,
        MAX_MANIFEST_BYTES as u64,
        "manifest-release-response",
    )
    .await
    .map(|asset| asset.map(|asset| hex::encode(Sha256::digest(&asset.bytes))))
}

/// A stale list can still match, but no match on it is `Unresolved`, not `NoMatch`: a release
/// published since the list was captured could be the match.
async fn resolve_manifest_release<F, Fut>(
    manifest_sha256: &str,
    list: Result<std::sync::Arc<crate::tinfoil::ReleaseCandidateList>, VerifyError>,
    repo: &str,
    mut fetch: F,
) -> ManifestRelease
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Option<String>, VerifyError>>,
{
    let list = match list {
        Ok(list) => list,
        Err(e) => {
            log::warn!(
                "[privatemode] could not list {repo} releases ({e}); manifest pin unresolved"
            );
            return ManifestRelease::Unresolved;
        }
    };
    if list.tags.is_empty() {
        // No release was compared, so no drift is claimed.
        return ManifestRelease::Unresolved;
    }
    let stale = matches!(list.source, crate::tinfoil::ReleaseListSource::Stale { .. });
    for tag in list.tags.iter() {
        match fetch(tag.clone()).await {
            Ok(Some(asset_sha256)) if asset_sha256.eq_ignore_ascii_case(manifest_sha256) => {
                return ManifestRelease::Matched { tag: tag.clone() };
            }
            Ok(_) => {}
            Err(e) => {
                log::warn!(
                    "[privatemode] release {tag} manifest.json could not be fetched ({e}); manifest pin unresolved"
                );
                return ManifestRelease::Unresolved;
            }
        }
    }
    if stale {
        ManifestRelease::Unresolved
    } else {
        ManifestRelease::NoMatch
    }
}

async fn verify_with_retry<T: PrivatemodeTransport>(
    transport: &T,
    api_key: &str,
    record: bool,
    nonce_fn: impl Fn() -> [u8; SNP_NONCE_LEN],
    key_fn: impl Fn() -> Vec<u8>,
) -> Result<PrivatemodeVerification, VerifyError> {
    let first = verify_with_material(transport, api_key, record, &nonce_fn(), &key_fn()).await;
    match first {
        // A mismatch can come from a stale CDN edge or coordinator replica during rotation, so
        // manifest and attestation are fetched once more. A second mismatch is a hard failure.
        Err(VerifyError::ManifestMismatch { .. }) => {
            tokio::time::sleep(std::time::Duration::from_millis(MANIFEST_RETRY_BACKOFF_MS)).await;
            let mut retried =
                verify_with_material(transport, api_key, record, &nonce_fn(), &key_fn()).await?;
            retried.manifest_mismatch =
                Some("manifest_mismatch: manifest rotated during the check".to_string());
            Ok(retried)
        }
        other => other,
    }
}

fn new_nonce() -> [u8; SNP_NONCE_LEN] {
    let mut nonce = [0u8; SNP_NONCE_LEN];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut nonce);
    nonce
}

/// ML-KEM-768 encapsulation key (1184 bytes) then X25519 public key (32 bytes). The server
/// rejects non-canonical ML-KEM encodings, so a real keypair is generated. The secret halves
/// are dropped because no shared secret is established.
fn generate_client_key() -> Vec<u8> {
    use ml_kem::{Kem, KeyExport};
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let (_dk, ek) = ml_kem::MlKem768::generate_keypair_from_rng(&mut rng);
    let x_secret = x25519_dalek::StaticSecret::random_from_rng(&mut rng);
    let x_public = x25519_dalek::PublicKey::from(&x_secret);
    let mut key = Vec::with_capacity(SECRET_CLIENT_KEY_LEN);
    key.extend_from_slice(ek.to_bytes().as_slice());
    key.extend_from_slice(x_public.as_bytes());
    key
}

fn record_attest_body() -> bool {
    std::env::var("PRIVATEMODE_RECORD_ATTEST")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// The `?t=` cache-buster avoids stale CDN edges during rotation.
async fn fetch_manifest<T: PrivatemodeTransport>(
    transport: &T,
    record: bool,
) -> Result<Vec<u8>, VerifyError> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let url = format!("{PRIVATEMODE_MANIFEST_URL}?t={now_ms}");
    let resp = transport.get(&url, None).await?;
    if resp.status != 200 {
        return Err(VerifyError::Network {
            reason: format!("CDN manifest returned HTTP {}", resp.status),
        });
    }
    if resp.body.len() > MAX_MANIFEST_BYTES {
        return Err(VerifyError::Decode {
            reason: "manifest exceeds size limit".to_string(),
        });
    }
    if record {
        crate::evidence::record_http_response(
            "provider-manifest-response",
            &url,
            resp.status,
            &resp.headers,
            &resp.body,
        );
    }
    Ok(resp.body)
}

async fn verify_with_material<T: PrivatemodeTransport>(
    transport: &T,
    api_key: &str,
    record: bool,
    nonce: &[u8; SNP_NONCE_LEN],
    client_key: &[u8],
) -> Result<PrivatemodeVerification, VerifyError> {
    if api_key.trim().is_empty() {
        return Err(VerifyError::Policy {
            reason: "PRIVATEMODE_API_KEY is not configured".to_string(),
        });
    }

    let manifest_bytes = fetch_manifest(transport, record).await?;

    let attest_body = serde_json::json!({ "Nonce": B64.encode(nonce) });
    let attest_url = format!("{PRIVATEMODE_API_BASE}{ATTEST_PATH}");
    let attest_resp = transport
        .post_json(&attest_url, Some(api_key), &attest_body)
        .await?;
    match attest_resp.status {
        200 => {}
        401 | 403 => {
            return Err(VerifyError::Policy {
                reason: format!(
                    "Privatemode API rejected credentials (HTTP {})",
                    attest_resp.status
                ),
            })
        }
        status => {
            return Err(VerifyError::Network {
                reason: format!("attest endpoint returned HTTP {status}"),
            })
        }
    }
    if attest_resp.body.len() > MAX_ATTEST_DOC_BYTES {
        return Err(VerifyError::Decode {
            reason: "attestation document exceeds size limit".to_string(),
        });
    }
    // About 2.7 MB and unique per check, so the document is recorded only under the debug flag.
    if record && record_attest_body() {
        crate::evidence::record_http_response(
            "privatemode-attest-response",
            &attest_url,
            attest_resp.status,
            &attest_resp.headers,
            &attest_resp.body,
        );
    }
    let envelope: AttestEnvelope =
        serde_json::from_slice(&attest_resp.body).map_err(|e| VerifyError::Decode {
            reason: format!("attest response is not the expected envelope: {e}"),
        })?;
    let doc_bytes =
        B64.decode(envelope.attestation_doc.trim())
            .map_err(|e| VerifyError::Decode {
                reason: format!("AttestationDoc is not base64: {e}"),
            })?;
    let attestation: AttestationResponse =
        serde_json::from_slice(&doc_bytes).map_err(|e| VerifyError::Decode {
            reason: format!("attestation document is not valid JSON: {e}"),
        })?;

    let mut evidence = PrivatemodeSdkEvidence {
        protocol: "sdk-v1".to_string(),
        attestation_type: "unknown".to_string(),
        contrast_version: attestation.version.clone(),
        coordinator_generation: None,
        quote_verified: false,
        amd_roots_anchored: false,
        platform_identity_verified: false,
        tcb_satisfied: false,
        guest_policy_satisfied: false,
        platform_info_satisfied: false,
        mitigation_vectors_satisfied: false,
        measurement_matches_manifest: false,
        report_data_binds_nonce: false,
        manifest_active_match: false,
        manifest_history_depth: attestation.manifests.len(),
        policy_hashes_match: false,
        host_data_binds_policy: false,
        mesh_cert_chain_verified: false,
        mesh_cert_validity_ok: false,
        mesh_cert_san_authorized: false,
        handshake_signature_verified: false,
        channel_binding_observed: false,
        api_models_fetched: false,
        manifest_release_tag: None,
        manifest_release_sha256: None,
    };

    if attestation.attestation_type == OID_RAW_TDX_REPORT {
        return Err(VerifyError::TdxQuote {
            reason: "received TDX attestation document; Privatemode TDX manifest verification is not yet implemented".to_string(),
        });
    }
    if attestation.attestation_type != OID_RAW_SNP_REPORT {
        return Err(VerifyError::SnpReport {
            reason: format!(
                "unexpected attestation_type OID {:?}",
                attestation.attestation_type
            ),
        });
    }
    evidence.attestation_type = "snp".to_string();

    let raw_doc = B64
        .decode(attestation.raw_attestation_doc.trim())
        .map_err(|e| VerifyError::Decode {
            reason: format!("raw_attestation_doc is not base64: {e}"),
        })?;
    let (report_bytes, certs) = parse_attestation_proto(&raw_doc)?;
    let report = snp::parse_report(&report_bytes)?;

    let (builtin_ark_pem, builtin_ask_pem) = match (report.cpuid_fam_id, report.cpuid_mod_id) {
        (Some(fam), Some(model)) => {
            let gen =
                sev::Generation::identify_cpu(fam, model).map_err(|e| VerifyError::SnpReport {
                    reason: format!("unknown AMD CPU family/model {fam}/{model}: {e}"),
                })?;
            match gen {
                sev::Generation::Milan => (
                    sev::certs::snp::builtin::milan::ARK,
                    sev::certs::snp::builtin::milan::ASK,
                ),
                sev::Generation::Genoa => (
                    sev::certs::snp::builtin::genoa::ARK,
                    sev::certs::snp::builtin::genoa::ASK,
                ),
                sev::Generation::Turin => (
                    sev::certs::snp::builtin::turin::ARK,
                    sev::certs::snp::builtin::turin::ASK,
                ),
                sev::Generation::Venice => {
                    return Err(VerifyError::SnpReport {
                        reason: crate::snp::VENICE_UNSUPPORTED.to_string(),
                    })
                }
            }
        }
        _ => (
            sev::certs::snp::builtin::genoa::ARK,
            sev::certs::snp::builtin::genoa::ASK,
        ),
    };
    let builtin_ark = sev::certs::snp::Certificate::from_pem(builtin_ark_pem)
        .and_then(|c| c.to_der())
        .map_err(|e| VerifyError::Certificate {
            reason: format!("builtin ARK parse failed: {e}"),
        })?;
    let builtin_ask = sev::certs::snp::Certificate::from_pem(builtin_ask_pem)
        .and_then(|c| c.to_der())
        .map_err(|e| VerifyError::Certificate {
            reason: format!("builtin ASK parse failed: {e}"),
        })?;
    if certs.ark != builtin_ark || certs.ask != builtin_ask {
        return Err(VerifyError::SnpReport {
            reason: "embedded AMD ARK/ASK do not match the published AMD roots".to_string(),
        });
    }
    evidence.amd_roots_anchored = true;

    // SMT and TSME posture is left to the manifest's PlatformInfo, checked below: real
    // deployments may report TSME off.
    let monitor_policy = crate::policy::SnpPolicy {
        require_smt_disabled: false,
        require_tsme: false,
        ..crate::policy::SnpPolicy::default()
    };
    let verified = snp::verify_snp_report(
        &report_bytes,
        Some(certs.vcek.as_slice()),
        "privatemode-api",
        &monitor_policy,
        Some(&certs.extras_crls),
        crate::snp::PlatformEndorsement::NotApplicable,
    )
    .await?;
    evidence.quote_verified = true;
    evidence.coordinator_generation = Some(verified.generation.clone());
    let generation = verified.generation.clone();

    let manifests: Vec<Vec<u8>> = attestation
        .manifests
        .iter()
        .map(|m| {
            B64.decode(m.trim()).map_err(|e| VerifyError::Decode {
                reason: format!("manifests[] entry is not base64: {e}"),
            })
        })
        .collect::<Result<_, _>>()?;
    if manifests.is_empty() {
        return Err(VerifyError::Decode {
            reason: "attestation response carries no manifests".to_string(),
        });
    }

    if manifests.last() != Some(&manifest_bytes) {
        return Err(VerifyError::ManifestMismatch {
            reason: "attestation latest manifest does not match the CDN manifest bytes".to_string(),
        });
    }
    evidence.manifest_active_match = true;

    let manifest: serde_json::Value =
        serde_json::from_slice(manifests.last().unwrap()).map_err(|e| VerifyError::Decode {
            reason: format!("attested manifest is not valid JSON: {e}"),
        })?;
    let snp_entries: Vec<ManifestSnpEntry> = manifest
        .get("ReferenceValues")
        .and_then(|rv| rv.get("snp"))
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()
        .map_err(|e| VerifyError::Decode {
            reason: format!("manifest SNP reference values malformed: {e}"),
        })?
        .unwrap_or_default();

    let entry = select_snp_entry(&snp_entries, &generation)?;

    let chip_hex = hex::encode_upper(report.chip_id);
    if entry.allowed_chip_ids.is_empty()
        || !entry
            .allowed_chip_ids
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&chip_hex))
    {
        return Err(VerifyError::Policy {
            reason: format!(
                "report chip_id {}… is not in manifest AllowedChipIDs",
                &chip_hex[..16.min(chip_hex.len())]
            ),
        });
    }
    let (_, vcek_cert) =
        x509_parser::parse_x509_certificate(&certs.vcek).map_err(|e| VerifyError::Certificate {
            reason: format!("VCEK parse failed: {e}"),
        })?;
    let hwid = vcek_hwid(&vcek_cert).ok_or_else(|| VerifyError::Certificate {
        reason: "VCEK HWID extension missing or malformed".to_string(),
    })?;
    // Turin VCEKs commit to only the leading 8 bytes of the chip id.
    if hwid[..] != report.chip_id[..hwid.len()] {
        return Err(VerifyError::Policy {
            reason: "report chip_id does not match VCEK HWID extension".to_string(),
        });
    }
    evidence.platform_identity_verified = true;

    let cert_tcb = vcek_tcb(&vcek_cert).ok_or_else(|| VerifyError::Certificate {
        reason: "VCEK TCB extensions missing or malformed".to_string(),
    })?;
    validate_tcb(&report, &cert_tcb, &entry.minimum_tcb)?;
    evidence.tcb_satisfied = true;

    validate_guest_policy(u64::from(report.policy), &entry.guest_policy)?;
    evidence.guest_policy_satisfied = true;
    validate_platform_info(u64::from(report.plat_info), &entry.platform_info)?;
    evidence.platform_info_satisfied = true;
    if report.vmpl != 0 {
        return Err(VerifyError::Policy {
            reason: format!("report VMPL {} is not 0", report.vmpl),
        });
    }
    let min_mit = entry.minimum_mitigation_vector;
    if (report.launch_mit_vector.unwrap_or(0) & min_mit) != min_mit
        || (report.current_mit_vector.unwrap_or(0) & min_mit) != min_mit
    {
        return Err(VerifyError::Policy {
            reason: "report mitigation vectors below manifest minimum".to_string(),
        });
    }
    evidence.mitigation_vectors_satisfied = true;

    if !measurement_matches_entry(
        &report.measurement,
        &entry.trusted_measurement,
        &entry.ap_eip,
        &entry.product_name,
    ) {
        return Err(VerifyError::Policy {
            reason: "report measurement does not match manifest TrustedMeasurement (any vCPU count 1–220)".to_string(),
        });
    }
    evidence.measurement_matches_manifest = true;

    let root_ca = B64
        .decode(attestation.root_ca.trim())
        .map_err(|e| VerifyError::Decode {
            reason: format!("root_ca is not base64: {e}"),
        })?;
    let mesh_ca = B64
        .decode(attestation.mesh_ca.trim())
        .map_err(|e| VerifyError::Decode {
            reason: format!("mesh_ca is not base64: {e}"),
        })?;
    let transition = transition_digest(&manifests);
    let expected_report_data = construct_report_data(nonce, &transition, &root_ca, &mesh_ca);
    if expected_report_data != report.report_data {
        return Err(VerifyError::NonceMismatch {
            expected: hex::encode(expected_report_data),
            actual: hex::encode(report.report_data),
        });
    }
    evidence.report_data_binds_nonce = true;

    let manifest_policy_keys: std::collections::HashSet<String> = manifest
        .get("Policies")
        .and_then(|p| p.as_object())
        .map(|obj| obj.keys().cloned().collect())
        .unwrap_or_default();
    let mut all_match = !attestation.policies.is_empty() && !manifest_policy_keys.is_empty();
    let mut host_data_match = false;
    for policy in &attestation.policies {
        let blob = B64.decode(policy.trim()).map_err(|e| VerifyError::Decode {
            reason: format!("policies[] entry is not base64: {e}"),
        })?;
        let digest = sha256(&blob);
        if !manifest_policy_keys.contains(&hex::encode(digest)) {
            all_match = false;
            break;
        }
        if digest[..] == report.host_data[..] {
            host_data_match = true;
        }
    }
    if !all_match {
        return Err(VerifyError::Policy {
            reason: "a policy blob does not hash to any manifest Policies key".to_string(),
        });
    }
    evidence.policy_hashes_match = true;
    if !host_data_match {
        return Err(VerifyError::Policy {
            reason: "report host_data does not match sha256 of any attested policy blob"
                .to_string(),
        });
    }
    evidence.host_data_binds_policy = true;

    // A failed secret leg only degrades channel-binding evidence. It does not invalidate the
    // hardware and manifest claims already verified.
    let secret_body = serde_json::json!({ "PublicKey": B64.encode(client_key) });
    let secret_url = format!("{PRIVATEMODE_API_BASE}{SECRET_PATH}");
    let mut secret_error = None;
    match transport
        .post_json(&secret_url, Some(api_key), &secret_body)
        .await
    {
        Err(e) => secret_error = Some(format!("secret request failed: {e}")),
        Ok(resp) if resp.status != 200 => {
            secret_error = Some(format!("secret endpoint returned HTTP {}", resp.status))
        }
        Ok(resp) if resp.body.len() > MAX_SECRET_BYTES => {
            secret_error = Some("secret response exceeds size limit".to_string())
        }
        Ok(resp) => match serde_json::from_slice::<SecretResponse>(&resp.body) {
            Err(e) => secret_error = Some(format!("secret response malformed: {e}")),
            Ok(secret) => {
                if record {
                    let meta = serde_json::json!({
                        "encapsulated_key_sha256": hex::encode(Sha256::digest(
                            secret.encapsulated_key.as_bytes()
                        )),
                        "signature_sha256": hex::encode(Sha256::digest(
                            secret.signature.as_bytes()
                        )),
                        "mesh_cert_sha256": hex::encode(Sha256::digest(
                            secret.mesh_cert.as_bytes()
                        )),
                        "client_public_key_sha256": hex::encode(Sha256::digest(client_key)),
                    });
                    crate::evidence::record_text(
                        "privatemode-secret-handshake",
                        "application/json",
                        Some(&secret_url),
                        &meta.to_string(),
                        std::collections::BTreeMap::new(),
                    );
                }
                match verify_secret_response(&secret, client_key, &mesh_ca, &manifest) {
                    Err(e) => secret_error = Some(format!("secret binding rejected: {e}")),
                    Ok(binding) => {
                        evidence.mesh_cert_chain_verified = binding.mesh_cert_chain_verified;
                        evidence.mesh_cert_validity_ok = binding.mesh_cert_validity_ok;
                        evidence.mesh_cert_san_authorized = binding.mesh_cert_san_authorized;
                        evidence.handshake_signature_verified =
                            binding.handshake_signature_verified;
                        evidence.channel_binding_observed = binding.mesh_cert_chain_verified
                            && binding.mesh_cert_validity_ok
                            && binding.mesh_cert_san_authorized
                            && binding.handshake_signature_verified;
                    }
                }
            }
        },
    }

    let models_url = format!("{PRIVATEMODE_API_BASE}{MODELS_PATH}");
    let (served_models, models_error) = match transport.get(&models_url, Some(api_key)).await {
        Ok(resp) if resp.status == 200 && resp.body.len() <= MAX_MODELS_BYTES => {
            match serde_json::from_slice::<serde_json::Value>(&resp.body) {
                Ok(body) => {
                    let models: Vec<String> = body
                        .get("data")
                        .and_then(|d| d.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|m| {
                                    m.get("id").and_then(|id| id.as_str()).map(String::from)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if models.is_empty() {
                        (None, Some("/v1/models returned no model ids".to_string()))
                    } else {
                        evidence.api_models_fetched = true;
                        (Some(models), None)
                    }
                }
                Err(e) => (None, Some(format!("/v1/models returned invalid JSON: {e}"))),
            }
        }
        Ok(resp) => (
            None,
            Some(format!("/v1/models returned HTTP {}", resp.status)),
        ),
        Err(e) => (None, Some(format!("/v1/models request failed: {e}"))),
    };

    let manifest_sha256 = hex::encode(sha256(&manifest_bytes));
    let mut pinned = vec![format!("manifest-sha256:{manifest_sha256}")];
    if let Some(v) = &evidence.contrast_version {
        pinned.push(format!("contrast:{v}"));
    }
    if let Some(g) = &evidence.coordinator_generation {
        pinned.push(format!("snp-generation:{g}"));
    }
    for entry in &snp_entries {
        pinned.push(format!(
            "SNP/{}:{}",
            entry.product_name,
            &entry.trusted_measurement[..24.min(entry.trusted_measurement.len())]
        ));
    }

    let mut workloads = Vec::new();
    if let Some(policies) = manifest.get("Policies").and_then(|p| p.as_object()) {
        for policy in policies.values() {
            if let Some(sans) = policy.get("SANs").and_then(|s| s.as_array()) {
                for san in sans.iter().filter_map(|v| v.as_str()) {
                    if let Some(name) = san.strip_prefix("workload-") {
                        workloads.push(name.to_string());
                    }
                }
            }
        }
    }
    workloads.sort();
    workloads.dedup();

    Ok(PrivatemodeVerification {
        evidence,
        snp: Some(verified),
        manifest_pinned_measurements: pinned,
        manifest_workloads: workloads,
        served_models,
        models_error,
        secret_error,
        manifest_mismatch: None,
        manifest_sha256,
        manifest_release_unmatched: false,
        version: attestation.version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/privatemode")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("reading {path:?}: {e}"))
    }

    fn fixture_json(name: &str) -> serde_json::Value {
        serde_json::from_slice(&fixture(name)).expect("fixture is not JSON")
    }

    fn attestation_doc() -> AttestationResponse {
        let attest = fixture_json("attest-response.json");
        let doc_bytes = B64
            .decode(attest["AttestationDoc"].as_str().unwrap())
            .unwrap();
        serde_json::from_slice(&doc_bytes).unwrap()
    }

    struct FixtureTransport;

    impl PrivatemodeTransport for FixtureTransport {
        async fn get(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse, VerifyError> {
            let body = if url.starts_with(PRIVATEMODE_MANIFEST_URL) {
                fixture("manifest.json")
            } else if url.ends_with("/v1/models") {
                if bearer.is_none_or(|key| key.trim().is_empty()) {
                    return Err(VerifyError::Network {
                        reason: "models request missing Bearer credential".into(),
                    });
                }
                fixture("models.json")
            } else {
                return Err(VerifyError::Network {
                    reason: format!("unexpected GET {url}"),
                });
            };
            Ok(HttpResponse {
                status: 200,
                headers: Default::default(),
                body,
            })
        }

        async fn post_json(
            &self,
            url: &str,
            _bearer: Option<&str>,
            _body: &serde_json::Value,
        ) -> Result<HttpResponse, VerifyError> {
            let body = if url.ends_with("/attest") {
                fixture("attest-response.json")
            } else if url.ends_with("/secret") {
                fixture("secret-response.json")
            } else {
                return Err(VerifyError::Network {
                    reason: format!("unexpected POST {url}"),
                });
            };
            Ok(HttpResponse {
                status: 200,
                headers: Default::default(),
                body,
            })
        }
    }

    fn fixture_key_material() -> ([u8; SNP_NONCE_LEN], Vec<u8>) {
        let nonce: [u8; SNP_NONCE_LEN] = B64
            .decode(
                fixture_json("attest-request.json")["Nonce"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap()
            .try_into()
            .unwrap();
        let client_key = B64
            .decode(
                fixture_json("secret-request.json")["PublicKey"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        (nonce, client_key)
    }

    #[tokio::test]
    async fn golden_fixture_full_flow_verifies() {
        let (nonce, client_key) = fixture_key_material();
        let v = verify_with_material(&FixtureTransport, "test-key", false, &nonce, &client_key)
            .await
            .unwrap();
        let e = &v.evidence;
        assert!(e.quote_verified, "quote must verify under embedded VCEK");
        assert!(e.amd_roots_anchored);
        assert!(e.platform_identity_verified);
        assert!(e.tcb_satisfied);
        assert!(e.measurement_matches_manifest);
        assert!(e.report_data_binds_nonce);
        assert!(e.manifest_active_match);
        assert!(e.policy_hashes_match);
        assert!(e.host_data_binds_policy);
        assert!(e.hardware_verified());
        assert!(e.workload_verified());
        assert!(e.channel_binding_observed);
        assert!(e.api_models_fetched);
        assert_eq!(v.served_models.as_ref().unwrap().len(), 15);
    }

    #[test]
    fn transition_chain_reproduces_report_data() {
        let manifest = fixture("manifest.json");
        let doc = attestation_doc();
        let manifests: Vec<Vec<u8>> = doc
            .manifests
            .iter()
            .map(|m| B64.decode(m.trim()).unwrap())
            .collect();
        let transition = transition_digest(&manifests);
        let root_ca = B64.decode(doc.root_ca.trim()).unwrap();
        let mesh_ca = B64.decode(doc.mesh_ca.trim()).unwrap();
        let nonce = B64
            .decode(
                fixture_json("attest-request.json")["Nonce"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let expected = construct_report_data(&nonce, &transition, &root_ca, &mesh_ca);
        let raw_doc = B64.decode(doc.raw_attestation_doc.trim()).unwrap();
        let (report_bytes, _) = parse_attestation_proto(&raw_doc).unwrap();
        let report = snp::parse_report(&report_bytes).unwrap();
        assert_eq!(expected, report.report_data);
        assert_eq!(manifests.last().unwrap(), &manifest);
    }

    #[test]
    fn proto_report_reconstructs_abi_layout() {
        let doc = attestation_doc();
        let raw_doc = B64.decode(doc.raw_attestation_doc.trim()).unwrap();
        let (report_bytes, certs) = parse_attestation_proto(&raw_doc).unwrap();
        assert_eq!(report_bytes.len(), 1184);
        let report = snp::parse_report(&report_bytes).unwrap();
        let manifest = fixture_json("manifest.json");
        let trusted = manifest["ReferenceValues"]["snp"][0]["TrustedMeasurement"]
            .as_str()
            .unwrap();
        assert_eq!(hex::encode(report.measurement), trusted);
        assert!(!certs.vcek.is_empty() && !certs.ask.is_empty() && !certs.ark.is_empty());
    }

    #[test]
    fn secret_response_signature_verifies() {
        let secret: SecretResponse =
            serde_json::from_slice(&fixture("secret-response.json")).unwrap();
        let client_key = B64
            .decode(
                fixture_json("secret-request.json")["PublicKey"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let doc = attestation_doc();
        let mesh_ca = B64.decode(doc.mesh_ca.trim()).unwrap();
        let manifest = fixture_json("manifest.json");
        let binding = verify_secret_response(&secret, &client_key, &mesh_ca, &manifest).unwrap();
        assert!(binding.handshake_signature_verified);
        assert!(binding.mesh_cert_chain_verified);
        assert!(binding.mesh_cert_validity_ok);
        assert!(binding.mesh_cert_san_authorized);
    }

    #[test]
    fn mutated_client_key_breaks_handshake_signature() {
        let secret: SecretResponse =
            serde_json::from_slice(&fixture("secret-response.json")).unwrap();
        let mut client_key = B64
            .decode(
                fixture_json("secret-request.json")["PublicKey"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        client_key[0] ^= 0xff;
        let doc = attestation_doc();
        let mesh_ca = B64.decode(doc.mesh_ca.trim()).unwrap();
        let manifest = fixture_json("manifest.json");
        let binding = verify_secret_response(&secret, &client_key, &mesh_ca, &manifest).unwrap();
        assert!(!binding.handshake_signature_verified);
    }

    #[test]
    fn allowlist_rejects_retired_coordinator() {
        assert!(ensure_allowed_url(PRIVATEMODE_MANIFEST_URL).is_ok());
        assert!(ensure_allowed_url("https://api.privatemode.ai/v1/models").is_ok());
        for bad in [
            "https://coordinator.privatemode.ai:443/attest",
            "http://api.privatemode.ai/v1/models",
            "https://cdn.confidential.cloud.evil.example/x",
            "https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain",
            "https://wkdsintf.amd.com/vcek/v1/Genoa/cert_chain",
        ] {
            assert!(
                ensure_allowed_url(bad).is_err(),
                "allowlist must reject {bad}"
            );
        }
    }

    #[test]
    fn vmsa_expansion_handles_vcpu_counts() {
        let seed_hex = hex::encode([0xabu8; 48]);
        let measurement = [0xabu8; 48];
        assert!(measurement_matches_entry(
            &measurement,
            &seed_hex,
            "0080b004",
            "Genoa"
        ));
        let wrong = [0xcdu8; 48];
        assert!(!measurement_matches_entry(
            &wrong, &seed_hex, "0080b004", "Genoa"
        ));
    }

    #[test]
    fn transition_digest_depends_on_full_history() {
        let a = b"manifest-a".to_vec();
        let b = b"manifest-b".to_vec();
        let single = transition_digest(std::slice::from_ref(&a));
        let double = transition_digest(&[a.clone(), b.clone()]);
        let swapped = transition_digest(&[b, a]);
        assert_ne!(single, double);
        assert_ne!(double, swapped);
        assert_eq!(
            single,
            transition_digest(&["manifest-a".as_bytes().to_vec()])
        );
    }

    fn ok_response(body: Vec<u8>) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: Default::default(),
            body,
        }
    }

    fn err_response(status: u16) -> HttpResponse {
        HttpResponse {
            status,
            headers: Default::default(),
            body: Vec::new(),
        }
    }

    #[derive(Default)]
    struct OverrideTransport {
        manifest: Option<HttpResponse>,
        attest: Option<HttpResponse>,
        secret: Option<HttpResponse>,
        models: Option<HttpResponse>,
    }

    impl OverrideTransport {
        fn fixture_or(resp: &Option<HttpResponse>, name: &str) -> HttpResponse {
            resp.as_ref().map_or_else(
                || ok_response(fixture(name)),
                |r| HttpResponse {
                    status: r.status,
                    headers: r.headers.clone(),
                    body: r.body.clone(),
                },
            )
        }
    }

    impl PrivatemodeTransport for OverrideTransport {
        async fn get(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse, VerifyError> {
            if url.starts_with(PRIVATEMODE_MANIFEST_URL) {
                Ok(Self::fixture_or(&self.manifest, "manifest.json"))
            } else if url.ends_with("/v1/models") {
                if bearer.is_none_or(|key| key.trim().is_empty()) {
                    return Err(VerifyError::Network {
                        reason: "models request missing Bearer credential".into(),
                    });
                }
                Ok(Self::fixture_or(&self.models, "models.json"))
            } else {
                Err(VerifyError::Network {
                    reason: format!("unexpected GET {url}"),
                })
            }
        }

        async fn post_json(
            &self,
            url: &str,
            _bearer: Option<&str>,
            _body: &serde_json::Value,
        ) -> Result<HttpResponse, VerifyError> {
            if url.ends_with("/attest") {
                Ok(Self::fixture_or(&self.attest, "attest-response.json"))
            } else if url.ends_with("/secret") {
                Ok(Self::fixture_or(&self.secret, "secret-response.json"))
            } else {
                Err(VerifyError::Network {
                    reason: format!("unexpected POST {url}"),
                })
            }
        }
    }

    async fn run_with(
        transport: &OverrideTransport,
        api_key: &str,
    ) -> Result<PrivatemodeVerification, VerifyError> {
        let (nonce, client_key) = fixture_key_material();
        verify_with_material(transport, api_key, false, &nonce, &client_key).await
    }

    fn attest_with_mutated_doc() -> HttpResponse {
        let envelope: serde_json::Value = fixture_json("attest-response.json");
        let doc_b64 = envelope["AttestationDoc"].as_str().unwrap();
        let mut doc: serde_json::Value =
            serde_json::from_slice(&B64.decode(doc_b64.trim()).unwrap()).unwrap();
        let mut raw = B64
            .decode(doc["raw_attestation_doc"].as_str().unwrap())
            .unwrap();
        raw[512] ^= 0xff;
        doc["raw_attestation_doc"] = serde_json::Value::String(B64.encode(&raw));
        let mutated =
            serde_json::json!({ "AttestationDoc": B64.encode(serde_json::to_vec(&doc).unwrap()) });
        ok_response(serde_json::to_vec(&mutated).unwrap())
    }

    struct RotatingManifestTransport {
        manifest_fetches: std::sync::atomic::AtomicUsize,
        bad_fetches: usize,
    }

    impl PrivatemodeTransport for RotatingManifestTransport {
        async fn get(&self, url: &str, bearer: Option<&str>) -> Result<HttpResponse, VerifyError> {
            if url.starts_with(PRIVATEMODE_MANIFEST_URL) {
                let n = self
                    .manifest_fetches
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut body = fixture("manifest.json");
                if n < self.bad_fetches {
                    body.push(b' ');
                }
                Ok(ok_response(body))
            } else {
                FixtureTransport.get(url, bearer).await
            }
        }

        async fn post_json(
            &self,
            url: &str,
            bearer: Option<&str>,
            body: &serde_json::Value,
        ) -> Result<HttpResponse, VerifyError> {
            FixtureTransport.post_json(url, bearer, body).await
        }
    }

    #[tokio::test]
    async fn manifest_rotation_retry_succeeds_and_marks_partial() {
        let transport = RotatingManifestTransport {
            manifest_fetches: std::sync::atomic::AtomicUsize::new(0),
            bad_fetches: 1,
        };
        let (nonce, client_key) = fixture_key_material();
        let v = verify_with_retry(
            &transport,
            "test-key",
            false,
            || nonce,
            || client_key.clone(),
        )
        .await
        .unwrap();
        assert!(
            v.manifest_mismatch.is_some(),
            "a resolved rotation must be recorded as manifest_mismatch"
        );
        assert_eq!(
            transport
                .manifest_fetches
                .load(std::sync::atomic::Ordering::SeqCst),
            2,
            "rotation must re-fetch the CDN manifest exactly once"
        );
        assert!(v.evidence.manifest_active_match);
    }

    #[tokio::test]
    async fn persistent_manifest_mismatch_fails_after_one_retry() {
        let transport = RotatingManifestTransport {
            manifest_fetches: std::sync::atomic::AtomicUsize::new(0),
            bad_fetches: usize::MAX,
        };
        let (nonce, client_key) = fixture_key_material();
        let err = verify_with_retry(
            &transport,
            "test-key",
            false,
            || nonce,
            || client_key.clone(),
        )
        .await
        .err()
        .expect("a persistent manifest mismatch must fail");
        assert!(
            matches!(err, VerifyError::ManifestMismatch { .. }),
            "persistent mismatch must surface ManifestMismatch, got {err}"
        );
        assert_eq!(
            transport
                .manifest_fetches
                .load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the pair must be retried exactly once before failing"
        );
    }

    #[tokio::test]
    async fn tampered_attestation_doc_is_rejected() {
        let transport = OverrideTransport {
            attest: Some(attest_with_mutated_doc()),
            ..Default::default()
        };
        assert!(run_with(&transport, "test-key").await.is_err());
    }

    #[tokio::test]
    async fn tampered_cdn_manifest_breaks_active_match() {
        let mut manifest = fixture("manifest.json");
        let pos = manifest.iter().position(|b| *b == b'0').unwrap();
        manifest[pos] = b'1';
        let transport = OverrideTransport {
            manifest: Some(ok_response(manifest)),
            ..Default::default()
        };
        let err = run_with(&transport, "test-key")
            .await
            .err()
            .expect("verification must fail");
        assert!(
            format!("{err}").contains("manifest"),
            "expected manifest mismatch error, got: {err}"
        );
    }

    #[tokio::test]
    async fn wrong_nonce_breaks_report_data() {
        let (_, client_key) = fixture_key_material();
        let wrong_nonce = [0x42u8; SNP_NONCE_LEN];
        let result = verify_with_material(
            &FixtureTransport,
            "test-key",
            false,
            &wrong_nonce,
            &client_key,
        )
        .await;
        assert!(result.is_err(), "foreign nonce must not verify");
    }

    #[tokio::test]
    async fn attest_auth_failure_rejected_without_key_leak() {
        let api_key = "super-secret-key-12345";
        for status in [401u16, 403u16] {
            let transport = OverrideTransport {
                attest: Some(err_response(status)),
                ..Default::default()
            };
            let err = run_with(&transport, api_key)
                .await
                .err()
                .expect("verification must fail");
            assert!(
                !format!("{err}").contains(api_key),
                "error must not echo the API key: {err}"
            );
        }
    }

    #[tokio::test]
    async fn empty_api_key_rejected() {
        assert!(run_with(&OverrideTransport::default(), "").await.is_err());
    }

    #[tokio::test]
    async fn oversized_manifest_rejected() {
        let transport = OverrideTransport {
            manifest: Some(ok_response(vec![b' '; MAX_MANIFEST_BYTES + 1])),
            ..Default::default()
        };
        assert!(run_with(&transport, "test-key").await.is_err());
    }

    #[tokio::test]
    async fn non_json_manifest_rejected() {
        let transport = OverrideTransport {
            manifest: Some(ok_response(b"not json".to_vec())),
            ..Default::default()
        };
        assert!(run_with(&transport, "test-key").await.is_err());
    }

    #[test]
    fn vcpu_sig_matches_kds_product_table() {
        // go-sev-guest kds.go CPUID → product mapping.
        assert_eq!(vcpu_sig_for_product("Milan"), Some(0x00a00f11));
        assert_eq!(vcpu_sig_for_product("Genoa"), Some(0x00a10f10));
        assert_eq!(vcpu_sig_for_product("Turin"), Some(0x00b00f20));
        assert_eq!(vcpu_sig_for_product("Bergamo"), None);
    }

    #[test]
    fn generated_client_key_is_canonical_hybrid() {
        let key = generate_client_key();
        assert_eq!(key.len(), SECRET_CLIENT_KEY_LEN);
        let ek = &key[..1184];
        for chunk in ek[..1152].as_chunks::<3>().0 {
            let c0 = chunk[0] as u16 | (((chunk[1] & 0x0f) as u16) << 8);
            let c1 = (chunk[1] as u16 >> 4) | ((chunk[2] as u16) << 4);
            assert!(c0 < 3329 && c1 < 3329, "non-canonical ML-KEM encoding");
        }
    }

    #[tokio::test]
    async fn models_failure_keeps_hardware_evidence() {
        let api_key = "super-secret-key-12345";
        let transport = OverrideTransport {
            models: Some(err_response(401)),
            ..Default::default()
        };
        let v = run_with(&transport, api_key).await.unwrap();
        assert!(v.evidence.hardware_verified());
        assert!(!v.evidence.api_models_fetched);
        assert!(v.served_models.is_none());
        let err = v.models_error.expect("models error must be recorded");
        assert!(
            !err.contains(api_key),
            "models error must not echo the API key: {err}"
        );
    }

    fn candidate_list(
        tags: &[&str],
        source: crate::tinfoil::ReleaseListSource,
    ) -> std::sync::Arc<crate::tinfoil::ReleaseCandidateList> {
        std::sync::Arc::new(crate::tinfoil::ReleaseCandidateList {
            tags: std::sync::Arc::new(tags.iter().map(|tag| tag.to_string()).collect()),
            source,
        })
    }

    #[tokio::test]
    async fn manifest_release_tag_is_recorded_when_an_asset_matches() {
        let (nonce, client_key) = fixture_key_material();
        let v = verify_and_resolve(
            &FixtureTransport,
            "test-key",
            false,
            || nonce,
            || client_key.clone(),
            MANIFEST_RELEASE_TIMEOUT,
            |_, _| async {
                ManifestRelease::Matched {
                    tag: "v1.64.0".to_string(),
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(v.evidence.manifest_release_tag.as_deref(), Some("v1.64.0"));
        assert!(!v.manifest_release_unmatched);

        let expected = hex::encode(sha256(&fixture("manifest.json")));
        assert_eq!(v.manifest_sha256, expected);
        assert_eq!(
            v.evidence.manifest_release_sha256.as_deref(),
            Some(expected.as_str())
        );
    }

    #[tokio::test]
    async fn manifest_release_no_match_flags_the_drift() {
        let (nonce, client_key) = fixture_key_material();
        let v = verify_and_resolve(
            &FixtureTransport,
            "test-key",
            false,
            || nonce,
            || client_key.clone(),
            MANIFEST_RELEASE_TIMEOUT,
            |_, _| async { ManifestRelease::NoMatch },
        )
        .await
        .unwrap();
        assert!(v.manifest_release_unmatched);
        assert!(v.evidence.manifest_release_tag.is_none());
        assert!(v.evidence.manifest_release_sha256.is_none());
    }

    #[tokio::test]
    async fn manifest_release_unresolved_leaves_the_fields_absent() {
        let (nonce, client_key) = fixture_key_material();
        let v = verify_and_resolve(
            &FixtureTransport,
            "test-key",
            false,
            || nonce,
            || client_key.clone(),
            MANIFEST_RELEASE_TIMEOUT,
            |_, _| async { ManifestRelease::Unresolved },
        )
        .await
        .unwrap();
        assert!(!v.manifest_release_unmatched);
        assert!(v.evidence.manifest_release_tag.is_none());
        assert!(v.evidence.manifest_release_sha256.is_none());
        assert!(v.evidence.hardware_verified());
    }

    #[tokio::test]
    async fn manifest_release_resolution_timeout_leaves_the_fields_absent() {
        let (nonce, client_key) = fixture_key_material();
        let v =
            verify_and_resolve(
                &FixtureTransport,
                "test-key",
                false,
                || nonce,
                || client_key.clone(),
                std::time::Duration::ZERO,
                |_manifest_sha256, _timeout| async move {
                    std::future::pending::<ManifestRelease>().await
                },
            )
            .await
            .unwrap();
        assert!(!v.manifest_release_unmatched);
        assert!(v.evidence.manifest_release_tag.is_none());
        assert!(v.evidence.manifest_release_sha256.is_none());
        assert!(v.evidence.hardware_verified());
    }

    #[tokio::test]
    async fn resolve_manifest_release_matches_the_equal_asset() {
        let manifest_sha = hex::encode(sha256(&fixture("manifest.json")));
        let list = Ok(candidate_list(
            &["v1.63.0", "v1.64.0"],
            crate::tinfoil::ReleaseListSource::Current,
        ));
        let matched = resolve_manifest_release(&manifest_sha, list, "o/r", |tag| {
            let asset_sha = hex::encode(sha256(&fixture("manifest.json")));
            async move {
                if tag == "v1.64.0" {
                    Ok(Some(asset_sha))
                } else {
                    Ok(Some("bb".repeat(32)))
                }
            }
        })
        .await;
        assert_eq!(
            matched,
            ManifestRelease::Matched {
                tag: "v1.64.0".to_string()
            }
        );
    }

    #[tokio::test]
    async fn resolve_manifest_release_is_unresolved_on_download_error() {
        let fetches = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = fetches.clone();
        let list = Ok(candidate_list(
            &["v1.63.0", "v1.64.0"],
            crate::tinfoil::ReleaseListSource::Current,
        ));
        let resolved = resolve_manifest_release(&"aa".repeat(32), list, "o/r", move |tag| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if tag == "v1.63.0" {
                    Err(VerifyError::Network {
                        reason: "HTTP 503".to_string(),
                    })
                } else {
                    Ok(Some("aa".repeat(32)))
                }
            }
        })
        .await;
        assert_eq!(resolved, ManifestRelease::Unresolved);
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resolve_manifest_release_reports_no_match() {
        let list = Ok(candidate_list(
            &["v1.63.0", "v1.64.0"],
            crate::tinfoil::ReleaseListSource::Current,
        ));
        let matched = resolve_manifest_release(&"aa".repeat(32), list, "o/r", |_| async {
            Ok(Some("bb".repeat(32)))
        })
        .await;
        assert_eq!(matched, ManifestRelease::NoMatch);
    }

    #[tokio::test]
    async fn resolve_manifest_release_is_unresolved_without_a_current_list() {
        let manifest_sha = "aa".repeat(32);
        let failed = resolve_manifest_release(
            &manifest_sha,
            Err(VerifyError::Network {
                reason: "API quota exhausted".to_string(),
            }),
            "o/r",
            |_| async { Ok(Some("bb".repeat(32))) },
        )
        .await;
        assert_eq!(failed, ManifestRelease::Unresolved);

        let stale = resolve_manifest_release(
            &manifest_sha,
            Ok(candidate_list(
                &["v1.64.0"],
                crate::tinfoil::ReleaseListSource::Stale {
                    age_secs: 300,
                    reason: "API quota exhausted".to_string(),
                },
            )),
            "o/r",
            |_| async { Ok(Some("bb".repeat(32))) },
        )
        .await;
        assert_eq!(stale, ManifestRelease::Unresolved);

        let manifest_sha_cloned = manifest_sha.clone();
        let stale_match = resolve_manifest_release(
            &manifest_sha,
            Ok(candidate_list(
                &["v1.64.0"],
                crate::tinfoil::ReleaseListSource::Stale {
                    age_secs: 300,
                    reason: "API quota exhausted".to_string(),
                },
            )),
            "o/r",
            |_| {
                let sha = manifest_sha_cloned.clone();
                async move { Ok(Some(sha)) }
            },
        )
        .await;
        assert_eq!(
            stale_match,
            ManifestRelease::Matched {
                tag: "v1.64.0".to_string()
            }
        );
    }
}
