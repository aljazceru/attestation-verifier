//! PPQ private-mode attestation bundle checks: envelope, enclave certificate SANs, key bindings.
//! Quote signature and Sigstore bundle verification stay with the caller.

use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};

use crate::{
    snp::REPORT_BYTES,
    tdx::MIN_QUOTE_BYTES,
    tinfoil::{self, BodyError, SEV_SNP_GUEST_V2_FORMAT, TDX_GUEST_V2_FORMAT},
};

pub const PPQ_BUNDLE_MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum PpqError {
    Evidence(String),
    Certificate(String),
    Json(serde_json::Error),
}

impl fmt::Display for PpqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PpqError::Evidence(message) | PpqError::Certificate(message) => f.write_str(message),
            PpqError::Json(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for PpqError {}

impl From<serde_json::Error> for PpqError {
    fn from(error: serde_json::Error) -> Self {
        PpqError::Json(error)
    }
}

fn evidence(message: impl Into<String>) -> PpqError {
    PpqError::Evidence(message.into())
}

fn certificate(message: impl Into<String>) -> PpqError {
    PpqError::Certificate(message.into())
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct PpqAttestationDoc {
    pub format: String,
    pub body: String,
}

#[derive(Clone, Debug)]
pub struct PpqBundle {
    pub domain: String,
    pub attestation_report: PpqAttestationDoc,
    pub enclave_cert: String,
    pub vcek: Option<String>,
    pub digest: Option<String>,
    pub sigstore_bundle: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PpqBundleWire {
    domain: String,
    enclave_attestation_report: PpqAttestationDoc,
    enclave_cert: String,
    #[serde(default)]
    vcek: Option<String>,
    #[serde(default)]
    digest: Option<String>,
    // An explicit `null` counts as present (`Some(Null)`); only an absent key is `None`.
    #[serde(default, deserialize_with = "present_value")]
    sigstore_bundle: Option<serde_json::Value>,
}

fn present_value<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

impl PpqBundle {
    pub fn from_json(bytes: &[u8]) -> Result<Self, PpqError> {
        let wire: PpqBundleWire = serde_json::from_slice(bytes)?;
        Ok(Self {
            domain: wire.domain,
            attestation_report: wire.enclave_attestation_report,
            enclave_cert: wire.enclave_cert,
            vcek: wire.vcek,
            digest: wire.digest,
            sigstore_bundle: wire.sigstore_bundle,
        })
    }

    pub fn from_evidence_base64(raw_bundle_base64: &str) -> Result<Self, PpqError> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(raw_bundle_base64)
            .map_err(|error| evidence(format!("invalid PPQ bundle base64: {error}")))?;
        if raw.len() > PPQ_BUNDLE_MAX_BYTES {
            return Err(evidence("PPQ bundle too large"));
        }
        Self::from_json(&raw)
    }
}

fn body_error(error: BodyError) -> PpqError {
    evidence(match error {
        BodyError::Base64TooLong { limit } => {
            format!("Attestation body exceeds the {limit}-byte base64 limit")
        }
        BodyError::NotBase64(error) => format!("Invalid base64 in attestation body: {error}"),
        BodyError::NotGzip(error) => format!("Invalid gzip in attestation body: {error}"),
        BodyError::TooLarge { limit } => {
            format!("Attestation body expands beyond the {limit}-byte limit")
        }
    })
}

pub fn dsse_payload(bundle: &serde_json::Value) -> Result<serde_json::Value, PpqError> {
    let payload_b64 = bundle["dsseEnvelope"]["payload"]
        .as_str()
        .ok_or_else(|| evidence("PPQ Sigstore bundle has no DSSE payload"))?;
    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(payload_b64)
        .map_err(|error| evidence(format!("PPQ DSSE payload base64 decode failed: {error}")))?;
    serde_json::from_slice(&payload_bytes)
        .map_err(|error| evidence(format!("PPQ DSSE payload JSON decode failed: {error}")))
}

pub const PPQ_SIGSTORE_PREDICATE_TYPE: &str =
    "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigstorePredicateFacts {
    pub subject_digest_matches: bool,
    pub predicate_type_is_snp_tdx_multiplatform: bool,
    pub snp_measurement_matches: bool,
}

pub fn appraise_sigstore_predicate(
    payload: &serde_json::Value,
    bundle_digest: &str,
    snp_measurement: &str,
) -> SigstorePredicateFacts {
    let subject_digest = payload["subject"]
        .as_array()
        .and_then(|subjects| subjects.first())
        .and_then(|subject| subject.get("digest"))
        .and_then(|digest| digest.get("sha256"))
        .and_then(|sha| sha.as_str())
        .unwrap_or_default();
    SigstorePredicateFacts {
        subject_digest_matches: subject_digest == bundle_digest,
        predicate_type_is_snp_tdx_multiplatform: payload["predicateType"].as_str()
            == Some(PPQ_SIGSTORE_PREDICATE_TYPE),
        snp_measurement_matches: payload["predicate"]["snp_measurement"]
            .as_str()
            .unwrap_or_default()
            == snp_measurement,
    }
}

pub fn attestation_document_hash(format: &str, body: &str) -> String {
    let digest = Sha256::digest(format!("{format}{body}").as_bytes());
    hex_lower(&digest)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpqQuoteFormat {
    TdxGuestV2,
    SevSnpGuestV2,
}

impl PpqQuoteFormat {
    pub fn parse(format: &str) -> Result<Self, PpqError> {
        match format {
            TDX_GUEST_V2_FORMAT => Ok(Self::TdxGuestV2),
            SEV_SNP_GUEST_V2_FORMAT => Ok(Self::SevSnpGuestV2),
            other => Err(evidence(format!(
                "unknown Tinfoil attestation format {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::TdxGuestV2 => TDX_GUEST_V2_FORMAT,
            Self::SevSnpGuestV2 => SEV_SNP_GUEST_V2_FORMAT,
        }
    }

    pub fn cpu_kind(self) -> &'static str {
        match self {
            Self::TdxGuestV2 => "tdx",
            Self::SevSnpGuestV2 => "sev_snp",
        }
    }
}

pub fn quote_shape_is_valid(format: PpqQuoteFormat, quote_len: usize) -> bool {
    match format {
        PpqQuoteFormat::SevSnpGuestV2 => quote_len == REPORT_BYTES,
        PpqQuoteFormat::TdxGuestV2 => quote_len >= MIN_QUOTE_BYTES,
    }
}

#[derive(Clone, Debug)]
pub struct PpqCertificateFacts {
    pub der: Vec<u8>,
    pub spki_sha256: String,
    pub dns_sans: Vec<String>,
}

fn pem_to_certificate_der(pem: &str) -> Result<Vec<u8>, PpqError> {
    let encoded = pem
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|value| value.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or_else(|| evidence("invalid PPQ certificate PEM"))?;
    base64::engine::general_purpose::STANDARD
        .decode(
            encoded
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<String>(),
        )
        .map_err(|error| evidence(format!("invalid PPQ certificate PEM: {error}")))
}

pub fn parse_enclave_certificate(pem: &str) -> Result<PpqCertificateFacts, PpqError> {
    let der = pem_to_certificate_der(pem)?;

    let cert =
        x509_cert::Certificate::from_der(&der).map_err(|error| certificate(error.to_string()))?;
    let mut san = None;
    for ext in cert.tbs_certificate().extensions().into_iter().flatten() {
        if ext.extn_id.to_string() == "2.5.29.17" {
            if san.is_some() {
                return Err(evidence("duplicate certificate SAN extension"));
            }
            san = Some(
                SubjectAltName::from_der(ext.extn_value.as_bytes())
                    .map_err(|error| certificate(error.to_string()))?,
            );
        }
    }
    let san = san.ok_or_else(|| evidence("PPQ certificate has no SAN"))?;
    let dns_sans: Vec<String> = san
        .0
        .iter()
        .filter_map(|name| match name {
            GeneralName::DnsName(name) => Some(name.as_str().to_owned()),
            _ => None,
        })
        .collect();
    let spki_sha256 = certificate_spki_sha256_hex_from_cert(&cert)?;

    Ok(PpqCertificateFacts {
        der,
        spki_sha256,
        dns_sans,
    })
}

pub fn certificate_spki_sha256_hex(cert_der: &[u8]) -> Result<String, PpqError> {
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|error| certificate(error.to_string()))?;
    certificate_spki_sha256_hex_from_cert(&cert)
}

fn certificate_spki_sha256_hex_from_cert(
    cert: &x509_cert::Certificate,
) -> Result<String, PpqError> {
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|error| certificate(error.to_string()))?;
    Ok(hex_lower(&Sha256::digest(&spki_der)))
}

/// Chunked DNS SANs have the form `<two-digit index><base32>.<prefix>.<rest>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SanChunkRules {
    pub prefix_is_second_label: bool,
    pub require_contiguous_indices: bool,
    pub require_canonical_padding: bool,
}

pub const CANONICAL_SAN_CHUNKS: SanChunkRules = SanChunkRules {
    prefix_is_second_label: true,
    require_contiguous_indices: true,
    require_canonical_padding: true,
};
pub const SPARSE_SAN_CHUNKS: SanChunkRules = SanChunkRules {
    prefix_is_second_label: false,
    require_contiguous_indices: false,
    require_canonical_padding: false,
};

pub fn decode_san_chunks(
    names: &[impl AsRef<str>],
    prefix: &str,
    rules: SanChunkRules,
) -> Result<Vec<u8>, PpqError> {
    let infix = format!(".{prefix}.");
    let mut chunks: Vec<(usize, &str)> = Vec::new();
    for name in names {
        let name = name.as_ref();
        let mut labels = name.split('.');
        let first = labels.next().unwrap_or("");
        let contributes = if rules.prefix_is_second_label {
            labels
                .next()
                .is_some_and(|label| label.eq_ignore_ascii_case(prefix))
        } else {
            name.contains(&infix)
        };
        if !contributes {
            continue;
        }
        let index = if rules.require_contiguous_indices {
            let bytes = first.as_bytes();
            if bytes.len() < 3 || !bytes[0].is_ascii_digit() || !bytes[1].is_ascii_digit() {
                return Err(evidence("invalid PPQ SAN chunk index"));
            }
            usize::from((bytes[0] - b'0') * 10 + (bytes[1] - b'0'))
        } else {
            match first.get(..2).and_then(|digits| digits.parse::<u32>().ok()) {
                Some(index) => index as usize,
                None => continue,
            }
        };
        chunks.push((index, &first[2..]));
    }
    chunks.sort_by_key(|(index, _)| *index);
    let encoded: String = chunks.iter().map(|(_, chunk)| *chunk).collect();
    if rules.require_contiguous_indices {
        if chunks.is_empty() || chunks.iter().enumerate().any(|(i, (index, _))| *index != i) {
            return Err(evidence("missing or duplicate PPQ SAN chunks"));
        }
    } else if encoded.is_empty() {
        return Err(certificate(format!(
            "PPQ enclave certificate missing {prefix} SAN"
        )));
    }

    let mut output = Vec::new();
    let mut bits = 0u32;
    let mut count = 0;
    for character in encoded.chars() {
        let normalized = character.to_ascii_uppercase();
        let value = match normalized {
            'A'..='Z' => normalized as u8 - b'A',
            '2'..='7' => normalized as u8 - b'2' + 26,
            _ if rules.require_contiguous_indices => {
                return Err(evidence("invalid PPQ SAN base32"))
            }
            _ => {
                return Err(certificate(format!(
                    "Invalid PPQ certificate base32 character {normalized:?}"
                )))
            }
        };
        bits = (bits << 5) | u32::from(value);
        count += 5;
        if count >= 8 {
            count -= 8;
            output.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    if rules.require_canonical_padding && (count >= 5 || bits != 0) {
        return Err(evidence("invalid PPQ SAN base32 padding"));
    }
    Ok(output)
}

pub fn dns_name_matches(pattern: &str, domain: &str) -> bool {
    if pattern.eq_ignore_ascii_case(domain) {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some((label, rest)) = domain.split_once('.') {
            return !label.is_empty() && rest.eq_ignore_ascii_case(suffix);
        }
    }
    false
}

pub fn domain_matches_sans(sans: &[String], expected_domain: &str) -> bool {
    let parent = expected_domain
        .split_once('.')
        .map(|(_, rest)| rest)
        .unwrap_or(expected_domain);

    sans.iter().any(|san| {
        san == expected_domain
            || san
                .strip_prefix("*.")
                .is_some_and(|wildcard| wildcard == parent && expected_domain != parent)
    })
}

/// The domain is put in a probe URL: no port, path, credentials or IP literal may pass.
pub fn router_domain_is_bare_dns(domain: &str) -> bool {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    };
    let numeric_host = domain
        .rsplit('.')
        .next()
        .is_some_and(|label| label.starts_with(|c: char| c.is_ascii_digit()));
    !(domain.len() > 253
        || !domain.contains('.')
        || numeric_host
        || domain.parse::<std::net::IpAddr>().is_ok()
        || !domain.split('.').all(label_ok))
}

/// The HPKE key is the second half of `report_data`; an all-zero half means no key is bound.
pub fn hpke_key_from_report_data(report_data_hex: &str) -> Option<String> {
    if report_data_hex.len() < 128 {
        return None;
    }
    let hpke = report_data_hex[64..128].to_string();
    if hpke.chars().all(|c| c == '0') {
        None
    } else {
        Some(hpke)
    }
}

pub fn report_data_binding(spki_sha256_hex: &str, hpke_public_key: &[u8]) -> String {
    let mut expected = String::with_capacity(spki_sha256_hex.len() + hpke_public_key.len() * 2);
    expected.push_str(spki_sha256_hex);
    for byte in hpke_public_key {
        expected.push_str(&format!("{byte:02x}"));
    }
    expected
}

pub fn appraise_router_key(
    live_leaf_spki_sha256: Option<&str>,
    enclave_spki_sha256: &str,
    report_data_hex: &str,
) -> (Option<bool>, Option<bool>) {
    let Some(leaf) = live_leaf_spki_sha256 else {
        return (None, None);
    };
    let cert_chain_trusted = Some(leaf == enclave_spki_sha256);
    let router_tls_live = report_data_hex.get(..64).map(|attested| leaf == attested);
    (cert_chain_trusted, router_tls_live)
}

#[derive(Clone, Debug)]
pub struct MonitorCertificateBinding {
    pub domain_matches: bool,
    pub hpke_matches: bool,
    pub attestation_hash_matches: bool,
    pub spki_sha256: String,
}

/// Looser than `authenticate_ppq_bundle`: duplicate SAN extensions are ignored, and sparse chunk
/// indices and non-canonical base32 padding are accepted.
pub fn appraise_monitor_certificate(
    cert_pem: &str,
    expected_domain: &str,
    attestation_format: &str,
    attestation_body: &str,
    expected_hpke_key: &str,
) -> Result<MonitorCertificateBinding, PpqError> {
    let der = pem_to_certificate_der(cert_pem)
        .map_err(|error| certificate(format!("Failed to parse PPQ enclave cert PEM: {error}")))?;
    let cert = x509_cert::Certificate::from_der(&der).map_err(|error| {
        certificate(format!("Failed to parse PPQ enclave certificate: {error}"))
    })?;
    let spki_sha256 = certificate_spki_sha256_hex_from_cert(&cert).map_err(|error| {
        certificate(format!(
            "Failed to hash PPQ enclave certificate key: {error}"
        ))
    })?;

    let mut sans = Vec::new();
    for ext in cert.tbs_certificate().extensions().into_iter().flatten() {
        if ext.extn_id.to_string() == "2.5.29.17" {
            if let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) {
                sans = san
                    .0
                    .iter()
                    .filter_map(|name| match name {
                        GeneralName::DnsName(name) => Some(name.as_str().to_owned()),
                        _ => None,
                    })
                    .collect();
                break;
            }
        }
    }
    if sans.is_empty() {
        return Err(certificate(
            "PPQ enclave certificate has no DNS Subject Alternative Names",
        ));
    }

    let domain_matches = domain_matches_sans(&sans, expected_domain);
    let hpke_public_key = decode_san_chunks(&sans, "hpke", SPARSE_SAN_CHUNKS)?;
    let hpke_hex = hex_lower(&hpke_public_key);
    let hatt_bytes = decode_san_chunks(&sans, "hatt", SPARSE_SAN_CHUNKS)?;
    let cert_attestation_hash = String::from_utf8(hatt_bytes)
        .map_err(|error| certificate(format!("Invalid PPQ attestation hash SAN utf8: {error}")))?;
    let computed_attestation_hash = attestation_document_hash(attestation_format, attestation_body);

    Ok(MonitorCertificateBinding {
        domain_matches,
        hpke_matches: hpke_hex == expected_hpke_key,
        attestation_hash_matches: cert_attestation_hash == computed_attestation_hash,
        spki_sha256,
    })
}

#[derive(Clone, Debug)]
pub struct PpqFacts {
    pub domain: String,
    pub format: PpqQuoteFormat,
    pub quote: Vec<u8>,
    pub certificate_der: Vec<u8>,
    pub spki_sha256: String,
    pub dns_sans: Vec<String>,
    pub hpke_public_key: Vec<u8>,
    pub attestation_hash: Vec<u8>,
    pub attestation_doc_hash: String,
    pub domain_matches: bool,
    pub vcek: Vec<u8>,
    pub vcek_present: bool,
    pub digest: Option<String>,
    pub sigstore_bundle_present: bool,
}

/// Does not verify the quote signature or the Sigstore bundle; wrong bindings are findings.
pub fn authenticate_ppq_bundle(bundle: &PpqBundle) -> Result<PpqFacts, PpqError> {
    let doc = &bundle.attestation_report;
    let format = PpqQuoteFormat::parse(&doc.format)?;
    let quote =
        tinfoil::decode_attestation_body(&doc.body, tinfoil::SDK_LIMITS).map_err(body_error)?;
    if !quote_shape_is_valid(format, quote.len()) {
        return Err(evidence(match format {
            PpqQuoteFormat::SevSnpGuestV2 => "invalid PPQ SNP report length",
            PpqQuoteFormat::TdxGuestV2 => "invalid PPQ TDX quote length",
        }));
    }

    let certificate = parse_enclave_certificate(&bundle.enclave_cert)?;
    let names: Vec<&str> = certificate.dns_sans.iter().map(String::as_str).collect();
    let domain_matches = !bundle.domain.is_empty()
        && names
            .iter()
            .any(|name| dns_name_matches(name, &bundle.domain));
    let hpke_public_key = decode_san_chunks(&names, "hpke", CANONICAL_SAN_CHUNKS)?;
    let attestation_hash = decode_san_chunks(&names, "hatt", CANONICAL_SAN_CHUNKS)?;
    let attestation_doc_hash = attestation_document_hash(&doc.format, &doc.body);
    let vcek = base64::engine::general_purpose::STANDARD
        .decode(bundle.vcek.as_deref().unwrap_or(""))
        .map_err(|error| evidence(format!("invalid PPQ VCEK: {error}")))?;

    Ok(PpqFacts {
        domain: bundle.domain.clone(),
        format,
        quote,
        certificate_der: certificate.der,
        spki_sha256: certificate.spki_sha256,
        dns_sans: certificate.dns_sans,
        hpke_public_key,
        attestation_hash,
        attestation_doc_hash,
        domain_matches,
        vcek,
        vcek_present: bundle.vcek.is_some(),
        digest: bundle.digest.clone(),
        sigstore_bundle_present: bundle.sigstore_bundle.is_some(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpqFinding {
    DomainMismatch,
    HpkeKeyInvalid,
    AttestationHashMismatch,
    EmptyVcek,
    MissingVcekField,
    MissingDigest,
    MissingSigstoreBundle,
    UnsupportedFormat,
}

impl PpqFinding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::DomainMismatch => "domain-mismatch",
            Self::HpkeKeyInvalid => "hpke-key-invalid",
            Self::AttestationHashMismatch => "attestation-hash-mismatch",
            Self::EmptyVcek => "empty-vcek",
            Self::MissingVcekField => "missing-vcek-field",
            Self::MissingDigest => "missing-digest",
            Self::MissingSigstoreBundle => "missing-sigstore-bundle",
            Self::UnsupportedFormat => "unsupported-format",
        }
    }
}

impl fmt::Display for PpqFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::DomainMismatch => "PPQ certificate domain mismatch",
            Self::HpkeKeyInvalid => "PPQ HPKE key must be 32 bytes",
            Self::AttestationHashMismatch => "PPQ certificate attestation hash mismatch",
            Self::EmptyVcek => "empty PPQ VCEK",
            Self::MissingVcekField => "PPQ bundle is missing the vcek field",
            Self::MissingDigest => "PPQ bundle is missing the digest field",
            Self::MissingSigstoreBundle => "PPQ bundle is missing the sigstoreBundle field",
            Self::UnsupportedFormat => "unsupported PPQ attestation format",
        };
        f.write_str(message)
    }
}

pub fn appraise_ppq_facts(facts: &PpqFacts) -> Vec<PpqFinding> {
    let mut findings = Vec::new();
    if !facts.domain_matches {
        findings.push(PpqFinding::DomainMismatch);
    }
    if facts.hpke_public_key.len() != 32 {
        findings.push(PpqFinding::HpkeKeyInvalid);
    }
    if facts.attestation_hash != facts.attestation_doc_hash.as_bytes() {
        findings.push(PpqFinding::AttestationHashMismatch);
    }
    if facts.format == PpqQuoteFormat::SevSnpGuestV2 && facts.vcek.is_empty() {
        findings.push(PpqFinding::EmptyVcek);
    }
    if !facts.vcek_present {
        findings.push(PpqFinding::MissingVcekField);
    }
    if facts.digest.is_none() {
        findings.push(PpqFinding::MissingDigest);
    }
    if !facts.sigstore_bundle_present {
        findings.push(PpqFinding::MissingSigstoreBundle);
    }
    if facts.format != PpqQuoteFormat::SevSnpGuestV2 {
        findings.push(PpqFinding::UnsupportedFormat);
    }
    findings
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpqQuoteFinding {
    CertificateSpkiMismatch,
    FormatOrHardwareMismatch,
    ReportDataMismatch,
}

impl PpqQuoteFinding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::CertificateSpkiMismatch => "certificate-spki-mismatch",
            Self::FormatOrHardwareMismatch => "format-or-hardware-mismatch",
            Self::ReportDataMismatch => "report-data-mismatch",
        }
    }
}

impl fmt::Display for PpqQuoteFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::CertificateSpkiMismatch => "PPQ certificate SPKI does not match parsed SPKI",
            Self::FormatOrHardwareMismatch => {
                "PPQ quote verifier returned the wrong format or hardware"
            }
            Self::ReportDataMismatch => {
                "PPQ quote report_data does not bind certificate SPKI and HPKE key"
            }
        };
        f.write_str(message)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn appraise_ppq_quote_binding(
    enclave_certificate_der: &[u8],
    parsed_spki_sha256: &str,
    hpke_public_key: &[u8],
    parsed_format: &str,
    parsed_cpu_kind: &str,
    verified_format: &str,
    verified_cpu_kind: &str,
    verified_report_data: &str,
) -> Result<Vec<PpqQuoteFinding>, PpqError> {
    let mut findings = Vec::new();
    if !certificate_spki_sha256_hex(enclave_certificate_der)?
        .eq_ignore_ascii_case(parsed_spki_sha256)
    {
        findings.push(PpqQuoteFinding::CertificateSpkiMismatch);
    }
    if verified_format != parsed_format || verified_cpu_kind != parsed_cpu_kind {
        findings.push(PpqQuoteFinding::FormatOrHardwareMismatch);
    }
    let expected = report_data_binding(parsed_spki_sha256, hpke_public_key);
    if !verified_report_data.eq_ignore_ascii_case(&expected) {
        findings.push(PpqQuoteFinding::ReportDataMismatch);
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_shape_rules() {
        assert!(quote_shape_is_valid(PpqQuoteFormat::SevSnpGuestV2, 1184));
        assert!(!quote_shape_is_valid(PpqQuoteFormat::SevSnpGuestV2, 1183));
        assert!(quote_shape_is_valid(PpqQuoteFormat::TdxGuestV2, 48));
        assert!(!quote_shape_is_valid(PpqQuoteFormat::TdxGuestV2, 47));
    }

    #[test]
    fn strict_chunks_require_contiguous_indices() {
        let names = ["00mzxw6.hpke.example", "01mztwq2lk.hpke.example"];
        assert!(decode_san_chunks(&names, "hpke", CANONICAL_SAN_CHUNKS).is_ok());
        let sparse = [
            "00mzxw6.hpke.example".to_string(),
            "05mztwq2lk.hpke.example".to_string(),
        ];
        let sparse_refs: Vec<&str> = sparse.iter().map(String::as_str).collect();
        assert!(decode_san_chunks(&sparse_refs, "hpke", CANONICAL_SAN_CHUNKS).is_err());
        assert!(decode_san_chunks(&sparse, "hpke", SPARSE_SAN_CHUNKS).is_ok());
    }

    #[test]
    fn domain_rules() {
        assert!(dns_name_matches("*.example.com", "a.example.com"));
        assert!(!dns_name_matches("*.example.com", "a.b.example.com"));
        assert!(domain_matches_sans(
            &["*.example.com".to_string()],
            "a.example.com"
        ));
        assert!(!domain_matches_sans(
            &["*.example.com".to_string()],
            "a.b.example.com"
        ));
    }

    #[test]
    fn router_domain_rule_matches_sdk() {
        assert!(router_domain_is_bare_dns("inference.tinfoil.sh"));
        for bad in [
            "",
            "localhost",
            "inference.tinfoil.sh:8443",
            "inference.tinfoil.sh/path",
            "127.0.0.1",
            "0x7f.1",
            "0177.0.0.1",
            "inference.tinfoil.123",
        ] {
            assert!(!router_domain_is_bare_dns(bad), "{bad:?}");
        }
    }

    #[test]
    fn hpke_from_report_data() {
        let report_data = format!("{}{}", "aa".repeat(32), "bb".repeat(32));
        assert_eq!(
            hpke_key_from_report_data(&report_data).as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        let zero = format!("{}{}", "aa".repeat(32), "00".repeat(32));
        assert_eq!(hpke_key_from_report_data(&zero), None);
        assert_eq!(hpke_key_from_report_data("short"), None);
    }

    #[test]
    fn router_key_appraisal_facts() {
        let report_data = format!("{}{}", "aa".repeat(32), "bb".repeat(32));
        assert_eq!(
            appraise_router_key(
                Some("aa".repeat(32).as_str()),
                &"cc".repeat(32),
                &report_data
            ),
            (Some(false), Some(true))
        );
        assert_eq!(appraise_router_key(None, "cc", &report_data), (None, None));
    }
}
