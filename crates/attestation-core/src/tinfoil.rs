//! Tinfoil's attestation document (`{format, body}`, base64 + gzip body) and the facts around it.
//! No `authenticate` step here: the quote in the body is verified by the `tdx` and `snp` modules.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;

use crate::{snp::REPORT_BYTES, tdx::MIN_QUOTE_BYTES};

pub const TDX_GUEST_V2_FORMAT: &str = "https://tinfoil.sh/predicate/tdx-guest/v2";
pub const SEV_SNP_GUEST_V2_FORMAT: &str = "https://tinfoil.sh/predicate/sev-snp-guest/v2";

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TinfoilAttestationFormat {
    TdxGuestV2,
    SevSnpGuestV2,
}

impl TinfoilAttestationFormat {
    pub fn parse(format: &str) -> Result<Self, Error> {
        match format {
            TDX_GUEST_V2_FORMAT => Ok(Self::TdxGuestV2),
            SEV_SNP_GUEST_V2_FORMAT => Ok(Self::SevSnpGuestV2),
            other => Err(Error(format!("unknown Tinfoil attestation format {other}"))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::TdxGuestV2 => TDX_GUEST_V2_FORMAT,
            Self::SevSnpGuestV2 => SEV_SNP_GUEST_V2_FORMAT,
        }
    }

    pub fn quote_kind(self) -> &'static str {
        match self {
            Self::TdxGuestV2 => "TDX",
            Self::SevSnpGuestV2 => "SEV-SNP",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TinfoilAttestationDoc {
    pub format: String,
    pub body: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_base64_chars: Option<usize>,
    pub max_decompressed_bytes: usize,
}

pub const SDK_LIMITS: Limits = Limits {
    max_base64_chars: None,
    max_decompressed_bytes: 1024 * 1024,
};
pub const MONITOR_LIMITS: Limits = Limits {
    max_base64_chars: Some(4 * 1024 * 1024),
    max_decompressed_bytes: 16 * 1024 * 1024,
};

#[derive(Debug)]
pub enum BodyError {
    Base64TooLong { limit: usize },
    NotBase64(base64::DecodeError),
    NotGzip(std::io::Error),
    TooLarge { limit: usize },
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Base64TooLong { limit } => {
                write!(
                    f,
                    "attestation body exceeds the {limit}-character base64 limit"
                )
            }
            Self::NotBase64(error) => write!(f, "body is not valid base64: {error}"),
            Self::NotGzip(error) => {
                write!(f, "invalid gzip in Tinfoil attestation body: {error}")
            }
            Self::TooLarge { limit } => {
                write!(f, "Tinfoil attestation body exceeds {limit} bytes")
            }
        }
    }
}

impl std::error::Error for BodyError {}

fn decode_base64_field(field: &str, value: &str) -> Result<Vec<u8>, Error> {
    STANDARD
        .decode(value)
        .map_err(|err| Error(format!("{field} is not valid base64: {err}")))
}

/// Bounded by `limits` so a gzip bomb cannot expand without limit.
pub fn decode_attestation_body(body: &str, limits: Limits) -> Result<Vec<u8>, BodyError> {
    if let Some(limit) = limits.max_base64_chars.filter(|limit| body.len() > *limit) {
        return Err(BodyError::Base64TooLong { limit });
    }
    let compressed = STANDARD.decode(body).map_err(BodyError::NotBase64)?;
    let mut decoder = GzDecoder::new(compressed.as_slice());
    let mut out = Vec::new();
    decoder
        .by_ref()
        .take(limits.max_decompressed_bytes as u64 + 1)
        .read_to_end(&mut out)
        .map_err(BodyError::NotGzip)?;
    if out.len() > limits.max_decompressed_bytes {
        return Err(BodyError::TooLarge {
            limit: limits.max_decompressed_bytes,
        });
    }
    Ok(out)
}

pub fn validate_quote_shape(format: TinfoilAttestationFormat, len: usize) -> Result<(), Error> {
    match format {
        TinfoilAttestationFormat::TdxGuestV2 if len < MIN_QUOTE_BYTES => Err(Error(format!(
            "decoded TDX quote is too short: {len} bytes"
        ))),
        TinfoilAttestationFormat::SevSnpGuestV2 if len != REPORT_BYTES => Err(Error(format!(
            "decoded SEV-SNP report has wrong size: {len} bytes"
        ))),
        _ => Ok(()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveCapture {
    pub attestation_doc: TinfoilAttestationDoc,
    pub attestation_format: TinfoilAttestationFormat,
    pub quote_bytes: Vec<u8>,
}

pub fn parse_live_capture(
    raw_attestation_body_base64: &str,
    limits: Limits,
) -> Result<LiveCapture, Error> {
    let raw = decode_base64_field("raw_attestation_body_base64", raw_attestation_body_base64)?;
    let attestation_doc: TinfoilAttestationDoc = serde_json::from_slice(&raw)
        .map_err(|err| Error(format!("invalid Tinfoil attestation JSON: {err}")))?;
    let attestation_format = TinfoilAttestationFormat::parse(&attestation_doc.format)?;
    let quote_bytes = decode_attestation_body(&attestation_doc.body, limits)
        .map_err(|error| Error(error.to_string()))?;
    validate_quote_shape(attestation_format, quote_bytes.len())?;
    Ok(LiveCapture {
        attestation_doc,
        attestation_format,
        quote_bytes,
    })
}

pub fn bind_release_measurement(
    measurement: &str,
    attestation_format: TinfoilAttestationFormat,
    quote_measurement: &str,
) -> Result<(), Error> {
    if attestation_format != TinfoilAttestationFormat::SevSnpGuestV2 {
        return Err(Error("release measurement requires an SNP quote".into()));
    }
    if measurement.len() != 96 || !measurement.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error("invalid SNP release measurement".into()));
    }
    let actual = quote_measurement
        .strip_prefix("sev-snp:measurement:")
        .ok_or_else(|| Error("invalid quote measurement".into()))?;
    if !actual.eq_ignore_ascii_case(measurement) {
        return Err(Error("quote measurement differs from release".into()));
    }
    Ok(())
}

/// The first 64 hex characters of the report data are the TLS leaf's SPKI SHA-256.
pub fn attested_tls_binding(
    leaf_spki_sha256: Option<&str>,
    report_data: Option<&str>,
) -> Option<bool> {
    let fp = leaf_spki_sha256?;
    let attested = report_data?.get(..64)?;
    Some(fp == attested)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveMeasurements {
    Snp { measurement: String },
    Tdx { rtmr1: String, rtmr2: String },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Measurements {
    pub snp_measurement: Option<String>,
    pub rtmr1: Option<String>,
    pub rtmr2: Option<String>,
}

pub fn measurements(value: &Value) -> Measurements {
    let text = |value: &Value| value.as_str().filter(|s| !s.is_empty()).map(str::to_owned);
    let tdx = &value["tdx_measurement"];
    Measurements {
        snp_measurement: text(&value["snp_measurement"]),
        rtmr1: text(&tdx["rtmr1"]),
        rtmr2: text(&tdx["rtmr2"]),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    MeasurementMissing { field: &'static str },
    MeasurementMismatch { field: &'static str },
    ImageNotDigestPinned(String),
}

impl Finding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MeasurementMissing { .. } => "release-measurement-missing",
            Self::MeasurementMismatch { .. } => "release-measurement-mismatch",
            Self::ImageNotDigestPinned(_) => "image-not-digest-pinned",
        }
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MeasurementMissing { field } => write!(f, "release names no {field}"),
            Self::MeasurementMismatch { field } => write!(f, "release {field} differs"),
            Self::ImageNotDigestPinned(image) => {
                write!(f, "image is not pinned by digest: {image}")
            }
        }
    }
}

pub fn appraise_measurements(release: &Measurements, live: &LiveMeasurements) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut compare = |field: &'static str, expected: &Option<String>, actual: &str| match expected
    {
        None => findings.push(Finding::MeasurementMissing { field }),
        Some(expected) if !expected.eq_ignore_ascii_case(actual) => {
            findings.push(Finding::MeasurementMismatch { field })
        }
        _ => {}
    };
    match live {
        LiveMeasurements::Snp { measurement } => {
            compare("snp_measurement", &release.snp_measurement, measurement)
        }
        LiveMeasurements::Tdx { rtmr1, rtmr2 } => {
            compare("tdx_measurement.rtmr1", &release.rtmr1, rtmr1);
            compare("tdx_measurement.rtmr2", &release.rtmr2, rtmr2);
        }
    }
    findings
}

pub fn release_hash(hash_text: &str) -> Result<String, Error> {
    let value = hash_text.trim();
    if value.len() != 64 || !value.is_ascii() || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error(format!(
            "release hash is not a 64-char hex SHA-256 (got {} chars): {:?}",
            value.chars().count(),
            value.chars().take(16).collect::<String>()
        )));
    }
    Ok(value.to_ascii_lowercase())
}

pub fn release_digest(hash_text: &str, deployment: &[u8]) -> Result<Option<String>, Error> {
    let digest = match release_hash(hash_text) {
        Ok(digest) => digest,
        Err(_) => return Ok(None),
    };
    use sha2::Digest as _;
    let actual: String = sha2::Sha256::digest(deployment)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok((actual == digest).then_some(digest))
}

pub fn config_images(config: &str) -> Vec<String> {
    fn collect(value: &serde_yaml::Value, images: &mut Vec<String>) {
        match value {
            serde_yaml::Value::Mapping(mapping) => {
                for (key, value) in mapping {
                    if key.as_str() == Some("image") {
                        if let Some(image) = value.as_str() {
                            images.push(image.trim().to_owned());
                        }
                    }
                    collect(value, images);
                }
            }
            serde_yaml::Value::Sequence(sequence) => {
                for value in sequence {
                    collect(value, images);
                }
            }
            _ => {}
        }
    }
    let Ok(document) = serde_yaml::from_str::<serde_yaml::Value>(config) else {
        return Vec::new();
    };
    let mut images = Vec::new();
    collect(&document, &mut images);
    images
}

pub fn unpinned_images(images: &[String]) -> Vec<String> {
    images
        .iter()
        .filter(|image| {
            let cleaned = image
                .split('#')
                .next()
                .unwrap_or(image)
                .trim()
                .trim_matches(|c: char| c == '"' || c == '\'');
            let digest_hex: String = cleaned
                .split_once("@sha256:")
                .map(|(_, digest)| {
                    digest
                        .chars()
                        .take_while(|c| c.is_ascii_hexdigit())
                        .collect()
                })
                .unwrap_or_default();
            digest_hex.len() != 64 || digest_hex.chars().all(|c| c == '0')
        })
        .cloned()
        .collect()
}

pub fn router_admission_model_name(model: &str) -> &str {
    model.strip_prefix("private/").unwrap_or(model)
}

pub fn router_model_repo(config_yml: &[u8], model: &str) -> Result<Option<String>, Error> {
    let document: serde_yaml::Value = serde_yaml::from_slice(config_yml)
        .map_err(|e| Error(format!("router config.yml is not parseable YAML: {e}")))?;
    match document
        .get("models")
        .and_then(|models| models.get(model))
        .and_then(|entry| entry.get("repo"))
    {
        None => Ok(None),
        Some(repo) => repo
            .as_str()
            .map(|repo| Some(repo.to_owned()))
            .ok_or_else(|| {
                Error(format!(
                    "router config.yml models.{model}.repo is not a string"
                ))
            }),
    }
}

/// Only 40 lowercase hex characters are safe to embed in a fetch URL.
pub fn is_safe_source_commit(commit: &str) -> bool {
    commit.len() == 40
        && commit
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
