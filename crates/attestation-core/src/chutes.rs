//! Chutes TEE/E2EE evidence checks: `report_data` bindings, relayed evidence shapes, quote text.
//! TDX quote signature and GPU attestation verification stay with the caller.

use crate::tdx::MIN_QUOTE_BYTES;
use crate::tinfoil;
use base64::Engine;
use dcap_qvl::quote::{Quote, Report};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;

/// Relayed evidence items past this many are not appraised.
pub const CHUTES_EVIDENCE_MAX_ITEMS: usize = 32;

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChutesE2eeReportDataBinding {
    Verified,
    InvalidNonce,
    MissingPublicKey,
    ReportDataMismatch,
}

impl ChutesE2eeReportDataBinding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::InvalidNonce => "invalid-nonce",
            Self::MissingPublicKey => "missing-public-key",
            Self::ReportDataMismatch => "report-data-mismatch",
        }
    }
}

impl fmt::Display for ChutesE2eeReportDataBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChutesLiveReportDataBinding {
    Verified,
    InvalidNonce,
    MissingPublicKey,
    InvalidCertificateDigest,
    ReportDataMismatch,
}

impl ChutesLiveReportDataBinding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::InvalidNonce => "invalid-nonce",
            Self::MissingPublicKey => "missing-public-key",
            Self::InvalidCertificateDigest => "invalid-certificate-digest",
            Self::ReportDataMismatch => "report-data-mismatch",
        }
    }
}

impl fmt::Display for ChutesLiveReportDataBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

pub fn expected_report_data_prefix(nonce_hex: &str, e2e_public_key: &str) -> Option<String> {
    if !is_canonical_nonce_hex(nonce_hex) {
        return None;
    }
    if e2e_public_key.is_empty() {
        return None;
    }

    Some(sha256_hex(
        format!("{nonce_hex}{e2e_public_key}").as_bytes(),
    ))
}

pub fn expected_report_data(nonce_hex: &str, e2e_pubkey: &str) -> String {
    sha256_hex(format!("{nonce_hex}{e2e_pubkey}").as_bytes())
}

pub fn provider_nonce(request_nonce: &str) -> String {
    if is_canonical_nonce_hex(request_nonce) {
        return request_nonce.to_ascii_lowercase();
    }

    sha256_hex(format!("confidential-inference.chutes.nonce.v1:{request_nonce}").as_bytes())
}

pub fn verify_e2ee_report_data_binding(
    report_data_hex: &str,
    nonce_hex: &str,
    e2e_public_key: &str,
) -> ChutesE2eeReportDataBinding {
    if !is_canonical_nonce_hex(nonce_hex) {
        return ChutesE2eeReportDataBinding::InvalidNonce;
    }
    if e2e_public_key.is_empty() {
        return ChutesE2eeReportDataBinding::MissingPublicKey;
    }

    let expected = expected_report_data_prefix(nonce_hex, e2e_public_key)
        .expect("nonce and public key were prevalidated");
    if report_data_hex
        .get(..expected.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&expected))
    {
        ChutesE2eeReportDataBinding::Verified
    } else {
        ChutesE2eeReportDataBinding::ReportDataMismatch
    }
}

pub fn verify_chutes_e2ee_report_data_binding(
    report_data_hex: &str,
    nonce_hex: &str,
    e2e_public_key: &str,
) -> ChutesE2eeReportDataBinding {
    verify_e2ee_report_data_binding(report_data_hex, nonce_hex, e2e_public_key)
}

pub fn verify_live_report_data_binding(
    report_data_hex: &str,
    nonce_hex: &str,
    e2e_public_key_base64: &str,
    certificate_spki_sha256_hex: &str,
) -> ChutesLiveReportDataBinding {
    if !is_canonical_nonce_hex(nonce_hex) {
        return ChutesLiveReportDataBinding::InvalidNonce;
    }
    if e2e_public_key_base64.is_empty() {
        return ChutesLiveReportDataBinding::MissingPublicKey;
    }
    if certificate_spki_sha256_hex.len() != 64
        || !certificate_spki_sha256_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return ChutesLiveReportDataBinding::InvalidCertificateDigest;
    }

    let expected_prefix = expected_report_data_prefix(nonce_hex, e2e_public_key_base64)
        .expect("nonce and public key were prevalidated");
    let expected = format!(
        "{}{}",
        expected_prefix,
        certificate_spki_sha256_hex.to_ascii_lowercase()
    );
    if report_data_hex.eq_ignore_ascii_case(&expected) {
        ChutesLiveReportDataBinding::Verified
    } else {
        ChutesLiveReportDataBinding::ReportDataMismatch
    }
}

pub fn verify_chutes_live_report_data_binding(
    report_data_hex: &str,
    nonce_hex: &str,
    e2e_public_key_base64: &str,
    certificate_spki_sha256_hex: &str,
) -> ChutesLiveReportDataBinding {
    verify_live_report_data_binding(
        report_data_hex,
        nonce_hex,
        e2e_public_key_base64,
        certificate_spki_sha256_hex,
    )
}

pub fn chutes_expected_report_data_prefix(nonce_hex: &str, e2e_public_key: &str) -> Option<String> {
    expected_report_data_prefix(nonce_hex, e2e_public_key)
}

pub fn chutes_provider_nonce(request_nonce: &str) -> String {
    provider_nonce(request_nonce)
}

pub fn is_canonical_nonce_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Weaker than `verify_e2ee_report_data_binding`: the nonce is not validated.
pub fn report_data_binds_key_and_nonce(
    report_data_hex: &str,
    nonce_hex: &str,
    e2e_pubkey: &str,
) -> bool {
    let expected = expected_report_data(nonce_hex, e2e_pubkey);
    report_data_hex.len() >= expected.len() && report_data_hex[..expected.len()] == expected
}

pub fn report_data_binds_with_validated_nonce(
    report_data_hex: &str,
    nonce_hex: &str,
    e2e_pubkey: &str,
) -> bool {
    if e2e_pubkey.is_empty() || !is_canonical_nonce_hex(nonce_hex) {
        return false;
    }
    let expected = expected_report_data(nonce_hex, e2e_pubkey);
    report_data_hex.len() >= expected.len() && report_data_hex[..expected.len()] == expected
}

pub fn binding_is_fresh(
    report_data_hex: &str,
    response_nonce: &str,
    expected_nonce: &str,
    e2e_pubkey: &str,
) -> bool {
    response_nonce.eq_ignore_ascii_case(expected_nonce)
        && report_data_binds_with_validated_nonce(report_data_hex, response_nonce, e2e_pubkey)
}

#[derive(Clone, Debug, Deserialize)]
pub struct ChutesRelayItem {
    #[serde(default)]
    pub tee_type: Option<String>,
    pub quote: String,
    #[serde(default)]
    pub gpu_evidence: Vec<Value>,
    pub instance_id: String,
    #[serde(default)]
    pub certificate: Option<String>,
}

pub fn is_evidence_relay(value: &Value) -> bool {
    value
        .get("evidence")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .is_some_and(|item| {
            item.get("quote").is_some_and(Value::is_string)
                && item.get("instance_id").is_some_and(Value::is_string)
        })
}

/// Items missing required fields are skipped, not treated as an error.
pub fn evidence_relay_items(value: &Value) -> Vec<ChutesRelayItem> {
    value
        .get("evidence")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| serde_json::from_value(item.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Clone, Debug, Deserialize)]
pub struct ChutesOwnNonceItem {
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub e2e_pubkey: Option<String>,
    #[serde(default, alias = "quote_b64")]
    pub intel_quote: Option<String>,
    #[serde(default)]
    pub gpu_evidence: Vec<Value>,
}

pub fn is_own_nonce_instances(value: &Value) -> bool {
    if value.get("attestation_type").and_then(Value::as_str) != Some("chutes") {
        return false;
    }
    value
        .get("all_attestations")
        .and_then(Value::as_array)
        .is_some_and(|items| {
            !items.is_empty()
                && items.iter().all(|item| {
                    ["nonce", "intel_quote"].iter().all(|key| {
                        item.get(key)
                            .and_then(Value::as_str)
                            .is_some_and(|value| !value.trim().is_empty())
                    })
                })
                && ["nonce", "e2e_pubkey", "intel_quote"].iter().all(|key| {
                    items[0]
                        .get(key)
                        .and_then(Value::as_str)
                        .is_some_and(|value| !value.trim().is_empty())
                })
        })
}

pub fn own_nonce_items(value: &Value) -> Vec<ChutesOwnNonceItem> {
    value
        .get("all_attestations")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| serde_json::from_value(item.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

pub fn relayed_nonce(value: &Value) -> Option<String> {
    ["request_nonce", "nonce"]
        .iter()
        .find_map(|key| value.get(key).and_then(Value::as_str).map(str::to_owned))
        .or_else(|| {
            value
                .get("all_attestations")
                .and_then(Value::as_array)
                .and_then(|items| items.first())
                .and_then(|item| {
                    ["request_nonce", "nonce"]
                        .iter()
                        .find_map(|key| item.get(key).and_then(Value::as_str).map(str::to_owned))
                })
        })
}

pub fn bounded_items<T>(items: &[T]) -> &[T] {
    &items[..items.len().min(CHUTES_EVIDENCE_MAX_ITEMS)]
}

pub fn choose_relay_item<'a>(
    items: &'a [ChutesRelayItem],
    pubkeys: Option<&std::collections::HashMap<String, String>>,
) -> Option<&'a ChutesRelayItem> {
    items
        .iter()
        .find(|item| pubkeys.is_some_and(|keys| keys.contains_key(&item.instance_id)))
        .or_else(|| items.first())
}

pub fn redpill_chutes_candidate_score(
    binds_nonce: bool,
    binds_key: bool,
    gpu_verified: bool,
    has_gpu: bool,
) -> u8 {
    (binds_nonce as u8) * 8 + (binds_key as u8) * 4 + (gpu_verified as u8) * 2 + (has_gpu as u8)
}

/// Candidates are `(binds_key, binds_nonce, has_gpu, gpu_verified)`; the first highest score wins.
pub fn redpill_chutes_best_index(candidates: &[(bool, bool, bool, bool)]) -> Option<usize> {
    let mut best: Option<(usize, u8)> = None;
    for (index, &(binds_key, binds_nonce, has_gpu, gpu_verified)) in candidates.iter().enumerate() {
        let score = redpill_chutes_candidate_score(binds_nonce, binds_key, gpu_verified, has_gpu);
        let best_score = best.map(|(_, score)| score).unwrap_or(0);
        if best.is_none() || score > best_score {
            best = Some((index, score));
        }
        if binds_nonce && gpu_verified {
            break;
        }
    }
    best.map(|(index, _)| index)
}

#[derive(Clone, Debug, Deserialize)]
pub struct ChutesPublicChute {
    pub chute_id: String,
    pub name: String,
    #[serde(default)]
    pub tee: bool,
}

pub const CHUTES_PUBLIC_LIST_MAX_ITEMS: usize = 5000;

pub fn chutes_public_list_within_bounds(items: usize) -> bool {
    items <= CHUTES_PUBLIC_LIST_MAX_ITEMS
}

#[derive(Clone, Debug, Deserialize)]
pub struct ChutesPublicList {
    pub items: Vec<ChutesPublicChute>,
}

pub fn normalize_model_for_chutes(model: &str) -> String {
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

pub fn normalize_chute_name(name: &str) -> String {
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

pub fn match_chutes_chute<'a>(
    model: &str,
    chutes: &'a [ChutesPublicChute],
) -> Option<&'a ChutesPublicChute> {
    let normalized_model = normalize_model_for_chutes(model);
    let mut matches = chutes
        .iter()
        .filter(|chute| chute.tee && normalize_chute_name(&chute.name) == normalized_model);
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

/// Wider than Tinfoil's caps because relayed Chutes evidence lists ride inside this body.
pub const NANOGPT_BODY_B64_MAX_BYTES: usize = 8 * 1024 * 1024;
pub const NANOGPT_BODY_MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

pub fn decode_nanogpt_body(body: &str) -> Result<Vec<u8>, String> {
    tinfoil::decode_attestation_body(
        body,
        tinfoil::Limits {
            max_base64_chars: Some(NANOGPT_BODY_B64_MAX_BYTES),
            max_decompressed_bytes: NANOGPT_BODY_MAX_DECOMPRESSED_BYTES,
        },
    )
    .map_err(|error| match error {
        tinfoil::BodyError::Base64TooLong { limit } => {
            format!("NanoGPT attestation body exceeds the {limit}-byte limit")
        }
        tinfoil::BodyError::NotBase64(error) => {
            format!("Invalid base64 in NanoGPT attestation body: {error}")
        }
        tinfoil::BodyError::NotGzip(error) => {
            format!("Invalid gzip in NanoGPT attestation body: {error}")
        }
        tinfoil::BodyError::TooLarge { limit } => {
            format!("NanoGPT attestation body expands beyond the {limit}-byte limit")
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuoteTextRules {
    pub accept_whitespace_and_0x: bool,
    pub min_bytes: usize,
}

pub const TOLERANT_QUOTE_TEXT: QuoteTextRules = QuoteTextRules {
    accept_whitespace_and_0x: true,
    min_bytes: 0,
};
pub const STRICT_QUOTE_TEXT: QuoteTextRules = QuoteTextRules {
    accept_whitespace_and_0x: false,
    min_bytes: MIN_QUOTE_BYTES,
};

pub fn decode_quote(value: &str, rules: QuoteTextRules) -> Option<Vec<u8>> {
    let hex = if rules.accept_whitespace_and_0x {
        value.trim().strip_prefix("0x").unwrap_or(value.trim())
    } else {
        value
    };
    hex_decode(hex)
        .or_else(|| base64::engine::general_purpose::STANDARD.decode(value).ok())
        .filter(|bytes| bytes.len() >= rules.min_bytes)
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).ok())
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdxQuoteDetails {
    pub tee_measurement: String,
    pub report_data: String,
    pub mr_td: String,
}

fn hex_lower_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn tdx_quote_report_data_hex(quote: &str) -> Option<String> {
    let bytes = decode_quote(quote, TOLERANT_QUOTE_TEXT)?;
    tdx_quote_details(&bytes, ALL_TD_REPORT_VERSIONS)
        .ok()
        .map(|details| details.report_data)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TdxQuoteDetailsError {
    Parse(String),
    NotTdx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TdReportVersions {
    pub accept_td15ex: bool,
}

pub const TD_REPORT_V1_0_AND_V1_5: TdReportVersions = TdReportVersions {
    accept_td15ex: false,
};
pub const ALL_TD_REPORT_VERSIONS: TdReportVersions = TdReportVersions {
    accept_td15ex: true,
};

/// Parses only: quote verification is the caller's job.
pub fn tdx_quote_details(
    quote_bytes: &[u8],
    versions: TdReportVersions,
) -> Result<TdxQuoteDetails, TdxQuoteDetailsError> {
    let quote = Quote::parse(quote_bytes)
        .map_err(|error| TdxQuoteDetailsError::Parse(error.to_string()))?;
    let report = match &quote.report {
        Report::TD10(report) => report,
        Report::TD15(report) => &report.base,
        Report::TD15Ex(report) if versions.accept_td15ex => &report.base.base,
        _ => return Err(TdxQuoteDetailsError::NotTdx),
    };
    let mr_td = hex_lower_bytes(&report.mr_td);
    Ok(TdxQuoteDetails {
        tee_measurement: format!("tdx:mr_td:{mr_td}"),
        report_data: hex_lower_bytes(&report.report_data),
        mr_td,
    })
}

pub fn live_tee_measurement(
    mr_td: &str,
    rtmr0: &str,
    rtmr1: &str,
    rtmr2: &str,
    rtmr3: &str,
) -> String {
    format!("tdx:mr_td:{mr_td}:rtmr0:{rtmr0}:rtmr1:{rtmr1}:rtmr2:{rtmr2}:rtmr3:{rtmr3}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn e2ee_binding_matches_sdk_semantics() {
        let nonce = "11".repeat(32);
        let key = "test-public-key";
        let expected = expected_report_data_prefix(&nonce, key).unwrap();
        let report_data = format!("{expected}{}", "00".repeat(32));
        assert_eq!(
            verify_e2ee_report_data_binding(&report_data, &nonce, key),
            ChutesE2eeReportDataBinding::Verified
        );
        assert_eq!(
            verify_e2ee_report_data_binding(&report_data, &"22".repeat(32), key),
            ChutesE2eeReportDataBinding::ReportDataMismatch
        );
        assert_eq!(
            verify_e2ee_report_data_binding(&report_data, "not-hex", key),
            ChutesE2eeReportDataBinding::InvalidNonce
        );
        assert_eq!(
            verify_e2ee_report_data_binding(&report_data, &nonce, ""),
            ChutesE2eeReportDataBinding::MissingPublicKey
        );
    }

    #[test]
    fn live_binding_covers_key_and_certificate() {
        let nonce = "11".repeat(32);
        let key = "base64-ml-kem-public-key";
        let cert = "22".repeat(32);
        let report_data = format!(
            "{}{cert}",
            expected_report_data_prefix(&nonce, key).unwrap()
        );
        assert_eq!(
            verify_live_report_data_binding(&report_data, &nonce, key, &cert),
            ChutesLiveReportDataBinding::Verified
        );
        assert_eq!(
            verify_live_report_data_binding(&report_data, &nonce, key, &"33".repeat(32)),
            ChutesLiveReportDataBinding::ReportDataMismatch
        );
        assert_eq!(
            verify_live_report_data_binding(&report_data, &nonce, key, "xyz"),
            ChutesLiveReportDataBinding::InvalidCertificateDigest
        );
    }

    #[test]
    fn provider_nonce_rules() {
        let canonical = "AB".repeat(32);
        assert_eq!(provider_nonce(&canonical), "ab".repeat(32));
        let derived = provider_nonce(&"11".repeat(16));
        assert_eq!(derived.len(), 64);
        assert!(derived.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn monitor_binding_variants() {
        let nonce = "33".repeat(32);
        let key = "chutes-test-public-key";
        let report_data = format!("{}tail", expected_report_data(&nonce, key));
        assert!(report_data_binds_key_and_nonce(&report_data, &nonce, key));
        let weird = "not-a-nonce";
        let rd = format!("{}tail", expected_report_data(weird, key));
        assert!(report_data_binds_key_and_nonce(&rd, weird, key));
        assert!(!report_data_binds_with_validated_nonce(&rd, weird, key));
        assert!(binding_is_fresh(
            &report_data,
            &nonce.to_uppercase(),
            &nonce,
            key
        ));
        assert!(!binding_is_fresh(
            &report_data,
            &"44".repeat(32),
            &nonce,
            key
        ));
    }

    #[test]
    fn relay_shape_detection() {
        let relay = json!({
            "evidence": [{
                "tee_type": "tdx",
                "quote": "aGk=",
                "instance_id": "inst-1",
                "gpu_evidence": []
            }],
            "failed_instance_ids": [],
            "excluded_instance_ids": []
        });
        assert!(is_evidence_relay(&relay));
        let items = evidence_relay_items(&relay);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].instance_id, "inst-1");
        assert_eq!(items[0].tee_type.as_deref(), Some("tdx"));
        assert!(!is_evidence_relay(&json!({"evidence": []})));
        assert!(!is_evidence_relay(&json!({"all_attestations": []})));
    }

    #[test]
    fn own_nonce_shape_detection() {
        let own = json!({
            "attestation_type": "chutes",
            "all_attestations": [{
                "instance_id": "i1",
                "nonce": "33".repeat(32),
                "e2e_pubkey": "key",
                "intel_quote": "aGk=",
                "gpu_evidence": []
            }]
        });
        assert!(is_own_nonce_instances(&own));
        let items = own_nonce_items(&own);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].e2e_pubkey.as_deref(), Some("key"));
        assert_eq!(
            relayed_nonce(&own).as_deref(),
            Some("33".repeat(32).as_str())
        );
        assert!(!is_own_nonce_instances(&json!({
            "attestation_type": "chutes",
            "all_attestations": [{"nonce": "x"}]
        })));
        assert!(!is_own_nonce_instances(&json!({
            "attestation_type": "dstack",
            "all_attestations": [{"nonce": "x", "intel_quote": "q", "e2e_pubkey": "k"}]
        })));
    }

    #[test]
    fn chute_matching() {
        let chutes = vec![
            ChutesPublicChute {
                chute_id: "c1".into(),
                name: "acme/GLM-5.1-TEE".into(),
                tee: true,
            },
            ChutesPublicChute {
                chute_id: "c2".into(),
                name: "acme/GLM-5.1".into(),
                tee: false,
            },
            ChutesPublicChute {
                chute_id: "c3".into(),
                name: "other/glm-5.1-tee".into(),
                tee: true,
            },
        ];
        assert!(match_chutes_chute("TEE/glm-5.1:thinking", &chutes).is_none());
        let only = vec![ChutesPublicChute {
            chute_id: "c1".into(),
            name: "acme/GLM-5.1-TEE".into(),
            tee: true,
        }];
        let found = match_chutes_chute("glm-5.1", &only).unwrap();
        assert_eq!(found.chute_id, "c1");
        assert_eq!(normalize_chute_name("acme/GLM-5.1-TEE"), "glm-5.1");
        assert_eq!(normalize_model_for_chutes("TEE/Foo:thinking"), "foo");
    }

    #[test]
    fn decode_quote_hex_and_base64() {
        assert_eq!(
            decode_quote("0x0102", TOLERANT_QUOTE_TEXT).unwrap(),
            vec![1, 2]
        );
        assert_eq!(
            decode_quote("aGk=", TOLERANT_QUOTE_TEXT).unwrap(),
            b"hi".to_vec()
        );
        assert!(decode_quote("not hex or b64!!!", TOLERANT_QUOTE_TEXT).is_none());
    }
}
