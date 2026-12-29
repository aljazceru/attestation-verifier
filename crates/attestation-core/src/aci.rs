//! Offline ACI v1 report parsing, canonicalization, authentication and appraisal.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;

use crate::dstack::{hex_decode, hex_encode, invalid, Result};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PublicKeyMaterial {
    pub algo: String,
    #[serde(rename = "public_key")]
    pub public_key_hex: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct KeyedPublicKey {
    pub key_id: String,
    pub algo: String,
    #[serde(rename = "public_key")]
    pub public_key_hex: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct TlsPublicKey {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(rename = "spki_sha256")]
    pub spki_sha256_hex: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WorkloadIdentity {
    pub public_key: PublicKeyMaterial,
    pub subject: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct KeysetEpoch {
    pub version: u64,
    pub not_after: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WorkloadKeyset {
    pub workload_identity: WorkloadIdentity,
    pub keyset_epoch: KeysetEpoch,
    pub receipt_signing_keys: Vec<KeyedPublicKey>,
    pub e2ee_public_keys: Vec<KeyedPublicKey>,
    pub tls_public_keys: Vec<TlsPublicKey>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct KeysetEndorsement {
    pub algo: String,
    #[serde(rename = "value")]
    pub value_hex: String,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct SourceProvenance {
    pub repo_url: Option<String>,
    pub repo_commit: Option<String>,
    pub image_digest: Option<String>,
    pub image_provenance: Option<Value>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Freshness {
    pub fetched_at: u64,
    pub stale_after: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AttestationEnvelope {
    pub vendor: String,
    pub tee_type: String,
    pub workload_keyset: WorkloadKeyset,
    #[serde(rename = "report_data")]
    pub report_data_hex: String,
    pub keyset_endorsement: KeysetEndorsement,
    #[serde(default)]
    pub source_provenance: SourceProvenance,
    pub freshness: Freshness,
    pub evidence: Value,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ServiceCapabilities {
    #[serde(default)]
    pub supported_e2ee_versions: Vec<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AttestationReport {
    pub api_version: String,
    pub workload_id: String,
    pub workload_keyset_digest: String,
    pub attestation: AttestationEnvelope,
    #[serde(default)]
    pub service_capabilities: ServiceCapabilities,
}

pub fn parse(bytes: &[u8]) -> Result<AttestationReport> {
    Ok(serde_json::from_slice::<AttestationReport>(bytes)?)
}

pub fn canonicalize(input: &Value) -> Result<Vec<u8>> {
    fn write_string(out: &mut Vec<u8>, value: &str) {
        out.push(b'"');
        for ch in value.chars() {
            match ch {
                '"' => out.extend_from_slice(b"\\\""),
                '\\' => out.extend_from_slice(b"\\\\"),
                '\u{8}' => out.extend_from_slice(b"\\b"),
                '\u{9}' => out.extend_from_slice(b"\\t"),
                '\u{a}' => out.extend_from_slice(b"\\n"),
                '\u{c}' => out.extend_from_slice(b"\\f"),
                '\u{d}' => out.extend_from_slice(b"\\r"),
                ch if (ch as u32) < 0x20 => {
                    out.extend_from_slice(format!("\\u{:04x}", ch as u32).as_bytes())
                }
                ch => {
                    let mut b = [0; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
                }
            }
        }
        out.push(b'"');
    }
    fn number(out: &mut Vec<u8>, n: &Number) -> Result<()> {
        if let Some(v) = n.as_i64() {
            out.extend_from_slice(v.to_string().as_bytes());
            return Ok(());
        }
        if let Some(v) = n.as_u64() {
            out.extend_from_slice(v.to_string().as_bytes());
            return Ok(());
        }
        Err(invalid(
            "ACI canonical JSON does not permit floating-point values",
        ))
    }
    fn object(out: &mut Vec<u8>, object: &Map<String, Value>) -> Result<()> {
        let mut keys = object.keys().collect::<Vec<_>>();
        keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        out.push(b'{');
        for (i, key) in keys.iter().enumerate() {
            if i > 0 {
                out.push(b',')
            }
            write_string(out, key);
            out.push(b':');
            value(out, &object[*key])?;
        }
        out.push(b'}');
        Ok(())
    }
    fn value(out: &mut Vec<u8>, v: &Value) -> Result<()> {
        match v {
            Value::Null => out.extend_from_slice(b"null"),
            Value::Bool(v) => out.extend_from_slice(if *v { b"true" } else { b"false" }),
            Value::Number(n) => number(out, n)?,
            Value::String(s) => write_string(out, s),
            Value::Array(a) => {
                out.push(b'[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(b',')
                    }
                    value(out, v)?;
                }
                out.push(b']')
            }
            Value::Object(o) => object(out, o)?,
        }
        Ok(())
    }
    let mut out = Vec::new();
    value(&mut out, input)?;
    Ok(out)
}

fn canonical_sha256(value: &Value) -> Result<[u8; 32]> {
    Ok(Sha256::digest(canonicalize(value)?).into())
}
pub fn workload_id(identity: &WorkloadIdentity) -> Result<String> {
    let value = serde_json::to_value(&identity.public_key)?;
    Ok(format!("sha256:{}", hex_encode(&canonical_sha256(&value)?)))
}
pub fn workload_keyset_digest(keyset: &WorkloadKeyset) -> Result<String> {
    let value = serde_json::to_value(keyset)?;
    Ok(format!("sha256:{}", hex_encode(&canonical_sha256(&value)?)))
}
pub fn report_data(
    workload_id: &str,
    workload_keyset_digest: &str,
    nonce: Option<&str>,
) -> Result<[u8; 32]> {
    canonical_sha256(
        &serde_json::json!({"purpose":"aci.report_data.v1","workload_id":workload_id,"workload_keyset_digest":workload_keyset_digest,"nonce":nonce}),
    )
}
pub fn keyset_endorsement_payload(keyset: &WorkloadKeyset) -> Result<Vec<u8>> {
    canonicalize(
        &serde_json::json!({"purpose":"aci.keyset.endorsement.v1","workload_keyset_digest":workload_keyset_digest(keyset)?}),
    )
}

fn verify_keyset_endorsement(
    identity: &PublicKeyMaterial,
    payload: &[u8],
    signature: &[u8],
) -> bool {
    match identity.algo.as_str() {
        "ecdsa-secp256k1" => {
            use k256::ecdsa::signature::Verifier;
            let Ok(public) = hex_decode(&identity.public_key_hex) else {
                return false;
            };
            let Ok(key) = k256::ecdsa::VerifyingKey::from_sec1_bytes(&public) else {
                return false;
            };
            let Ok(sig) = k256::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            key.verify(payload, &sig).is_ok()
        }
        "ed25519" => {
            let Ok(public) = hex_decode(&identity.public_key_hex) else {
                return false;
            };
            let Ok(public) = <[u8; 32]>::try_from(public.as_slice()) else {
                return false;
            };
            let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&public) else {
                return false;
            };
            let Ok(sig) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            key.verify_strict(payload, &ed25519_dalek::Signature::from_bytes(&sig))
                .is_ok()
        }
        _ => false,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ReportBindingFacts {
    pub computed_workload_id: String,
    pub computed_keyset_digest: String,
    pub expected_report_data_hex: String,
    pub workload_id_matches: bool,
    pub keyset_digest_matches: bool,
    pub report_data_matches: bool,
    pub endorsement_algorithm_matches: bool,
    pub endorsement_signature_valid: bool,
    pub freshness_valid: bool,
    pub keyset_epoch_valid: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    UnsupportedApiVersion { actual: String },
    WorkloadIdMismatch,
    KeysetDigestMismatch,
    ReportDataMismatch,
    EndorsementAlgorithmMismatch,
    EndorsementSignatureInvalid,
    OutsideFreshnessWindow,
    KeysetEpochExpired,
    MalformedReportDataHex,
    MalformedEndorsementSignatureHex,
}
impl Finding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedApiVersion { .. } => "unsupported-api-version",
            Self::WorkloadIdMismatch => "workload-id-mismatch",
            Self::KeysetDigestMismatch => "keyset-digest-mismatch",
            Self::ReportDataMismatch => "report-data-mismatch",
            Self::EndorsementAlgorithmMismatch => "endorsement-algorithm-mismatch",
            Self::EndorsementSignatureInvalid => "endorsement-signature-invalid",
            Self::OutsideFreshnessWindow => "outside-freshness-window",
            Self::KeysetEpochExpired => "keyset-epoch-expired",
            Self::MalformedReportDataHex => "malformed-report-data-hex",
            Self::MalformedEndorsementSignatureHex => "malformed-endorsement-signature-hex",
        }
    }
}
impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}

pub fn appraise_report_binding(
    report: &AttestationReport,
    nonce: &str,
    now_secs: u64,
) -> Result<(ReportBindingFacts, Vec<Finding>)> {
    let computed_id = workload_id(&report.attestation.workload_keyset.workload_identity)?;
    let computed_digest = workload_keyset_digest(&report.attestation.workload_keyset)?;
    let expected = report_data(&computed_id, &computed_digest, Some(nonce))?;
    let reported = hex_decode(&report.attestation.report_data_hex);
    let identity = &report
        .attestation
        .workload_keyset
        .workload_identity
        .public_key;
    let signature = hex_decode(&report.attestation.keyset_endorsement.value_hex);
    let payload = keyset_endorsement_payload(&report.attestation.workload_keyset)?;
    let freshness = &report.attestation.freshness;
    let facts = ReportBindingFacts {
        computed_workload_id: computed_id.clone(),
        computed_keyset_digest: computed_digest.clone(),
        expected_report_data_hex: hex_encode(&expected),
        workload_id_matches: computed_id == report.workload_id,
        keyset_digest_matches: computed_digest == report.workload_keyset_digest,
        report_data_matches: reported.as_ref().is_ok_and(|v| v.as_slice() == expected),
        endorsement_algorithm_matches: report.attestation.keyset_endorsement.algo == identity.algo,
        endorsement_signature_valid: signature
            .as_ref()
            .is_ok_and(|s| verify_keyset_endorsement(identity, &payload, s)),
        freshness_valid: now_secs >= freshness.fetched_at && now_secs < freshness.stale_after,
        keyset_epoch_valid: now_secs < report.attestation.workload_keyset.keyset_epoch.not_after,
    };
    let mut findings = Vec::new();
    if report.api_version != "aci/1" {
        findings.push(Finding::UnsupportedApiVersion {
            actual: report.api_version.clone(),
        })
    }
    if !facts.workload_id_matches {
        findings.push(Finding::WorkloadIdMismatch)
    }
    if !facts.keyset_digest_matches {
        findings.push(Finding::KeysetDigestMismatch)
    }
    if reported.is_err() {
        findings.push(Finding::MalformedReportDataHex)
    } else if !facts.report_data_matches {
        findings.push(Finding::ReportDataMismatch)
    }
    if !facts.endorsement_algorithm_matches {
        findings.push(Finding::EndorsementAlgorithmMismatch)
    }
    if signature.is_err() {
        findings.push(Finding::MalformedEndorsementSignatureHex)
    } else if !facts.endorsement_signature_valid {
        findings.push(Finding::EndorsementSignatureInvalid)
    }
    if !facts.freshness_valid {
        findings.push(Finding::OutsideFreshnessWindow)
    }
    if !facts.keyset_epoch_valid {
        findings.push(Finding::KeysetEpochExpired)
    }
    Ok((facts, findings))
}

pub fn normalize_domain(domain: &str) -> Option<String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    (!domain.is_empty()
        && !domain.contains(['/', ':', '=', ','])
        && !domain.chars().any(char::is_whitespace))
    .then_some(domain)
}
pub fn selected_tls_binding(report: &AttestationReport, expected_domain: &str) -> Result<String> {
    let expected = normalize_domain(expected_domain)
        .ok_or_else(|| invalid("invalid expected ACI TLS domain"))?;
    let binding = report
        .attestation
        .evidence
        .get("downstream_tls_binding")
        .ok_or_else(|| invalid("ACI report has no selected downstream TLS binding"))?;
    let domain = binding
        .get("domain")
        .and_then(Value::as_str)
        .and_then(normalize_domain)
        .ok_or_else(|| invalid("ACI downstream TLS binding has an invalid domain"))?;
    if domain != expected {
        return Err(invalid("ACI downstream TLS domain mismatch"));
    }
    let spki = binding
        .get("spki_sha256")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| invalid("ACI downstream TLS binding has an invalid SPKI digest"))?;
    if !report
        .attestation
        .workload_keyset
        .tls_public_keys
        .iter()
        .any(|key| {
            key.domain.as_deref().and_then(normalize_domain).as_deref() == Some(expected.as_str())
                && key.spki_sha256_hex.eq_ignore_ascii_case(&spki)
        })
    {
        return Err(invalid(
            "ACI selected TLS binding is not present in the attested keyset",
        ));
    }
    Ok(spki)
}
fn normalize_secp256k1_public_key(value: &str) -> Option<Vec<u8>> {
    let mut decoded = hex_decode(value.trim_start_matches("0x")).ok()?;
    if decoded.len() == 64 {
        decoded.insert(0, 0x04)
    }
    (decoded.len() == 65 && decoded[0] == 0x04).then_some(decoded)
}
pub fn legacy_signer_matches_keyset(
    keyset: &WorkloadKeyset,
    signing_public_key: &str,
    signing_address: &str,
) -> bool {
    let Some(key) = normalize_secp256k1_public_key(signing_public_key) else {
        return false;
    };
    if !keyset.e2ee_public_keys.iter().any(|k| {
        matches!(
            k.algo.as_str(),
            "ecdsa" | "ecdsa-secp256k1" | "secp256k1-aes-256-gcm-hkdf-sha256"
        ) && normalize_secp256k1_public_key(&k.public_key_hex).as_deref() == Some(key.as_slice())
    }) {
        return false;
    }
    let digest = Keccak256::digest(&key[1..]);
    format!("0x{}", hex_encode(&digest[12..])).eq_ignore_ascii_case(signing_address)
}
