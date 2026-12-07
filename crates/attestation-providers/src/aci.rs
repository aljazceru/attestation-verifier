//! Attested Confidential Inference (ACI v1) report validation.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;

use crate::error::VerifyError;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedReportBinding {
    pub workload_id: String,
    pub workload_keyset_digest: String,
    pub report_data: [u8; 32],
}

#[derive(Clone, Debug, Serialize)]
pub struct EndpointVerification {
    pub workload_id: String,
    pub workload_keyset_digest: String,
    pub vendor: String,
    pub tee_type: String,
    pub tls_domain: String,
    pub tls_spki_sha256: String,
    pub tls_matches_live_endpoint: bool,
    pub e2ee_public_keys: Vec<KeyedPublicKey>,
}

pub fn canonicalize(value: &Value) -> Result<Vec<u8>, VerifyError> {
    fn write_string(out: &mut Vec<u8>, value: &str) {
        out.push(b'"');
        for character in value.chars() {
            match character {
                '"' => out.extend_from_slice(b"\\\""),
                '\\' => out.extend_from_slice(b"\\\\"),
                '\u{0008}' => out.extend_from_slice(b"\\b"),
                '\u{0009}' => out.extend_from_slice(b"\\t"),
                '\u{000A}' => out.extend_from_slice(b"\\n"),
                '\u{000C}' => out.extend_from_slice(b"\\f"),
                '\u{000D}' => out.extend_from_slice(b"\\r"),
                character if (character as u32) < 0x20 => {
                    out.extend_from_slice(format!("\\u{:04x}", character as u32).as_bytes())
                }
                character => {
                    let mut encoded = [0u8; 4];
                    out.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
                }
            }
        }
        out.push(b'"');
    }

    fn write_number(out: &mut Vec<u8>, number: &Number) -> Result<(), VerifyError> {
        if let Some(value) = number.as_i64() {
            out.extend_from_slice(value.to_string().as_bytes());
            return Ok(());
        }
        if let Some(value) = number.as_u64() {
            out.extend_from_slice(value.to_string().as_bytes());
            return Ok(());
        }
        Err(VerifyError::Decode {
            reason: "ACI canonical JSON does not permit floating-point values".to_string(),
        })
    }

    fn utf16_compare(left: &str, right: &str) -> std::cmp::Ordering {
        left.encode_utf16().cmp(right.encode_utf16())
    }

    fn write_object(out: &mut Vec<u8>, object: &Map<String, Value>) -> Result<(), VerifyError> {
        let mut keys = object.keys().collect::<Vec<_>>();
        keys.sort_by(|left, right| utf16_compare(left, right));
        out.push(b'{');
        for (index, key) in keys.iter().enumerate() {
            if index > 0 {
                out.push(b',');
            }
            write_string(out, key);
            out.push(b':');
            write_value(out, &object[*key])?;
        }
        out.push(b'}');
        Ok(())
    }

    fn write_value(out: &mut Vec<u8>, value: &Value) -> Result<(), VerifyError> {
        match value {
            Value::Null => out.extend_from_slice(b"null"),
            Value::Bool(value) => out.extend_from_slice(if *value { b"true" } else { b"false" }),
            Value::Number(number) => write_number(out, number)?,
            Value::String(value) => write_string(out, value),
            Value::Array(values) => {
                out.push(b'[');
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    write_value(out, value)?;
                }
                out.push(b']');
            }
            Value::Object(object) => write_object(out, object)?,
        }
        Ok(())
    }

    let mut output = Vec::with_capacity(256);
    write_value(&mut output, value)?;
    Ok(output)
}

fn canonical_sha256(value: &Value) -> Result<[u8; 32], VerifyError> {
    let canonical = canonicalize(value)?;
    Ok(Sha256::digest(canonical).into())
}

pub fn workload_id(identity: &WorkloadIdentity) -> Result<String, VerifyError> {
    let value =
        serde_json::to_value(&identity.public_key).map_err(|error| VerifyError::Decode {
            reason: format!("ACI workload identity serialization failed: {error}"),
        })?;
    Ok(format!("sha256:{}", hex::encode(canonical_sha256(&value)?)))
}

pub fn workload_keyset_digest(keyset: &WorkloadKeyset) -> Result<String, VerifyError> {
    let value = serde_json::to_value(keyset).map_err(|error| VerifyError::Decode {
        reason: format!("ACI workload keyset serialization failed: {error}"),
    })?;
    Ok(format!("sha256:{}", hex::encode(canonical_sha256(&value)?)))
}

pub fn report_data(
    workload_id: &str,
    workload_keyset_digest: &str,
    nonce: Option<&str>,
) -> Result<[u8; 32], VerifyError> {
    canonical_sha256(&serde_json::json!({
        "purpose": "aci.report_data.v1",
        "workload_id": workload_id,
        "workload_keyset_digest": workload_keyset_digest,
        "nonce": nonce,
    }))
}

pub fn keyset_endorsement_payload(keyset: &WorkloadKeyset) -> Result<Vec<u8>, VerifyError> {
    canonicalize(&serde_json::json!({
        "purpose": "aci.keyset.endorsement.v1",
        "workload_keyset_digest": workload_keyset_digest(keyset)?,
    }))
}

fn verify_keyset_endorsement(
    identity: &PublicKeyMaterial,
    payload: &[u8],
    signature: &[u8],
) -> bool {
    match identity.algo.as_str() {
        "ecdsa-secp256k1" => {
            use k256::ecdsa::signature::Verifier;
            let Ok(public_key) = hex::decode(&identity.public_key_hex) else {
                return false;
            };
            let Ok(verifying_key) = k256::ecdsa::VerifyingKey::from_sec1_bytes(&public_key) else {
                return false;
            };
            let Ok(signature) = k256::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            verifying_key.verify(payload, &signature).is_ok()
        }
        "ed25519" => {
            let Ok(public_key) = hex::decode(&identity.public_key_hex) else {
                return false;
            };
            let Ok(public_key) = <[u8; 32]>::try_from(public_key.as_slice()) else {
                return false;
            };
            let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(&public_key) else {
                return false;
            };
            let Ok(signature) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            verifying_key
                .verify_strict(payload, &ed25519_dalek::Signature::from_bytes(&signature))
                .is_ok()
        }
        _ => false,
    }
}

pub fn validate_report_binding(
    report: &AttestationReport,
    nonce: &str,
    now_secs: u64,
) -> Result<ValidatedReportBinding, VerifyError> {
    if report.api_version != "aci/1" {
        return Err(VerifyError::Policy {
            reason: format!("Unsupported ACI API version: {}", report.api_version),
        });
    }

    let computed_workload_id = workload_id(&report.attestation.workload_keyset.workload_identity)?;
    if computed_workload_id != report.workload_id {
        return Err(VerifyError::Policy {
            reason: "ACI workload_id does not match the workload identity key".to_string(),
        });
    }

    let computed_keyset_digest = workload_keyset_digest(&report.attestation.workload_keyset)?;
    if computed_keyset_digest != report.workload_keyset_digest {
        return Err(VerifyError::Policy {
            reason: "ACI workload_keyset_digest does not match the keyset".to_string(),
        });
    }

    let expected_report_data =
        report_data(&computed_workload_id, &computed_keyset_digest, Some(nonce))?;
    let reported_report_data =
        hex::decode(&report.attestation.report_data_hex).map_err(|error| VerifyError::Decode {
            reason: format!("Invalid ACI report_data hex: {error}"),
        })?;
    if reported_report_data.as_slice() != expected_report_data {
        return Err(VerifyError::Policy {
            reason: "ACI report_data does not bind the expected nonce and keyset".to_string(),
        });
    }

    let identity = &report
        .attestation
        .workload_keyset
        .workload_identity
        .public_key;
    if report.attestation.keyset_endorsement.algo != identity.algo {
        return Err(VerifyError::Policy {
            reason: "ACI keyset endorsement algorithm does not match the identity key".to_string(),
        });
    }
    let signature =
        hex::decode(&report.attestation.keyset_endorsement.value_hex).map_err(|error| {
            VerifyError::Decode {
                reason: format!("Invalid ACI keyset endorsement signature: {error}"),
            }
        })?;
    let payload = keyset_endorsement_payload(&report.attestation.workload_keyset)?;
    if !verify_keyset_endorsement(identity, &payload, &signature) {
        return Err(VerifyError::Policy {
            reason: "ACI keyset endorsement signature verification failed".to_string(),
        });
    }

    let freshness = &report.attestation.freshness;
    if now_secs < freshness.fetched_at || now_secs >= freshness.stale_after {
        return Err(VerifyError::Policy {
            reason: "ACI attestation report is outside its freshness window".to_string(),
        });
    }
    if now_secs >= report.attestation.workload_keyset.keyset_epoch.not_after {
        return Err(VerifyError::Policy {
            reason: "ACI workload keyset epoch has expired".to_string(),
        });
    }

    Ok(ValidatedReportBinding {
        workload_id: computed_workload_id,
        workload_keyset_digest: computed_keyset_digest,
        report_data: expected_report_data,
    })
}

fn normalize_domain(domain: &str) -> Option<String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    (!domain.is_empty()
        && !domain.contains(['/', ':', '=', ','])
        && !domain.chars().any(char::is_whitespace))
    .then_some(domain)
}

pub fn selected_tls_binding(
    report: &AttestationReport,
    expected_domain: &str,
) -> Result<String, VerifyError> {
    let expected_domain = normalize_domain(expected_domain).ok_or_else(|| VerifyError::Decode {
        reason: format!("Invalid expected ACI TLS domain: {expected_domain}"),
    })?;
    let binding = report
        .attestation
        .evidence
        .get("downstream_tls_binding")
        .ok_or_else(|| VerifyError::Policy {
            reason: "ACI report has no selected downstream TLS binding".to_string(),
        })?;
    let domain = binding
        .get("domain")
        .and_then(Value::as_str)
        .and_then(normalize_domain)
        .ok_or_else(|| VerifyError::Decode {
            reason: "ACI downstream TLS binding has an invalid domain".to_string(),
        })?;
    if domain != expected_domain {
        return Err(VerifyError::Policy {
            reason: format!(
                "ACI downstream TLS domain mismatch: expected {expected_domain}, got {domain}"
            ),
        });
    }
    let spki = binding
        .get("spki_sha256")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| VerifyError::Decode {
            reason: "ACI downstream TLS binding has an invalid SPKI digest".to_string(),
        })?;
    let keyset_contains_binding = report
        .attestation
        .workload_keyset
        .tls_public_keys
        .iter()
        .any(|key| {
            key.domain.as_deref().and_then(normalize_domain).as_deref()
                == Some(expected_domain.as_str())
                && key.spki_sha256_hex.eq_ignore_ascii_case(&spki)
        });
    if !keyset_contains_binding {
        return Err(VerifyError::Policy {
            reason: "ACI selected TLS binding is not present in the attested keyset".to_string(),
        });
    }
    Ok(spki)
}

fn normalize_secp256k1_public_key(value: &str) -> Option<Vec<u8>> {
    let mut decoded = hex::decode(value.trim_start_matches("0x")).ok()?;
    if decoded.len() == 64 {
        decoded.insert(0, 0x04);
    }
    (decoded.len() == 65 && decoded[0] == 0x04).then_some(decoded)
}

pub fn legacy_signer_matches_keyset(
    keyset: &WorkloadKeyset,
    signing_public_key: &str,
    signing_address: &str,
) -> bool {
    let Some(signing_public_key) = normalize_secp256k1_public_key(signing_public_key) else {
        return false;
    };
    let key_is_attested = keyset.e2ee_public_keys.iter().any(|key| {
        matches!(
            key.algo.as_str(),
            "ecdsa" | "ecdsa-secp256k1" | "secp256k1-aes-256-gcm-hkdf-sha256"
        ) && normalize_secp256k1_public_key(&key.public_key_hex).as_deref()
            == Some(signing_public_key.as_slice())
    });
    if !key_is_attested {
        return false;
    }

    let digest = Keccak256::digest(&signing_public_key[1..]);
    let derived_address = format!("0x{}", hex::encode(&digest[12..]));
    derived_address.eq_ignore_ascii_case(signing_address)
}

pub async fn verify_endpoint(
    url: &str,
    expected_domain: &str,
    nonce: &str,
    backend_id: &str,
    policy: &crate::policy::Policy,
) -> Result<EndpointVerification, VerifyError> {
    let parsed_url = reqwest::Url::parse(url).map_err(|error| VerifyError::Decode {
        reason: format!("Invalid ACI endpoint URL: {error}"),
    })?;
    if parsed_url.host_str() != Some(expected_domain) {
        return Err(VerifyError::Policy {
            reason: "ACI endpoint URL does not match the expected domain".to_string(),
        });
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // Identity-bearing attestation fetch: never follow redirects.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| VerifyError::Network {
            reason: format!("Failed to construct ACI HTTP client: {error}"),
        })?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|error| VerifyError::Network {
            reason: format!("ACI attestation request failed: {error}"),
        })?;
    let http_status = response.status();
    let response_status = http_status.as_u16();
    let response_headers = response.headers().clone();
    let body = response
        .bytes()
        .await
        .map_err(|error| VerifyError::Network {
            reason: format!("Failed to read ACI attestation response: {error}"),
        })?;
    crate::evidence::record_http_response(
        "provider-attestation-response",
        url,
        response_status,
        &response_headers,
        &body,
    );
    if !http_status.is_success() {
        return Err(VerifyError::Network {
            reason: format!("ACI attestation endpoint returned HTTP {}", http_status),
        });
    }
    let report: AttestationReport =
        serde_json::from_slice(&body).map_err(|error| VerifyError::Decode {
            reason: format!("Invalid ACI attestation report: {error}"),
        })?;
    let (validated, _tdx) = verify_report(&report, nonce, backend_id, policy).await?;

    let tls_spki = selected_tls_binding(&report, expected_domain)?;
    let live_tls_spki = crate::tls::fetch_tls_fingerprint(expected_domain)
        .await
        .map_err(|error| VerifyError::TlsBinding {
            reason: format!("Failed to fetch live TLS SPKI for {expected_domain}: {error:?}"),
        })?;
    if !live_tls_spki.eq_ignore_ascii_case(&tls_spki) {
        return Err(VerifyError::TlsBinding {
            reason: format!("ACI keyset SPKI does not match live TLS for {expected_domain}"),
        });
    }

    Ok(EndpointVerification {
        workload_id: validated.workload_id,
        workload_keyset_digest: validated.workload_keyset_digest,
        vendor: report.attestation.vendor,
        tee_type: report.attestation.tee_type,
        tls_domain: expected_domain.to_string(),
        tls_spki_sha256: tls_spki,
        tls_matches_live_endpoint: true,
        e2ee_public_keys: report.attestation.workload_keyset.e2ee_public_keys,
    })
}

/// Does not check the live TLS binding.
pub async fn verify_report(
    report: &AttestationReport,
    nonce: &str,
    backend_id: &str,
    policy: &crate::policy::Policy,
) -> Result<(ValidatedReportBinding, crate::tdx::TdxVerificationResult), VerifyError> {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let validated = validate_report_binding(report, nonce, now_secs)?;
    if report.attestation.tee_type != "tdx" {
        return Err(VerifyError::Policy {
            reason: format!("Unsupported ACI TEE type: {}", report.attestation.tee_type),
        });
    }
    let quote = report
        .attestation
        .evidence
        .get("quote")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::Decode {
            reason: "ACI report has no TDX quote".to_string(),
        })?;
    let quote = crate::tdx::decode_quote(quote)?;
    let tdx = crate::tdx::verify_tdx_quote(&quote, None, backend_id, &policy.tdx)
        .await.map_err(VerifyError::hardware_appraisal)?;
    let expected_quote_report_data =
        format!("{}{}", hex::encode(validated.report_data), "00".repeat(32));
    if !tdx
        .report_data
        .eq_ignore_ascii_case(&expected_quote_report_data)
    {
        return Err(VerifyError::Policy {
            reason: "Verified TDX quote does not bind the ACI report_data".to_string(),
        });
    }
    let evidence_report_data = report
        .attestation
        .evidence
        .get("quote_report_data")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::Decode {
            reason: "ACI report has no quote_report_data evidence".to_string(),
        })?;
    if !evidence_report_data.eq_ignore_ascii_case(&tdx.report_data) {
        return Err(VerifyError::Policy {
            reason: "ACI quote_report_data metadata does not match the verified quote".to_string(),
        });
    }

    Ok((validated, tdx))
}

#[cfg(any(test, feature = "test-util"))]
pub mod test_util {
    use k256::ecdsa::{signature::Signer, Signature, SigningKey};
    use sha3::{Digest as _, Keccak256};

    use super::*;

    pub fn fixture(nonce: &str) -> (AttestationReport, String, String) {
        let identity = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let e2ee = SigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
        let identity_public = identity
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let e2ee_public = e2ee
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        let e2ee_address = format!(
            "0x{}",
            hex::encode(&Keccak256::digest(&e2ee_public[1..])[12..])
        );
        let keyset = WorkloadKeyset {
            workload_identity: WorkloadIdentity {
                public_key: PublicKeyMaterial {
                    algo: "ecdsa-secp256k1".to_string(),
                    public_key_hex: hex::encode(identity_public),
                },
                subject: None,
            },
            keyset_epoch: KeysetEpoch {
                version: 1,
                not_after: 2_000,
            },
            receipt_signing_keys: Vec::new(),
            e2ee_public_keys: vec![KeyedPublicKey {
                key_id: "e2ee".to_string(),
                algo: "secp256k1-aes-256-gcm-hkdf-sha256".to_string(),
                public_key_hex: hex::encode(&e2ee_public),
            }],
            tls_public_keys: vec![TlsPublicKey {
                domain: Some("api.redpill.ai".to_string()),
                spki_sha256_hex: "ab".repeat(32),
            }],
        };
        let workload_id = workload_id(&keyset.workload_identity).unwrap();
        let keyset_digest = workload_keyset_digest(&keyset).unwrap();
        let report_data = report_data(&workload_id, &keyset_digest, Some(nonce)).unwrap();
        let endorsement_payload = keyset_endorsement_payload(&keyset).unwrap();
        let signature: Signature = identity.sign(&endorsement_payload);
        let report = AttestationReport {
            api_version: "aci/1".to_string(),
            workload_id,
            workload_keyset_digest: keyset_digest,
            attestation: AttestationEnvelope {
                vendor: "fixture".to_string(),
                tee_type: "tdx".to_string(),
                workload_keyset: keyset,
                report_data_hex: hex::encode(report_data),
                keyset_endorsement: KeysetEndorsement {
                    algo: "ecdsa-secp256k1".to_string(),
                    value_hex: hex::encode(signature.to_bytes()),
                },
                source_provenance: SourceProvenance::default(),
                freshness: Freshness {
                    fetched_at: 1_000,
                    stale_after: 1_500,
                },
                evidence: serde_json::json!({
                    "downstream_tls_binding": {
                        "domain": "api.redpill.ai",
                        "spki_sha256": "ab".repeat(32),
                    }
                }),
            },
            service_capabilities: ServiceCapabilities::default(),
        };
        (report, hex::encode(e2ee_public), e2ee_address)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::test_util::fixture;
    use super::*;

    #[test]
    fn validates_keyset_nonce_endorsement_and_freshness() {
        let (report, _, _) = fixture("nonce-1");

        let validated = validate_report_binding(&report, "nonce-1", 1_100).unwrap();

        assert_eq!(validated.workload_id, report.workload_id);
        assert!(validate_report_binding(&report, "wrong", 1_100).is_err());
        assert!(validate_report_binding(&report, "nonce-1", 1_500).is_err());
    }

    #[test]
    fn correlates_only_an_attested_legacy_e2ee_signer() {
        let (report, public_key, address) = fixture("nonce-1");

        assert!(legacy_signer_matches_keyset(
            &report.attestation.workload_keyset,
            &public_key,
            &address
        ));
        assert!(!legacy_signer_matches_keyset(
            &report.attestation.workload_keyset,
            &public_key,
            &format!("0x{}", "00".repeat(20))
        ));
    }

    #[test]
    fn selects_only_a_domain_spki_in_the_attested_keyset() {
        let (report, _, _) = fixture("nonce-1");

        assert_eq!(
            selected_tls_binding(&report, "api.redpill.ai").unwrap(),
            "ab".repeat(32)
        );
        assert!(selected_tls_binding(&report, "other.example").is_err());
    }

    #[test]
    fn canonical_json_sorts_object_keys() {
        let value = serde_json::json!({"z": 1, "a": [true, null, "x"]});

        assert_eq!(
            canonicalize(&value).unwrap(),
            br#"{"a":[true,null,"x"],"z":1}"#
        );
    }
}
