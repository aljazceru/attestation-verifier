//! NVIDIA H100 CC attestation via NRAS.

use attestation_core::nvidia as core_nvidia;
use serde_json;

use crate::error::VerifyError;

pub mod eat;
pub use eat::{verify_detached_eat, DetachedEatAppraisal, GpuAppraisal};

pub(crate) async fn fetch_nras_jwks(
    client: &reqwest::Client,
) -> Result<serde_json::Value, VerifyError> {
    let jwks_resp = client
        .get(NRAS_JWKS_URL)
        .send()
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("JWKS fetch failed: {}", e),
        })?;

    let jwks_http_status = jwks_resp.status();
    let jwks_status = jwks_http_status.as_u16();
    let jwks_headers = jwks_resp.headers().clone();
    let jwks_body = crate::evidence::bounded_response_body(jwks_resp, 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("Failed to read JWKS: {}", e),
        })?;
    crate::evidence::record_http_response(
        "nvidia-nras-jwks",
        NRAS_JWKS_URL,
        jwks_status,
        &jwks_headers,
        &jwks_body,
    );
    if !jwks_http_status.is_success() {
        let reason = format!("JWKS returned HTTP {}", jwks_http_status);
        return Err(nvidia_http_error(jwks_http_status, reason));
    }
    let jwks: serde_json::Value =
        serde_json::from_slice(&jwks_body).map_err(|e| VerifyError::Network {
            reason: format!("Failed to parse JWKS: {}", e),
        })?;

    Ok(jwks)
}

const NRAS_ISSUER: &str = core_nvidia::NVIDIA_NRAS_ISSUER;
const NRAS_ATTEST_URL: &str = "https://nras.attestation.nvidia.com/v4/attest/gpu";
const NRAS_JWKS_URL: &str = "https://nras.attestation.nvidia.com/.well-known/jwks.json";
const NRAS_CLAIMS_VERSION: &str = core_nvidia::NVIDIA_NRAS_CLAIMS_VERSION;

#[derive(Debug, serde::Serialize)]
pub struct NvidiaVerificationResult {
    pub jwt_valid: bool,
    pub issuer_valid: bool,
    pub nonce_matches: bool,
    pub overall_result: String,
    pub eat_nonce: String,
}

pub async fn verify_nvidia(
    nvidia_payload: &str,
    expected_nonce_hex: &str,
    backend_id: &str,
) -> Result<NvidiaVerificationResult, VerifyError> {
    crate::evidence::record_text(
        "nvidia-provider-evidence",
        "application/json",
        None,
        nvidia_payload,
        std::collections::BTreeMap::from([("backend_id".to_string(), backend_id.to_string())]),
    );
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // Identity-bearing evidence fetch: never follow redirects.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;

    let mut arches: Vec<String> = Vec::new();

    if let Ok(payload_json) = serde_json::from_str::<serde_json::Value>(nvidia_payload) {
        if let Some(arch) = payload_json.get("arch").and_then(|v| v.as_str()) {
            arches.push(arch.to_string());
        }
        if let Some(evidence_list) = payload_json.get("evidence_list").and_then(|v| v.as_array()) {
            if let Some(first) = evidence_list.first() {
                if let Some(arch) = first.get("arch").and_then(|v| v.as_str()) {
                    if !arches.contains(&arch.to_string()) {
                        arches.push(arch.to_string());
                    }
                }
            }
        }
    }

    for arch in core_nvidia::MONITOR_NRAS_ARCH_FALLBACKS {
        if !arches.contains(&arch.to_string()) {
            arches.push(arch.to_string());
        }
    }

    let mut last_error = String::new();

    for arch in &arches {
        log::info!("[nvidia] Trying arch={} for {}", arch, backend_id);
        let result = try_nras_attest(
            &client,
            nvidia_payload,
            expected_nonce_hex,
            backend_id,
            arch,
        )
        .await;
        match result {
            Ok(r) => return Ok(r),
            Err(e) => {
                last_error = e.to_string();
                if !last_error.contains("ARCH") && !last_error.contains("arch") {
                    return Err(e);
                }
            }
        }
    }

    Err(VerifyError::NvidiaJwt {
        reason: format!("NRAS rejected all GPU arches: {}", last_error),
    })
}

async fn try_nras_attest(
    client: &reqwest::Client,
    nvidia_payload: &str,
    expected_nonce_hex: &str,
    backend_id: &str,
    arch: &str,
) -> Result<NvidiaVerificationResult, VerifyError> {
    log::info!(
        "[nvidia] Posting evidence to NRAS for {} (arch={})",
        backend_id,
        arch
    );

    let request_payload = build_nras_request_payload(nvidia_payload, expected_nonce_hex, arch)?;

    let nras_resp = client
        .post(NRAS_ATTEST_URL)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .json(&request_payload)
        .send()
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("NRAS request failed: {}", e),
        })?;

    let nras_http_status = nras_resp.status();
    let nras_status = nras_http_status.as_u16();
    let nras_headers = nras_resp.headers().clone();
    let nras_body = crate::evidence::bounded_response_body(nras_resp, 8 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("Failed to read NRAS response: {}", e),
        })?;
    crate::evidence::record_http_response_with_method(
        "nvidia-nras-response",
        NRAS_ATTEST_URL,
        "POST",
        nras_status,
        &nras_headers,
        &nras_body,
    );
    if !nras_http_status.is_success() {
        let body = String::from_utf8_lossy(&nras_body);
        let excerpt = body.chars().take(500).collect::<String>();
        let reason = format!("NRAS returned HTTP {}: {}", nras_http_status, excerpt);
        return Err(nvidia_http_error(nras_http_status, reason));
    }
    let nras_json: serde_json::Value =
        serde_json::from_slice(&nras_body).map_err(|e| VerifyError::Network {
            reason: format!("Failed to parse NRAS response: {}", e),
        })?;

    log::debug!(
        "[nvidia] NRAS response: {}",
        serde_json::to_string_pretty(&nras_json).unwrap_or_default()
    );

    let jwt_token = extract_token_from_eat(&nras_json).ok_or_else(|| VerifyError::NvidiaJwt {
        reason: format!(
            "NRAS response missing valid token. Response: {}",
            serde_json::to_string(&nras_json).unwrap_or_default()
        ),
    })?;

    let jwks = fetch_nras_jwks(client).await?;

    // The picked key is unused: this call only rejects a token whose kid is not in the JWKS.
    let _picked_key = select_jwk_for_token(&jwks, jwt_token)?;
    let jwks_text = serde_json::to_string(&jwks).map_err(|e| VerifyError::NvidiaJwt {
        reason: format!("Failed to encode JWKS: {}", e),
    })?;
    let core_jwks =
        core_nvidia::NrasJwks::from_json(&jwks_text).map_err(|e| VerifyError::NvidiaJwt {
            reason: e.to_string(),
        })?;
    let facts = core_jwks
        .authenticate_overall(jwt_token)
        .map_err(|e| VerifyError::NvidiaJwt {
            reason: format!("JWT verification failed: {}", e),
        })?;

    // Only issuer, expiry, nonce and the overall result are enforced here; the other
    // `appraise_overall` findings are deliberately ignored.
    let policy = core_nvidia::NrasAppraisalPolicy {
        expected_nonce: expected_nonce_hex,
        expected_issuer: NRAS_ISSUER,
        expected_claims_version: NRAS_CLAIMS_VERSION,
        nonce_case_insensitive: false,
        expiry_grace_secs: 60,
        null_measurement_records_fail: true,
        now_secs: chrono::Utc::now().timestamp(),
    };
    let findings = core_nvidia::appraise_overall(&facts, &policy);
    for finding in &findings {
        use core_nvidia::Finding as F;
        let fatal = matches!(
            finding,
            F::MissingIssuer
                | F::UnexpectedIssuer { .. }
                | F::MissingExp
                | F::MalformedTimeClaim { claim: "exp" }
                | F::Expired { .. }
                | F::MissingEatNonce
        );
        if fatal {
            return Err(VerifyError::NvidiaJwt {
                reason: format!("JWT verification failed: {}", finding),
            });
        }
    }

    let claims = &facts.claims;
    let eat_nonce = claims
        .get("eat_nonce")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| VerifyError::NvidiaJwt {
            reason: "JWT verification failed: missing eat_nonce".to_string(),
        })?;

    if eat_nonce != expected_nonce_hex {
        return Err(VerifyError::NonceMismatch {
            expected: expected_nonce_hex.to_string(),
            actual: eat_nonce.to_string(),
        });
    }

    let overall = claims
        .get("x-nvidia-overall-att-result")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !overall {
        return Err(VerifyError::NvidiaJwt {
            reason: "NVIDIA overall attestation result: false".to_string(),
        });
    }

    Ok(NvidiaVerificationResult {
        jwt_valid: true,
        issuer_valid: true,
        nonce_matches: true,
        overall_result: "true".to_string(),
        eat_nonce: eat_nonce.to_string(),
    })
}

fn build_nras_request_payload(
    nvidia_payload: &str,
    expected_nonce_hex: &str,
    arch: &str,
) -> Result<serde_json::Value, VerifyError> {
    let payload = core_nvidia::parse_nras_provider_payload(nvidia_payload.as_bytes())
        .map_err(core_nvidia_error)?;
    core_nvidia::build_nras_attest_request(
        &payload,
        expected_nonce_hex,
        arch,
        NRAS_CLAIMS_VERSION,
        core_nvidia::NrasPayloadShape::EvidenceFieldsOnly,
    )
    .map_err(core_nvidia_error)
}

fn core_nvidia_error(error: core_nvidia::NvidiaError) -> VerifyError {
    match error {
        core_nvidia::NvidiaError::NonceMismatch { expected, actual } => {
            VerifyError::NonceMismatch { expected, actual }
        }
        other => VerifyError::NvidiaJwt {
            reason: other.to_string(),
        },
    }
}

pub(crate) fn payload_has_gpu_evidence(nvidia_payload: &str) -> bool {
    core_nvidia::payload_has_gpu_evidence(nvidia_payload)
}

fn select_jwk_for_token(
    jwks: &serde_json::Value,
    jwt_token: &str,
) -> Result<serde_json::Value, VerifyError> {
    core_nvidia::select_jwk_for_token(jwks, jwt_token).map_err(core_nvidia_error)
}

fn extract_token_from_eat(nras_response: &serde_json::Value) -> Option<&str> {
    core_nvidia::extract_eat_overall_token(nras_response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn unsigned_token_with_kid(kid: &str) -> String {
        let header = serde_json::json!({
            "alg": "RS256",
            "typ": "JWT",
            "kid": kid,
        });
        let encoded_header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).unwrap());
        format!("{}.e30.signature", encoded_header)
    }

    #[test]
    fn selects_nras_jwks_key_by_token_kid() {
        let jwks = serde_json::json!({
            "keys": [
                { "kid": "old", "kty": "RSA" },
                { "kid": "current", "kty": "RSA" }
            ]
        });
        let token = unsigned_token_with_kid("current");

        let selected = select_jwk_for_token(&jwks, &token).unwrap();

        assert_eq!(selected["kid"], "current");
    }

    #[test]
    fn rejects_tokens_when_matching_jwks_kid_is_missing() {
        let jwks = serde_json::json!({
            "keys": [
                { "kid": "old", "kty": "RSA" },
                { "kid": "new", "kty": "RSA" }
            ]
        });
        let token = unsigned_token_with_kid("current");

        let err = select_jwk_for_token(&jwks, &token).unwrap_err();

        assert!(err.to_string().contains("kid current"));
    }

    #[test]
    fn rejects_empty_gpu_evidence_before_calling_nras() {
        let payload = serde_json::json!({
            "nonce": "aabb",
            "arch": "HOPPER",
            "evidence_list": []
        })
        .to_string();

        let err = build_nras_request_payload(&payload, "aabb", "HOPPER").unwrap_err();

        assert!(err.to_string().contains("no GPU evidence"));
    }

    #[test]
    fn rejects_provider_gpu_nonce_mismatch() {
        let payload = serde_json::json!({
            "nonce": "deadbeef",
            "arch": "HOPPER",
            "evidence_list": [{"evidence": "signed-evidence"}]
        })
        .to_string();

        let err = build_nras_request_payload(&payload, "aabb", "HOPPER").unwrap_err();

        assert!(matches!(err, VerifyError::NonceMismatch { .. }));
    }

    #[test]
    fn builds_current_nras_request_from_nonempty_evidence() {
        let payload = serde_json::json!({
            "nonce": "AABB",
            "arch": "HOPPER",
            "evidence_list": [{
                "evidence": "signed-evidence",
                "certificate": "gpu-certificate"
            }]
        })
        .to_string();

        let request = build_nras_request_payload(&payload, "aabb", "HOPPER").unwrap();

        assert_eq!(request["nonce"], "aabb");
        assert_eq!(request["arch"], "HOPPER");
        assert_eq!(request["claims_version"], "3.0");
        assert_eq!(request["evidence_list"].as_array().unwrap().len(), 1);
    }
}

fn nvidia_http_error(status: reqwest::StatusCode, reason: String) -> VerifyError {
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        VerifyError::Network { reason }
    } else {
        VerifyError::NvidiaJwt { reason }
    }
}

#[cfg(test)]
mod http_error_tests {
    use super::nvidia_http_error;

    #[test]
    fn retryable_nvidia_http_errors_are_transient() {
        for code in [429u16, 500, 502, 503] {
            let status = reqwest::StatusCode::from_u16(code).unwrap();
            assert!(
                nvidia_http_error(status, "x".into()).is_transient(),
                "{code}"
            );
        }
        for code in [400u16, 401, 403, 404] {
            let status = reqwest::StatusCode::from_u16(code).unwrap();
            assert!(
                !nvidia_http_error(status, "x".into()).is_transient(),
                "{code}"
            );
        }
    }
}
