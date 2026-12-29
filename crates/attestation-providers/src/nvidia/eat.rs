//! Shared NVIDIA detached EAT appraisal: vendor signatures, every GPU and strict claims.
//! NRAS does the device-root, OCSP and RIM verification; this validates its signed results.

use crate::error::VerifyError;
use attestation_core::nvidia as core_nvidia;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[cfg(test)]
use sha2::{Digest, Sha256};

const NVIDIA_ISSUER: &str = core_nvidia::NVIDIA_NRAS_ISSUER;
const NVIDIA_CLAIMS_VERSION: &str = core_nvidia::NVIDIA_NRAS_CLAIMS_VERSION;
const GPU_NONCE_LEN: usize = 32;
const JWT_MAX_SKEW_SECS: i64 = core_nvidia::NRAS_FUTURE_SKEW_SECS as i64;

pub async fn verify_detached_eat(
    client: &reqwest::Client,
    eat: &str,
    nonce: &[u8; 32],
) -> Result<DetachedEatAppraisal, VerifyError> {
    let jwks = super::fetch_nras_jwks(client)
        .await
        .map_err(|error| VerifyError::Collateral {
            reason: format!("NVIDIA JWKS unavailable: {error}"),
        })?;
    appraise_detached_eat(eat, &jwks, nonce)
}

pub fn appraise_detached_eat(
    eat: &str,
    jwks: &Value,
    nonce: &[u8; 32],
) -> Result<DetachedEatAppraisal, VerifyError> {
    appraise_detached_eat_at(eat, jwks, nonce, chrono::Utc::now().timestamp())
}

#[derive(Debug, Clone, Serialize)]
pub struct DetachedEatAppraisal {
    pub overall_jwt_valid: bool,
    pub issuer_valid: bool,
    pub nonce_matches: bool,
    pub submod_set_consistent: bool,
    pub submod_digests_match: bool,
    pub overall_result: bool,
    pub claims_version: Option<String>,
    pub gpus: Vec<GpuAppraisal>,
    pub failures: Vec<String>,
    pub gaps: Vec<String>,
}

impl DetachedEatAppraisal {
    pub fn appraisal_passed(&self) -> bool {
        self.overall_jwt_valid
            && self.issuer_valid
            && self.nonce_matches
            && self.overall_result
            && self.submod_set_consistent
            && self.submod_digests_match
            && self.failures.is_empty()
            && self.gaps.is_empty()
            && !self.gpus.is_empty()
            && self.gpus.iter().all(|gpu| {
                gpu.jwt_valid && gpu.nonce_matches && gpu.failures.is_empty() && gpu.gaps.is_empty()
            })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GpuAppraisal {
    pub module: String,
    pub jwt_valid: bool,
    pub nonce_matches: bool,
    pub measres_success: bool,
    pub arch_check: Option<bool>,
    pub secure_boot: Option<bool>,
    pub debug_status: Option<String>,
    pub ueid: Option<String>,
    pub driver_version: Option<String>,
    pub vbios_version: Option<String>,
    pub hwmodel: Option<String>,
    pub failures: Vec<String>,
    pub gaps: Vec<String>,
}

pub(crate) fn appraise_detached_eat_at(
    eat_text: &str,
    jwks: &Value,
    expected_nonce: &[u8; GPU_NONCE_LEN],
    now_secs: i64,
) -> Result<DetachedEatAppraisal, VerifyError> {
    let evidence =
        core_nvidia::parse_detached_eat(eat_text).map_err(|error| VerifyError::Decode {
            reason: error.to_string(),
        })?;
    let jwks_text = serde_json::to_string(jwks).map_err(|error| VerifyError::NvidiaJwt {
        reason: format!("NVIDIA JWKS could not be encoded: {error}"),
    })?;
    let core_jwks =
        core_nvidia::NrasJwks::from_json(&jwks_text).map_err(|error| VerifyError::NvidiaJwt {
            reason: error.to_string(),
        })?;
    let facts = core_jwks
        .authenticate(&evidence.overall_token, &evidence.gpu_tokens)
        .map_err(|error| VerifyError::NvidiaJwt {
            reason: error.to_string(),
        })?;

    let expected_nonce_hex = hex::encode(expected_nonce);
    let policy = core_nvidia::NrasAppraisalPolicy {
        expected_nonce: &expected_nonce_hex,
        expected_issuer: NVIDIA_ISSUER,
        expected_claims_version: NVIDIA_CLAIMS_VERSION,
        nonce_case_insensitive: true,
        expiry_grace_secs: JWT_MAX_SKEW_SECS,
        null_measurement_records_fail: true,
        now_secs,
    };
    let findings = core_nvidia::appraise(&facts, &policy);

    if findings.iter().any(legacy_decode_error)
        || malformed_overall_claim_types(&facts.overall.claims)
    {
        return Err(VerifyError::NvidiaJwt {
            reason: "NVIDIA JWT failed required-claim or issuer validation".to_string(),
        });
    }

    let mut failures = Vec::new();
    let mut gaps = Vec::new();
    let mut gpu_messages: BTreeMap<String, (Vec<String>, Vec<String>)> = facts
        .gpus
        .iter()
        .map(|gpu| (gpu.module.clone(), (Vec::new(), Vec::new())))
        .collect();

    for finding in &findings {
        classify_finding(finding, &mut failures, &mut gaps, &mut gpu_messages);
    }

    let mut gpus = Vec::with_capacity(facts.gpus.len());
    for gpu_facts in &facts.gpus {
        let claims = &gpu_facts.claims;
        let text = |key: &str| claims.get(key).and_then(Value::as_str);
        let flag = |key: &str| claims.get(key).and_then(Value::as_bool);
        let (gpu_failures, gpu_gaps) = gpu_messages
            .remove(&gpu_facts.module)
            .unwrap_or_else(|| (Vec::new(), Vec::new()));
        gpus.push(GpuAppraisal {
            module: gpu_facts.module.clone(),
            jwt_valid: true,
            nonce_matches: text("eat_nonce")
                .is_some_and(|nonce| nonce.eq_ignore_ascii_case(&expected_nonce_hex)),
            measres_success: text("measres") == Some("success"),
            arch_check: flag("x-nvidia-gpu-arch-check"),
            secure_boot: flag("secboot"),
            debug_status: text("dbgstat").map(str::to_owned),
            ueid: text("ueid").map(str::to_owned),
            driver_version: text("x-nvidia-gpu-driver-version").map(str::to_owned),
            vbios_version: text("x-nvidia-gpu-vbios-version").map(str::to_owned),
            hwmodel: text("hwmodel").map(str::to_owned),
            failures: gpu_failures,
            gaps: gpu_gaps,
        });
    }

    let overall_claims = &facts.overall.claims;
    let overall_nonce_matches = overall_claims
        .get("eat_nonce")
        .and_then(Value::as_str)
        .is_some_and(|nonce| nonce.eq_ignore_ascii_case(&expected_nonce_hex));
    let nonce_matches =
        overall_nonce_matches && !gpus.is_empty() && gpus.iter().all(|gpu| gpu.nonce_matches);

    let submods = overall_claims.get("submods").and_then(Value::as_object);
    let declared: std::collections::BTreeSet<&str> = submods
        .map(|entries| entries.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let detached: std::collections::BTreeSet<&str> =
        facts.gpus.iter().map(|gpu| gpu.module.as_str()).collect();
    let submod_set_consistent = submods.is_some() && declared == detached;
    let submod_digests_match = submods.is_some()
        && !findings.iter().any(|finding| {
            matches!(
                finding,
                core_nvidia::Finding::SubmodDigestMalformed { .. }
                    | core_nvidia::Finding::SubmodDigestMismatch { .. }
            )
        });

    Ok(DetachedEatAppraisal {
        overall_jwt_valid: true,
        issuer_valid: true,
        nonce_matches,
        submod_set_consistent,
        submod_digests_match,
        overall_result: overall_claims
            .get("x-nvidia-overall-att-result")
            .and_then(Value::as_bool)
            == Some(true),
        claims_version: overall_claims
            .get("x-nvidia-ver")
            .and_then(Value::as_str)
            .map(str::to_owned),
        gpus,
        failures,
        gaps,
    })
}

fn legacy_decode_error(finding: &core_nvidia::Finding) -> bool {
    use core_nvidia::Finding as F;
    matches!(
        finding,
        F::MissingIssuer
            | F::UnexpectedIssuer { .. }
            | F::MissingExp
            | F::MissingNbf
            | F::MalformedTimeClaim { .. }
            | F::GpuMissingExp { .. }
            | F::GpuMalformedTimeClaim { claim: "exp", .. }
    )
}

fn malformed_overall_claim_types(claims: &Value) -> bool {
    fn wrong_type(claims: &Value, key: &str, predicate: impl Fn(&Value) -> bool) -> bool {
        claims.get(key).is_some_and(|value| !predicate(value))
    }
    wrong_type(claims, "iss", Value::is_string)
        || wrong_type(claims, "eat_nonce", Value::is_string)
        || wrong_type(claims, "x-nvidia-ver", Value::is_string)
        || wrong_type(claims, "x-nvidia-overall-att-result", Value::is_boolean)
        || wrong_type(claims, "submods", Value::is_object)
        || wrong_type(claims, "exp", Value::is_i64)
        || wrong_type(claims, "iat", Value::is_i64)
        || wrong_type(claims, "nbf", Value::is_i64)
}

fn classify_finding(
    finding: &core_nvidia::Finding,
    failures: &mut Vec<String>,
    gaps: &mut Vec<String>,
    gpu_messages: &mut BTreeMap<String, (Vec<String>, Vec<String>)>,
) {
    use core_nvidia::Finding as F;

    fn gpu_entry<'a>(
        gpu_messages: &'a mut BTreeMap<String, (Vec<String>, Vec<String>)>,
        module: &str,
    ) -> &'a mut (Vec<String>, Vec<String>) {
        gpu_messages.entry(module.to_string()).or_default()
    }

    match finding {
        F::MissingEatNonce => failures.push("overall token has no eat_nonce".to_string()),
        F::EatNonceMismatch { actual, .. } => failures.push(format!(
            "overall eat_nonce {actual} does not bind the verifier nonce"
        )),
        F::MissingIssuer => failures.push("overall token has no iss claim".to_string()),
        F::UnexpectedIssuer { actual, .. } => {
            failures.push(format!("overall: unexpected issuer {actual:?}"))
        }
        F::MissingClaimsVersion => gaps.push("overall token has no x-nvidia-ver".to_string()),
        F::UnexpectedClaimsVersion { actual, .. } => gaps.push(format!(
            "unrecognized NRAS claims version {actual}; appraisal unproven"
        )),
        F::OverallResultNotTrue { .. } => {
            failures.push("x-nvidia-overall-att-result is not true".to_string())
        }
        F::MissingExp => failures.push("overall: no exp claim".to_string()),
        F::MalformedTimeClaim { claim } => match *claim {
            "exp" => failures.push("overall: no exp claim".to_string()),
            "nbf" => gaps.push("overall: no nbf claim".to_string()),
            _ => gaps.push("overall: no iat claim".to_string()),
        },
        F::Expired { exp } => failures.push(format!("overall: token expired at {exp}")),
        F::NotYetValid { claim, value } => {
            if *claim == "iat" {
                failures.push(format!(
                    "overall: iat {value} is more than {JWT_MAX_SKEW_SECS}s in the future"
                ));
            } else {
                failures.push(format!("overall: {claim} {value} is in the future"));
            }
        }
        F::InconsistentValidityInterval => {
            failures.push("overall: inconsistent JWT validity interval".to_string())
        }
        F::MissingNbf => gaps.push("overall: no nbf claim".to_string()),
        F::MissingIat => gaps.push("overall: no iat claim".to_string()),

        F::MissingSubmods => failures.push("overall token has no submods map".to_string()),
        F::SubmodSetMismatch { declared, detached } => failures.push(format!(
            "detached submodule set {} does not match overall submods {}",
            legacy_set_debug(detached),
            legacy_set_debug(declared)
        )),
        F::SubmodDigestMalformed { module } => failures.push(format!(
            "submodule {module} has a non-SHA-256 or malformed digest"
        )),
        F::SubmodDigestTagNotDigest { .. } => {}
        F::SubmodDigestMismatch { module } => failures.push(format!(
            "submodule {module} digest does not match detached JWT"
        )),
        F::EmptyGpuSet => failures.push("detached EAT contains no GPU claims".to_string()),

        F::GpuMissingEatNonce { module } | F::GpuEatNonceMismatch { module, .. } => {
            gpu_entry(gpu_messages, module).0.push(format!(
                "{module}: eat_nonce does not bind the verifier nonce"
            ));
        }
        F::GpuMissingIssuer { module } => gpu_entry(gpu_messages, module)
            .1
            .push(format!("{module}: no iss claim on detached GPU token")),
        F::GpuUnexpectedIssuer { module, actual, .. } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: unexpected issuer {actual:?}")),
        F::GpuMissingExp { module } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: no exp claim")),
        F::GpuMalformedTimeClaim { module, claim } => match *claim {
            "exp" => gpu_entry(gpu_messages, module)
                .0
                .push(format!("{module}: no exp claim")),
            "nbf" => gpu_entry(gpu_messages, module)
                .1
                .push(format!("{module}: no nbf claim")),
            _ => gpu_entry(gpu_messages, module)
                .1
                .push(format!("{module}: no iat claim")),
        },
        F::GpuExpired { module, exp } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: token expired at {exp}")),
        F::GpuNotYetValid {
            module,
            claim,
            value,
        } => {
            let message = if *claim == "iat" {
                format!("{module}: iat {value} is more than {JWT_MAX_SKEW_SECS}s in the future")
            } else {
                format!("{module}: {claim} {value} is in the future")
            };
            gpu_entry(gpu_messages, module).0.push(message);
        }
        F::GpuInconsistentValidityInterval { module } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: inconsistent JWT validity interval")),
        F::GpuMissingNbf { module } => gpu_entry(gpu_messages, module)
            .1
            .push(format!("{module}: no nbf claim")),
        F::GpuMissingIat { module } => gpu_entry(gpu_messages, module)
            .1
            .push(format!("{module}: no iat claim")),
        F::GpuMeasresNotSuccess { module } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: measres is not success")),
        F::GpuRequiredClaimNotTrue { module, claim } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: {claim} is false")),
        F::GpuRequiredClaimMissing { module, claim } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: {claim} claim missing")),
        F::GpuCertChainMissing { module, chain } => gpu_entry(gpu_messages, module)
            .1
            .push(format!("{module}: {chain} claim missing")),
        F::GpuCertChainRevoked { module, chain } => gpu_entry(gpu_messages, module).0.push(
            format!("{module}: {chain} records a certificate revocation reason"),
        ),
        F::GpuCertChainStatusInvalid {
            module,
            chain,
            status,
        } => gpu_entry(gpu_messages, module).0.push(format!(
            "{module}: {chain} cert-status is {status:?}, not \"valid\""
        )),
        F::GpuCertChainOcspStatusInvalid {
            module,
            chain,
            status,
        } => gpu_entry(gpu_messages, module).0.push(format!(
            "{module}: {chain} ocsp-status is {status:?}, not \"good\""
        )),
        F::GpuCertChainOcspNonceMismatch { module, chain } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: {chain} ocsp nonce does not match")),
        F::GpuCertChainOcspResponseInvalid { module, chain } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: {chain} ocsp response is not valid")),
        F::GpuSecureBootDisabled { module } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: secure boot is disabled (secboot=false)")),
        F::GpuMissingSecboot { module } => gpu_entry(gpu_messages, module)
            .1
            .push(format!("{module}: no secboot claim")),
        F::GpuDebugStatusNotDisabled { module, status } => gpu_entry(gpu_messages, module)
            .0
            .push(format!("{module}: GPU debug status is {status:?}")),
        F::GpuMissingDbgstat { module } => gpu_entry(gpu_messages, module)
            .1
            .push(format!("{module}: no dbgstat claim")),
        F::GpuAttestationWarning { module } => gpu_entry(gpu_messages, module).0.push(format!(
            "{module}: token carries an x-nvidia-attestation-warning"
        )),
        F::GpuMismatchedMeasurementRecords { module } => gpu_entry(gpu_messages, module).0.push(
            format!("{module}: token carries mismatched measurement records"),
        ),

        F::GpuMissingUeid { module } => gaps.push(format!(
            "{module} has no device identity; distinct-device coverage unproven"
        )),
        F::GpuDuplicateUeid { module, .. } => {
            failures.push(format!("{module} duplicates another GPU UEID"))
        }
    }
}

fn legacy_set_debug(values: &[String]) -> String {
    if values.is_empty() {
        return "{}".to_string();
    }
    format!(
        "{{{}}}",
        values
            .iter()
            .map(|value| format!("{value:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

#[cfg(test)]
#[derive(Debug)]
struct ParsedEat {
    overall_jwt: String,
    gpu_jwts: BTreeMap<String, String>,
}

#[cfg(test)]
fn parse_detached_eat(raw: &str) -> Result<ParsedEat, VerifyError> {
    let parsed = core_nvidia::parse_detached_eat(raw).map_err(|error| VerifyError::Decode {
        reason: error.to_string(),
    })?;
    Ok(ParsedEat {
        overall_jwt: parsed.overall_token,
        gpu_jwts: parsed.gpu_tokens,
    })
}

#[cfg(test)]
fn parse_submod_digest(value: &Value) -> Option<[u8; 32]> {
    let tuple = value.as_array()?;
    let digest_pair = tuple.get(1)?.as_array()?;
    if digest_pair.first()?.as_str()? != "SHA-256" {
        return None;
    }
    let bytes = hex::decode(digest_pair.get(1)?.as_str()?).ok()?;
    bytes.try_into().ok()
}

#[cfg(test)]
#[path = "eat_tests.rs"]
mod tests;
