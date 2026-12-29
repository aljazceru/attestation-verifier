//! NVIDIA GPU attestation through NRAS (NVIDIA Remote Attestation Service).
//! `authenticate` checks signatures only: issuer, nonce and time claims are `appraise` findings.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const NVIDIA_NRAS_ISSUER: &str = "https://nras.attestation.nvidia.com";
pub const NVIDIA_NRAS_CLAIMS_VERSION: &str = "3.0";

pub const NRAS_FUTURE_SKEW_SECS: u64 = 60;

pub const REQUIRED_GPU_CLAIMS: [&str; 16] = [
    "x-nvidia-gpu-arch-check",
    "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
    "x-nvidia-gpu-attestation-report-parsed",
    "x-nvidia-gpu-attestation-report-nonce-match",
    "x-nvidia-gpu-attestation-report-signature-verified",
    "x-nvidia-gpu-driver-rim-fetched",
    "x-nvidia-gpu-driver-rim-schema-validated",
    "x-nvidia-gpu-driver-rim-signature-verified",
    "x-nvidia-gpu-driver-rim-version-match",
    "x-nvidia-gpu-driver-rim-measurements-available",
    "x-nvidia-gpu-vbios-rim-fetched",
    "x-nvidia-gpu-vbios-rim-schema-validated",
    "x-nvidia-gpu-vbios-rim-signature-verified",
    "x-nvidia-gpu-vbios-rim-version-match",
    "x-nvidia-gpu-vbios-rim-measurements-available",
    "x-nvidia-gpu-vbios-index-no-conflict",
];

pub const REQUIRED_GPU_CERT_CHAINS: [&str; 3] = [
    "x-nvidia-gpu-attestation-report-cert-chain",
    "x-nvidia-gpu-driver-rim-cert-chain",
    "x-nvidia-gpu-vbios-rim-cert-chain",
];

#[derive(Debug, thiserror::Error)]
pub enum NvidiaError {
    #[error("{0}")]
    Malformed(String),
    #[error("NRAS {module} token: {reason}")]
    GpuToken { module: String, reason: String },
    #[error("NVIDIA provider nonce does not match the verifier nonce")]
    NonceMismatch { expected: String, actual: String },
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, NvidiaError>;

fn malformed(reason: impl Into<String>) -> NvidiaError {
    NvidiaError::Malformed(reason.into())
}

#[derive(Clone, Debug)]
pub struct NrasJwks {
    jwks: Value,
}

impl NrasJwks {
    pub fn from_json(jwks_json: &str) -> Result<Self> {
        let jwks: Value = serde_json::from_str(jwks_json)?;
        validate_jwks_shape(&jwks)?;
        Ok(Self { jwks })
    }

    pub fn has_key(&self, kid: &str) -> bool {
        select_jwk(&self.jwks, kid).is_ok()
    }

    pub fn authenticate_overall(&self, token: &str) -> Result<NrasTokenFacts> {
        let (key_id, claims) = verify_jwt_signature(token, &self.jwks)?;
        Ok(NrasTokenFacts { key_id, claims })
    }

    /// Does not check that `gpu_tokens` is the set the overall token signs: `appraise` does.
    pub fn authenticate(
        &self,
        overall_token: &str,
        gpu_tokens: &BTreeMap<String, String>,
    ) -> Result<NrasFacts> {
        let overall = self.authenticate_overall(overall_token)?;
        let mut gpus = Vec::with_capacity(gpu_tokens.len());
        for (module, token) in gpu_tokens {
            let (key_id, claims) =
                verify_jwt_signature(token, &self.jwks).map_err(|error| NvidiaError::GpuToken {
                    module: module.clone(),
                    reason: error.to_string(),
                })?;
            gpus.push(NrasGpuFacts {
                module: module.clone(),
                key_id,
                token: token.clone(),
                claims,
            });
        }
        Ok(NrasFacts { overall, gpus })
    }
}

pub fn nras_token_key_id(token: &str) -> Option<String> {
    let header = base64url_decode(token.split('.').next()?, "JWT header").ok()?;
    let header: Value = serde_json::from_slice(&header).ok()?;
    header
        .get("kid")
        .and_then(Value::as_str)
        .filter(|kid| !kid.is_empty())
        .map(str::to_owned)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NrasTokenFacts {
    pub key_id: String,
    pub claims: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NrasGpuFacts {
    pub module: String,
    pub key_id: String,
    pub token: String,
    pub claims: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NrasFacts {
    pub overall: NrasTokenFacts,
    pub gpus: Vec<NrasGpuFacts>,
}

/// The detached EAT as NRAS returns it: `[["JWT", <overall>], {"GPU-0": <jwt>, ...}]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NrasEvidence {
    pub overall_token: String,
    pub gpu_tokens: BTreeMap<String, String>,
}

pub fn parse_detached_eat(raw: &str) -> Result<NrasEvidence> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|e| malformed(format!("NVIDIA detached EAT is not JSON: {e}")))?;
    let elements = value
        .as_array()
        .ok_or_else(|| malformed("NVIDIA detached EAT is not a JSON array".to_string()))?;
    if elements.len() != 2 {
        return Err(malformed(format!(
            "NVIDIA detached EAT must have exactly 2 elements, got {}",
            elements.len()
        )));
    }
    let overall_token = elements[0]
        .as_array()
        .filter(|pair| pair.len() == 2)
        .filter(|pair| pair[0].as_str() == Some("JWT"))
        .and_then(|pair| pair[1].as_str())
        .ok_or_else(|| {
            malformed("NVIDIA detached EAT overall element is not [\"JWT\", <token>]".to_string())
        })?
        .to_string();
    let gpu_tokens = elements[1]
        .as_object()
        .ok_or_else(|| {
            malformed("NVIDIA detached EAT claims element is not an object".to_string())
        })?
        .iter()
        .map(|(name, token)| {
            token
                .as_str()
                .map(|token| (name.clone(), token.to_string()))
                .ok_or_else(|| malformed(format!("detached claim {name} is not a JWT string")))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    Ok(NrasEvidence {
        overall_token,
        gpu_tokens,
    })
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

fn verify_jwt_signature(token: &str, jwks: &Value) -> Result<(String, Value)> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(malformed("NRAS token is not a compact JWT"));
    }
    let header_bytes = base64url_decode(parts[0], "JWT header")?;
    let claims_bytes = base64url_decode(parts[1], "JWT claims")?;
    let signature = base64url_decode(parts[2], "JWT signature")?;
    if signature.len() != 96 {
        return Err(malformed(format!(
            "NRAS ES384 signature has wrong size: {} bytes",
            signature.len()
        )));
    }

    let header: JwtHeader = serde_json::from_slice(&header_bytes)?;
    if header.alg != "ES384" {
        return Err(malformed(format!(
            "unsupported NRAS JWT alg {}",
            header.alg
        )));
    }
    let key_id = header
        .kid
        .filter(|kid| !kid.is_empty())
        .ok_or_else(|| malformed("NRAS JWT header is missing kid"))?;
    let jwk = select_jwk(jwks, &key_id)?;
    let public_key = p384_public_key_from_jwk(jwk)?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, public_key)
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| malformed("NRAS JWT signature is invalid"))?;
    Ok((key_id, serde_json::from_slice(&claims_bytes)?))
}

fn validate_jwks_shape(jwks: &Value) -> Result<()> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("NRAS JWKS is missing keys array"))?;
    if keys.is_empty() {
        return Err(malformed("NRAS JWKS has no keys"));
    }
    Ok(())
}

fn select_jwk<'a>(jwks: &'a Value, kid: &str) -> Result<&'a Value> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("NRAS JWKS has no keys"))?;
    let mut matching = keys
        .iter()
        .filter(|key| key.get("kid").and_then(Value::as_str) == Some(kid));
    match (matching.next(), matching.next()) {
        (Some(key), None) => Ok(key),
        (None, _) => Err(malformed(format!("NRAS JWKS has no key for kid {kid}"))),
        (Some(_), Some(_)) => Err(malformed(format!(
            "NRAS JWKS has more than one key for kid {kid}"
        ))),
    }
}

/// Lenient: a `kid`-less token takes a lone key and a duplicated `kid` takes the first match.
pub fn select_jwk_for_token(jwks: &Value, token: &str) -> Result<Value> {
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| malformed("JWKS has no keys"))?;
    if keys.is_empty() {
        return Err(malformed("JWKS has no keys"));
    }
    let header = decode_jwt_header(token)?;
    match header.kid {
        Some(kid) => keys
            .iter()
            .find(|key| key.get("kid").and_then(Value::as_str) == Some(kid.as_str()))
            .cloned()
            .ok_or_else(|| malformed(format!("JWKS has no key for kid {}", kid))),
        None if keys.len() == 1 => Ok(keys[0].clone()),
        None => Err(malformed(
            "JWT header missing kid while JWKS has multiple keys",
        )),
    }
}

fn decode_jwt_header(token: &str) -> Result<JwtHeader> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(malformed("JWT is not a compact token"));
    }
    let header_bytes = base64url_decode(parts[0], "JWT header")?;
    Ok(serde_json::from_slice(&header_bytes)?)
}

fn p384_public_key_from_jwk(jwk: &Value) -> Result<Vec<u8>> {
    if jwk.get("kty").and_then(Value::as_str) != Some("EC") {
        return Err(malformed("NRAS JWK is not an EC key"));
    }
    if jwk.get("crv").and_then(Value::as_str) != Some("P-384") {
        return Err(malformed("NRAS JWK is not a P-384 key"));
    }
    if let Some(alg) = jwk.get("alg").and_then(Value::as_str) {
        if alg != "ES384" {
            return Err(malformed(format!("NRAS JWK alg {alg} is not ES384")));
        }
    }
    if jwk.get("use").is_some_and(|usage| usage != "sig") {
        return Err(malformed("NRAS JWK is not a signing key"));
    }
    let x = base64url_decode(string_claim(jwk, "x")?, "JWK x coordinate")?;
    let y = base64url_decode(string_claim(jwk, "y")?, "JWK y coordinate")?;
    if x.len() != 48 || y.len() != 48 {
        return Err(malformed("NRAS P-384 JWK coordinates must be 48 bytes"));
    }
    let mut public_key = Vec::with_capacity(97);
    public_key.push(0x04);
    public_key.extend_from_slice(&x);
    public_key.extend_from_slice(&y);
    Ok(public_key)
}

fn string_claim<'a>(claims: &'a Value, name: &str) -> Result<&'a str> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| malformed(format!("NRAS JWT missing {name} claim")))
}

fn base64url_decode(value: &str, field: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|error| malformed(format!("{field} is not base64url: {error}")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NrasPayloadShape {
    WholePayload,
    EvidenceFieldsOnly,
}

pub fn parse_nras_provider_payload(raw: &[u8]) -> Result<Value> {
    match serde_json::from_slice::<Value>(raw) {
        Ok(payload) => Ok(payload),
        Err(_) => Ok(Value::String(String::from_utf8(raw.to_vec()).map_err(
            |error| {
                malformed(format!(
                    "NVIDIA GPU payload is neither JSON nor UTF-8 evidence: {error}"
                ))
            },
        )?)),
    }
}

pub fn nras_arch_from_payload(explicit_arch: Option<&str>, payload: &Value) -> &'static str {
    let arch = explicit_arch
        .or_else(|| payload.get("arch").and_then(Value::as_str))
        .or_else(|| {
            payload
                .get("evidence_list")
                .and_then(Value::as_array)
                .and_then(|entries| entries.first())
                .and_then(|entry| entry.get("arch"))
                .and_then(Value::as_str)
        })
        .unwrap_or_default()
        .to_ascii_lowercase();
    if arch.contains("blackwell") || arch.contains("b200") || arch.contains("gb200") {
        "BLACKWELL"
    } else {
        "HOPPER"
    }
}

pub fn build_nras_attest_request(
    payload: &Value,
    nonce: &str,
    arch: &str,
    claims_version: &str,
    shape: NrasPayloadShape,
) -> Result<Value> {
    if shape == NrasPayloadShape::WholePayload && nonce.trim().is_empty() {
        return Err(malformed(
            "NVIDIA GPU attestation evidence has an empty nonce",
        ));
    }
    if shape == NrasPayloadShape::WholePayload {
        check_payload_nonce(payload, nonce, shape)?;
    }
    let evidence_list = nras_evidence_list(payload, shape)?;
    if shape == NrasPayloadShape::EvidenceFieldsOnly {
        check_payload_nonce(payload, nonce, shape)?;
    }
    Ok(serde_json::json!({
        "nonce": nonce,
        "arch": arch,
        "evidence_list": evidence_list,
        "claims_version": claims_version,
    }))
}

fn check_payload_nonce(payload: &Value, nonce: &str, shape: NrasPayloadShape) -> Result<()> {
    let Some(payload_nonce) = payload.get("nonce") else {
        return Ok(());
    };
    let usable = match shape {
        NrasPayloadShape::WholePayload => |value: &str| !value.trim().is_empty(),
        NrasPayloadShape::EvidenceFieldsOnly => |value: &str| !value.is_empty(),
    };
    let actual = payload_nonce
        .as_str()
        .filter(|value| usable(value))
        .ok_or_else(|| {
            malformed(match shape {
                NrasPayloadShape::WholePayload => "NVIDIA provider nonce is empty or malformed",
                NrasPayloadShape::EvidenceFieldsOnly => {
                    "provider GPU nonce is missing or malformed"
                }
            })
        })?;
    if !actual.eq_ignore_ascii_case(nonce) {
        return Err(NvidiaError::NonceMismatch {
            expected: nonce.to_string(),
            actual: actual.to_string(),
        });
    }
    Ok(())
}

fn nras_evidence_list(payload: &Value, shape: NrasPayloadShape) -> Result<Value> {
    let entries = match (shape, payload) {
        (NrasPayloadShape::WholePayload, Value::Array(entries)) => entries.clone(),
        (_, Value::Object(_)) if payload.get("evidence_list").is_some() => payload
            .get("evidence_list")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| {
                malformed(match shape {
                    NrasPayloadShape::WholePayload => "NVIDIA GPU evidence_list is not an array",
                    NrasPayloadShape::EvidenceFieldsOnly => "GPU evidence_list is not an array",
                })
            })?,
        (NrasPayloadShape::WholePayload, Value::Object(_)) if payload.get("evidence").is_some() => {
            vec![payload.clone()]
        }
        (NrasPayloadShape::EvidenceFieldsOnly, Value::Object(_))
            if payload.get("evidence").is_some() =>
        {
            let mut evidence = serde_json::Map::new();
            evidence.insert("evidence".to_string(), payload["evidence"].clone());
            if let Some(certificate) = payload.get("certificate") {
                evidence.insert("certificate".to_string(), certificate.clone());
            }
            vec![Value::Object(evidence)]
        }
        (NrasPayloadShape::WholePayload, Value::String(raw)) => {
            vec![serde_json::json!({ "evidence": raw })]
        }
        (NrasPayloadShape::EvidenceFieldsOnly, Value::String(raw)) if !raw.trim().is_empty() => {
            vec![serde_json::json!({ "evidence": raw })]
        }
        _ => return Err(malformed(no_evidence_message(shape))),
    };

    if entries.is_empty()
        || entries.iter().any(|entry| {
            entry
                .get("evidence")
                .and_then(Value::as_str)
                .is_none_or(|evidence| evidence.trim().is_empty())
        })
    {
        return Err(malformed(match shape {
            NrasPayloadShape::WholePayload => {
                "NVIDIA provider payload contains empty or malformed GPU evidence"
            }
            NrasPayloadShape::EvidenceFieldsOnly => "provider payload contains no GPU evidence",
        }));
    }
    Ok(Value::Array(entries))
}

fn no_evidence_message(shape: NrasPayloadShape) -> &'static str {
    match shape {
        NrasPayloadShape::WholePayload => "NVIDIA provider payload contains no GPU evidence",
        NrasPayloadShape::EvidenceFieldsOnly => "provider payload contains no GPU evidence",
    }
}

pub fn extract_nras_token(value: &Value) -> Option<&str> {
    if let Some(token) = value.as_str().filter(|token| is_compact_jwt(token)) {
        return Some(token);
    }
    if let Some(object) = value.as_object() {
        for key in [
            "token",
            "jwt",
            "eat",
            "nras_token",
            "attestation_token",
            "REMOTE_GPU_CLAIMS",
        ] {
            if let Some(token) = object.get(key).and_then(extract_nras_token) {
                return Some(token);
            }
        }
        for nested in object.values() {
            if let Some(token) = extract_nras_token(nested) {
                return Some(token);
            }
        }
    }
    if let Some(array) = value.as_array() {
        if array.len() >= 2
            && array[0].as_str() == Some("JWT")
            && array[1].as_str().is_some_and(is_compact_jwt)
        {
            return array[1].as_str();
        }
        for item in array {
            if let Some(token) = extract_nras_token(item) {
                return Some(token);
            }
        }
    }
    None
}

/// `None` when any entry is not a compact JWT, so a partial set is never appraised.
pub fn extract_nras_gpu_tokens(value: &Value) -> Option<BTreeMap<String, String>> {
    let elements = value.as_array().filter(|elements| elements.len() == 2)?;
    elements[1]
        .as_object()?
        .iter()
        .map(|(module, token)| {
            token
                .as_str()
                .filter(|token| is_compact_jwt(token))
                .map(|token| (module.clone(), token.to_owned()))
        })
        .collect()
}

fn is_compact_jwt(value: &str) -> bool {
    value.split('.').count() == 3
}

pub fn extract_eat_overall_token(value: &Value) -> Option<&str> {
    if let Some(token) = value.get("token").and_then(Value::as_str) {
        return Some(token);
    }
    let elements = value.as_array()?;
    let pair = elements.first()?.as_array()?;
    if pair.len() >= 2 && pair[0].as_str() == Some("JWT") {
        return pair[1].as_str();
    }
    None
}

pub fn payload_has_gpu_evidence(payload: &str) -> bool {
    match serde_json::from_str::<Value>(payload) {
        Ok(payload) => {
            payload
                .get("evidence_list")
                .and_then(Value::as_array)
                .is_some_and(|evidence| !evidence.is_empty())
                || payload
                    .get("evidence")
                    .and_then(Value::as_str)
                    .is_some_and(|evidence| !evidence.trim().is_empty())
        }
        Err(_) => !payload.trim().is_empty(),
    }
}

pub const MONITOR_NRAS_ARCH_FALLBACKS: [&str; 7] = [
    "gpu-hopper-h100",
    "gpu-hopper-h200",
    "gpu-blackwell-b200",
    "gpu-hopper-gh100",
    "h100",
    "h200",
    "b200",
];

#[derive(Clone, Debug)]
pub struct NrasAppraisalPolicy<'a> {
    pub expected_nonce: &'a str,
    pub expected_issuer: &'a str,
    pub expected_claims_version: &'a str,
    pub nonce_case_insensitive: bool,
    /// `Expired` when `now_secs - exp > expiry_grace_secs`; -1 rejects at `exp` itself.
    pub expiry_grace_secs: i64,
    /// An explicit `null` measurement-records claim fails, as a signed policy that defaults the
    /// absent claim to `[]` and requires `[]` would.
    pub null_measurement_records_fail: bool,
    pub now_secs: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    MissingEatNonce,
    EatNonceMismatch {
        expected: String,
        actual: String,
    },
    MissingIssuer,
    UnexpectedIssuer {
        expected: String,
        actual: String,
    },
    MissingClaimsVersion,
    UnexpectedClaimsVersion {
        expected: String,
        actual: String,
    },
    OverallResultNotTrue {
        found: Option<bool>,
    },
    MissingExp,
    MalformedTimeClaim {
        claim: &'static str,
    },
    Expired {
        exp: i64,
    },
    NotYetValid {
        claim: &'static str,
        value: i64,
    },
    InconsistentValidityInterval,
    MissingNbf,
    MissingIat,
    MissingSubmods,
    SubmodSetMismatch {
        declared: Vec<String>,
        detached: Vec<String>,
    },
    SubmodDigestMalformed {
        module: String,
    },
    SubmodDigestTagNotDigest {
        module: String,
    },
    SubmodDigestMismatch {
        module: String,
    },
    EmptyGpuSet,
    GpuMissingEatNonce {
        module: String,
    },
    GpuEatNonceMismatch {
        module: String,
        expected: String,
        actual: String,
    },
    GpuMissingIssuer {
        module: String,
    },
    GpuUnexpectedIssuer {
        module: String,
        expected: String,
        actual: String,
    },
    GpuMissingExp {
        module: String,
    },
    GpuMalformedTimeClaim {
        module: String,
        claim: &'static str,
    },
    GpuExpired {
        module: String,
        exp: i64,
    },
    GpuNotYetValid {
        module: String,
        claim: &'static str,
        value: i64,
    },
    GpuInconsistentValidityInterval {
        module: String,
    },
    GpuMissingNbf {
        module: String,
    },
    GpuMissingIat {
        module: String,
    },
    GpuMeasresNotSuccess {
        module: String,
    },
    GpuRequiredClaimNotTrue {
        module: String,
        claim: &'static str,
    },
    GpuRequiredClaimMissing {
        module: String,
        claim: &'static str,
    },
    GpuCertChainMissing {
        module: String,
        chain: &'static str,
    },
    GpuCertChainRevoked {
        module: String,
        chain: &'static str,
    },
    GpuCertChainStatusInvalid {
        module: String,
        chain: &'static str,
        status: Option<String>,
    },
    GpuCertChainOcspStatusInvalid {
        module: String,
        chain: &'static str,
        status: Option<String>,
    },
    GpuCertChainOcspNonceMismatch {
        module: String,
        chain: &'static str,
    },
    GpuCertChainOcspResponseInvalid {
        module: String,
        chain: &'static str,
    },
    GpuSecureBootDisabled {
        module: String,
    },
    GpuMissingSecboot {
        module: String,
    },
    GpuDebugStatusNotDisabled {
        module: String,
        status: String,
    },
    GpuMissingDbgstat {
        module: String,
    },
    GpuAttestationWarning {
        module: String,
    },
    GpuMismatchedMeasurementRecords {
        module: String,
    },
    GpuMissingUeid {
        module: String,
    },
    GpuDuplicateUeid {
        module: String,
        ueid: String,
    },
}

impl Finding {
    pub fn code(&self) -> &'static str {
        match self {
            Finding::MissingEatNonce => "missing-eat-nonce",
            Finding::EatNonceMismatch { .. } => "eat-nonce-mismatch",
            Finding::MissingIssuer => "missing-issuer",
            Finding::UnexpectedIssuer { .. } => "unexpected-issuer",
            Finding::MissingClaimsVersion => "missing-claims-version",
            Finding::UnexpectedClaimsVersion { .. } => "unexpected-claims-version",
            Finding::OverallResultNotTrue { .. } => "overall-result-not-true",
            Finding::MissingExp => "missing-exp",
            Finding::MalformedTimeClaim { .. } => "malformed-time-claim",
            Finding::Expired { .. } => "expired",
            Finding::NotYetValid { .. } => "not-yet-valid",
            Finding::InconsistentValidityInterval => "inconsistent-validity-interval",
            Finding::MissingNbf => "missing-nbf",
            Finding::MissingIat => "missing-iat",
            Finding::MissingSubmods => "missing-submods",
            Finding::SubmodSetMismatch { .. } => "submod-set-mismatch",
            Finding::SubmodDigestMalformed { .. } => "submod-digest-malformed",
            Finding::SubmodDigestTagNotDigest { .. } => "submod-digest-tag-not-digest",
            Finding::SubmodDigestMismatch { .. } => "submod-digest-mismatch",
            Finding::EmptyGpuSet => "empty-gpu-set",
            Finding::GpuMissingEatNonce { .. } => "gpu-missing-eat-nonce",
            Finding::GpuEatNonceMismatch { .. } => "gpu-eat-nonce-mismatch",
            Finding::GpuMissingIssuer { .. } => "gpu-missing-issuer",
            Finding::GpuUnexpectedIssuer { .. } => "gpu-unexpected-issuer",
            Finding::GpuMissingExp { .. } => "gpu-missing-exp",
            Finding::GpuMalformedTimeClaim { .. } => "gpu-malformed-time-claim",
            Finding::GpuExpired { .. } => "gpu-expired",
            Finding::GpuNotYetValid { .. } => "gpu-not-yet-valid",
            Finding::GpuInconsistentValidityInterval { .. } => "gpu-inconsistent-validity-interval",
            Finding::GpuMissingNbf { .. } => "gpu-missing-nbf",
            Finding::GpuMissingIat { .. } => "gpu-missing-iat",
            Finding::GpuMeasresNotSuccess { .. } => "gpu-measres-not-success",
            Finding::GpuRequiredClaimNotTrue { .. } => "gpu-required-claim-not-true",
            Finding::GpuRequiredClaimMissing { .. } => "gpu-required-claim-missing",
            Finding::GpuCertChainMissing { .. } => "gpu-cert-chain-missing",
            Finding::GpuCertChainRevoked { .. } => "gpu-cert-chain-revoked",
            Finding::GpuCertChainStatusInvalid { .. } => "gpu-cert-chain-status-invalid",
            Finding::GpuCertChainOcspStatusInvalid { .. } => "gpu-cert-chain-ocsp-status-invalid",
            Finding::GpuCertChainOcspNonceMismatch { .. } => "gpu-cert-chain-ocsp-nonce-mismatch",
            Finding::GpuCertChainOcspResponseInvalid { .. } => {
                "gpu-cert-chain-ocsp-response-invalid"
            }
            Finding::GpuSecureBootDisabled { .. } => "gpu-secure-boot-disabled",
            Finding::GpuMissingSecboot { .. } => "gpu-missing-secboot",
            Finding::GpuDebugStatusNotDisabled { .. } => "gpu-debug-status-not-disabled",
            Finding::GpuMissingDbgstat { .. } => "gpu-missing-dbgstat",
            Finding::GpuAttestationWarning { .. } => "gpu-attestation-warning",
            Finding::GpuMismatchedMeasurementRecords { .. } => "gpu-mismatched-measurement-records",
            Finding::GpuMissingUeid { .. } => "gpu-missing-ueid",
            Finding::GpuDuplicateUeid { .. } => "gpu-duplicate-ueid",
        }
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Finding::MissingEatNonce => write!(f, "token has no eat_nonce"),
            Finding::EatNonceMismatch { expected, actual } => write!(
                f,
                "eat_nonce {actual} does not match expected nonce {expected}"
            ),
            Finding::MissingIssuer => write!(f, "token has no iss claim"),
            Finding::UnexpectedIssuer { expected, actual } => {
                write!(f, "issuer {actual} is not the expected issuer {expected}")
            }
            Finding::MissingClaimsVersion => write!(f, "token has no x-nvidia-ver"),
            Finding::UnexpectedClaimsVersion { expected, actual } => write!(
                f,
                "claims version {actual} is not the expected version {expected}"
            ),
            Finding::OverallResultNotTrue { found } => {
                write!(f, "x-nvidia-overall-att-result is {found:?}, not true")
            }
            Finding::MissingExp => write!(f, "token has no exp claim"),
            Finding::MalformedTimeClaim { claim } => {
                write!(f, "{claim} claim is not an integer")
            }
            Finding::Expired { exp } => write!(f, "token expired at {exp}"),
            Finding::NotYetValid { claim, value } => {
                write!(f, "{claim} {value} is in the future")
            }
            Finding::InconsistentValidityInterval => {
                write!(f, "inconsistent JWT validity interval")
            }
            Finding::MissingNbf => write!(f, "token has no nbf claim"),
            Finding::MissingIat => write!(f, "token has no iat claim"),
            Finding::MissingSubmods => write!(f, "overall token has no submods map"),
            Finding::SubmodSetMismatch { declared, detached } => write!(
                f,
                "detached submodule set {detached:?} does not match overall submods {declared:?}"
            ),
            Finding::SubmodDigestMalformed { module } => write!(
                f,
                "submodule {module} has a non-SHA-256 or malformed digest"
            ),
            Finding::SubmodDigestTagNotDigest { module } => {
                write!(f, "submodule {module} digest tuple is not tagged DIGEST")
            }
            Finding::SubmodDigestMismatch { module } => {
                write!(f, "submodule {module} digest does not match detached JWT")
            }
            Finding::EmptyGpuSet => write!(f, "detached EAT contains no GPU claims"),
            Finding::GpuMissingEatNonce { module } => {
                write!(f, "{module}: eat_nonce does not bind the verifier nonce")
            }
            Finding::GpuEatNonceMismatch {
                module,
                expected,
                actual,
            } => write!(
                f,
                "{module}: eat_nonce {actual} does not match expected nonce {expected}"
            ),
            Finding::GpuMissingIssuer { module } => {
                write!(f, "{module}: no iss claim on detached GPU token")
            }
            Finding::GpuUnexpectedIssuer {
                module,
                expected,
                actual,
            } => write!(
                f,
                "{module}: issuer {actual} is not the expected issuer {expected}"
            ),
            Finding::GpuMissingExp { module } => write!(f, "{module}: no exp claim"),
            Finding::GpuMalformedTimeClaim { module, claim } => {
                write!(f, "{module}: {claim} claim is not an integer")
            }
            Finding::GpuExpired { module, exp } => write!(f, "{module}: token expired at {exp}"),
            Finding::GpuNotYetValid {
                module,
                claim,
                value,
            } => {
                write!(f, "{module}: {claim} {value} is in the future")
            }
            Finding::GpuInconsistentValidityInterval { module } => {
                write!(f, "{module}: inconsistent JWT validity interval")
            }
            Finding::GpuMissingNbf { module } => write!(f, "{module}: no nbf claim"),
            Finding::GpuMissingIat { module } => write!(f, "{module}: no iat claim"),
            Finding::GpuMeasresNotSuccess { module } => {
                write!(f, "{module}: measres is not success")
            }
            Finding::GpuRequiredClaimNotTrue { module, claim } => {
                write!(f, "{module}: {claim} is false")
            }
            Finding::GpuRequiredClaimMissing { module, claim } => {
                write!(f, "{module}: {claim} claim missing")
            }
            Finding::GpuCertChainMissing { module, chain } => {
                write!(f, "{module}: {chain} claim missing")
            }
            Finding::GpuCertChainRevoked { module, chain } => write!(
                f,
                "{module}: {chain} records a certificate revocation reason"
            ),
            Finding::GpuCertChainStatusInvalid {
                module,
                chain,
                status,
            } => write!(
                f,
                "{module}: {chain} cert-status is {status:?}, not \"valid\""
            ),
            Finding::GpuCertChainOcspStatusInvalid {
                module,
                chain,
                status,
            } => write!(
                f,
                "{module}: {chain} ocsp-status is {status:?}, not \"good\""
            ),
            Finding::GpuCertChainOcspNonceMismatch { module, chain } => {
                write!(f, "{module}: {chain} ocsp nonce does not match")
            }
            Finding::GpuCertChainOcspResponseInvalid { module, chain } => {
                write!(f, "{module}: {chain} ocsp response is not valid")
            }
            Finding::GpuSecureBootDisabled { module } => {
                write!(f, "{module}: secure boot is disabled (secboot=false)")
            }
            Finding::GpuMissingSecboot { module } => write!(f, "{module}: no secboot claim"),
            Finding::GpuDebugStatusNotDisabled { module, status } => {
                write!(f, "{module}: GPU debug status is {status:?}")
            }
            Finding::GpuMissingDbgstat { module } => write!(f, "{module}: no dbgstat claim"),
            Finding::GpuAttestationWarning { module } => {
                write!(f, "{module}: token carries an x-nvidia-attestation-warning")
            }
            Finding::GpuMismatchedMeasurementRecords { module } => {
                write!(f, "{module}: token carries mismatched measurement records")
            }
            Finding::GpuMissingUeid { module } => {
                write!(
                    f,
                    "{module}: has no device identity; distinct-device coverage unproven"
                )
            }
            Finding::GpuDuplicateUeid { module, ueid } => {
                write!(f, "{module} duplicates another GPU UEID {ueid}")
            }
        }
    }
}

pub fn appraise_overall(facts: &NrasTokenFacts, policy: &NrasAppraisalPolicy) -> Vec<Finding> {
    let mut findings = Vec::new();
    appraise_binding_claims(&facts.claims, None, policy, &mut findings);
    appraise_overall_claims(&facts.claims, policy, &mut findings);
    findings
}

pub fn appraise(facts: &NrasFacts, policy: &NrasAppraisalPolicy) -> Vec<Finding> {
    let mut findings = Vec::new();
    appraise_binding_claims(&facts.overall.claims, None, policy, &mut findings);
    appraise_overall_claims(&facts.overall.claims, policy, &mut findings);
    appraise_submods(&facts.overall.claims, &facts.gpus, &mut findings);
    if facts.gpus.is_empty() {
        findings.push(Finding::EmptyGpuSet);
    }
    for gpu in &facts.gpus {
        appraise_binding_claims(&gpu.claims, Some(&gpu.module), policy, &mut findings);
        appraise_gpu_claims(gpu, policy, &mut findings);
    }
    let mut identities = BTreeSet::new();
    for gpu in &facts.gpus {
        let ueid = gpu.claims.get("ueid").and_then(Value::as_str);
        match ueid.filter(|id| !id.is_empty()) {
            Some(id) if !identities.insert(id.to_string()) => {
                findings.push(Finding::GpuDuplicateUeid {
                    module: gpu.module.clone(),
                    ueid: id.to_string(),
                })
            }
            _ => {}
        }
    }
    findings
}

fn appraise_binding_claims(
    claims: &Value,
    module: Option<&str>,
    policy: &NrasAppraisalPolicy,
    findings: &mut Vec<Finding>,
) {
    match claims.get("eat_nonce").and_then(Value::as_str) {
        None => findings.push(match module {
            Some(module) => Finding::GpuMissingEatNonce {
                module: module.to_string(),
            },
            None => Finding::MissingEatNonce,
        }),
        Some(nonce) => {
            let matches = if policy.nonce_case_insensitive {
                nonce.eq_ignore_ascii_case(policy.expected_nonce)
            } else {
                nonce == policy.expected_nonce
            };
            if !matches {
                findings.push(match module {
                    Some(module) => Finding::GpuEatNonceMismatch {
                        module: module.to_string(),
                        expected: policy.expected_nonce.to_string(),
                        actual: nonce.to_string(),
                    },
                    None => Finding::EatNonceMismatch {
                        expected: policy.expected_nonce.to_string(),
                        actual: nonce.to_string(),
                    },
                });
            }
        }
    }
    match claims.get("iss").and_then(Value::as_str) {
        None => findings.push(match module {
            Some(module) => Finding::GpuMissingIssuer {
                module: module.to_string(),
            },
            None => Finding::MissingIssuer,
        }),
        Some(issuer) if issuer != policy.expected_issuer => findings.push(match module {
            Some(module) => Finding::GpuUnexpectedIssuer {
                module: module.to_string(),
                expected: policy.expected_issuer.to_string(),
                actual: issuer.to_string(),
            },
            None => Finding::UnexpectedIssuer {
                expected: policy.expected_issuer.to_string(),
                actual: issuer.to_string(),
            },
        }),
        _ => {}
    }
    appraise_time_claims(claims, module, policy, findings);
}

fn appraise_overall_claims(
    claims: &Value,
    policy: &NrasAppraisalPolicy,
    findings: &mut Vec<Finding>,
) {
    match claims.get("x-nvidia-ver").and_then(Value::as_str) {
        None => findings.push(Finding::MissingClaimsVersion),
        Some(version) if version != policy.expected_claims_version => {
            findings.push(Finding::UnexpectedClaimsVersion {
                expected: policy.expected_claims_version.to_string(),
                actual: version.to_string(),
            })
        }
        _ => {}
    }
    if claims
        .get("x-nvidia-overall-att-result")
        .and_then(Value::as_bool)
        != Some(true)
    {
        findings.push(Finding::OverallResultNotTrue {
            found: claims
                .get("x-nvidia-overall-att-result")
                .and_then(Value::as_bool),
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClaimTime {
    Absent,
    Malformed,
    Valid(i64),
}

fn claim_time(claims: &Value, name: &str) -> ClaimTime {
    match claims.get(name) {
        None => ClaimTime::Absent,
        Some(value) => value
            .as_i64()
            .map(ClaimTime::Valid)
            .unwrap_or(ClaimTime::Malformed),
    }
}

fn appraise_time_claims(
    claims: &Value,
    module: Option<&str>,
    policy: &NrasAppraisalPolicy,
    findings: &mut Vec<Finding>,
) {
    let exp = claim_time(claims, "exp");
    let iat = claim_time(claims, "iat");
    let nbf = claim_time(claims, "nbf");
    if let (ClaimTime::Valid(end), ClaimTime::Valid(issued)) = (exp, iat) {
        if issued > end {
            findings.push(interval_finding(module));
        }
    }
    if let (ClaimTime::Valid(end), ClaimTime::Valid(start)) = (exp, nbf) {
        if start > end {
            findings.push(interval_finding(module));
        }
    }
    match exp {
        ClaimTime::Absent => findings.push(time_finding(module, |m| match m {
            Some(m) => Finding::GpuMissingExp {
                module: m.to_string(),
            },
            None => Finding::MissingExp,
        })),
        ClaimTime::Malformed => findings.push(time_finding(module, |m| match m {
            Some(m) => Finding::GpuMalformedTimeClaim {
                module: m.to_string(),
                claim: "exp",
            },
            None => Finding::MalformedTimeClaim { claim: "exp" },
        })),
        ClaimTime::Valid(exp) => {
            if policy.now_secs - exp > policy.expiry_grace_secs {
                findings.push(time_finding(module, |m| match m {
                    Some(m) => Finding::GpuExpired {
                        module: m.to_string(),
                        exp,
                    },
                    None => Finding::Expired { exp },
                }));
            }
        }
    }
    for (name, time) in [("nbf", nbf), ("iat", iat)] {
        match time {
            ClaimTime::Absent => findings.push(time_finding(module, |m| match (m, name) {
                (Some(m), "nbf") => Finding::GpuMissingNbf {
                    module: m.to_string(),
                },
                (Some(m), _) => Finding::GpuMissingIat {
                    module: m.to_string(),
                },
                (None, "nbf") => Finding::MissingNbf,
                (None, _) => Finding::MissingIat,
            })),
            ClaimTime::Malformed => findings.push(time_finding(module, |m| match m {
                Some(m) => Finding::GpuMalformedTimeClaim {
                    module: m.to_string(),
                    claim: name,
                },
                None => Finding::MalformedTimeClaim { claim: name },
            })),
            ClaimTime::Valid(value) => {
                if value > policy.now_secs + NRAS_FUTURE_SKEW_SECS as i64 {
                    findings.push(time_finding(module, |m| match m {
                        Some(m) => Finding::GpuNotYetValid {
                            module: m.to_string(),
                            claim: name,
                            value,
                        },
                        None => Finding::NotYetValid { claim: name, value },
                    }));
                }
            }
        }
    }
}

fn interval_finding(module: Option<&str>) -> Finding {
    match module {
        Some(m) => Finding::GpuInconsistentValidityInterval {
            module: m.to_string(),
        },
        None => Finding::InconsistentValidityInterval,
    }
}

fn time_finding(module: Option<&str>, make: impl FnOnce(Option<&str>) -> Finding) -> Finding {
    make(module)
}

fn appraise_submods(overall_claims: &Value, gpus: &[NrasGpuFacts], findings: &mut Vec<Finding>) {
    let submods = overall_claims.get("submods").and_then(Value::as_object);
    let Some(submods) = submods else {
        findings.push(Finding::MissingSubmods);
        return;
    };
    let declared: BTreeSet<&str> = submods.keys().map(String::as_str).collect();
    let detached: BTreeSet<&str> = gpus.iter().map(|gpu| gpu.module.as_str()).collect();
    if declared != detached {
        findings.push(Finding::SubmodSetMismatch {
            declared: declared.iter().map(|s| s.to_string()).collect(),
            detached: detached.iter().map(|s| s.to_string()).collect(),
        });
    }
    for gpu in gpus {
        let Some(entry) = submods.get(&gpu.module) else {
            continue; // set inconsistency already recorded
        };
        match parse_submod_digest(entry) {
            Some(expected_digest) => {
                if entry[0].as_str() != Some("DIGEST") {
                    findings.push(Finding::SubmodDigestTagNotDigest {
                        module: gpu.module.clone(),
                    });
                }
                let actual = sha256_hex(gpu.token.as_bytes());
                if !actual.eq_ignore_ascii_case(&expected_digest) {
                    findings.push(Finding::SubmodDigestMismatch {
                        module: gpu.module.clone(),
                    });
                }
            }
            None => findings.push(Finding::SubmodDigestMalformed {
                module: gpu.module.clone(),
            }),
        }
    }
}

/// Reads `[<tag>, ["SHA-256", <64 hex>]]`; the tag is checked by the caller.
fn parse_submod_digest(value: &Value) -> Option<String> {
    let tuple = value.as_array()?;
    let digest_pair = tuple.get(1)?.as_array()?;
    if digest_pair.first()?.as_str()? != "SHA-256" {
        return None;
    }
    let hex = digest_pair.get(1)?.as_str()?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.to_string())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn appraise_gpu_claims(
    gpu: &NrasGpuFacts,
    policy: &NrasAppraisalPolicy,
    findings: &mut Vec<Finding>,
) {
    let claims = &gpu.claims;
    let module = gpu.module.as_str();
    if claims.get("measres").and_then(Value::as_str) != Some("success") {
        findings.push(Finding::GpuMeasresNotSuccess {
            module: module.to_string(),
        });
    }
    for name in REQUIRED_GPU_CLAIMS {
        match claims.get(name).and_then(Value::as_bool) {
            Some(true) => {}
            Some(false) => findings.push(Finding::GpuRequiredClaimNotTrue {
                module: module.to_string(),
                claim: name,
            }),
            None => findings.push(Finding::GpuRequiredClaimMissing {
                module: module.to_string(),
                claim: name,
            }),
        }
    }
    for name in REQUIRED_GPU_CERT_CHAINS {
        appraise_cert_chain(claims.get(name), module, name, findings);
    }
    match claims.get("secboot").and_then(Value::as_bool) {
        Some(true) => {}
        Some(false) => findings.push(Finding::GpuSecureBootDisabled {
            module: module.to_string(),
        }),
        None => findings.push(Finding::GpuMissingSecboot {
            module: module.to_string(),
        }),
    }
    match claims.get("dbgstat").and_then(Value::as_str) {
        Some(status) if status.eq_ignore_ascii_case("disabled") => {}
        Some(status) => findings.push(Finding::GpuDebugStatusNotDisabled {
            module: module.to_string(),
            status: status.to_string(),
        }),
        None => findings.push(Finding::GpuMissingDbgstat {
            module: module.to_string(),
        }),
    }
    if claims
        .get("x-nvidia-attestation-warning")
        .is_some_and(|warning| !warning.is_null())
    {
        findings.push(Finding::GpuAttestationWarning {
            module: module.to_string(),
        });
    }
    if let Some(records) = claims
        .get("x-nvidia-mismatch-measurement-records")
        .filter(|records| policy.null_measurement_records_fail || !records.is_null())
    {
        if !records.as_array().is_some_and(Vec::is_empty) {
            findings.push(Finding::GpuMismatchedMeasurementRecords {
                module: module.to_string(),
            });
        }
    }
    let ueid = claims.get("ueid").and_then(Value::as_str);
    if ueid.is_none_or(|ueid| ueid.is_empty()) {
        findings.push(Finding::GpuMissingUeid {
            module: module.to_string(),
        });
    }
}

fn appraise_cert_chain(
    chain: Option<&Value>,
    module: &str,
    name: &'static str,
    findings: &mut Vec<Finding>,
) {
    let Some(chain) = chain.filter(|chain| chain.is_object()) else {
        if chain.is_none() {
            findings.push(Finding::GpuCertChainMissing {
                module: module.to_string(),
                chain: name,
            });
        } else {
            cert_chain_field_findings(None, module, name, findings);
        }
        return;
    };
    if chain
        .get("x-nvidia-cert-revocation-reason")
        .is_some_and(|reason| !reason.is_null())
    {
        findings.push(Finding::GpuCertChainRevoked {
            module: module.to_string(),
            chain: name,
        });
    }
    cert_chain_field_findings(Some(chain), module, name, findings);
}

fn cert_chain_field_findings(
    chain: Option<&Value>,
    module: &str,
    name: &'static str,
    findings: &mut Vec<Finding>,
) {
    let get = |key: &str| chain.and_then(|chain| chain.get(key));
    match get("x-nvidia-cert-status").and_then(Value::as_str) {
        Some("valid") => {}
        other => findings.push(Finding::GpuCertChainStatusInvalid {
            module: module.to_string(),
            chain: name,
            status: other.map(str::to_string),
        }),
    }
    match get("x-nvidia-cert-ocsp-status").and_then(Value::as_str) {
        Some("good") => {}
        other => findings.push(Finding::GpuCertChainOcspStatusInvalid {
            module: module.to_string(),
            chain: name,
            status: other.map(str::to_string),
        }),
    }
    if get("x-nvidia-cert-ocsp-nonce-matches").and_then(Value::as_bool) != Some(true) {
        findings.push(Finding::GpuCertChainOcspNonceMismatch {
            module: module.to_string(),
            chain: name,
        });
    }
    if get("x-nvidia-cert-ocsp-response-valid").and_then(Value::as_bool) != Some(true) {
        findings.push(Finding::GpuCertChainOcspResponseInvalid {
            module: module.to_string(),
            chain: name,
        });
    }
}
