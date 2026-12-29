//! AWS Nitro Enclave attestation verification for Maple/OpenSecret.
//! The public GET document attests no key. The channel key comes from `POST /v2/session`.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde::Serialize;
use x509_parser::prelude::*;

use crate::error::VerifyError;

const AWS_NITRO_ROOT_CERT: &[u8] = include_bytes!("assets/aws_nitro_root.der");

#[derive(Debug, Clone, Serialize)]
pub struct MapleNitroResult {
    pub source_url: String,
    pub module_id: String,
    pub digest: String,
    pub timestamp: u64,
    pub pcrs: std::collections::BTreeMap<usize, String>,
    pub cert_chain_verified: bool,
    pub signature_verified: bool,
    pub nonce_verified: bool,
    pub has_public_key: bool,
    pub public_key_hex: Option<String>,
    pub user_data_hex: Option<String>,
    pub public_key_usable: bool,
}

impl MapleNitroResult {
    pub fn authenticated(&self) -> bool {
        self.cert_chain_verified && self.signature_verified
    }
}

pub async fn verify(nonce: &str) -> Result<MapleNitroResult, VerifyError> {
    let source_url = format!("{MAPLE_ENCLAVE_BASE_URL}/attestation/{}", nonce);

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        // No redirects: a redirected Nitro document must not be attributed to this endpoint.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: format!("Failed to build HTTP client: {}", e),
        })?;

    let resp = client
        .get(&source_url)
        .send()
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("Failed to fetch Maple attestation: {}", e),
        })?;

    let http_status = resp.status();
    let status = http_status.as_u16();
    let headers = resp.headers().clone();
    let response_body = crate::evidence::bounded_response_body(resp, 4 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Decode {
            reason: format!("Failed to read Maple attestation response: {}", e),
        })?;
    crate::evidence::record_http_response(
        "provider-attestation-response",
        &source_url,
        status,
        &headers,
        &response_body,
    );
    if !http_status.is_success() {
        return Err(VerifyError::Network {
            reason: format!("Maple attestation endpoint returned HTTP {}", http_status),
        });
    }
    let body: serde_json::Value =
        serde_json::from_slice(&response_body).map_err(|e| VerifyError::Decode {
            reason: format!("Failed to parse Maple attestation response JSON: {}", e),
        })?;

    let doc_b64 = body
        .get("attestation_document")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifyError::Decode {
            reason: "No 'attestation_document' field in Maple response".to_string(),
        })?;

    verify_nitro_attestation(doc_b64, nonce.as_bytes(), &source_url)
}

pub fn verify_nitro_attestation(
    doc_b64: &str,
    expected_nonce: &[u8],
    source_url: &str,
) -> Result<MapleNitroResult, VerifyError> {
    verify_nitro_attestation_inner(doc_b64, expected_nonce, source_url, None)
}

/// Checks certificate validity at the document's own timestamp instead of the current clock:
/// Nitro certificates are short-lived, so a stored document never re-verifies against now.
pub fn verify_nitro_attestation_replay(
    doc_b64: &str,
    expected_nonce: &[u8],
    source_url: &str,
) -> Result<MapleNitroResult, VerifyError> {
    verify_nitro_attestation_inner(doc_b64, expected_nonce, source_url, Some(()))
}

fn verify_nitro_attestation_inner(
    doc_b64: &str,
    expected_nonce: &[u8],
    source_url: &str,
    replay: Option<()>,
) -> Result<MapleNitroResult, VerifyError> {
    let doc_bytes = BASE64.decode(doc_b64).map_err(|e| VerifyError::Decode {
        reason: format!("Failed to base64-decode attestation document: {}", e),
    })?;

    if expected_nonce.is_empty() {
        return Err(VerifyError::NonceMismatch {
            expected: "<empty>".to_string(),
            actual: "<unchecked>".to_string(),
        });
    }

    let (protected, _unprotected, payload, signature) = parse_cose_sign1(&doc_bytes)?;

    let doc = parse_attestation_document(&payload)?;

    let nonce_verified = doc.nonce.as_deref() == Some(expected_nonce);

    if !nonce_verified {
        return Err(VerifyError::NonceMismatch {
            expected: String::from_utf8_lossy(expected_nonce).into_owned(),
            actual: doc
                .nonce
                .as_ref()
                .map(|n| String::from_utf8_lossy(n).to_string())
                .unwrap_or_else(|| "<missing>".to_string()),
        });
    }

    let chain_as_of = replay.map(|()| (doc.timestamp / 1000) as i64);
    verify_certificate_chain(&doc, chain_as_of)?;
    verify_cose_signature(&protected, &payload, &signature, &doc)?;
    let cert_chain_verified = true;
    let signature_verified = true;

    let mut pcrs = std::collections::BTreeMap::new();
    for (idx, val) in &doc.pcrs {
        pcrs.insert(*idx, hex::encode(val));
    }

    let public_key_usable = doc
        .public_key
        .as_deref()
        .map(x25519_public_key_is_usable)
        .unwrap_or(false);

    Ok(MapleNitroResult {
        source_url: source_url.to_string(),
        module_id: doc.module_id,
        digest: doc.digest,
        timestamp: doc.timestamp,
        pcrs,
        cert_chain_verified,
        signature_verified,
        nonce_verified,
        has_public_key: doc.public_key.is_some(),
        public_key_hex: doc.public_key.as_ref().map(hex::encode),
        user_data_hex: doc.user_data.as_ref().map(hex::encode),
        public_key_usable,
    })
}

fn x25519_public_key_is_usable(key: &[u8]) -> bool {
    let bytes: [u8; 32] = match key.try_into() {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    let public = x25519_dalek::PublicKey::from(bytes);
    // Any fixed non-zero scalar works: a low-order public key gives a non-contributory secret.
    let scalar = x25519_dalek::StaticSecret::from([0x09u8; 32]);
    scalar.diffie_hellman(&public).was_contributory()
}

const MAPLE_ENCLAVE_BASE_URL: &str = "https://enclave.trymaple.ai";

const MAPLE_PCR_PROD_HISTORY_URL: &str = "https://raw.githubusercontent.com/MaplePrivacyLabs/Maple/master/services/opensecret/pcrProdHistory.json";

/// SPKI DER, base64: `PCR_VERIFICATION_PUBLIC_KEY_B64` in the Maple SDKs. Only PCR0 is signed.
const PCR_HISTORY_VERIFICATION_KEY_B64: &str = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEHiUY9kFWK1GqBGzczohhwEwElXzgWLDZa9R6wBx3JOBocgSt9+UIzZlJbPDjYeGBfDUXh7Z62BG2vVsh2NgclLB5S7A2ucBBtb1wd8vSQHP8jpdPhZX1slauPgbnROIP";

/// Transport V2 domain strings, from the Maple SDK's key schedule.
const SESSION_USER_DATA_DOMAIN: &[u8] = b"opensecret/transport-v2/session/v1/client-public-key";
const SESSION_TRANSCRIPT_DOMAIN: &[u8] = b"opensecret/transport-v2/session/v1";
const SESSION_ID_INFO: &[u8] = b"opensecret/transport-v2/session-id/v1";
const SESSION_ID_BYTES: usize = 16;
const HANDSHAKE_CHALLENGE_BYTES: usize = 32;
const EXPECTED_SESSION_LIFETIME_SECONDS: u64 = 3600;

#[derive(Debug, Clone, Serialize)]
pub struct MapleV2SessionResult {
    pub source_url: String,
    pub attestation: MapleNitroResult,
    pub user_data_binds_client_key: bool,
    pub session_id_match: Option<bool>,
}

impl MapleV2SessionResult {
    pub fn bindings_verified(&self) -> bool {
        self.attestation.authenticated()
            && self.attestation.nonce_verified
            && self.user_data_binds_client_key
            && self.attestation.public_key_usable
            && self.session_id_match != Some(false)
    }
}

pub fn session_user_data(client_public_key: &[u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SESSION_USER_DATA_DOMAIN.len() + 1 + 32);
    bytes.extend_from_slice(SESSION_USER_DATA_DOMAIN);
    bytes.push(0);
    bytes.extend_from_slice(client_public_key);
    bytes
}

pub(crate) fn derive_session_id(
    shared_secret: &[u8],
    challenge: &[u8],
    client_public_key: &[u8],
    server_public_key: &[u8],
) -> [u8; SESSION_ID_BYTES] {
    use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
    use sha2::Digest;

    struct SessionIdLen;
    impl KeyType for SessionIdLen {
        fn len(&self) -> usize {
            SESSION_ID_BYTES
        }
    }

    let mut transcript = sha2::Sha256::new();
    transcript.update(SESSION_TRANSCRIPT_DOMAIN);
    transcript.update([0u8]);
    transcript.update(challenge);
    transcript.update(client_public_key);
    transcript.update(server_public_key);
    let transcript_digest = transcript.finalize();

    let mut info = Vec::with_capacity(SESSION_ID_INFO.len() + 1 + transcript_digest.len());
    info.extend_from_slice(SESSION_ID_INFO);
    info.push(0);
    info.extend_from_slice(&transcript_digest);

    let salt = Salt::new(HKDF_SHA256, challenge);
    let prk = salt.extract(shared_secret);
    let info_slices: [&[u8]; 1] = [&info];
    let okm = prk
        .expand(&info_slices, SessionIdLen)
        .expect("16 bytes is far below the HKDF-Expand limit");
    let mut session_id = [0u8; SESSION_ID_BYTES];
    okm.fill(&mut session_id)
        .expect("fill length matches the KeyType");
    session_id
}

#[derive(serde::Deserialize)]
struct SessionResponse {
    version: u64,
    session_id: String,
    attestation_document: String,
    expires_in_seconds: u64,
}

/// `/v2/request` is never called: the session is dropped and the enclave expires it.
pub async fn verify_v2_session() -> Result<MapleV2SessionResult, VerifyError> {
    use rand::Rng;

    let mut challenge = [0u8; HANDSHAKE_CHALLENGE_BYTES];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut challenge);
    let mut client_key_bytes = [0u8; 32];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut client_key_bytes);
    let client_secret = x25519_dalek::StaticSecret::from(client_key_bytes);
    let client_public_key = x25519_dalek::PublicKey::from(&client_secret);

    let encoded_challenge = BASE64.encode(challenge);
    let source_url = format!("{MAPLE_ENCLAVE_BASE_URL}/v2/session");

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        // No redirects: a redirected session response must not be attributed to this endpoint.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: format!("Failed to build HTTP client: {}", e),
        })?;

    let request_body = serde_json::json!({
        "version": 2,
        "challenge": encoded_challenge,
        "client_public_key": BASE64.encode(client_public_key.as_bytes()),
    });
    let resp = client
        .post(&source_url)
        // The endpoint requires exactly `application/json` and a routing key equal to the
        // challenge.
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header("X-OpenSecret-Routing-Key", &encoded_challenge)
        .body(request_body.to_string())
        .send()
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("Failed to establish Maple Transport V2 session: {}", e),
        })?;

    let http_status = resp.status();
    let status = http_status.as_u16();
    let headers = resp.headers().clone();
    let response_body = crate::evidence::bounded_response_body(resp, 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Decode {
            reason: format!("Failed to read Maple session response: {}", e),
        })?;
    crate::evidence::record_http_response_with_method(
        "provider-attestation-response",
        &source_url,
        "POST",
        status,
        &headers,
        &response_body,
    );
    if !http_status.is_success() {
        return Err(VerifyError::Network {
            reason: format!("Maple session endpoint returned HTTP {}", http_status),
        });
    }
    let content_type = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if content_type != "application/json" {
        return Err(VerifyError::Decode {
            reason: format!(
                "Maple session response Content-Type must be exactly application/json, got {content_type:?}"
            ),
        });
    }

    let response: SessionResponse =
        serde_json::from_slice(&response_body).map_err(|e| VerifyError::Decode {
            reason: format!("Failed to parse Maple session response JSON: {}", e),
        })?;
    if response.version != 2 {
        return Err(VerifyError::Decode {
            reason: format!(
                "Maple session response version must be 2, got {}",
                response.version
            ),
        });
    }
    if response.expires_in_seconds != EXPECTED_SESSION_LIFETIME_SECONDS {
        return Err(VerifyError::Decode {
            reason: format!(
                "Maple session lifetime must be {EXPECTED_SESSION_LIFETIME_SECONDS}s, got {}",
                response.expires_in_seconds
            ),
        });
    }

    let attestation =
        verify_nitro_attestation(&response.attestation_document, &challenge, &source_url)?;

    Ok(verify_session_transcript(
        attestation,
        &challenge,
        &client_public_key,
        &client_secret,
        &response.session_id,
    ))
}

pub(crate) fn verify_session_transcript(
    attestation: MapleNitroResult,
    challenge: &[u8; HANDSHAKE_CHALLENGE_BYTES],
    client_public_key: &x25519_dalek::PublicKey,
    client_secret: &x25519_dalek::StaticSecret,
    stated_session_id: &str,
) -> MapleV2SessionResult {
    let expected_user_data_hex = hex::encode(session_user_data(client_public_key.as_bytes()));
    let user_data_binds_client_key =
        attestation.user_data_hex.as_deref() == Some(expected_user_data_hex.as_str());

    let session_id_match = attestation
        .public_key_hex
        .as_deref()
        .and_then(|h| hex::decode(h).ok())
        .and_then(|pk| <[u8; 32]>::try_from(pk.as_slice()).ok())
        .map(|server_public_key| {
            let shared =
                client_secret.diffie_hellman(&x25519_dalek::PublicKey::from(server_public_key));
            if !shared.was_contributory() {
                return false;
            }
            let derived = derive_session_id(
                shared.as_bytes(),
                challenge,
                client_public_key.as_bytes(),
                &server_public_key,
            );
            hex::encode(derived) == stated_session_id.to_ascii_lowercase()
        });

    MapleV2SessionResult {
        source_url: attestation.source_url.clone(),
        attestation,
        user_data_binds_client_key,
        session_id_match,
    }
}

pub fn verify_pcr0_against_history(history_json: &[u8], pcr0_hex: &str) -> Result<(), String> {
    let pcr0 = pcr0_hex.to_ascii_lowercase();
    if pcr0.len() != 96 || !pcr0.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("PCR0 is not a 96-character hex value: {pcr0}"));
    }
    let entries: Vec<serde_json::Value> = serde_json::from_slice(history_json)
        .map_err(|e| format!("signed PCR history is not valid JSON: {e}"))?;
    let mut matching_entries = 0usize;
    for entry in &entries {
        let Some(entry_pcr0) = entry.get("PCR0").and_then(|value| value.as_str()) else {
            continue;
        };
        if entry_pcr0.to_ascii_lowercase() != pcr0 {
            continue;
        }
        matching_entries += 1;
        let signature = entry.get("signature").and_then(|value| value.as_str());
        if signature.is_some_and(|sig| pcr_history_signature_valid(&pcr0, sig)) {
            return Ok(());
        }
    }
    if matching_entries == 0 {
        Err(format!(
            "PCR0 {pcr0} is not present in Maple's signed production PCR history"
        ))
    } else {
        Err(format!(
            "PCR0 {pcr0} appears in the history but its signature is invalid"
        ))
    }
}

/// The signed message is the lowercase PCR0 hex as UTF-8, not the raw digest. The key is the
/// uncompressed point in the last 97 bytes of the SPKI.
fn pcr_history_signature_valid(pcr0_hex: &str, signature_b64: &str) -> bool {
    use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};

    let Ok(signature) = BASE64.decode(signature_b64) else {
        return false;
    };
    if signature.len() != 96 {
        return false;
    }
    let Ok(spki) = BASE64.decode(PCR_HISTORY_VERIFICATION_KEY_B64) else {
        return false;
    };
    let Some(public_key) = spki.get(spki.len().saturating_sub(97)..) else {
        return false;
    };
    if public_key.first() != Some(&0x04) {
        return false;
    }
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key)
        .verify(pcr0_hex.as_bytes(), &signature)
        .is_ok()
}

pub async fn fetch_pcr_prod_history() -> Result<Vec<u8>, VerifyError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: format!("Failed to build HTTP client: {}", e),
        })?;
    let resp = client
        .get(MAPLE_PCR_PROD_HISTORY_URL)
        .send()
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("Failed to fetch Maple PCR history: {}", e),
        })?;
    let http_status = resp.status();
    let status = http_status.as_u16();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, 2 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Decode {
            reason: format!("Failed to read Maple PCR history: {}", e),
        })?;
    crate::evidence::record_http_response(
        "provider-pcr-history",
        MAPLE_PCR_PROD_HISTORY_URL,
        status,
        &headers,
        &body,
    );
    if !http_status.is_success() {
        return Err(VerifyError::Network {
            reason: format!("Maple PCR history endpoint returned HTTP {}", http_status),
        });
    }
    Ok(body)
}

#[derive(Debug, Clone, Serialize)]
pub struct MapleEvidence {
    pub document: MapleNitroResult,
    pub pcr0_pinned: bool,
    pub pcr0_pin_reason: Option<String>,
    pub session: Option<MapleV2SessionResult>,
    pub build: Option<crate::ghattest::AttestationProvenance>,
    pub build_gap: Option<String>,
}

impl MapleEvidence {
    pub fn session_verified(&self) -> bool {
        self.pcr0_pinned && self.session_binding() == Some(true)
    }

    /// `None` when the bindings held but the build comparison lacks evidence.
    pub fn session_binding(&self) -> Option<bool> {
        match self
            .session
            .as_ref()
            .filter(|session| session.bindings_verified())
        {
            Some(session) => same_build(&session.attestation, &self.document),
            None => Some(false),
        }
    }
}

/// Whether two documents attest the same enclave image (PCR0-2). Only the public document's PCR0 is
/// pinned, so a session from another image proves nothing about it.
pub fn same_build(a: &MapleNitroResult, b: &MapleNitroResult) -> Option<bool> {
    if !(a.authenticated() && b.authenticated()) {
        return None;
    }
    let pcr = |document: &MapleNitroResult, index: usize| {
        document
            .pcrs
            .get(&index)
            .filter(|value| value.len() == 96)
            .cloned()
    };
    let pairs = [0, 1, 2].map(|index| pcr(a, index).zip(pcr(b, index)));
    if pairs.iter().flatten().any(|(a, b)| a != b) {
        return Some(false);
    }
    pairs.iter().all(Option::is_some).then_some(true)
}

const MAPLE_REPOSITORY: &str = "MaplePrivacyLabs/Maple";
const MAPLE_RELEASE_WORKFLOW: &str = ".github/workflows/opensecret-eif-release.yml";

/// The `pcr.json` Maple's release workflow attests, rebuilt byte for byte.
fn release_pcr_json(document: &MapleNitroResult) -> Option<Vec<u8>> {
    let pcr = |index: usize| {
        document
            .pcrs
            .get(&index)
            .filter(|value| value.len() == 96 && value.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    Some(
        format!(
            "{{\n  \"HashAlgorithm\": \"Sha384 {{ ... }}\",\n  \"PCR0\": \"{}\",\n  \"PCR1\": \"{}\",\n  \"PCR2\": \"{}\"\n}}\n",
            pcr(0)?,
            pcr(1)?,
            pcr(2)?
        )
        .into_bytes(),
    )
}

pub async fn verify_build(
    document: &MapleNitroResult,
    lookup: &impl crate::ghattest::AttestationLookup,
) -> Result<crate::ghattest::AttestationProvenance, String> {
    let pcr_json = release_pcr_json(document).ok_or("the document lacks SHA-384 PCR0-2")?;
    crate::evidence::record_bytes(
        "maple-release-pcrs",
        "application/json",
        None,
        &pcr_json,
        std::collections::BTreeMap::new(),
    );
    let rule = crate::policy::ImageProvenanceRule {
        image_repository: format!("{MAPLE_REPOSITORY} pcr.json"),
        github_repository: MAPLE_REPOSITORY.to_string(),
        workflow: MAPLE_RELEASE_WORKFLOW.to_string(),
        git_ref: "refs/heads/master".to_string(),
        signer_workflow: None,
    };
    let build = crate::ghattest::verify_file_attestation(&pcr_json, &rule, lookup)
        .await
        .map_err(|e| e.to_string())?;
    if !build.commit_certified {
        return Err("the signing certificate does not name the source commit".to_string());
    }
    Ok(build)
}

struct NitroAttestationDoc {
    module_id: String,
    timestamp: u64,
    digest: String,
    pcrs: std::collections::HashMap<usize, Vec<u8>>,
    certificate: Vec<u8>,
    cabundle: Vec<Vec<u8>>,
    public_key: Option<Vec<u8>>,
    user_data: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
}

type CoseSign1Parts = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Returns (protected_header, unprotected_header, payload, signature).
fn parse_cose_sign1(bytes: &[u8]) -> Result<CoseSign1Parts, VerifyError> {
    let mut decoder = minicbor::Decoder::new(bytes);

    let arr_len = decoder.array().map_err(|e| VerifyError::Decode {
        reason: format!("Failed to parse COSE_Sign1 array: {}", e),
    })?;

    let arr_len = arr_len.ok_or_else(|| VerifyError::Decode {
        reason: "COSE_Sign1 is not an array".to_string(),
    })?;

    if arr_len != 4 {
        return Err(VerifyError::Decode {
            reason: format!("COSE_Sign1 must have 4 elements, got {}", arr_len),
        });
    }

    let protected = decode_cbor_bytes(&mut decoder, "protected header")?;
    let unprotected = decode_cbor_to_raw(&mut decoder)?;
    let payload = decode_cbor_bytes(&mut decoder, "payload")?;
    let signature = decode_cbor_bytes(&mut decoder, "signature")?;

    if decoder.position() != bytes.len() {
        return Err(VerifyError::Decode {
            reason: "COSE_Sign1 has trailing bytes".to_string(),
        });
    }

    Ok((protected, unprotected, payload, signature))
}

fn decode_cbor_bytes(
    decoder: &mut minicbor::Decoder<'_>,
    label: &str,
) -> Result<Vec<u8>, VerifyError> {
    if let Ok(b) = decoder.bytes() {
        return Ok(b.to_vec());
    }
    Err(VerifyError::Decode {
        reason: format!("Failed to decode {} as bytes", label),
    })
}

fn decode_cbor_to_raw(decoder: &mut minicbor::Decoder<'_>) -> Result<Vec<u8>, VerifyError> {
    let _ = decoder.skip();
    Ok(Vec::new())
}

fn parse_attestation_document(payload: &[u8]) -> Result<NitroAttestationDoc, VerifyError> {
    let mut decoder = minicbor::Decoder::new(payload);

    let mut doc = NitroAttestationDoc {
        module_id: String::new(),
        timestamp: 0,
        digest: String::new(),
        pcrs: std::collections::HashMap::new(),
        certificate: Vec::new(),
        cabundle: Vec::new(),
        public_key: None,
        user_data: None,
        nonce: None,
    };

    let map_len = decoder.map().map_err(|e| VerifyError::Decode {
        reason: format!("Attestation doc is not a CBOR map: {}", e),
    })?;

    match map_len {
        Some(len) => {
            for _ in 0..len {
                parse_attestation_field(&mut decoder, &mut doc)?;
            }
        }
        None => {
            while decoder.datatype().map_err(|e| VerifyError::Decode {
                reason: format!("Failed to inspect attestation map item: {}", e),
            })? != minicbor::data::Type::Break
            {
                parse_attestation_field(&mut decoder, &mut doc)?;
            }
            consume_break(&mut decoder)?;
        }
    }

    if decoder.position() != payload.len() {
        return Err(VerifyError::Decode {
            reason: "Attestation document has trailing bytes".to_string(),
        });
    }
    if doc.module_id.is_empty() {
        return Err(VerifyError::Decode {
            reason: "Attestation document is missing module_id".to_string(),
        });
    }
    if doc.digest.is_empty() {
        return Err(VerifyError::Decode {
            reason: "Attestation document is missing digest".to_string(),
        });
    }
    if doc.certificate.is_empty() {
        return Err(VerifyError::Decode {
            reason: "Attestation document is missing certificate".to_string(),
        });
    }
    if doc.cabundle.is_empty() {
        return Err(VerifyError::Decode {
            reason: "Attestation document is missing cabundle".to_string(),
        });
    }

    Ok(doc)
}

fn parse_attestation_field(
    decoder: &mut minicbor::Decoder<'_>,
    doc: &mut NitroAttestationDoc,
) -> Result<(), VerifyError> {
    let key = decoder.str().map_err(|e| VerifyError::Decode {
        reason: format!("Attestation doc map key is not a string: {}", e),
    })?;

    match key {
        "module_id" => {
            doc.module_id = decoder
                .str()
                .map_err(|e| VerifyError::Decode {
                    reason: format!("Failed to decode module_id: {}", e),
                })?
                .to_string();
        }
        "timestamp" => {
            doc.timestamp = decoder.u64().map_err(|e| VerifyError::Decode {
                reason: format!("Failed to decode timestamp: {}", e),
            })?;
        }
        "digest" => {
            doc.digest = decoder
                .str()
                .map_err(|e| VerifyError::Decode {
                    reason: format!("Failed to decode digest: {}", e),
                })?
                .to_string();
        }
        "pcrs" => {
            doc.pcrs = decode_pcr_map(decoder)?;
        }
        "certificate" => {
            doc.certificate = decode_required_bytes(decoder, "certificate")?;
        }
        "cabundle" => {
            doc.cabundle = decode_bytes_array(decoder, "cabundle")?;
        }
        "public_key" => {
            doc.public_key = decode_optional_bytes(decoder, "public_key")?;
        }
        "user_data" => {
            doc.user_data = decode_optional_bytes(decoder, "user_data")?;
        }
        "nonce" => {
            doc.nonce = decode_optional_bytes(decoder, "nonce")?;
        }
        _ => {
            decoder.skip().map_err(|e| VerifyError::Decode {
                reason: format!("Failed to skip unknown attestation field {key}: {e}"),
            })?;
        }
    }

    Ok(())
}

fn decode_pcr_map(
    decoder: &mut minicbor::Decoder<'_>,
) -> Result<std::collections::HashMap<usize, Vec<u8>>, VerifyError> {
    let mut pcrs = std::collections::HashMap::new();
    let map_len = decoder.map().map_err(|e| VerifyError::Decode {
        reason: format!("PCRs field is not a CBOR map: {}", e),
    })?;

    match map_len {
        Some(len) => {
            for _ in 0..len {
                decode_pcr_entry(decoder, &mut pcrs)?;
            }
        }
        None => {
            while decoder.datatype().map_err(|e| VerifyError::Decode {
                reason: format!("Failed to inspect PCR map item: {}", e),
            })? != minicbor::data::Type::Break
            {
                decode_pcr_entry(decoder, &mut pcrs)?;
            }
            consume_break(decoder)?;
        }
    }

    Ok(pcrs)
}

fn decode_pcr_entry(
    decoder: &mut minicbor::Decoder<'_>,
    pcrs: &mut std::collections::HashMap<usize, Vec<u8>>,
) -> Result<(), VerifyError> {
    let idx = decoder.u64().map_err(|e| VerifyError::Decode {
        reason: format!("Failed to decode PCR index: {}", e),
    })? as usize;
    let val = decode_required_bytes(decoder, "PCR value")?;
    pcrs.insert(idx, val);
    Ok(())
}

fn decode_bytes_array(
    decoder: &mut minicbor::Decoder<'_>,
    label: &str,
) -> Result<Vec<Vec<u8>>, VerifyError> {
    let mut values = Vec::new();
    let arr_len = decoder.array().map_err(|e| VerifyError::Decode {
        reason: format!("{} field is not a CBOR array: {}", label, e),
    })?;

    match arr_len {
        Some(len) => {
            for _ in 0..len {
                values.push(decode_required_bytes(decoder, label)?);
            }
        }
        None => {
            while decoder.datatype().map_err(|e| VerifyError::Decode {
                reason: format!("Failed to inspect {} array item: {}", label, e),
            })? != minicbor::data::Type::Break
            {
                values.push(decode_required_bytes(decoder, label)?);
            }
            consume_break(decoder)?;
        }
    }

    Ok(values)
}

fn decode_required_bytes(
    decoder: &mut minicbor::Decoder<'_>,
    label: &str,
) -> Result<Vec<u8>, VerifyError> {
    decoder
        .bytes()
        .map(|bytes| bytes.to_vec())
        .map_err(|e| VerifyError::Decode {
            reason: format!("Failed to decode {} as bytes: {}", label, e),
        })
}

fn decode_optional_bytes(
    decoder: &mut minicbor::Decoder<'_>,
    label: &str,
) -> Result<Option<Vec<u8>>, VerifyError> {
    if decoder.datatype().map_err(|e| VerifyError::Decode {
        reason: format!("Failed to inspect {} field: {}", label, e),
    })? == minicbor::data::Type::Null
    {
        decoder.null().map_err(|e| VerifyError::Decode {
            reason: format!("Failed to consume null {} field: {}", label, e),
        })?;
        return Ok(None);
    }

    decode_required_bytes(decoder, label).map(Some)
}

fn consume_break(decoder: &mut minicbor::Decoder<'_>) -> Result<(), VerifyError> {
    decoder.skip().map_err(|e| VerifyError::Decode {
        reason: format!("Failed to consume CBOR break marker: {}", e),
    })
}

fn verify_certificate_chain(
    doc: &NitroAttestationDoc,
    as_of: Option<i64>,
) -> Result<(), VerifyError> {
    if doc.cabundle.is_empty() {
        return Err(VerifyError::Certificate {
            reason: "Certificate bundle is empty".to_string(),
        });
    }

    if doc.cabundle[0] != AWS_NITRO_ROOT_CERT {
        return Err(VerifyError::Certificate {
            reason: "First certificate does not match AWS Nitro Root CA".to_string(),
        });
    }

    let mut certs = Vec::new();
    for (i, cert_der) in doc.cabundle.iter().enumerate() {
        let (_, cert) =
            X509Certificate::from_der(cert_der).map_err(|e| VerifyError::Certificate {
                reason: format!("Failed to parse certificate {}: {:?}", i, e),
            })?;

        if !certificate_is_valid_at(&cert, as_of) {
            return Err(VerifyError::Certificate {
                reason: format!("Certificate {} is expired or not yet valid", i),
            });
        }
        certs.push(cert);
    }

    certs[0]
        .verify_signature(None)
        .map_err(|e| VerifyError::Certificate {
            reason: format!("AWS Nitro root self-signature verification failed: {e}"),
        })?;

    let (_, leaf_cert) =
        X509Certificate::from_der(&doc.certificate).map_err(|e| VerifyError::Certificate {
            reason: format!("Failed to parse leaf certificate: {:?}", e),
        })?;

    if !certificate_is_valid_at(&leaf_cert, as_of) {
        return Err(VerifyError::Certificate {
            reason: "Leaf certificate is expired or not yet valid".to_string(),
        });
    }

    for i in 1..certs.len() {
        let parent = &certs[i - 1];
        let child = &certs[i];
        validate_ca_certificate(parent, subordinate_ca_count(certs.len(), i - 1))?;
        if child.issuer() != parent.subject() {
            return Err(VerifyError::Certificate {
                reason: format!(
                    "Certificate {} issuer doesn't match certificate {} subject",
                    i,
                    i - 1
                ),
            });
        }
        child
            .verify_signature(Some(parent.public_key()))
            .map_err(|e| VerifyError::Certificate {
                reason: format!("Certificate {i} signature verification failed: {e}"),
            })?;
    }

    let parent = certs.last().expect("cabundle is checked as non-empty");
    validate_ca_certificate(parent, 0)?;
    if leaf_cert.issuer() != parent.subject() {
        return Err(VerifyError::Certificate {
            reason: "Leaf certificate issuer doesn't match last chain cert".to_string(),
        });
    }
    leaf_cert
        .verify_signature(Some(parent.public_key()))
        .map_err(|e| VerifyError::Certificate {
            reason: format!("Leaf certificate signature verification failed: {e}"),
        })?;
    if leaf_cert.is_ca() {
        return Err(VerifyError::Certificate {
            reason: "Nitro attestation leaf certificate must not be a CA".to_string(),
        });
    }
    if let Some(key_usage) = leaf_cert
        .key_usage()
        .map_err(|e| VerifyError::Certificate {
            reason: format!("Invalid leaf key usage extension: {e}"),
        })?
    {
        if !key_usage.value.digital_signature() {
            return Err(VerifyError::Certificate {
                reason: "Nitro attestation leaf key cannot sign".to_string(),
            });
        }
    }

    Ok(())
}

fn certificate_is_valid_at(cert: &X509Certificate<'_>, as_of: Option<i64>) -> bool {
    match as_of {
        None => cert.validity().is_valid(),
        Some(secs) => {
            cert.validity().not_before.timestamp() <= secs
                && secs <= cert.validity().not_after.timestamp()
        }
    }
}

fn subordinate_ca_count(chain_certificate_count: usize, parent_index: usize) -> usize {
    chain_certificate_count.saturating_sub(parent_index + 1)
}

fn validate_ca_certificate(
    certificate: &X509Certificate<'_>,
    subordinate_ca_count: usize,
) -> Result<(), VerifyError> {
    let constraints = certificate
        .basic_constraints()
        .map_err(|e| VerifyError::Certificate {
            reason: format!("Invalid CA basic constraints: {e}"),
        })?
        .ok_or_else(|| VerifyError::Certificate {
            reason: "CA certificate is missing basic constraints".to_string(),
        })?;
    if !constraints.value.ca {
        return Err(VerifyError::Certificate {
            reason: "Certificate in Nitro CA bundle is not a CA".to_string(),
        });
    }
    if constraints
        .value
        .path_len_constraint
        .is_some_and(|limit| subordinate_ca_count > limit as usize)
    {
        return Err(VerifyError::Certificate {
            reason: "Nitro certificate chain exceeds CA path length constraint".to_string(),
        });
    }
    if let Some(key_usage) = certificate
        .key_usage()
        .map_err(|e| VerifyError::Certificate {
            reason: format!("Invalid CA key usage extension: {e}"),
        })?
    {
        if !key_usage.value.key_cert_sign() {
            return Err(VerifyError::Certificate {
                reason: "Nitro CA certificate cannot sign certificates".to_string(),
            });
        }
    }
    Ok(())
}

fn verify_cose_signature(
    protected: &[u8],
    payload: &[u8],
    signature: &[u8],
    doc: &NitroAttestationDoc,
) -> Result<(), VerifyError> {
    let (_, leaf_cert) =
        X509Certificate::from_der(&doc.certificate).map_err(|e| VerifyError::Certificate {
            reason: format!("Failed to parse leaf certificate for signature: {:?}", e),
        })?;

    let sig_structure = build_sig_structure(protected, payload);

    let pub_key_info = leaf_cert.public_key();

    if verify_p384_sha384_fixed_signature(
        pub_key_info.subject_public_key.data.as_ref(),
        &sig_structure,
        signature,
    )? {
        Ok(())
    } else {
        Err(VerifyError::Certificate {
            reason: "Maple Nitro COSE_Sign1 signature verification failed (P-384/SHA-384)"
                .to_string(),
        })
    }
}

fn verify_p384_sha384_fixed_signature(
    public_key: &[u8],
    message: &[u8],
    raw_signature: &[u8],
) -> Result<bool, VerifyError> {
    use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};
    let public_key = UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key);
    Ok(public_key.verify(message, raw_signature).is_ok())
}

/// COSE Sig_structure: ["Signature1", protected, external_aad = h'', payload].
fn build_sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    result.push(0x84);
    result.push(0x6A);
    result.extend_from_slice(b"Signature1");
    cbor_encode_bytes(protected, &mut result);
    result.push(0x40);
    cbor_encode_bytes(payload, &mut result);
    result
}

fn cbor_encode_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.len() < 24 {
        out.push(0x40 | (bytes.len() as u8));
    } else if bytes.len() < 256 {
        out.push(0x58);
        out.push(bytes.len() as u8);
    } else {
        out.push(0x59);
        out.push((bytes.len() >> 8) as u8);
        out.push(bytes.len() as u8);
    }
    out.extend_from_slice(bytes);
}

#[cfg(test)]
fn raw_ecdsa_to_der(raw: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let component_len = 48;
    if raw.len() != component_len * 2 {
        return Err(VerifyError::Decode {
            reason: format!(
                "Expected {} bytes for P-384 signature, got {}",
                component_len * 2,
                raw.len()
            ),
        });
    }

    let r = &raw[..component_len];
    let s = &raw[component_len..];

    let r_der = encode_der_integer(r);
    let s_der = encode_der_integer(s);

    let mut result = Vec::new();
    let total_len = r_der.len() + s_der.len();
    result.push(0x30);
    encode_der_length(total_len, &mut result);
    result.extend_from_slice(&r_der);
    result.extend_from_slice(&s_der);

    Ok(result)
}

#[cfg(test)]
fn encode_der_integer(val: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    result.push(0x02);

    let start = val.iter().position(|&b| b != 0).unwrap_or(val.len() - 1);
    let stripped = &val[start..];

    let needs_pad = stripped[0] & 0x80 != 0;
    let len = stripped.len() + if needs_pad { 1 } else { 0 };

    encode_der_length(len, &mut result);
    if needs_pad {
        result.push(0x00);
    }
    result.extend_from_slice(stripped);
    result
}

#[cfg(test)]
fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_raw_ecdsa_to_der_roundtrip() {
        let mut raw = vec![0u8; 96];
        raw[0] = 0x01;
        raw[48] = 0x02;

        let der = raw_ecdsa_to_der(&raw).unwrap();
        assert!(der[0] == 0x30, "DER should start with SEQUENCE tag");
        assert!(der.len() > 96, "DER encoding should be longer than raw");
    }

    #[test]
    fn test_raw_ecdsa_to_der_with_high_bit() {
        let mut raw = vec![0u8; 96];
        raw[0] = 0x80;
        raw[48] = 0xFF;

        let der = raw_ecdsa_to_der(&raw).unwrap();
        assert!(
            der.len() > 100,
            "DER should be longer with high-bit padding"
        );
    }

    #[test]
    fn test_raw_ecdsa_wrong_length() {
        let raw = vec![0u8; 64];
        assert!(raw_ecdsa_to_der(&raw).is_err());
    }

    #[test]
    fn test_build_sig_structure() {
        let protected = b"protected";
        let payload = b"payload";
        let sig = build_sig_structure(protected, payload);

        assert!(sig[0] == 0x84, "Should start with array(4) tag");
        assert!(sig.len() > protected.len() + payload.len() + 12);
    }

    #[test]
    fn verifies_raw_p384_sha384_fixed_signature() {
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap();
        let message = b"nitro-cose-signature-structure";
        let signature = key_pair.sign(&rng, message).unwrap();

        assert!(
            verify_p384_sha384_fixed_signature(
                key_pair.public_key().as_ref(),
                message,
                signature.as_ref(),
            )
            .unwrap(),
            "P-384 fixed signatures are raw r||s bytes and must verify without DER conversion"
        );
    }

    #[test]
    fn parses_indefinite_length_attestation_document() {
        let mut payload = Vec::new();
        let mut encoder = minicbor::Encoder::new(&mut payload);
        encoder
            .begin_map()
            .unwrap()
            .str("module_id")
            .unwrap()
            .str("i-test")
            .unwrap()
            .str("timestamp")
            .unwrap()
            .u64(42)
            .unwrap()
            .str("digest")
            .unwrap()
            .str("SHA384")
            .unwrap()
            .str("pcrs")
            .unwrap()
            .begin_map()
            .unwrap()
            .u64(0)
            .unwrap()
            .bytes(&[0xaa, 0xbb])
            .unwrap()
            .end()
            .unwrap()
            .str("certificate")
            .unwrap()
            .bytes(&[0x01, 0x02])
            .unwrap()
            .str("cabundle")
            .unwrap()
            .begin_array()
            .unwrap()
            .bytes(&[0x03])
            .unwrap()
            .bytes(&[0x04])
            .unwrap()
            .end()
            .unwrap()
            .str("public_key")
            .unwrap()
            .bytes(&[0x05])
            .unwrap()
            .str("user_data")
            .unwrap()
            .null()
            .unwrap()
            .str("nonce")
            .unwrap()
            .bytes(b"nonce")
            .unwrap()
            .end()
            .unwrap();

        let doc = parse_attestation_document(&payload).unwrap();

        assert_eq!(doc.module_id, "i-test");
        assert_eq!(doc.timestamp, 42);
        assert_eq!(doc.digest, "SHA384");
        assert_eq!(doc.pcrs.get(&0).map(Vec::as_slice), Some(&[0xaa, 0xbb][..]));
        assert_eq!(doc.cabundle.len(), 2);
        assert_eq!(doc.public_key.as_deref(), Some(&[0x05][..]));
        assert_eq!(doc.nonce.as_deref(), Some(b"nonce".as_slice()));
    }

    #[test]
    fn test_aws_nitro_root_cert_loaded() {
        let (_, cert) = X509Certificate::from_der(AWS_NITRO_ROOT_CERT).unwrap();
        assert!(
            cert.subject().to_string().contains("Amazon"),
            "Root cert should be an Amazon/AWS cert"
        );
    }

    #[test]
    fn rejects_chain_with_tampered_intermediate_signature() {
        let mut tampered_root = AWS_NITRO_ROOT_CERT.to_vec();
        let last = tampered_root.len() - 1;
        tampered_root[last] ^= 0x01;

        let doc = NitroAttestationDoc {
            module_id: "test".to_string(),
            timestamp: 0,
            digest: "SHA384".to_string(),
            pcrs: std::collections::HashMap::new(),
            certificate: AWS_NITRO_ROOT_CERT.to_vec(),
            cabundle: vec![AWS_NITRO_ROOT_CERT.to_vec(), tampered_root],
            public_key: None,
            user_data: None,
            nonce: None,
        };

        assert!(verify_certificate_chain(&doc, None).is_err());
    }

    #[test]
    fn maple_rejects_malformed_truncated_and_untrusted_documents() {
        let doc_b64 = fixture_document(include_str!(
            "../tests/fixtures/maple/get-3890-last-good.json"
        ));
        let nonce = fixture_nonce(&doc_b64);
        let source = "https://enclave.trymaple.ai/attestation/t";

        assert!(verify_nitro_attestation_replay("%%%", &nonce, source).is_err());
        assert!(verify_nitro_attestation_replay("", &nonce, source).is_err());
        assert!(verify_nitro_attestation_replay(&doc_b64, b"", source).is_err());

        let raw = BASE64.decode(&doc_b64).unwrap();
        assert!(verify_nitro_attestation_replay(
            &BASE64.encode(&raw[..raw.len() / 2]),
            &nonce,
            source
        )
        .is_err());
        let mut trailing = raw.clone();
        trailing.push(0x00);
        assert!(
            verify_nitro_attestation_replay(&BASE64.encode(&trailing), &nonce, source).is_err()
        );

        let err = verify_nitro_attestation_replay(&doc_b64, b"not-the-nonce", source).unwrap_err();
        assert!(matches!(err, VerifyError::NonceMismatch { .. }), "{err}");
    }

    #[test]
    fn maple_certificate_outside_its_window_is_rejected() {
        let (_, root) = X509Certificate::from_der(AWS_NITRO_ROOT_CERT).unwrap();
        assert!(certificate_is_valid_at(
            &root,
            Some(root.validity().not_before.timestamp())
        ));
        assert!(!certificate_is_valid_at(&root, Some(0)));
        assert!(!certificate_is_valid_at(
            &root,
            Some(root.validity().not_after.timestamp() + 1)
        ));
    }

    #[test]
    fn path_length_counts_the_immediate_subordinate_ca() {
        assert_eq!(subordinate_ca_count(3, 0), 2);
        assert_eq!(subordinate_ca_count(3, 1), 1);
        assert_eq!(subordinate_ca_count(3, 2), 0);
    }

    #[test]
    fn x25519_low_order_and_wrong_length_keys_are_unusable() {
        assert!(!x25519_public_key_is_usable(&[0u8; 32]));
        assert!(!x25519_public_key_is_usable(&[
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ]));
        assert!(!x25519_public_key_is_usable(&[0x09u8; 31]));
        assert!(!x25519_public_key_is_usable(&[0x09u8; 33]));
        assert!(!x25519_public_key_is_usable(&[]));
    }

    #[test]
    fn x25519_standard_basepoint_is_usable() {
        assert!(x25519_public_key_is_usable(&[0x09u8; 32]));
    }

    // The stored documents are from before and after Maple's Transport V2 cutover (#1670).

    fn fixture_nonce(doc_b64: &str) -> Vec<u8> {
        let raw = BASE64.decode(doc_b64).unwrap();
        let (_protected, _unprotected, payload, _signature) = parse_cose_sign1(&raw).unwrap();
        parse_attestation_document(&payload).unwrap().nonce.unwrap()
    }

    fn fixture_document(path: &str) -> String {
        let artifact: serde_json::Value = serde_json::from_str(path).unwrap();
        artifact
            .get("attestation_document")
            .and_then(|value| value.as_str())
            .expect("fixture carries attestation_document")
            .to_string()
    }

    const PCR0_V2_LIVE: &str = "1441e85edceb363a853f1ced82ba9d4576ff4fa35651efd22619da6657769dab71cdacc3062a6327f948e7d39cb8da05";
    const PCR0_V1_LAST_GOOD: &str = "c0963d7af8aff8b65020ffddd8ed902a881838385073fb24d0d74b8b52eca7843a0288927a9eaa76e1193ac8cf767c95";

    #[test]
    fn keyless_get_document_still_verifies_hardware_and_freshness() {
        let doc_b64 = fixture_document(include_str!(
            "../tests/fixtures/maple/get-3901-first-fail.json"
        ));
        let nonce = fixture_nonce(&doc_b64);
        let result = verify_nitro_attestation_replay(
            &doc_b64,
            &nonce,
            "https://enclave.trymaple.ai/attestation/t",
        )
        .unwrap();

        assert!(result.cert_chain_verified);
        assert!(result.signature_verified);
        assert!(result.nonce_verified);
        assert!(!result.has_public_key);
        assert!(result.public_key_hex.is_none());
        assert!(result.user_data_hex.is_none());
        assert_eq!(
            result.pcrs.get(&0).map(String::as_str),
            Some(PCR0_V2_LIVE),
            "first-fail run #3901 already served the new production PCR0"
        );
    }

    #[test]
    fn latest_keyless_get_document_still_verifies_hardware_and_freshness() {
        let doc_b64 =
            fixture_document(include_str!("../tests/fixtures/maple/get-3945-latest.json"));
        let nonce = fixture_nonce(&doc_b64);
        let result = verify_nitro_attestation_replay(
            &doc_b64,
            &nonce,
            "https://enclave.trymaple.ai/attestation/t",
        )
        .unwrap();

        assert!(result.cert_chain_verified);
        assert!(result.signature_verified);
        assert!(result.nonce_verified);
        assert!(!result.has_public_key);
        assert_eq!(result.pcrs.get(&0).map(String::as_str), Some(PCR0_V2_LIVE));
    }

    #[test]
    fn last_good_get_document_with_key_still_verifies() {
        let doc_b64 = fixture_document(include_str!(
            "../tests/fixtures/maple/get-3890-last-good.json"
        ));
        let nonce = fixture_nonce(&doc_b64);
        let result = verify_nitro_attestation_replay(
            &doc_b64,
            &nonce,
            "https://enclave.trymaple.ai/attestation/t",
        )
        .unwrap();

        assert!(result.cert_chain_verified);
        assert!(result.signature_verified);
        assert!(result.nonce_verified);
        assert!(result.has_public_key);
        assert!(result.public_key_usable);
        assert!(result.user_data_hex.is_none());
        assert_eq!(
            result.pcrs.get(&0).map(String::as_str),
            Some(PCR0_V1_LAST_GOOD)
        );
    }

    #[test]
    fn get_document_nonce_mismatch_is_rejected() {
        let doc_b64 =
            fixture_document(include_str!("../tests/fixtures/maple/get-3945-latest.json"));
        let err =
            verify_nitro_attestation(&doc_b64, b"not-the-nonce", "https://enclave.trymaple.ai")
                .unwrap_err();
        assert!(matches!(err, VerifyError::NonceMismatch { .. }));
    }

    // Maple's master pcrProdHistory.json, trimmed to entries 0, 176 and 177.

    const PCR_HISTORY: &str = include_str!("../tests/fixtures/maple/pcr-history-trimmed.json");

    #[test]
    fn pcr0_pins_against_signature_valid_history_entries() {
        verify_pcr0_against_history(PCR_HISTORY.as_bytes(), PCR0_V2_LIVE).unwrap();
        verify_pcr0_against_history(PCR_HISTORY.as_bytes(), PCR0_V1_LAST_GOOD).unwrap();
    }

    #[test]
    fn pcr0_missing_from_history_fails_closed() {
        let unknown_pcr0 = "ab".repeat(48);
        let reason =
            verify_pcr0_against_history(PCR_HISTORY.as_bytes(), &unknown_pcr0).unwrap_err();
        assert!(reason.contains("not present"), "reason: {reason}");
    }

    #[test]
    fn pcr0_with_invalid_signature_fails_closed() {
        let mut entries: Vec<serde_json::Value> = serde_json::from_str(PCR_HISTORY).unwrap();
        let wrong_signature = entries[1]["signature"].clone();
        entries[2]["signature"] = wrong_signature;
        let tampered = serde_json::to_string(&entries).unwrap();
        let reason = verify_pcr0_against_history(tampered.as_bytes(), PCR0_V2_LIVE).unwrap_err();
        assert!(reason.contains("signature is invalid"), "reason: {reason}");
    }

    #[test]
    fn pcr0_with_missing_signature_field_fails_closed() {
        let mut entries: Vec<serde_json::Value> = serde_json::from_str(PCR_HISTORY).unwrap();
        entries[2].as_object_mut().unwrap().remove("signature");
        let tampered = serde_json::to_string(&entries).unwrap();
        let reason = verify_pcr0_against_history(tampered.as_bytes(), PCR0_V2_LIVE).unwrap_err();
        assert!(reason.contains("signature is invalid"), "reason: {reason}");
    }

    #[test]
    fn pcr0_history_unparseable_or_empty_fails_closed() {
        assert!(verify_pcr0_against_history(b"not json", PCR0_V2_LIVE).is_err());
        assert!(verify_pcr0_against_history(b"[]", PCR0_V2_LIVE).is_err());
        assert!(verify_pcr0_against_history(PCR_HISTORY.as_bytes(), "zz").is_err());
    }

    #[test]
    fn session_user_data_binding_is_exactly_85_documented_bytes() {
        let client_pk = [0x22u8; 32];
        let user_data = session_user_data(&client_pk);
        assert_eq!(user_data.len(), 85);
        assert_eq!(
            &user_data[..52],
            b"opensecret/transport-v2/session/v1/client-public-key".as_slice()
        );
        assert_eq!(user_data[52], 0x00, "one NUL separator");
        assert_eq!(&user_data[53..], &client_pk[..]);
    }

    #[test]
    fn session_id_derivation_matches_the_protocol_vector() {
        // Vector from the "Cryptographic interoperability fixture" in transport-v2-protocol.md.
        let session_id =
            derive_session_id(&[0x44u8; 32], &[0x11u8; 32], &[0x22u8; 32], &[0x33u8; 32]);
        assert_eq!(hex::encode(session_id), "f7258fb103137c612baab47ced4a5a02");
    }

    fn session_attestation(
        nonce_verified: bool,
        user_data_hex: Option<String>,
        public_key: Option<Vec<u8>>,
    ) -> MapleNitroResult {
        MapleNitroResult {
            source_url: "https://enclave.trymaple.ai/v2/session".to_string(),
            module_id: "maple".to_string(),
            digest: "SHA384".to_string(),
            timestamp: 1,
            pcrs: Default::default(),
            cert_chain_verified: true,
            signature_verified: true,
            nonce_verified,
            has_public_key: public_key.is_some(),
            public_key_hex: public_key.as_ref().map(hex::encode),
            user_data_hex,
            public_key_usable: public_key
                .as_deref()
                .map(x25519_public_key_is_usable)
                .unwrap_or(false),
        }
    }

    fn verified_session_transcript(
        attestation: MapleNitroResult,
        stated_session_id: &str,
    ) -> MapleV2SessionResult {
        let challenge = [0x11u8; 32];
        let client_secret = x25519_dalek::StaticSecret::from([0x42u8; 32]);
        let client_public_key = x25519_dalek::PublicKey::from(&client_secret);
        verify_session_transcript(
            attestation,
            &challenge,
            &client_public_key,
            &client_secret,
            stated_session_id,
        )
    }

    fn fully_bound_session_attestation() -> (MapleNitroResult, String) {
        let challenge = [0x11u8; 32];
        let client_secret = x25519_dalek::StaticSecret::from([0x42u8; 32]);
        let client_public_key = x25519_dalek::PublicKey::from(&client_secret);
        let server_secret = x25519_dalek::StaticSecret::from([0x43u8; 32]);
        let server_public_key = x25519_dalek::PublicKey::from(&server_secret);
        let shared = client_secret.diffie_hellman(&server_public_key);
        let session_id = derive_session_id(
            shared.as_bytes(),
            &challenge,
            client_public_key.as_bytes(),
            server_public_key.as_bytes(),
        );
        let attestation = session_attestation(
            true,
            Some(hex::encode(session_user_data(client_public_key.as_bytes()))),
            Some(server_public_key.as_bytes().to_vec()),
        );
        (attestation, hex::encode(session_id))
    }

    #[test]
    fn forged_signature_is_rejected() {
        let doc_b64 = fixture_document(include_str!(
            "../tests/fixtures/maple/get-3890-last-good.json"
        ));
        let nonce = fixture_nonce(&doc_b64);
        let mut raw = BASE64.decode(&doc_b64).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let err = verify_nitro_attestation_replay(
            &BASE64.encode(&raw),
            &nonce,
            "https://enclave.trymaple.ai/v2/session",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("signature verification failed"),
            "{err}"
        );
    }

    #[test]
    fn session_with_unverified_signature_or_chain_fails_the_binding() {
        let (mut attestation, session_id) = fully_bound_session_attestation();
        attestation.signature_verified = false;
        assert!(!verified_session_transcript(attestation, &session_id).bindings_verified());

        let (mut attestation, session_id) = fully_bound_session_attestation();
        attestation.cert_chain_verified = false;
        assert!(!verified_session_transcript(attestation, &session_id).bindings_verified());
    }

    #[test]
    fn session_from_an_unpinned_enclave_is_not_verified() {
        let (mut attestation, session_id) = fully_bound_session_attestation();
        attestation.pcrs = (0..=2)
            .map(|index| (index, format!("{index}a").repeat(48)))
            .collect();
        let session = verified_session_transcript(attestation.clone(), &session_id);
        let mut evidence = MapleEvidence {
            document: attestation,
            pcr0_pinned: true,
            pcr0_pin_reason: None,
            session: Some(session),
            build: None,
            build_gap: None,
        };
        assert_eq!(evidence.session_binding(), Some(true));
        assert!(evidence.session_verified());
        evidence.pcr0_pinned = false;
        assert!(!evidence.session_verified());
    }

    #[test]
    fn fully_bound_session_verifies_every_binding() {
        let (attestation, session_id) = fully_bound_session_attestation();
        let session = verified_session_transcript(attestation, &session_id);
        assert!(session.user_data_binds_client_key);
        assert_eq!(session.session_id_match, Some(true));
        assert!(session.bindings_verified());
    }

    #[test]
    fn session_missing_user_data_fails_the_binding() {
        let (attestation, session_id) = fully_bound_session_attestation();
        let attestation = MapleNitroResult {
            user_data_hex: None,
            ..attestation
        };
        let session = verified_session_transcript(attestation, &session_id);
        assert!(!session.user_data_binds_client_key);
        assert!(!session.bindings_verified());
    }

    #[test]
    fn session_wrong_user_data_fails_the_binding() {
        let (attestation, session_id) = fully_bound_session_attestation();
        let server_public_key =
            hex::decode(attestation.public_key_hex.as_deref().unwrap()).unwrap();
        let mut wrong_domain = b"opensecret/transport-v2/session/v1/wrong-domain".to_vec();
        wrong_domain.push(0x00);
        wrong_domain.extend_from_slice(&server_public_key);
        let mut no_separator = b"opensecret/transport-v2/session/v1/client-public-key".to_vec();
        no_separator.extend_from_slice(&server_public_key);
        for user_data_hex in [
            hex::encode(wrong_domain),
            hex::encode(no_separator),
            hex::encode(session_user_data(&[0x99u8; 32])),
        ] {
            let attestation = MapleNitroResult {
                user_data_hex: Some(user_data_hex),
                ..attestation.clone()
            };
            let session = verified_session_transcript(attestation, &session_id);
            assert!(!session.user_data_binds_client_key);
            assert!(!session.bindings_verified());
        }
    }

    #[test]
    fn session_missing_or_unusable_public_key_fails_the_binding() {
        let (attestation, session_id) = fully_bound_session_attestation();
        for public_key in [
            None,
            Some(vec![0u8; 32]),
            Some(vec![0x09u8; 31]),
            Some(vec![0x09u8; 33]),
        ] {
            let attestation = MapleNitroResult {
                has_public_key: public_key.is_some(),
                public_key_hex: public_key.as_ref().map(hex::encode),
                public_key_usable: public_key
                    .as_deref()
                    .map(x25519_public_key_is_usable)
                    .unwrap_or(false),
                ..attestation.clone()
            };
            let session = verified_session_transcript(attestation, &session_id);
            assert!(!session.attestation.public_key_usable);
            if public_key.as_deref() == Some(&[0u8; 32][..]) {
                assert_eq!(session.session_id_match, Some(false));
            }
            assert!(!session.bindings_verified());
        }
    }

    #[test]
    fn session_nonce_not_bound_to_challenge_fails() {
        let (attestation, session_id) = fully_bound_session_attestation();
        let attestation = MapleNitroResult {
            nonce_verified: false,
            ..attestation
        };
        let session = verified_session_transcript(attestation, &session_id);
        assert!(!session.bindings_verified());
    }

    #[test]
    fn session_id_mismatch_fails_the_binding() {
        let (attestation, _session_id) = fully_bound_session_attestation();
        let session = verified_session_transcript(attestation, "0123456789abcdef0123456789abcdef");
        assert_eq!(session.session_id_match, Some(false));
        assert!(!session.bindings_verified());
    }
}
