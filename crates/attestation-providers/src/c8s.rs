//! Verification of Confidential AI's documented c8s front-door attestation.
//! Not verified here: an RTMR3 replay beyond the bare operator-key seed, workload fields the
//! provider's guide leaves to client review, and GPU state.

use std::path::PathBuf;
use std::sync::Mutex;

use base64::engine::general_purpose::{
    STANDARD as B64, STANDARD_NO_PAD as B64_NO_PAD, URL_SAFE_NO_PAD as B64URL,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};

use crate::error::VerifyError;
use crate::policy::{ConfidentialAiPolicy, TdxPolicy};

pub const ATTEST_LB_PATH: &str = "/.well-known/c8s/attest-lb";
const LB_BINDING: &str = "c8s/attest-lb/v1";
/// Only `acme` is accepted: its serving leaf is a WebPKI certificate, which our TLS client
/// validates for the host. A `cds` leaf chains to the mesh CA instead, which is not checked here.
const SUPPORTED_FRONT_DOOR_MODE: &str = "acme";

#[derive(Debug)]
pub struct C8sReceiptOutcome {
    pub tdx: Option<crate::tdx::TdxVerificationResult>,
    pub nonce_echo: bool,
    pub transcript_binds_report_data: bool,
    pub cert_fingerprints_match: bool,
    pub leaf_signed_by_ca: bool,
    pub identity_proof_verified: bool,
    pub serving_leaf_match: Option<bool>,
    pub leaf_spki_sha256: Option<String>,
    pub matched_workload: Option<MatchedWorkload>,
    pub matched_workload_error: Option<String>,
    pub route_digest: Option<String>,
    pub mesh_ca_sha256: Option<Vec<u8>>,
    /// Unauthenticated until an RTMR3 replay over them matches the quote.
    pub measured_policies: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug)]
pub struct C8sFrontDoorResult {
    pub source_url: String,
    pub generation: Option<String>,
    pub receipt: C8sReceiptOutcome,
    pub observed_tls_leaf_sha256: Option<String>,
    pub tls_leaf_bound: bool,
}

#[derive(Deserialize)]
struct AttestLbBundle {
    version: Option<String>,
    platform: Option<String>,
    generation: Option<String>,
    nonce: Option<String>,
    evidence: Option<Evidence>,
    #[serde(alias = "ta_cert_pem")]
    cds_cert_pem: Option<String>,
    front_door_mode: Option<String>,
    identity_proof: Option<IdentityProof>,
    serving_leaf_sha256: Option<String>,
    route_digest: Option<String>,
    #[serde(default)]
    measured_policies: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Evidence {
    quote: Option<String>,
}

#[derive(Deserialize)]
struct IdentityProof {
    algorithm: Option<String>,
    leaf_sha256: Option<String>,
    mesh_ca_sha256: Option<String>,
    signature: Option<String>,
}

fn lp(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u32).to_be_bytes());
    buf.extend_from_slice(field);
}

fn b64url_decode(value: &str) -> Result<Vec<u8>, VerifyError> {
    B64URL.decode(value).map_err(|e| VerifyError::Decode {
        reason: format!("invalid base64url field: {e}"),
    })
}

pub(crate) fn pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    parse_pem_chain(pem)
}

fn parse_pem_chain(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        rest = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
        let Some(end) = rest.find("-----END CERTIFICATE-----") else {
            break;
        };
        let body: String = rest[..end].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = B64.decode(body) {
            out.push(der);
        }
        rest = &rest[end..];
    }
    out
}

fn lb_transcript_hash(
    mode: &str,
    nonce: &[u8],
    serving_leaf_hash: &[u8],
    leaf_hash: &[u8],
    ca_hash: &[u8],
    route_digest: &[u8],
) -> [u8; 48] {
    let mut buf = Vec::new();
    lp(&mut buf, LB_BINDING.as_bytes());
    lp(&mut buf, mode.as_bytes());
    lp(&mut buf, nonce);
    lp(&mut buf, serving_leaf_hash);
    lp(&mut buf, leaf_hash);
    lp(&mut buf, ca_hash);
    lp(&mut buf, route_digest);
    Sha384::digest(&buf).into()
}

fn report_data_matches(report_data_hex: &str, transcript_hash: &[u8; 48]) -> bool {
    let Ok(rd) = hex::decode(report_data_hex) else {
        return false;
    };
    rd.len() == 64 && rd[..48] == transcript_hash[..] && rd[48..].iter().all(|b| *b == 0)
}

fn parse_route_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    hex::decode(value).ok()?.try_into().ok()
}

// Ported from TEErminator `internal/verifier/workloadext.go` @ 9dd8caa (MIT, see THIRD-PARTY.md).

const OID_MATCHED_WORKLOAD: &[u64] = &[1, 3, 6, 1, 4, 1, 66378, 1, 5];
const MATCHED_WORKLOAD_VERSION: u8 = 1;
const ALLOWLIST_DIGEST_SIZE: usize = 32;
const MAX_WORKLOAD_NAME_LEN: usize = 63;

/// The allowlist entry the mesh leaf's workload matched at issuance, with the allowlist snapshot.
#[derive(Debug, Clone)]
pub struct MatchedWorkload {
    pub name: String,
    pub allowlist_version: String,
    pub allowlist_digest: [u8; ALLOWLIST_DIGEST_SIZE],
}

// MatchedWorkload ::= SEQUENCE { formatVersion INTEGER (1), name IA5String,
//     allowlistVersion IA5String, allowlistDigest OCTET STRING (32) }
const TAG_SEQUENCE: u8 = 0x30;
const TAG_INTEGER: u8 = 0x02;
const TAG_IA5STRING: u8 = 0x16;
const TAG_OCTETSTRING: u8 = 0x04;

/// Accepts non-minimal BER lengths; the caller's byte-exact re-encode check enforces DER.
fn stamp_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), VerifyError> {
    let err = || VerifyError::Certificate {
        reason: "matched-workload stamp: truncated or malformed DER".to_string(),
    };
    let (&tag, rest) = input.split_first().ok_or_else(err)?;
    let (&first, rest) = rest.split_first().ok_or_else(err)?;
    let (len, rest) = if first & 0x80 == 0 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > std::mem::size_of::<usize>() || rest.len() < count {
            return Err(err());
        }
        let mut len = 0usize;
        for &b in &rest[..count] {
            len = len
                .checked_mul(256)
                .and_then(|l| l.checked_add(b as usize))
                .ok_or_else(err)?;
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return Err(err());
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

fn marshal_matched_workload(
    version: u8,
    name: &str,
    allowlist_version: &str,
    digest: &[u8],
) -> Vec<u8> {
    fn tlv(tag: u8, value: &[u8], out: &mut Vec<u8>) {
        out.push(tag);
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else {
            let len = value.len().to_be_bytes();
            let first = len.iter().position(|&b| b != 0).unwrap_or(len.len() - 1);
            let len = &len[first..];
            out.push(0x80 | len.len() as u8);
            out.extend_from_slice(len);
        }
        out.extend_from_slice(value);
    }
    let mut content = Vec::new();
    tlv(TAG_INTEGER, &[version], &mut content);
    tlv(TAG_IA5STRING, name.as_bytes(), &mut content);
    tlv(TAG_IA5STRING, allowlist_version.as_bytes(), &mut content);
    tlv(TAG_OCTETSTRING, digest, &mut content);
    let mut out = Vec::new();
    tlv(TAG_SEQUENCE, &content, &mut out);
    out
}

/// Only the canonical encoding is accepted, so no two extension values parse to one stamp.
fn unmarshal_matched_workload(der: &[u8]) -> Result<MatchedWorkload, VerifyError> {
    let err = |reason: String| VerifyError::Certificate {
        reason: format!("matched-workload stamp: {reason}"),
    };
    let malformed = || err("DER decode failed".to_string());
    let (tag, content, rest) = stamp_tlv(der).map_err(|_| malformed())?;
    if tag != TAG_SEQUENCE {
        return Err(err("extension value is not a SEQUENCE".to_string()));
    }
    if !rest.is_empty() {
        return Err(err(format!(
            "{} trailing bytes after matched-workload extension",
            rest.len()
        )));
    }
    let (tag, integer, rest) = stamp_tlv(content).map_err(|_| malformed())?;
    if tag != TAG_INTEGER || integer.is_empty() {
        return Err(malformed());
    }
    if integer != [MATCHED_WORKLOAD_VERSION] {
        let reported = if integer.len() <= 8 {
            integer[1..]
                .iter()
                .fold(i64::from(integer[0] as i8), |v, &b| (v << 8) | i64::from(b))
                .to_string()
        } else {
            format!("0x{}", hex::encode(integer))
        };
        return Err(err(format!(
            "unsupported version {reported} (supported: {MATCHED_WORKLOAD_VERSION})"
        )));
    }
    let format_version = integer[0];
    let (tag, name, rest) = stamp_tlv(rest).map_err(|_| malformed())?;
    let (tag2, allowlist_version, rest) = stamp_tlv(rest).map_err(|_| malformed())?;
    let (tag3, digest, rest) = stamp_tlv(rest).map_err(|_| malformed())?;
    if tag != TAG_IA5STRING || tag2 != TAG_IA5STRING || tag3 != TAG_OCTETSTRING || !rest.is_empty()
    {
        return Err(malformed());
    }
    let name = std::str::from_utf8(name).map_err(|_| malformed())?;
    let allowlist_version = std::str::from_utf8(allowlist_version).map_err(|_| malformed())?;
    if marshal_matched_workload(format_version, name, allowlist_version, digest) != der {
        return Err(err(format!(
            "extension is not the exact v{MATCHED_WORKLOAD_VERSION} encoding"
        )));
    }
    if !valid_workload_name(name) {
        return Err(err(format!(
            "name {name:?} is not a valid workload entry name (1..{MAX_WORKLOAD_NAME_LEN} bytes, [A-Za-z0-9][A-Za-z0-9._-]*)"
        )));
    }
    if !valid_allowlist_version(allowlist_version) {
        return Err(err(format!(
            "allowlist version {allowlist_version:?} is not a canonical positive decimal integer"
        )));
    }
    let allowlist_digest: [u8; ALLOWLIST_DIGEST_SIZE] = digest.try_into().map_err(|_| {
        err(format!(
            "allowlist digest must be {ALLOWLIST_DIGEST_SIZE} bytes, got {}",
            digest.len()
        ))
    })?;
    Ok(MatchedWorkload {
        name: name.to_string(),
        allowlist_version: allowlist_version.to_string(),
        allowlist_digest,
    })
}

fn valid_workload_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    name.len() <= MAX_WORKLOAD_NAME_LEN
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_allowlist_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 20
        && version.bytes().all(|b| b.is_ascii_digit())
        && !version.starts_with('0')
}

/// A malformed or duplicated stamp is an error, never `None`: damage must not read as absence.
fn matched_workload_from_cert(
    leaf: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<Option<MatchedWorkload>, VerifyError> {
    let oid = x509_parser::asn1_rs::Oid::from(OID_MATCHED_WORKLOAD).map_err(|e| {
        VerifyError::Certificate {
            reason: format!("matched-workload OID constant: {e}"),
        }
    })?;
    match leaf.get_extension_unique(&oid) {
        Ok(Some(ext)) => unmarshal_matched_workload(ext.value).map(Some),
        Ok(None) => Ok(None),
        Err(e) => Err(VerifyError::Certificate {
            reason: format!(
                "matched-workload stamp: certificate carries more than one extension ({e})"
            ),
        }),
    }
}

fn verify_identity_proof(
    leaf_der: &[u8],
    transcript_hash: &[u8; 48],
    signature_b64url: &str,
) -> Result<bool, VerifyError> {
    let sig = b64url_decode(signature_b64url)?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(leaf_der).map_err(|e| VerifyError::Certificate {
            reason: format!("mesh leaf parse failed: {e}"),
        })?;
    // The signer runs ECDSA-SHA384 over the 48-byte transcript hash, so the hash is the message.
    // "ecdsa-sha384" names the digest, not the curve, so the curve comes from the point length.
    let public_key: &[u8] = cert.public_key().subject_public_key.data.as_ref();
    let algorithm = match public_key.len() {
        65 => &ring::signature::ECDSA_P256_SHA384_ASN1,
        97 => &ring::signature::ECDSA_P384_SHA384_ASN1,
        _ => {
            return Err(VerifyError::Certificate {
                reason: format!("unexpected mesh leaf EC point size {}", public_key.len()),
            })
        }
    };
    let key = ring::signature::UnparsedPublicKey::new(algorithm, public_key);
    Ok(key.verify(transcript_hash, &sig).is_ok())
}

/// Returns (outcome so far, transcript hash the quote must carry, mesh leaf DER).
fn check_bindings(
    bundle: &AttestLbBundle,
    expected_nonce: &[u8],
    serving_leaf_der: Option<&[u8]>,
    now: x509_parser::time::ASN1Time,
) -> (C8sReceiptOutcome, Option<[u8; 48]>, Option<Vec<u8>>) {
    let mut out = C8sReceiptOutcome {
        tdx: None,
        nonce_echo: false,
        transcript_binds_report_data: false,
        cert_fingerprints_match: false,
        leaf_signed_by_ca: false,
        identity_proof_verified: false,
        serving_leaf_match: None,
        leaf_spki_sha256: None,
        matched_workload: None,
        matched_workload_error: None,
        route_digest: bundle.route_digest.clone(),
        mesh_ca_sha256: None,
        measured_policies: bundle.measured_policies.clone().unwrap_or_default(),
        errors: Vec::new(),
    };
    let mut fail = |msg: String| out.errors.push(msg);

    let version = bundle.version.as_deref().unwrap_or_default();
    if version != LB_BINDING {
        fail(format!(
            "unexpected receipt version '{version}' (want {LB_BINDING})"
        ));
        return (out, None, None);
    }
    if bundle.platform.as_deref() != Some("tdx") {
        fail(format!("unsupported platform {:?}", bundle.platform));
        return (out, None, None);
    }
    out.nonce_echo = bundle
        .nonce
        .as_deref()
        .and_then(|n| b64url_decode(n).ok())
        .as_deref()
        == Some(expected_nonce);
    if !out.nonce_echo {
        fail("receipt nonce does not echo the verifier challenge".to_string());
    }
    let mode = bundle.front_door_mode.as_deref().unwrap_or_default();
    if mode != SUPPORTED_FRONT_DOOR_MODE {
        fail(format!(
            "front_door_mode '{mode}' is not supported (only '{SUPPORTED_FRONT_DOOR_MODE}' serving leaves are WebPKI-validated here)"
        ));
    }
    let route_digest = bundle.route_digest.as_deref().and_then(parse_route_digest);
    if route_digest.is_none() {
        fail("route_digest missing or not 64 lowercase hex characters".to_string());
    }
    let Some(proof) = bundle.identity_proof.as_ref() else {
        fail("identity_proof missing".to_string());
        return (out, None, None);
    };
    if proof.algorithm.as_deref() != Some("ecdsa-sha384") {
        fail(format!(
            "unsupported identity-proof algorithm {:?}",
            proof.algorithm
        ));
    }

    let certs = bundle
        .cds_cert_pem
        .as_deref()
        .map(parse_pem_chain)
        .unwrap_or_default();
    let Some(leaf_der) = certs.first() else {
        fail("cds_cert_pem/ta_cert_pem contains no certificate".to_string());
        return (out, None, None);
    };
    let leaf_hash = Sha256::digest(leaf_der);
    let committed_ca = proof
        .mesh_ca_sha256
        .as_deref()
        .and_then(|v| b64url_decode(v).ok());
    let ca_der = certs[1..]
        .iter()
        .find(|der| committed_ca.as_deref() == Some(Sha256::digest(der).as_slice()));
    let leaf_ok = proof
        .leaf_sha256
        .as_deref()
        .and_then(|v| b64url_decode(v).ok())
        .as_deref()
        == Some(leaf_hash.as_slice());
    out.cert_fingerprints_match = leaf_ok && ca_der.is_some();
    if !leaf_ok {
        fail("identity_proof.leaf_sha256 does not match the served mesh leaf".to_string());
    }
    let Some(ca_der) = ca_der else {
        fail("no served certificate matches identity_proof.mesh_ca_sha256".to_string());
        return (out, None, None);
    };
    let ca_hash = Sha256::digest(ca_der);
    out.mesh_ca_sha256 = Some(ca_hash.to_vec());

    match (
        x509_parser::parse_x509_certificate(leaf_der),
        x509_parser::parse_x509_certificate(ca_der),
    ) {
        (Ok((_, leaf)), Ok((_, ca))) => {
            out.leaf_spki_sha256 = Some(hex::encode(Sha256::digest(leaf.public_key().raw)));
            out.leaf_signed_by_ca = leaf.verify_signature(Some(ca.public_key())).is_ok()
                && leaf.validity().is_valid_at(now);
            // The mesh CA signature is what vouches for the stamp, so it is
            // read only off a leaf whose chain already verified.
            if out.leaf_signed_by_ca {
                match matched_workload_from_cert(&leaf) {
                    Ok(stamp) => {
                        if stamp.is_none() {
                            out.matched_workload_error =
                                Some("the mesh leaf carries no matched-workload stamp".to_string());
                        }
                        out.matched_workload = stamp;
                    }
                    Err(e) => out.matched_workload_error = Some(e.to_string()),
                }
            } else {
                fail("mesh leaf is not a currently valid certificate signed by the committed mesh CA".to_string());
                out.matched_workload_error = Some(
                    "the mesh-leaf chain did not verify, so the stamp is untrusted".to_string(),
                );
            }
        }
        _ => {
            fail("mesh certificate chain did not parse".to_string());
            out.matched_workload_error =
                Some("the mesh-leaf chain did not verify, so the stamp is untrusted".to_string());
        }
    }

    let Some(serving_leaf_der) = serving_leaf_der else {
        fail("no TLS serving leaf was observed on the attestation connection".to_string());
        return (out, None, Some(leaf_der.clone()));
    };
    let observed = Sha256::digest(serving_leaf_der);
    let committed = bundle
        .serving_leaf_sha256
        .as_deref()
        .and_then(|v| b64url_decode(v).ok());
    out.serving_leaf_match = Some(committed.as_deref() == Some(observed.as_slice()));
    if out.serving_leaf_match == Some(false) {
        fail("serving_leaf_sha256 does not name the TLS leaf on this connection".to_string());
    }
    let transcript = route_digest
        .map(|rd| lb_transcript_hash(mode, expected_nonce, &observed, &leaf_hash, &ca_hash, &rd));
    (out, transcript, Some(leaf_der.clone()))
}

async fn verify_bundle(
    bundle: &AttestLbBundle,
    expected_nonce: &[u8],
    serving_leaf_der: Option<&[u8]>,
    policy: &TdxPolicy,
) -> C8sReceiptOutcome {
    let (mut out, transcript, leaf_der) = check_bindings(
        bundle,
        expected_nonce,
        serving_leaf_der,
        x509_parser::time::ASN1Time::now(),
    );
    let quote_b64 = match bundle.evidence.as_ref().and_then(|e| e.quote.as_deref()) {
        Some(q) => q,
        None => {
            out.errors.push("receipt has no TDX quote".to_string());
            return out;
        }
    };
    let quote_bytes = match crate::tdx::decode_quote(quote_b64) {
        Ok(q) => q,
        Err(e) => {
            out.errors.push(format!("quote decode failed: {e}"));
            return out;
        }
    };
    match crate::tdx::verify_tdx_quote(&quote_bytes, None, "confidentialai", policy).await {
        Ok(tdx) => {
            if let Some(hash) = transcript {
                out.transcript_binds_report_data = report_data_matches(&tdx.report_data, &hash);
                if !out.transcript_binds_report_data {
                    out.errors.push(
                        "report_data does not match the recomputed attest-lb transcript"
                            .to_string(),
                    );
                }
                let signature = bundle
                    .identity_proof
                    .as_ref()
                    .and_then(|p| p.signature.as_deref());
                match (leaf_der.as_deref(), signature) {
                    (Some(leaf), Some(sig)) => match verify_identity_proof(leaf, &hash, sig) {
                        Ok(true) => out.identity_proof_verified = true,
                        Ok(false) => out
                            .errors
                            .push("mesh identity proof signature did not verify".to_string()),
                        Err(e) => out.errors.push(format!("identity proof check failed: {e}")),
                    },
                    _ => out
                        .errors
                        .push("identity_proof.signature missing".to_string()),
                }
            }
            out.tdx = Some(tdx);
        }
        Err(e) => {
            // A policy rejection still carries the authenticated quote; keep it for the record.
            if let Some(crate::error::RejectedEvidence::Tdx(tdx)) = e.rejected_evidence() {
                out.tdx = Some(tdx.clone());
            }
            out.errors
                .push(format!("TDX quote verification failed: {e}"));
        }
    }
    out
}

pub async fn verify_front_door(
    origin: &str,
    policy: &TdxPolicy,
) -> Result<C8sFrontDoorResult, VerifyError> {
    let mut nonce_bytes = [0u8; 32];
    use rand::Rng;
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce_b64 = B64URL.encode(nonce_bytes);
    let url = format!(
        "{}{}?nonce={}",
        origin.trim_end_matches('/'),
        ATTEST_LB_PATH,
        nonce_b64
    );

    // Default rustls WebPKI validation stays on: in acme mode the attested
    // serving leaf must also be a publicly trusted certificate for the host.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(true)
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;
    let resp = client
        .get(&url)
        .header("User-Agent", "attestation-verifier")
        .send()
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("attest-lb fetch failed: {e}"),
        })?;
    let serving_leaf_der = resp
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate())
        .map(<[u8]>::to_vec);
    if let Some(der) = serving_leaf_der.as_deref() {
        let host = reqwest::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        crate::evidence::record_bytes(
            "tls-leaf-certificate",
            "application/pkix-cert",
            Some(&url),
            der,
            std::collections::BTreeMap::from([
                ("host".to_string(), host.unwrap_or_default()),
                ("connection".to_string(), "attest-lb response".to_string()),
                ("captured_at".to_string(), chrono::Utc::now().to_rfc3339()),
            ]),
        );
    }
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, 4 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;
    crate::evidence::record_http_response("c8s-attest-lb", &url, status.as_u16(), &headers, &body);
    if !status.is_success() {
        return Err(VerifyError::Network {
            reason: format!("attest-lb endpoint returned HTTP {status}"),
        });
    }
    let bundle: AttestLbBundle =
        serde_json::from_slice(&body).map_err(|e| VerifyError::Decode {
            reason: format!("attest-lb bundle parse failed: {e}"),
        })?;
    if bundle.nonce.as_deref() != Some(nonce_b64.as_str()) {
        return Err(VerifyError::NonceMismatch {
            expected: nonce_b64,
            actual: bundle
                .nonce
                .clone()
                .unwrap_or_else(|| "<missing>".to_string()),
        });
    }

    let receipt = verify_bundle(&bundle, &nonce_bytes, serving_leaf_der.as_deref(), policy).await;
    let tls_leaf_bound =
        receipt.transcript_binds_report_data && receipt.serving_leaf_match == Some(true);
    Ok(C8sFrontDoorResult {
        source_url: url,
        generation: bundle.generation.filter(|g| !g.is_empty()),
        observed_tls_leaf_sha256: serving_leaf_der
            .as_ref()
            .map(|der| hex::encode(Sha256::digest(der))),
        tls_leaf_bound,
        receipt,
    })
}

pub const RELEASE_REPO: &str = "confidential-dot-ai/confidential-inference";
pub const RELEASE_WORKFLOW: &str = "release-bundle.yml";
pub const OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
pub const RELEASE_BUNDLE_SCHEMA: &str = "confidential.ai/release-manifest/v1";
pub const RELEASE_BUNDLE_SCHEMA_V2: &str = "confidential.ai/release-manifest/v2";
pub const RELEASE_BUNDLE_SCHEMAS: [&str; 2] = [RELEASE_BUNDLE_SCHEMA, RELEASE_BUNDLE_SCHEMA_V2];
pub const C8S_RELEASE_REPO: &str = "confidential-dot-ai/confidential-kubernetes";
pub const ROUTES_PATH: &str = "/.well-known/c8s/routes";
pub const ALLOWLIST_PATH: &str = "/allowlist";

pub fn release_identity(tag: &str) -> String {
    format!(
        "https://github.com/{RELEASE_REPO}/.github/workflows/{RELEASE_WORKFLOW}@refs/tags/{tag}"
    )
}

fn release_asset_url(tag: &str, asset: &str) -> String {
    format!("https://github.com/{RELEASE_REPO}/releases/download/{tag}/{asset}")
}

pub(crate) fn c8s_asset_url(c8s_release: &str, asset: &str) -> String {
    format!("https://github.com/{C8S_RELEASE_REPO}/releases/download/{c8s_release}/{asset}")
}

fn is_safe_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// In the `Option<bool>` fields, `None` means not evaluated and `Some(false)` is a mismatch.
#[derive(Debug, Clone, Serialize)]
pub struct C8sReleasePins {
    pub release_tag: String,
    pub release_identity: String,
    pub bundle_sha256: Option<String>,
    pub bundle_release_name: Option<String>,
    pub bundle_schema: Option<String>,
    pub sigstore_verified: Option<bool>,
    pub sigstore_error: Option<String>,
    pub sigstore_error_is_transient: Option<bool>,
    pub mrtd_match: Option<bool>,
    pub rtmr1_match: Option<bool>,
    pub rtmr2_match: Option<bool>,
    pub bundle_names_allowlist: bool,
    pub release_allowlist_sha256_match: Option<bool>,
    pub release_allowlist_sha256: Option<String>,
    pub live_allowlist_sha256: Option<String>,
    pub live_allowlist_matches_release: Option<bool>,
    pub live_allowlist_method: Option<LiveAllowlistMethod>,
    pub live_allowlist_error: Option<String>,
    pub live_allowlist_release: Option<String>,
    pub live_allowlist_release_bundle_sha256: Option<String>,
    pub live_allowlist_names_release: Option<bool>,
    pub c8s_release: Option<String>,
    pub release_component_set_sha256: Option<String>,
    pub release_component_set_sha256_match: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub live_allowlist_differences: Vec<String>,
    pub live_allowlist_compare_error: Option<String>,
    pub allowlist_stamp_name: Option<String>,
    pub allowlist_stamp_version: Option<String>,
    pub allowlist_stamp_digest: Option<String>,
    /// `Some(false)` is drift since leaf issuance: scored as incomplete, not failed.
    pub allowlist_stamp_match: Option<bool>,
    pub allowlist_stamp_error: Option<String>,
    pub route_digest_match: Option<bool>,
    pub route_manifest_pinned: Option<bool>,
    pub route_error: Option<String>,
    pub route_error_is_transient: Option<bool>,
    pub route_token_verified: Option<bool>,
    pub route_token_operator_key_sha256: Option<String>,
    pub route_token_key_binding: Option<OperatorKeyBinding>,
    pub route_token_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default)]
    pub release_candidates: Vec<ReleaseCandidate>,
    pub release_search_error: Option<String>,
    pub release_search_error_is_transient: Option<bool>,
}

impl C8sReleasePins {
    pub fn unevaluated(tag: &str) -> Self {
        Self {
            release_tag: tag.to_string(),
            release_identity: release_identity(tag),
            bundle_sha256: None,
            bundle_release_name: None,
            bundle_schema: None,
            bundle_names_allowlist: false,
            sigstore_verified: None,
            sigstore_error: None,
            sigstore_error_is_transient: None,
            mrtd_match: None,
            rtmr1_match: None,
            rtmr2_match: None,
            release_allowlist_sha256: None,
            live_allowlist_sha256: None,
            live_allowlist_matches_release: None,
            live_allowlist_method: None,
            live_allowlist_error: None,
            live_allowlist_release: None,
            live_allowlist_release_bundle_sha256: None,
            live_allowlist_names_release: None,
            c8s_release: None,
            release_component_set_sha256: None,
            release_component_set_sha256_match: None,
            live_allowlist_differences: Vec::new(),
            live_allowlist_compare_error: None,
            allowlist_stamp_name: None,
            allowlist_stamp_version: None,
            allowlist_stamp_digest: None,
            allowlist_stamp_match: None,
            allowlist_stamp_error: None,
            release_allowlist_sha256_match: None,
            route_digest_match: None,
            route_manifest_pinned: None,
            route_error: None,
            route_error_is_transient: None,
            route_token_verified: None,
            route_token_operator_key_sha256: None,
            route_token_key_binding: None,
            route_token_error: None,
            notes: vec![],
            release_candidates: Vec::new(),
            release_search_error: None,
            release_search_error_is_transient: None,
        }
    }

    pub fn bundle_identity_matches(&self) -> bool {
        self.bundle_release_name.as_deref() == Some(self.release_tag.as_str())
            && self
                .bundle_schema
                .as_deref()
                .is_some_and(|schema| RELEASE_BUNDLE_SCHEMAS.contains(&schema))
    }

    /// Releases after v0.16.9 ship no allowlist; a bundle naming none does not block the pin.
    pub fn allowlist_satisfied(&self) -> bool {
        !self.bundle_names_allowlist || self.release_allowlist_sha256_match == Some(true)
    }

    pub fn node_image_pinned(&self) -> bool {
        self.sigstore_verified == Some(true)
            && self.bundle_identity_matches()
            && self.allowlist_satisfied()
            && [self.mrtd_match, self.rtmr1_match, self.rtmr2_match]
                .iter()
                .all(|matched| *matched == Some(true))
    }

    pub fn names_node_image(&self) -> bool {
        [self.mrtd_match, self.rtmr1_match, self.rtmr2_match]
            .iter()
            .all(|matched| *matched == Some(true))
    }

    pub fn release_search_inconclusive(&self) -> bool {
        self.release_search_error.is_some()
    }

    /// The sigstore guard is already implied by how the comparison is made; it is kept on purpose.
    pub fn live_allowlist_mismatch(&self) -> bool {
        !self.release_search_inconclusive()
            && self.sigstore_verified == Some(true)
            && self.live_allowlist_matches_release == Some(false)
    }

    /// Never fires on an incomplete search: a release that was not examined may still be the match.
    pub fn node_image_mismatch(&self) -> bool {
        !self.release_search_inconclusive()
            && self.sigstore_verified == Some(true)
            && ([self.mrtd_match, self.rtmr1_match, self.rtmr2_match].contains(&Some(false))
                || !self.bundle_identity_matches()
                || self.release_allowlist_sha256_match == Some(false))
    }

    pub fn route_pinned(&self) -> bool {
        self.route_digest_match == Some(true) && self.route_manifest_pinned == Some(true)
    }

    pub fn route_failed(&self) -> bool {
        self.route_digest_match == Some(false) || self.route_manifest_pinned == Some(false)
    }

    pub fn transient_error(&self) -> Option<&str> {
        if self.release_search_error_is_transient == Some(true) {
            self.release_search_error.as_deref()
        } else if self.sigstore_error_is_transient == Some(true) {
            self.sigstore_error.as_deref()
        } else if self.route_error_is_transient == Some(true) {
            self.route_error.as_deref()
        } else {
            None
        }
    }
}

/// GitHub `releases/download` URLs redirect to `*.githubusercontent.com` asset hosts. Any other
/// host, or a downgrade off HTTPS, is refused.
fn github_release_redirect_host_allowed(url: &reqwest::Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    host == "github.com" || host.ends_with(".githubusercontent.com")
}

/// Also serves GHCR blobs, which redirect to `*.githubusercontent.com` too.
pub(crate) fn github_release_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(github_release_redirect_policy())
        .build()
}

fn github_release_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects fetching GitHub release assets");
        }
        if github_release_redirect_host_allowed(attempt.url()) {
            attempt.follow()
        } else {
            let denied = attempt.url().clone();
            attempt.error(format!(
                "refusing redirect to {denied} when fetching GitHub release assets"
            ))
        }
    })
}

type Fetched = (reqwest::StatusCode, reqwest::header::HeaderMap, Vec<u8>);

async fn fetch_unrecorded(
    client: &reqwest::Client,
    url: &str,
    kind: &str,
    max_bytes: u64,
) -> Result<Fetched, VerifyError> {
    fetch_get(client, url, kind, max_bytes, &[]).await
}

pub(crate) async fn fetch_get(
    client: &reqwest::Client,
    url: &str,
    kind: &str,
    max_bytes: u64,
    headers: &[(&str, &str)],
) -> Result<Fetched, VerifyError> {
    let mut request = client.get(url).header("User-Agent", "attestation-verifier");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request.send().await.map_err(|e| VerifyError::Network {
        reason: format!("{kind} fetch failed: {e}"),
    })?;
    let status = response.status();
    let headers = response.headers().clone();
    let body = crate::evidence::bounded_response_body(response, max_bytes)
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("{kind} body read failed: {e}"),
        })?;
    Ok((status, headers, body))
}

fn require_success(kind: &str, status: reqwest::StatusCode) -> Result<(), VerifyError> {
    if status.is_success() {
        Ok(())
    } else {
        Err(VerifyError::Network {
            reason: format!("{kind} endpoint returned HTTP {status}"),
        })
    }
}

async fn fetch_bounded(
    client: &reqwest::Client,
    url: &str,
    kind: &str,
    max_bytes: u64,
) -> Result<Fetched, VerifyError> {
    let fetched = fetch_unrecorded(client, url, kind, max_bytes).await?;
    crate::evidence::record_http_response(kind, url, fetched.0.as_u16(), &fetched.1, &fetched.2);
    require_success(kind, fetched.0)?;
    Ok(fetched)
}

/// `Err` is a setup or network failure; `Ok(Err(reason))` is a verification failure.
/// sigstore 0.14 does not check the Merkle inclusion proof or the signed entry timestamp.
pub(crate) async fn verify_release_signature(
    bundle: &[u8],
    sigstore_json: &[u8],
    identity: &str,
) -> Result<std::result::Result<(), String>, VerifyError> {
    use sigstore::bundle::Bundle;

    // Reject an unparseable bundle before spending a trust-root fetch.
    serde_json::from_slice::<Bundle>(sigstore_json).map_err(|e| VerifyError::Decode {
        reason: format!("sigstore bundle parse failed: {e}"),
    })?;
    let trust_root = sigstore::trust::sigstore::SigstoreTrustRoot::new(None)
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("sigstore trust root unavailable: {e}"),
        })?;
    verify_release_signature_with_root(bundle, sigstore_json, identity, trust_root).await
}

pub(crate) async fn verify_release_signature_with_root(
    bundle: &[u8],
    sigstore_json: &[u8],
    identity: &str,
    trust_root: sigstore::trust::sigstore::SigstoreTrustRoot,
) -> Result<std::result::Result<(), String>, VerifyError> {
    use sigstore::bundle::verify::policy::Identity;
    use sigstore::bundle::verify::{VerificationError, Verifier};
    use sigstore::bundle::Bundle;
    use sigstore::trust::TrustRoot;

    let parse = |json: &[u8]| {
        serde_json::from_slice::<Bundle>(json).map_err(|e| VerifyError::Decode {
            reason: format!("sigstore bundle parse failed: {e}"),
        })
    };
    let sigstore = parse(sigstore_json)?;
    let trust_root_error = |e: sigstore::errors::SigstoreError| VerifyError::Network {
        reason: format!("sigstore trust root unavailable: {e}"),
    };
    let rekor_keys: std::collections::BTreeMap<String, Vec<u8>> = trust_root
        .rekor_keys()
        .map_err(trust_root_error)?
        .into_iter()
        .map(|(log_id, key)| (log_id, key.to_vec()))
        .collect();
    let verifier = Verifier::new(Default::default(), trust_root).map_err(trust_root_error)?;
    let policy = Identity::new(identity, OIDC_ISSUER);
    let error = match verifier
        .verify(std::io::Cursor::new(bundle), sigstore, &policy, true)
        .await
    {
        Ok(()) => return Ok(Ok(())),
        Err(e) => e,
    };
    // Only the crate's log-entry consistency failure reaches the fallback; all others are final.
    if matches!(error, VerificationError::Signature(_)) {
        if let Some(rebound) = rebind_dsse_envelope_hash(sigstore_json, &rekor_keys) {
            if verifier
                .verify(
                    std::io::Cursor::new(bundle),
                    parse(&rebound)?,
                    &policy,
                    true,
                )
                .await
                .is_ok()
            {
                log::info!(
                    "sigstore bundle for {identity} verified with the Rekor entry's \
                     envelope hash matched over the envelope with an empty keyid"
                );
                return Ok(Ok(()));
            }
        }
    }
    log::warn!("sigstore bundle verification failed for {identity}: {error}");
    Ok(Err(error.to_string()))
}

/// `None` unless the signed entry timestamp verifies under the trusted Rekor key for its log id.
pub(crate) fn rekor_entry_signed(
    entry: &serde_json::Value,
    rekor_keys: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Option<(i64, Vec<u8>)> {
    use sigstore::crypto::{CosignVerificationKey, Signature};

    fn integer(value: &serde_json::Value) -> Option<i64> {
        // protobuf JSON writes int64 as a decimal string.
        value
            .as_i64()
            .or_else(|| value.as_str()?.parse::<i64>().ok())
    }
    let body_bytes = B64.decode(entry.get("canonicalizedBody")?.as_str()?).ok()?;
    let log_id = B64.decode(entry.pointer("/logId/keyId")?.as_str()?).ok()?;
    let rekor_key =
        CosignVerificationKey::try_from_der(rekor_keys.get(&hex::encode(&log_id))?).ok()?;
    let timestamp = B64
        .decode(
            entry
                .pointer("/inclusionPromise/signedEntryTimestamp")?
                .as_str()?,
        )
        .ok()?;
    let integrated_time = integer(entry.get("integratedTime")?)?;
    let signed = format!(
        r#"{{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}}"#,
        B64.encode(&body_bytes),
        integrated_time,
        hex::encode(&log_id),
        integer(entry.get("logIndex")?)?,
    );
    rekor_key
        .verify_signature(Signature::Raw(&timestamp), signed.as_bytes())
        .ok()?;
    Some((integrated_time, body_bytes))
}

/// `sigstore` 0.14 hashes its own envelope serialization, which drops an empty `keyid`, so valid bundles fail.
/// Rewrites `envelopeHash` only when Rekor's timestamp verifies and the logged hash is the envelope with that `keyid`.
fn rebind_dsse_envelope_hash(
    sigstore_json: &[u8],
    rekor_keys: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Option<Vec<u8>> {
    fn envelope_hash(payload: &[u8], payload_type: &str, sig: &[u8], keyid: bool) -> String {
        let quoted = |s: &str| serde_json::Value::from(s).to_string();
        let json = format!(
            r#"{{"payload":{},"payloadType":{},"signatures":[{{"sig":{}{}}}]}}"#,
            quoted(&B64.encode(payload)),
            quoted(payload_type),
            quoted(&B64.encode(sig)),
            if keyid { r#","keyid":"""# } else { "" },
        );
        hex::encode(Sha256::digest(json.as_bytes()))
    }

    let mut bundle: serde_json::Value = serde_json::from_slice(sigstore_json).ok()?;
    let envelope = bundle.get("dsseEnvelope")?;
    let payload = B64.decode(envelope.get("payload")?.as_str()?).ok()?;
    let payload_type = envelope.get("payloadType")?.as_str()?;
    let [signature] = envelope.get("signatures")?.as_array()?.as_slice() else {
        return None;
    };
    if signature
        .get("keyid")
        .is_some_and(|keyid| keyid.as_str() != Some(""))
    {
        return None;
    }
    let sig = B64.decode(signature.get("sig")?.as_str()?).ok()?;
    let with_keyid = envelope_hash(&payload, payload_type, &sig, true);
    let as_crate = envelope_hash(&payload, payload_type, &sig, false);

    let entries = bundle
        .pointer_mut("/verificationMaterial/tlogEntries")?
        .as_array_mut()?;
    let [entry] = entries.as_mut_slice() else {
        return None;
    };
    let (_, body_bytes) = rekor_entry_signed(entry, rekor_keys)?;

    let mut body: serde_json::Value = serde_json::from_slice(&body_bytes).ok()?;
    let logged = body.pointer_mut("/spec/envelopeHash")?;
    if logged.get("algorithm")?.as_str()? != "sha256"
        || logged.get("value")?.as_str()? != with_keyid
    {
        return None;
    }
    logged["value"] = as_crate.into();
    entry["canonicalizedBody"] = B64.encode(serde_json::to_vec(&body).ok()?).into();
    serde_json::to_vec(&bundle).ok()
}

pub(crate) trait ReleaseSource {
    async fn fetch_asset(
        &self,
        url: &str,
        kind: &str,
        max_bytes: u64,
    ) -> Result<Fetched, VerifyError>;
    /// Production releases that publish a signed release bundle, newest first.
    async fn listed_releases(&self) -> Result<Vec<String>, VerifyError>;
    async fn verify_signature(
        &self,
        bundle: &[u8],
        sigstore: &[u8],
        identity: &str,
    ) -> Result<std::result::Result<(), String>, VerifyError>;
}

struct GithubReleases {
    client: reqwest::Client,
}

impl ReleaseSource for GithubReleases {
    async fn fetch_asset(
        &self,
        url: &str,
        kind: &str,
        max_bytes: u64,
    ) -> Result<Fetched, VerifyError> {
        let fetched = fetch_unrecorded(&self.client, url, kind, max_bytes).await?;
        require_success(kind, fetched.0)?;
        Ok(fetched)
    }

    async fn listed_releases(&self) -> Result<Vec<String>, VerifyError> {
        let url = format!(
            "https://api.github.com/repos/{RELEASE_REPO}/releases?per_page={RELEASE_PAGE_SIZE}"
        );
        // Anonymous by policy: no GitHub token is sent for this repository.
        let page = crate::tinfoil::fetch_github_json_cached(&self.client, &url, None, None).await?;
        production_releases_with_bundle(&page)
    }

    async fn verify_signature(
        &self,
        bundle: &[u8],
        sigstore: &[u8],
        identity: &str,
    ) -> Result<std::result::Result<(), String>, VerifyError> {
        verify_release_signature(bundle, sigstore, identity).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseMatch {
    Unusable,
    ImageDiffers,
    SignatureRejected,
    WrongIdentity,
    AllowlistAssetUnverified,
    AllowlistDiffers,
    AllowlistNamesOtherRelease,
    AllowlistNotCompared,
    Matched,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveAllowlistMethod {
    ReleaseAllowlistBytes,
    ReleaseBundleChecks,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseCandidate {
    pub tag: String,
    pub outcome: ReleaseMatch,
}

/// (evidence kind, URL, response) for each asset fetched.
type Trace = Vec<(&'static str, String, Fetched)>;

struct Examined {
    tag: String,
    pins: Option<C8sReleasePins>,
    trace: Trace,
    listed: bool,
    /// Place in the release list (newest first); `None` outside the list.
    list_index: Option<usize>,
}

impl Examined {
    fn outcome(&self) -> ReleaseMatch {
        self.pins.as_ref().map_or(ReleaseMatch::Unusable, classify)
    }
}

fn classify(pins: &C8sReleasePins) -> ReleaseMatch {
    if !pins.names_node_image() {
        return match pins.sigstore_verified {
            Some(false) => ReleaseMatch::SignatureRejected,
            _ => ReleaseMatch::ImageDiffers,
        };
    }
    if pins.sigstore_verified != Some(true) {
        return ReleaseMatch::SignatureRejected;
    }
    if !pins.bundle_identity_matches() {
        return ReleaseMatch::WrongIdentity;
    }
    if !pins.bundle_names_allowlist {
        // v2: the live allowlist names its release; only that one is compared.
        return match (
            pins.live_allowlist_names_release,
            pins.live_allowlist_matches_release,
        ) {
            (Some(false), _) => ReleaseMatch::AllowlistNamesOtherRelease,
            (Some(true), Some(true)) => ReleaseMatch::Matched,
            (Some(true), Some(false)) => ReleaseMatch::AllowlistDiffers,
            _ => ReleaseMatch::AllowlistNotCompared,
        };
    }
    if pins.release_allowlist_sha256_match != Some(true) {
        return ReleaseMatch::AllowlistAssetUnverified;
    }
    match pins.live_allowlist_matches_release {
        Some(false) => ReleaseMatch::AllowlistDiffers,
        _ => ReleaseMatch::Matched,
    }
}

/// Measurements are compared before the signature is verified: a release naming another node
/// image cannot be the match, so its Sigstore bundle is not fetched unless `check_signature`.
async fn examine_release(
    source: &impl ReleaseSource,
    tag: &str,
    tdx: Option<&crate::tdx::TdxVerificationResult>,
    live: Option<LivePolicy<'_>>,
    check_signature: bool,
) -> Result<Examined, VerifyError> {
    let live_allowlist = live.map(|live| live.bytes);
    let mut pins = C8sReleasePins::unevaluated(tag);
    let mut trace = Trace::new();

    let bundle_url = release_asset_url(tag, "release-bundle.json");
    let bundle = source
        .fetch_asset(&bundle_url, "c8s-release-bundle", 1024 * 1024)
        .await?;
    pins.bundle_sha256 = Some(hex::encode(Sha256::digest(&bundle.2)));
    let parsed: serde_json::Value =
        serde_json::from_slice(&bundle.2).map_err(|e| VerifyError::Decode {
            reason: format!("release-bundle.json parse failed: {e}"),
        })?;
    pins.bundle_release_name = parsed["release"]["name"].as_str().map(str::to_string);
    pins.bundle_schema = parsed["schema"].as_str().map(str::to_string);
    let measurement = |key: &str| parsed[key].as_str().map(|value| value.to_ascii_lowercase());
    if let Some(tdx) = tdx {
        pins.mrtd_match = measurement("mrtd").map(|m| m == tdx.mr_td.to_ascii_lowercase());
        pins.rtmr1_match = measurement("rtmr1").map(|m| m == tdx.rtmr1.to_ascii_lowercase());
        pins.rtmr2_match = measurement("rtmr2").map(|m| m == tdx.rtmr2.to_ascii_lowercase());
    }
    if pins.names_node_image() || check_signature {
        let sigstore_url = release_asset_url(tag, "release-bundle.sigstore.json");
        let sigstore = source
            .fetch_asset(&sigstore_url, "c8s-release-bundle-sigstore", 1024 * 1024)
            .await?;
        pins.sigstore_verified = Some(
            source
                .verify_signature(&bundle.2, &sigstore.2, &pins.release_identity)
                .await?
                .is_ok(),
        );
        trace.push(("c8s-release-bundle-sigstore", sigstore_url, sigstore));
    }
    trace.insert(0, ("c8s-release-bundle", bundle_url, bundle));
    if !pins.names_node_image() {
        return Ok(Examined {
            tag: tag.to_string(),
            pins: Some(pins),
            trace,
            listed: false,
            list_index: None,
        });
    }
    if let Some(expected) = parsed["allowlist"]["sha256"].as_str() {
        pins.bundle_names_allowlist = true;
        let allowlist_url = release_asset_url(tag, "allowlist.json");
        // No `?` here: a fetch failure is recorded on `pins` and leaves the allowlist not proven.
        match source
            .fetch_asset(&allowlist_url, "c8s-release-allowlist", 4 * 1024 * 1024)
            .await
        {
            Ok(allowlist) => {
                let digest = hex::encode(Sha256::digest(&allowlist.2));
                let expected = expected.trim_start_matches("sha256:").to_ascii_lowercase();
                pins.release_allowlist_sha256 = Some(digest.clone());
                pins.release_allowlist_sha256_match = Some(digest == expected);
                // Compare the live allowlist only against an authenticated asset.
                if pins.sigstore_verified == Some(true) && digest == expected {
                    pins.live_allowlist_matches_release =
                        live_allowlist.map(|live| live == allowlist.2.as_slice());
                    if pins.live_allowlist_matches_release.is_some() {
                        pins.live_allowlist_method =
                            Some(LiveAllowlistMethod::ReleaseAllowlistBytes);
                    }
                }
                trace.push(("c8s-release-allowlist", allowlist_url, allowlist));
            }
            Err(e) => {
                pins.sigstore_error = Some(e.to_string());
                pins.sigstore_error_is_transient = Some(e.is_transient());
            }
        }
    } else if pins.sigstore_verified == Some(true) && pins.bundle_identity_matches() {
        // v2: only a Cosign-verified bundle at its own tag is compared.
        compare_live_policy(source, tag, &parsed, live, &mut pins, &mut trace).await;
    }
    Ok(Examined {
        tag: tag.to_string(),
        pins: Some(pins),
        trace,
        listed: false,
        list_index: None,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct LivePolicy<'a> {
    pub(crate) bytes: &'a [u8],
    /// In lookup order; the provider swaps `gateway` with `gateway-b` (blue/green).
    pub(crate) gateway_workloads: &'a [String],
}

pub const MAX_DIFFERENCES: usize = 5;
const COMPONENT_SET_MAX_BYTES: u64 = 4 * 1024 * 1024;

fn clip(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        format!("{}…", value.chars().take(max).collect::<String>())
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[derive(Debug, PartialEq, Eq)]
struct NamedRelease {
    workload: String,
    release: Option<String>,
    /// Lower-case hex, without `sha256:`.
    bundle_sha256: String,
}

/// `Err` text follows "this verifier did not compare the live allowlist with the signed release: ".
fn named_release(
    policy: &serde_json::Value,
    gateway_workloads: &[String],
) -> Result<NamedRelease, String> {
    let Some(workloads) = policy
        .get("workloads")
        .and_then(serde_json::Value::as_object)
    else {
        return Err(
            "it found no workloads object in the live allowlist to read the named release from"
                .to_string(),
        );
    };
    let Some((name, gateway)) = gateway_workloads.iter().find_map(|name| {
        workloads
            .get(name)
            .filter(|workload| !workload.is_null())
            .map(|workload| (name, workload))
    }) else {
        return Err(format!(
            "it found no {} workload in the live allowlist to read the named release from",
            gateway_workloads.join(" or ")
        ));
    };
    let values = &gateway["containers"][0]["env"]["values"];
    let Some(bundle) = values["CI_FRAMEWORK_RELEASE_BUNDLE_SHA256"].as_str() else {
        return Err(format!(
            "it found no CI_FRAMEWORK_RELEASE_BUNDLE_SHA256 in the first container of the live allowlist's {name} workload"
        ));
    };
    let Some(hex) = bundle
        .strip_prefix("sha256:")
        .filter(|hex| is_sha256_hex(hex))
    else {
        return Err(format!(
            "the live allowlist's {name} workload names CI_FRAMEWORK_RELEASE_BUNDLE_SHA256 {:?}, which it cannot read as sha256: and 64 hex digits",
            clip(bundle, 80)
        ));
    };
    Ok(NamedRelease {
        workload: name.clone(),
        release: values["CI_FRAMEWORK_RELEASE"]
            .as_str()
            .map(|release| clip(release, 64)),
        bundle_sha256: hex.to_ascii_lowercase(),
    })
}

struct ComponentSetPin {
    c8s_release: String,
    asset: String,
    /// Lower-case hex, without `sha256:`.
    sha256: String,
}

fn component_set_pin(bundle: &serde_json::Value) -> Option<ComponentSetPin> {
    let c8s = &bundle["c8s"];
    let c8s_release = c8s["release"]
        .as_str()
        .filter(|release| crate::tinfoil::is_safe_release_tag(release))?;
    let asset = c8s["componentSet"]["asset"]
        .as_str()
        .filter(|asset| is_safe_asset_name(asset))?;
    let sha256 = c8s["componentSet"]["sha256"]
        .as_str()
        .and_then(|value| value.strip_prefix("sha256:"))
        .filter(|hex| is_sha256_hex(hex))?;
    Some(ComponentSetPin {
        c8s_release: c8s_release.to_string(),
        asset: asset.to_string(),
        sha256: sha256.to_ascii_lowercase(),
    })
}

fn release_image_digests(bundle: &serde_json::Value) -> std::collections::HashSet<String> {
    let images: Vec<&serde_json::Value> = match &bundle["images"] {
        serde_json::Value::Object(images) => images.values().collect(),
        serde_json::Value::Array(images) => images.iter().collect(),
        _ => Vec::new(),
    };
    images
        .into_iter()
        .chain(bundle["c8s"]["coreImages"].as_array().into_iter().flatten())
        .chain(bundle["c8s"]["seedImages"].as_array().into_iter().flatten())
        .filter_map(serde_json::Value::as_str)
        .filter_map(|reference| reference.split('@').nth(1))
        .map(str::to_string)
        .collect()
}

fn component_differences(live: &serde_json::Value, set: &serde_json::Value) -> Vec<String> {
    let (Some(live), Some(set)) = (live.as_object(), set.as_object()) else {
        return vec!["one side is not an object".to_string()];
    };
    let mut found = Vec::new();
    for version in live.keys().filter(|version| !set.contains_key(*version)) {
        found.push(format!("version {} is not in the set", clip(version, 40)));
    }
    for version in set.keys().filter(|version| !live.contains_key(*version)) {
        found.push(format!(
            "version {} of the set is missing",
            clip(version, 40)
        ));
    }
    for (version, live_version) in live {
        let Some(set_version) = set.get(version) else {
            continue;
        };
        if live_version == set_version {
            continue;
        }
        let entries = |value: &serde_json::Value| {
            value
                .get("entries")
                .and_then(serde_json::Value::as_object)
                .cloned()
        };
        match (entries(live_version), entries(set_version)) {
            (Some(live_entries), Some(set_entries)) => {
                for (name, entry) in &live_entries {
                    match set_entries.get(name) {
                        None => found.push(format!(
                            "entry {} of {} is not in the set",
                            clip(name, 63),
                            clip(version, 40)
                        )),
                        Some(expected) if expected != entry => found.push(format!(
                            "entry {} of {} differs",
                            clip(name, 63),
                            clip(version, 40)
                        )),
                        Some(_) => {}
                    }
                }
                for name in set_entries
                    .keys()
                    .filter(|name| !live_entries.contains_key(*name))
                {
                    found.push(format!(
                        "entry {} of {} is missing",
                        clip(name, 63),
                        clip(version, 40)
                    ));
                }
                let mut live_rest = live_version.clone();
                let mut set_rest = set_version.clone();
                for rest in [&mut live_rest, &mut set_rest] {
                    if let Some(object) = rest.as_object_mut() {
                        object.remove("entries");
                    }
                }
                if live_rest != set_rest {
                    found.push(format!(
                        "version {} differs outside its entries",
                        clip(version, 40)
                    ));
                }
            }
            _ => found.push(format!("version {} differs", clip(version, 40))),
        }
    }
    found
}

fn join_phrases(phrases: &[String]) -> String {
    match phrases {
        [] => String::new(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn bounded(mut differences: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    differences.retain(|difference| seen.insert(difference.clone()));
    if differences.len() > MAX_DIFFERENCES {
        let more = differences.len() - MAX_DIFFERENCES;
        differences.truncate(MAX_DIFFERENCES);
        differences.push(format!("{more} more"));
    }
    differences
}

#[derive(Debug, PartialEq, Eq)]
enum PolicyComparison {
    Matches { images: usize },
    Differs(Vec<String>),
    NotCompared(String),
}

fn compare_policy(
    policy: &serde_json::Value,
    bundle: &serde_json::Value,
    component_set: &serde_json::Value,
    tag: &str,
    named: &NamedRelease,
    set_label: &str,
) -> PolicyComparison {
    let Some(object) = policy.as_object() else {
        return PolicyComparison::NotCompared(
            "it could not read the live allowlist as a JSON object".to_string(),
        );
    };
    let Some(set_components) = component_set
        .get("components")
        .filter(|components| components.is_object())
    else {
        return PolicyComparison::NotCompared(format!(
            "it found no components object in the {set_label} it fetched"
        ));
    };
    let mut differences = Vec::new();
    let mut not_compared = None;

    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys != ["components", "schema", "workloads"] {
        let shown: Vec<String> = keys.iter().take(8).map(|key| clip(key, 40)).collect();
        not_compared = Some(format!(
            "its step 5 checks cover exactly the components, schema and workloads sections, and the live allowlist has {}",
            if shown.is_empty() { "none".to_string() } else { shown.join(", ") }
        ));
    }

    match named.release.as_deref() {
        Some(release) if release == tag => {}
        Some(release) => differences.push(format!(
            "its {} workload names release {release} beside the bundle hash of {tag}",
            named.workload
        )),
        None => {
            not_compared.get_or_insert_with(|| {
                format!(
                    "the live allowlist's {} workload names the bundle by hash but carries no CI_FRAMEWORK_RELEASE",
                    named.workload
                )
            });
        }
    }

    let components = object.get("components").unwrap_or(&serde_json::Value::Null);
    if components != set_components {
        let detail = bounded(component_differences(components, set_components));
        differences.push(format!(
            "its components differ from the {set_label} the bundle pins ({})",
            join_phrases(&detail)
        ));
    }

    let workloads = object
        .get("workloads")
        .and_then(serde_json::Value::as_object);
    let Some(workloads) = workloads else {
        return if differences.is_empty() {
            PolicyComparison::NotCompared(
                "it found no workloads object in the live allowlist".to_string(),
            )
        } else {
            PolicyComparison::Differs(bounded(differences))
        };
    };

    for version in components
        .as_object()
        .into_iter()
        .flat_map(|versions| versions.values())
    {
        let Some(entries) = version
            .get("entries")
            .and_then(serde_json::Value::as_object)
        else {
            continue;
        };
        for (name, entry) in entries {
            let Some(workload) = workloads.get(name).filter(|workload| !workload.is_null()) else {
                continue;
            };
            let mut expected = entry.clone();
            if let Some(expected) = expected.as_object_mut() {
                expected.remove("nodeService");
            }
            if *workload != expected {
                differences.push(format!(
                    "its workload {} differs from the component-set entry of that name",
                    clip(name, 63)
                ));
            }
        }
    }

    let release_digests = release_image_digests(bundle);
    let mut live_digests: std::collections::BTreeMap<&str, Vec<&str>> =
        std::collections::BTreeMap::new();
    for (name, workload) in workloads {
        for key in ["initContainers", "containers"] {
            match workload.get(key) {
                None | Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::Array(containers)) => {
                    for container in containers {
                        match container.get("digest").and_then(serde_json::Value::as_str) {
                            Some(digest) => live_digests.entry(digest).or_default().push(name),
                            None => {
                                not_compared.get_or_insert_with(|| {
                                    format!(
                                        "it compares image digests, and a container of the live allowlist's workload {} has none",
                                        clip(name, 63)
                                    )
                                });
                            }
                        }
                    }
                }
                Some(_) => {
                    not_compared.get_or_insert_with(|| {
                        format!(
                            "it could not read the {key} of the live allowlist's workload {} as a list",
                            clip(name, 63)
                        )
                    });
                }
            }
        }
    }
    for (digest, names) in &live_digests {
        if !release_digests.contains(*digest) {
            let mut names: Vec<String> = names.iter().map(|name| clip(name, 63)).collect();
            names.dedup();
            differences.push(format!(
                "its workload {} runs image {}, which the bundle does not name",
                join_phrases(&names),
                clip(digest, 80)
            ));
        }
    }

    if !differences.is_empty() {
        PolicyComparison::Differs(bounded(differences))
    } else if let Some(reason) = not_compared {
        PolicyComparison::NotCompared(reason)
    } else {
        PolicyComparison::Matches {
            images: live_digests.len(),
        }
    }
}

async fn compare_live_policy(
    source: &impl ReleaseSource,
    tag: &str,
    bundle: &serde_json::Value,
    live: Option<LivePolicy<'_>>,
    pins: &mut C8sReleasePins,
    trace: &mut Trace,
) {
    pins.c8s_release = bundle["c8s"]["release"]
        .as_str()
        .map(|release| clip(release, 64));
    let Some(live) = live else {
        return;
    };
    let policy: serde_json::Value = match serde_json::from_slice(live.bytes) {
        Ok(policy) => policy,
        Err(e) => {
            pins.live_allowlist_compare_error = Some(format!(
                "it could not parse the live allowlist as one JSON document ({e})"
            ));
            return;
        }
    };
    let named = match named_release(&policy, live.gateway_workloads) {
        Ok(named) => named,
        Err(reason) => {
            pins.live_allowlist_compare_error = Some(reason);
            return;
        }
    };
    pins.live_allowlist_release = named.release.clone();
    pins.live_allowlist_release_bundle_sha256 = Some(named.bundle_sha256.clone());
    let names_this = pins.bundle_sha256.as_deref() == Some(named.bundle_sha256.as_str());
    pins.live_allowlist_names_release = Some(names_this);
    if !names_this {
        pins.live_allowlist_compare_error = Some(format!(
            "the live allowlist names release bundle sha256:{} ({}), not the {tag} bundle",
            named.bundle_sha256,
            named.release.as_deref().unwrap_or("no release name")
        ));
        return;
    }
    let Some(set) = component_set_pin(bundle) else {
        pins.live_allowlist_compare_error = Some(
            "it found no C8s release and component set (c8s.release, c8s.componentSet) in the bundle that it could fetch"
                .to_string(),
        );
        return;
    };
    let set_label = format!("C8s {} {}", set.c8s_release, set.asset);
    let url = c8s_asset_url(&set.c8s_release, &set.asset);
    let fetched = match source
        .fetch_asset(&url, "c8s-component-set", COMPONENT_SET_MAX_BYTES)
        .await
    {
        Ok(fetched) => fetched,
        Err(e) => {
            pins.live_allowlist_compare_error = Some(format!(
                "it could not fetch the {set_label} the bundle pins ({e})"
            ));
            return;
        }
    };
    let digest = hex::encode(Sha256::digest(&fetched.2));
    pins.release_component_set_sha256 = Some(digest.clone());
    pins.release_component_set_sha256_match = Some(digest == set.sha256);
    let component_set = serde_json::from_slice::<serde_json::Value>(&fetched.2);
    trace.push(("c8s-component-set", url, fetched));
    if digest != set.sha256 {
        pins.live_allowlist_compare_error = Some(format!(
            "the {set_label} it fetched digests to sha256:{digest}, not to the sha256:{} the bundle pins",
            set.sha256
        ));
        return;
    }
    let component_set = match component_set {
        Ok(component_set) => component_set,
        Err(e) => {
            pins.live_allowlist_compare_error =
                Some(format!("it could not parse the {set_label} as JSON ({e})"));
            return;
        }
    };
    match compare_policy(&policy, bundle, &component_set, tag, &named, &set_label) {
        PolicyComparison::Matches { images } => {
            pins.live_allowlist_matches_release = Some(true);
            pins.live_allowlist_method = Some(LiveAllowlistMethod::ReleaseBundleChecks);
            pins.notes.push(format!(
                "Allowlist: names the Cosign-verified {tag} release bundle; every image its workloads run ({images} distinct digests) is named by that bundle, and its components equal the {set_label} the bundle pins. This verifier does not review the workloads' commands, arguments, environment, mounts, secret reads or egress, or earlier policies in the node's RTMR3 history"
            ));
        }
        PolicyComparison::Differs(differences) => {
            pins.live_allowlist_matches_release = Some(false);
            pins.live_allowlist_method = Some(LiveAllowlistMethod::ReleaseBundleChecks);
            pins.live_allowlist_differences = differences;
        }
        PolicyComparison::NotCompared(reason) => {
            pins.live_allowlist_compare_error = Some(reason);
        }
    }
}

fn is_json_content_type(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let media_type = value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            media_type == "application/json"
                || (media_type.starts_with("application/") && media_type.ends_with("+json"))
        })
}

struct LiveAllowlist {
    body: Option<Vec<u8>>,
    sha256: Option<String>,
    error: Option<String>,
}

async fn fetch_live_allowlist(client: &reqwest::Client, origin: &str) -> LiveAllowlist {
    let url = format!("{}{}", origin.trim_end_matches('/'), ALLOWLIST_PATH);
    let (_, headers, body) =
        match fetch_bounded(client, &url, "c8s-live-allowlist", 4 * 1024 * 1024).await {
            Ok(fetched) => fetched,
            Err(e) => {
                return LiveAllowlist {
                    body: None,
                    sha256: None,
                    error: Some(e.to_string()),
                }
            }
        };
    if !is_json_content_type(&headers) {
        let content_type = headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("<absent>");
        return LiveAllowlist {
            body: None,
            sha256: None,
            error: Some(format!(
                "live allowlist served with non-JSON Content-Type {content_type:?}"
            )),
        };
    }
    LiveAllowlist {
        sha256: Some(hex::encode(Sha256::digest(&body))),
        body: Some(body),
        error: None,
    }
}

fn decode_manifest(response: &serde_json::Value) -> Result<Vec<u8>, VerifyError> {
    let encoded = response["manifest"]
        .as_str()
        .ok_or_else(|| VerifyError::Decode {
            reason: "routes response carries no manifest".to_string(),
        })?;
    B64.decode(encoded)
        .or_else(|_| B64_NO_PAD.decode(encoded.trim_end_matches('=')))
        .map_err(|e| VerifyError::Decode {
            reason: format!("routes manifest base64 decode failed: {e}"),
        })
}

fn route_manifest_pinned(
    manifest: &[u8],
    host: &str,
    workload: &str,
    aliases: &[String],
) -> Result<bool, VerifyError> {
    let manifest: serde_json::Value =
        serde_json::from_slice(manifest).map_err(|e| VerifyError::Decode {
            reason: format!("routes manifest parse failed: {e}"),
        })?;
    let routes = manifest["hosts"][host]["routes"]
        .as_array()
        .ok_or_else(|| VerifyError::Decode {
            reason: format!("routes manifest has no routes for {host}"),
        })?;
    Ok(routes.len() == 1
        && routes[0]["path"] == "/"
        && routes[0]["backend"]["workload"]
            .as_str()
            .is_some_and(|w| w == workload || aliases.iter().any(|alias| alias == w)))
}

// --- Routes write token (the operator signature on the routes manifest) ---
//
// The routes envelope carries the compact JWS that authorized the `PUT
// /routes` of its manifest; the rules below are TEErminator's
// `internal/routes/signed.go` `VerifyWriteToken` @ 9dd8caa. This verifier
// holds no copy of the operator public key (it is part of the deployment's
// `cds-config.yaml`, which the provider's guide has clients obtain from the
// deployment owner). An ECDSA signature determines its signer up
// to a few candidate keys, and the guest initrd seeds RTMR3 with the
// operator key file (`internal/verifier/pins.go` `operatorSeed`):
//
//   RTMR3 = SHA-384( 0x00 * 48 || SHA-384(operator public-key PEM bytes) )
//
// A candidate is accepted only when that seed, over its SubjectPublicKeyInfo
// PEM, equals the RTMR3 of the DCAP-verified quote of the same check. The
// equality is the evidence: a signature always verifies under a key
// recovered from it, so recovery alone proves nothing.

/// Widest `exp - iat` window of a write token (the c8s CDS bound).
const ROUTES_TOKEN_MAX_VALIDITY_SECS: f64 = 300.0;
/// DER prefix of a P-256 SubjectPublicKeyInfo, before the 65-byte uncompressed point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

fn p256_spki_der(key: &p256::ecdsa::VerifyingKey) -> Vec<u8> {
    [&P256_SPKI_PREFIX[..], key.to_sec1_point(false).as_bytes()].concat()
}

/// As `openssl` writes it: 64-column base64, LF line endings, trailing newline.
fn spki_pem(spki_der: &[u8]) -> String {
    let encoded = B64.encode(spki_der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

fn operator_rtmr3_seed(operator_key_file: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update([0u8; 48]);
    hasher.update(Sha384::digest(operator_key_file));
    hasher.finalize().into()
}

fn recover_p256_signers(
    signing_input: &[u8],
    signature: &p256::ecdsa::Signature,
) -> Vec<p256::ecdsa::VerifyingKey> {
    let prehash = Sha256::digest(signing_input);
    // `RecoveryId` is the curve-independent `ecdsa` crate type; p256 does not re-export it.
    (0..=k256::ecdsa::RecoveryId::MAX)
        .filter_map(k256::ecdsa::RecoveryId::from_byte)
        .filter_map(|id| {
            p256::ecdsa::VerifyingKey::recover_from_prehash(&prehash, signature, id).ok()
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RoutesToken {
    OperatorBound { operator_key_sha256: String },
    OtherManifest { operator_key_sha256: String },
    Unbound(String),
    NotProven(String),
}

/// `exp`/`iat` are not compared with the clock: the c8s CDS checked the write when it happened, and
/// the served manifest outlives its token (TEErminator does the same).
pub(crate) fn verify_routes_token(token: &str, manifest: &[u8], rtmr3_hex: &str) -> RoutesToken {
    let seeded = |spki: &[u8]| {
        hex::encode(operator_rtmr3_seed(spki_pem(spki).as_bytes())).eq_ignore_ascii_case(rtmr3_hex)
    };
    verify_routes_token_bound(
        token,
        manifest,
        &seeded,
        "RTMR3-bound",
        "RTMR3 in the verified quote is not the launch seed of a key recovered from the routes token signature",
    )
}

pub(crate) fn verify_routes_token_bound(
    token: &str,
    manifest: &[u8],
    bound: &dyn Fn(&[u8]) -> bool,
    label: &str,
    unbound: &str,
) -> RoutesToken {
    use p256::ecdsa::signature::Verifier;
    let not_proven = |reason: String| RoutesToken::NotProven(reason);
    let parts: Vec<&str> = token.split('.').collect();
    let [header_b64, claims_b64, signature_b64] = parts[..] else {
        return not_proven("the routes token is not a compact JWS".to_string());
    };
    let json = |part: &str| {
        B64URL
            .decode(part)
            .ok()
            .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
            .filter(serde_json::Value::is_object)
    };
    let Some(header) = json(header_b64) else {
        return not_proven("the routes token header is malformed".to_string());
    };
    if header.get("crit").is_some() {
        return not_proven(
            "the routes token header carries crit, and no JWS extension is supported".to_string(),
        );
    }
    if header["alg"] != "ES256" {
        return not_proven(format!(
            "the routes token algorithm {} is not ES256 (only a P-256 operator key can be recovered here)",
            header["alg"]
        ));
    }
    let Some(signature) = B64URL
        .decode(signature_b64)
        .ok()
        .filter(|raw| raw.len() == 64)
        .and_then(|raw| p256::ecdsa::Signature::from_slice(&raw).ok())
    else {
        return not_proven("the routes token signature is malformed".to_string());
    };
    let signing_input = format!("{header_b64}.{claims_b64}");
    let Some((key, spki)) = recover_p256_signers(signing_input.as_bytes(), &signature)
        .into_iter()
        .map(|key| {
            let spki = p256_spki_der(&key);
            (key, spki)
        })
        .find(|(_, spki)| bound(spki))
    else {
        return RoutesToken::Unbound(unbound.to_string());
    };
    // Implied by recovery; checked anyway so crediting never rests on the recovery arithmetic alone.
    if key.verify(signing_input.as_bytes(), &signature).is_err() {
        return not_proven(format!(
            "the routes token signature did not verify under the {label} key"
        ));
    }
    let operator_key_sha256 = hex::encode(Sha256::digest(&spki));
    let bound = format!(
        "the routes token signed by the {label} operator key (SPKI sha256 {operator_key_sha256})"
    );
    let Some(claims) = json(claims_b64) else {
        return not_proven(format!("{bound} carries malformed claims"));
    };
    let (Some(iat), Some(exp)) = (claims["iat"].as_f64(), claims["exp"].as_f64()) else {
        return not_proven(format!("{bound} has no numeric iat and exp"));
    };
    let validity = exp - iat;
    if !(validity > 0.0 && validity <= ROUTES_TOKEN_MAX_VALIDITY_SECS) {
        return not_proven(format!(
            "{bound} has a validity of {validity} s, outside (0, {ROUTES_TOKEN_MAX_VALIDITY_SECS}]"
        ));
    }
    if claims["htm"] != "PUT" || claims["htu"] != "/routes" {
        return not_proven(format!(
            "{bound} authorizes {} {}, not PUT /routes",
            claims["htm"], claims["htu"]
        ));
    }
    if claims["pbh"].as_str() != Some(B64URL.encode(Sha256::digest(manifest)).as_str()) {
        return RoutesToken::OtherManifest {
            operator_key_sha256,
        };
    }
    RoutesToken::OperatorBound {
        operator_key_sha256,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorKeyBinding {
    Rtmr3LaunchSeed,
    TrustAuthority,
}

/// RTMR3 is trusted only from a receipt that passed every front-door check.
async fn note_routes_token(
    pins: &mut C8sReleasePins,
    response: &serde_json::Value,
    manifest: &[u8],
    receipt: &C8sReceiptOutcome,
    origin: &str,
    tdx_policy: &TdxPolicy,
) {
    let mut binding = OperatorKeyBinding::Rtmr3LaunchSeed;
    let outcome = match (response["token"].as_str(), receipt.tdx.as_ref()) {
        (None, _) => RoutesToken::NotProven("the routes response carries no token".to_string()),
        (Some(token), Some(tdx)) if receipt.errors.is_empty() => {
            match verify_routes_token(token, manifest, &tdx.rtmr3) {
                RoutesToken::Unbound(seed_reason) => {
                    let front_door = crate::c8s_chain::FrontDoor {
                        mrtd: &tdx.mr_td,
                        rtmr1: &tdx.rtmr1,
                        rtmr2: &tdx.rtmr2,
                        rtmr3: &tdx.rtmr3,
                        mesh_ca_sha256: receipt.mesh_ca_sha256.as_deref().unwrap_or_default(),
                        measured_policies: &receipt.measured_policies,
                    };
                    match crate::c8s_chain::bind_operator_keys(origin, &front_door, tdx_policy).await {
                        Ok(chain) => {
                            binding = OperatorKeyBinding::TrustAuthority;
                            let trusted = |spki: &[u8]| chain.keys.iter().any(|key| key == spki);
                            let outcome = verify_routes_token_bound(
                                token,
                                manifest,
                                &trusted,
                                "Trust-Authority-bound",
                                "no key recovered from the routes token signature is an operator key the Trust Authority binds",
                            );
                            if !matches!(outcome, RoutesToken::Unbound(_) | RoutesToken::NotProven(_)) {
                                pins.notes.push(chain.summary);
                            }
                            outcome
                        }
                        Err(unbound) => RoutesToken::Unbound(format!(
                            "{seed_reason}, and the operator key could not be bound through the Trust Authority evidence: {}",
                            unbound.reason
                        )),
                    }
                }
                outcome => outcome,
            }
        }
        _ => RoutesToken::NotProven(
            "the front-door quote did not verify, so its RTMR3 cannot bind the operator key"
                .to_string(),
        ),
    };
    match outcome {
        RoutesToken::OperatorBound {
            operator_key_sha256,
        } => {
            pins.route_token_verified = Some(true);
            pins.route_token_operator_key_sha256 = Some(operator_key_sha256);
            pins.route_token_key_binding = Some(binding);
        }
        RoutesToken::OtherManifest {
            operator_key_sha256,
        } => {
            pins.route_token_verified = Some(false);
            pins.route_token_operator_key_sha256 = Some(operator_key_sha256);
            pins.route_token_key_binding = Some(binding);
        }
        RoutesToken::Unbound(reason) | RoutesToken::NotProven(reason) => {
            pins.route_token_error = Some(reason)
        }
    }
}

async fn pin_routes(
    client: &reqwest::Client,
    origin: &str,
    receipt: &C8sReceiptOutcome,
    policy: &ConfidentialAiPolicy,
    tdx_policy: &TdxPolicy,
    pins: &mut C8sReleasePins,
) -> Result<(), VerifyError> {
    let url = format!("{}{}", origin.trim_end_matches('/'), ROUTES_PATH);
    let (_, _, body) = fetch_bounded(client, &url, "c8s-routes-manifest", 1024 * 1024).await?;
    let response: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| VerifyError::Decode {
            reason: format!("routes response parse failed: {e}"),
        })?;
    let manifest = decode_manifest(&response)?;
    note_routes_token(pins, &response, &manifest, receipt, origin, tdx_policy).await;
    let attested = receipt
        .route_digest
        .as_deref()
        .ok_or_else(|| VerifyError::Decode {
            reason: "front-door receipt carried no route digest".to_string(),
        })?;
    pins.route_digest_match =
        Some(attested.eq_ignore_ascii_case(&hex::encode(Sha256::digest(&manifest))));
    pins.route_manifest_pinned = Some(route_manifest_pinned(
        &manifest,
        &policy.route_host,
        &policy.route_workload,
        &policy.route_workload_aliases,
    )?);
    Ok(())
}

/// One API page. It also holds staging and bundle-less releases, so it is filtered first.
const RELEASE_PAGE_SIZE: usize = 100;
pub const RELEASE_LOOKBACK: usize = 30;
const RELEASE_BUNDLE_ASSETS: [&str; 2] = ["release-bundle.json", "release-bundle.sigstore.json"];

/// `vMAJOR.MINOR.PATCH` only: staging and pre-release tags are never trust anchors.
pub(crate) fn is_production_release_tag(tag: &str) -> bool {
    let Some((major, rest)) = tag.strip_prefix('v').and_then(|tag| tag.split_once('.')) else {
        return false;
    };
    let Some((minor, patch)) = rest.split_once('.') else {
        return false;
    };
    [major, minor, patch]
        .iter()
        .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Newest first by `published_at`; ISO-8601 `Z` timestamps sort lexicographically.
fn production_releases_with_bundle(page: &serde_json::Value) -> Result<Vec<String>, VerifyError> {
    let Some(releases) = page.as_array() else {
        return Err(VerifyError::Decode {
            reason: "GitHub release list is not a list".to_string(),
        });
    };
    let mut tags: Vec<(String, String)> = releases
        .iter()
        .filter_map(|release| {
            if release["draft"].as_bool().unwrap_or(false)
                || release["prerelease"].as_bool().unwrap_or(false)
            {
                return None;
            }
            let tag = release["tag_name"].as_str()?;
            if !is_production_release_tag(tag) || !crate::tinfoil::is_safe_release_tag(tag) {
                return None;
            }
            let published: Vec<&str> = release["assets"]
                .as_array()?
                .iter()
                .filter_map(|asset| asset["name"].as_str())
                .collect();
            RELEASE_BUNDLE_ASSETS
                .iter()
                .all(|name| published.contains(name))
                .then(|| {
                    (
                        tag.to_string(),
                        release["published_at"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string(),
                    )
                })
        })
        .collect();
    tags.sort_by(|a, b| b.1.cmp(&a.1));
    tags.truncate(RELEASE_LOOKBACK);
    Ok(tags.into_iter().map(|(tag, _)| tag).collect())
}

struct ReleaseSearch {
    examined: Vec<Examined>,
    error: Option<VerifyError>,
    /// (tag, error) of a signed release naming the node image whose allowlist could not be read.
    undecided: Option<(String, String)>,
    matched: bool,
    /// A v2 release the live allowlist names by bundle hash was examined; the search ends there.
    named: bool,
}

async fn examine_into(
    search: &mut ReleaseSearch,
    source: &impl ReleaseSource,
    tag: String,
    tdx: Option<&crate::tdx::TdxVerificationResult>,
    live: Option<LivePolicy<'_>>,
    check_signature: bool,
    list_index: Option<usize>,
) {
    let listed = list_index.is_some();
    match examine_release(source, &tag, tdx, live, check_signature).await {
        Ok(mut examined) => {
            let undecided = examined.outcome() == ReleaseMatch::AllowlistAssetUnverified
                && examined
                    .pins
                    .as_ref()
                    .is_some_and(|pins| pins.release_allowlist_sha256_match.is_none());
            if undecided {
                let pins = examined
                    .pins
                    .as_ref()
                    .expect("a classified release has pins");
                search.undecided = Some((
                    tag,
                    pins.sigstore_error
                        .clone()
                        .unwrap_or_else(|| "allowlist.json was not evaluated".to_string()),
                ));
            }
            search.matched |= examined.outcome() == ReleaseMatch::Matched;
            search.named |= examined
                .pins
                .as_ref()
                .is_some_and(|pins| pins.live_allowlist_names_release == Some(true));
            examined.listed = listed;
            examined.list_index = list_index;
            search.examined.push(examined);
        }
        Err(e) if e.is_transient() => search.error = Some(e),
        Err(_) => search.examined.push(Examined {
            tag,
            pins: None,
            trace: Trace::new(),
            listed,
            list_index,
        }),
    }
}

async fn search_releases(
    source: &impl ReleaseSource,
    tdx: Option<&crate::tdx::TdxVerificationResult>,
    live: Option<LivePolicy<'_>>,
    remembered: Option<String>,
) -> ReleaseSearch {
    let mut search = ReleaseSearch {
        examined: Vec::new(),
        error: None,
        undecided: None,
        matched: false,
        named: false,
    };
    let mut remembered_examined = false;
    if let Some(tag) = remembered.clone() {
        examine_into(&mut search, source, tag, tdx, live, true, None).await;
        remembered_examined = search.examined.len() == 1;
        if search.matched || search.named {
            return search;
        }
    }
    match source.listed_releases().await {
        Ok(tags) => {
            // An error from the remembered release is dropped if the list re-examines that tag
            // and restored after the loop otherwise, so the search stays inconclusive.
            let carried = search
                .error
                .take()
                .filter(|_| !remembered.as_ref().is_some_and(|tag| tags.contains(tag)));
            for (index, tag) in tags.into_iter().enumerate() {
                if remembered_examined && Some(&tag) == remembered.as_ref() {
                    // Already examined as the hint; only its place in the list is noted.
                    search.examined[0].list_index = Some(index);
                    continue;
                }
                // Force the signature check until one listed release has had it, so a "no
                // release matches" verdict cites a release whose signature was checked.
                let first_listed = !search.examined.iter().any(|examined| {
                    examined.listed
                        && examined
                            .pins
                            .as_ref()
                            .is_some_and(|pins| pins.sigstore_verified.is_some())
                });
                examine_into(
                    &mut search,
                    source,
                    tag,
                    tdx,
                    live,
                    first_listed,
                    Some(index),
                )
                .await;
                if search.matched || search.named || search.error.is_some() {
                    break;
                }
            }
            if !search.matched && !search.named && search.error.is_none() {
                search.error = carried;
            }
        }
        Err(e) => search.error = Some(e),
    }
    search
}

fn signature_verified(examined: &Examined) -> bool {
    examined
        .pins
        .as_ref()
        .is_some_and(|pins| pins.sigstore_verified == Some(true))
}

fn conclude_search(search: ReleaseSearch) -> C8sReleasePins {
    let ReleaseSearch {
        examined,
        error,
        undecided,
        matched,
        named: _,
    } = search;
    let image_named = |examined: &&Examined| {
        examined
            .pins
            .as_ref()
            .is_some_and(C8sReleasePins::names_node_image)
    };
    let rank = |examined: &Examined| match examined.outcome() {
        ReleaseMatch::AllowlistDiffers => 0,
        ReleaseMatch::AllowlistAssetUnverified => 1,
        ReleaseMatch::WrongIdentity => 2,
        _ => 3,
    };
    let naming = examined
        .iter()
        .enumerate()
        .filter(|(_, examined)| signature_verified(examined) && image_named(examined))
        .min_by_key(|(position, examined)| {
            (
                rank(examined),
                examined.list_index.unwrap_or(usize::MAX),
                *position,
            )
        })
        .map(|(position, _)| position);
    let position = examined
        .iter()
        .position(|examined| matched && examined.outcome() == ReleaseMatch::Matched)
        .or_else(|| {
            examined.iter().position(|examined| {
                examined
                    .pins
                    .as_ref()
                    .is_some_and(|pins| pins.live_allowlist_names_release == Some(true))
            })
        })
        .or_else(|| {
            examined
                .iter()
                .position(|examined| examined.outcome() == ReleaseMatch::AllowlistNotCompared)
        })
        .or(naming)
        .or_else(|| {
            examined
                .iter()
                .position(|examined| examined.listed && signature_verified(examined))
        })
        .or_else(|| examined.iter().position(signature_verified))
        .or_else(|| examined.iter().position(|examined| examined.pins.is_some()));
    let reported = position.and_then(|position| examined.get(position));
    let mut pins = reported
        .and_then(|examined| examined.pins.clone())
        .unwrap_or_else(|| C8sReleasePins::unevaluated(""));
    for (kind, url, fetched) in reported
        .into_iter()
        .flat_map(|examined| examined.trace.iter())
    {
        crate::evidence::record_http_response(
            kind,
            url,
            fetched.0.as_u16(),
            &fetched.1,
            &fetched.2,
        );
    }
    pins.release_candidates = examined
        .iter()
        .map(|examined| ReleaseCandidate {
            tag: examined.tag.clone(),
            outcome: examined.outcome(),
        })
        .collect();
    if pins.live_allowlist_names_release == Some(false) {
        pins.live_allowlist_compare_error = Some(format!(
            "the live allowlist names release {} (bundle sha256:{}), and none of the {} releases it examined both has that bundle and names the measured node image",
            pins.live_allowlist_release.as_deref().unwrap_or("with no name"),
            pins.live_allowlist_release_bundle_sha256.as_deref().unwrap_or("<unknown>"),
            examined.len()
        ));
    }
    // No match from an incomplete search is not a verdict: the gap may hide the match.
    if !matched {
        if let Some(error) = error {
            pins.release_search_error = Some(error.to_string());
            pins.release_search_error_is_transient = Some(error.is_transient());
        } else if let Some((tag, error)) = undecided {
            pins.release_search_error = Some(format!(
                "the allowlist.json of {tag} could not be evaluated: {error}"
            ));
            pins.release_search_error_is_transient = Some(true);
        }
    }
    pins
}

#[derive(Serialize, Deserialize)]
struct RememberedRelease {
    version: u32,
    tag: String,
}

static REMEMBERED_RELEASE_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn set_remembered_release_path(path: impl Into<PathBuf>) {
    if let Ok(mut slot) = REMEMBERED_RELEASE_PATH.lock() {
        *slot = Some(path.into());
    }
}

fn remembered_release_path() -> Option<PathBuf> {
    REMEMBERED_RELEASE_PATH
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

/// Only a hint: it is verified like any other candidate.
fn remembered_release() -> Option<String> {
    let bytes = std::fs::read(remembered_release_path()?).ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    let file: RememberedRelease = serde_json::from_slice(&bytes).ok()?;
    (file.version == 1
        && is_production_release_tag(&file.tag)
        && crate::tinfoil::is_safe_release_tag(&file.tag))
    .then_some(file.tag)
}

/// Callers must serialise writers.
fn remember_release(tag: &str) {
    let Some(path) = remembered_release_path() else {
        return;
    };
    let tmp = PathBuf::from(format!("{}.tmp-{}", path.display(), std::process::id()));
    let written = serde_json::to_vec(&RememberedRelease {
        version: 1,
        tag: tag.to_string(),
    })
    .map_err(|e| e.to_string())
    .and_then(|bytes| std::fs::write(&tmp, bytes).map_err(|e| e.to_string()))
    .and_then(|_| std::fs::rename(&tmp, &path).map_err(|e| e.to_string()));
    if let Err(e) = written {
        log::warn!(
            "[c8s] could not remember the matched release in {}: {}",
            path.display(),
            e
        );
        let _ = std::fs::remove_file(&tmp);
    }
}

fn note_stamp(pins: &mut C8sReleasePins, receipt: &C8sReceiptOutcome) {
    if let Some(stamp) = receipt.matched_workload.as_ref() {
        pins.allowlist_stamp_name = Some(stamp.name.clone());
        pins.allowlist_stamp_version = Some(stamp.allowlist_version.clone());
        pins.allowlist_stamp_digest = Some(hex::encode(stamp.allowlist_digest));
    }
    pins.allowlist_stamp_error = receipt.matched_workload_error.clone();
}

fn stamp_matches_live(stamp: &MatchedWorkload, live_sha256: Option<&str>) -> Option<bool> {
    live_sha256.map(|live| live == hex::encode(stamp.allowlist_digest))
}

pub async fn verify_release_pins(
    origin: &str,
    receipt: &C8sReceiptOutcome,
    policy: &ConfidentialAiPolicy,
    tdx_policy: &TdxPolicy,
) -> C8sReleasePins {
    // Release assets redirect to `*.githubusercontent.com`, so only that client follows
    // redirects. Requests to `origin` never do: a redirected response is not `origin`'s.
    let release_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(github_release_redirect_policy())
        .build();
    let routes_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build();
    let (release_client, routes_client) = match (release_client, routes_client) {
        (Ok(release_client), Ok(routes_client)) => (release_client, routes_client),
        (release_client, routes_client) => {
            let err = release_client
                .err()
                .or_else(|| routes_client.err())
                .expect("at least one client failed");
            let mut pins = C8sReleasePins::unevaluated("");
            pins.sigstore_error = Some(format!("HTTP client construction failed: {err}"));
            pins.sigstore_error_is_transient = Some(true);
            pins.route_error = pins.sigstore_error.clone();
            pins.route_error_is_transient = Some(true);
            note_stamp(&mut pins, receipt);
            return pins;
        }
    };
    let live = fetch_live_allowlist(&routes_client, origin).await;
    let source = GithubReleases {
        client: release_client,
    };
    let gateway_workloads: Vec<String> = std::iter::once(policy.route_workload.clone())
        .chain(policy.route_workload_aliases.iter().cloned())
        .collect();
    let search = search_releases(
        &source,
        receipt.tdx.as_ref(),
        live.body.as_deref().map(|bytes| LivePolicy {
            bytes,
            gateway_workloads: &gateway_workloads,
        }),
        remembered_release(),
    )
    .await;
    let matched = search.matched;
    let mut pins = conclude_search(search);
    note_stamp(&mut pins, receipt);
    pins.live_allowlist_sha256 = live.sha256.clone();
    pins.live_allowlist_error = live.error;
    if let Some(stamp) = receipt.matched_workload.as_ref() {
        pins.allowlist_stamp_match = stamp_matches_live(stamp, live.sha256.as_deref());
    }
    if matched {
        remember_release(&pins.release_tag);
    }
    if let Err(e) = pin_routes(
        &routes_client,
        origin,
        receipt,
        policy,
        tdx_policy,
        &mut pins,
    )
    .await
    {
        pins.route_error = Some(e.to_string());
        pins.route_error_is_transient = Some(e.is_transient());
    }
    pins
}

#[cfg(test)]
fn serve_once(
    expect_prefix: &'static str,
    status: &'static str,
    content_type: Option<&'static str>,
    body: Vec<u8>,
) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 8192];
        let _ = stream.read(&mut request).unwrap();
        assert!(std::str::from_utf8(&request)
            .unwrap()
            .starts_with(expect_prefix));
        let content_type = content_type
            .map(|ct| format!("Content-Type: {ct}\r\n"))
            .unwrap_or_default();
        write!(
            stream,
            "HTTP/1.1 {status}\r\n{content_type}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .and_then(|_| stream.write_all(&body))
        .unwrap();
    });
    (origin, task)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_release_redirect_allows_only_https_github_asset_hosts() {
        let allowed = [
            "https://github.com/confidential-dot-ai/confidential-inference/releases/download/v0.16.9/release-bundle.json",
            "https://release-assets.githubusercontent.com/github-production-release-asset/1",
            "https://objects.githubusercontent.com/foo",
        ];
        let refused = [
            "http://github.com/confidential-dot-ai/confidential-inference/releases/download/v0.16.9/release-bundle.json",
            "https://evil.example/release-bundle.json",
            "https://githubusercontent.com.evil.example/foo",
            "https://example.com/.githubusercontent.com/foo",
        ];
        for url in allowed {
            let url: reqwest::Url = url.parse().unwrap();
            assert!(github_release_redirect_host_allowed(&url), "{url}");
        }
        for url in refused {
            let url: reqwest::Url = url.parse().unwrap();
            assert!(!github_release_redirect_host_allowed(&url), "{url}");
        }
    }

    struct Capture {
        nonce: Vec<u8>,
        serving_leaf: Vec<u8>,
        bundle: serde_json::Value,
    }

    /// Live capture from api.confidential.ai on 2026-11-03, with cc_eventlog dropped.
    fn capture() -> Capture {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/confidentialai/attest-lb-2026-11-03.json"
        ))
        .unwrap();
        Capture {
            nonce: b64url_decode(v["nonce"].as_str().unwrap()).unwrap(),
            serving_leaf: B64
                .decode(v["serving_leaf_der_b64"].as_str().unwrap())
                .unwrap(),
            bundle: v["bundle"].clone(),
        }
    }

    fn parse(v: &serde_json::Value) -> AttestLbBundle {
        serde_json::from_value(v.clone()).unwrap()
    }

    fn quote_report_data_hex(bundle: &serde_json::Value) -> String {
        let quote = B64
            .decode(bundle["evidence"]["quote"].as_str().unwrap())
            .unwrap();
        // TDX v4 quote: 48-byte header, report_data at TD report offset 520.
        hex::encode(&quote[568..632])
    }

    fn capture_time() -> x509_parser::time::ASN1Time {
        x509_parser::time::ASN1Time::from_timestamp(1_793_693_700).unwrap() // 2026-11-03T08:15Z
    }

    #[test]
    fn live_capture_binds_nonce_serving_leaf_mesh_identity_and_route() {
        let c = capture();
        let (out, transcript, leaf) = check_bindings(
            &parse(&c.bundle),
            &c.nonce,
            Some(&c.serving_leaf),
            capture_time(),
        );
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert!(out.nonce_echo && out.cert_fingerprints_match && out.leaf_signed_by_ca);
        assert_eq!(out.serving_leaf_match, Some(true));
        let transcript = transcript.unwrap();
        assert!(report_data_matches(
            &quote_report_data_hex(&c.bundle),
            &transcript
        ));
        let sig = c.bundle["identity_proof"]["signature"].as_str().unwrap();
        assert!(verify_identity_proof(&leaf.unwrap(), &transcript, sig).unwrap());
        // The stamp digest is the sha256 of the v0.16.2 release allowlist.
        let stamp = out
            .matched_workload
            .as_ref()
            .expect("capture leaf carries the stamp");
        assert_eq!(stamp.name, "c8s-router-7210bdeb078b");
        assert_eq!(stamp.allowlist_version, "3");
        assert_eq!(
            hex::encode(stamp.allowlist_digest),
            "65306c56f036fdb98ec6d32610dc5ff820891baebf908b3dd3315899d703058b"
        );
        assert_eq!(out.matched_workload_error, None);
    }

    #[test]
    fn a_different_serving_leaf_or_route_breaks_the_binding() {
        let c = capture();
        let rd = quote_report_data_hex(&c.bundle);
        let mut other_leaf = c.serving_leaf.clone();
        other_leaf[100] ^= 1;
        let (out, transcript, _) = check_bindings(
            &parse(&c.bundle),
            &c.nonce,
            Some(&other_leaf),
            capture_time(),
        );
        assert_eq!(out.serving_leaf_match, Some(false));
        assert!(!report_data_matches(&rd, &transcript.unwrap()));

        let mut bundle = c.bundle.clone();
        bundle["route_digest"] = "00".repeat(32).into();
        let (_, transcript, _) = check_bindings(
            &parse(&bundle),
            &c.nonce,
            Some(&c.serving_leaf),
            capture_time(),
        );
        assert!(!report_data_matches(&rd, &transcript.unwrap()));
    }

    #[test]
    fn ta_cert_pem_is_the_same_chain_under_its_new_name() {
        let c = capture();
        let mut renamed = c.bundle.clone();
        let chain = renamed
            .as_object_mut()
            .unwrap()
            .remove("cds_cert_pem")
            .unwrap();
        renamed["ta_cert_pem"] = chain;
        renamed["measured_policies"] = serde_json::json!(["sha256:00"]);
        let (out, transcript, _) = check_bindings(
            &parse(&renamed),
            &c.nonce,
            Some(&c.serving_leaf),
            capture_time(),
        );
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert!(out.cert_fingerprints_match && out.leaf_signed_by_ca);
        assert!(report_data_matches(
            &quote_report_data_hex(&c.bundle),
            &transcript.unwrap()
        ));

        let mut none = c.bundle.clone();
        none.as_object_mut().unwrap().remove("cds_cert_pem");
        let (out, _, _) = check_bindings(
            &parse(&none),
            &c.nonce,
            Some(&c.serving_leaf),
            capture_time(),
        );
        assert!(
            out.errors
                .iter()
                .any(|e| e.contains("contains no certificate")),
            "{:?}",
            out.errors
        );
    }

    #[test]
    fn release_bundle_identity_accepts_only_known_schemas_at_the_tag() {
        let mut pins = C8sReleasePins::unevaluated("v0.22.2");
        pins.bundle_release_name = Some("v0.22.2".to_string());
        for (schema, expected) in [
            (RELEASE_BUNDLE_SCHEMA, true),
            (RELEASE_BUNDLE_SCHEMA_V2, true),
            ("confidential.ai/release-manifest/v3", false),
            ("", false),
        ] {
            pins.bundle_schema = Some(schema.to_string());
            assert_eq!(pins.bundle_identity_matches(), expected, "{schema}");
        }
        pins.bundle_schema = None;
        assert!(!pins.bundle_identity_matches());
        pins.bundle_schema = Some(RELEASE_BUNDLE_SCHEMA_V2.to_string());
        pins.bundle_release_name = Some("v0.22.1".to_string());
        assert!(!pins.bundle_identity_matches());
    }

    #[test]
    fn missing_tls_leaf_or_unsupported_shape_is_reported_not_passed() {
        let c = capture();
        let (out, transcript, _) =
            check_bindings(&parse(&c.bundle), &c.nonce, None, capture_time());
        assert!(transcript.is_none());
        assert!(out.errors.iter().any(|e| e.contains("TLS serving leaf")));

        for (field, value) in [
            ("version", serde_json::json!("c8s/attest-pq/v1")),
            ("front_door_mode", serde_json::json!("cds")),
            ("route_digest", serde_json::json!("AB".repeat(32))),
        ] {
            let mut bundle = c.bundle.clone();
            bundle[field] = value;
            let (out, _, _) = check_bindings(
                &parse(&bundle),
                &c.nonce,
                Some(&c.serving_leaf),
                capture_time(),
            );
            assert!(!out.errors.is_empty(), "{field} change must be reported");
        }
        let (out, _, _) = check_bindings(
            &parse(&c.bundle),
            &[0; 32],
            Some(&c.serving_leaf),
            capture_time(),
        );
        assert!(!out.nonce_echo);
    }

    #[test]
    fn expired_mesh_leaf_is_rejected() {
        let c = capture();
        let later = x509_parser::time::ASN1Time::from_timestamp(1_893_456_000).unwrap(); // 2030
        let (out, _, _) = check_bindings(&parse(&c.bundle), &c.nonce, Some(&c.serving_leaf), later);
        assert!(!out.leaf_signed_by_ca);
        assert!(out.matched_workload.is_none());
        assert!(out.matched_workload_error.is_some());
    }

    #[test]
    fn report_data_rejects_mutation_and_nonzero_padding() {
        let t = lb_transcript_hash("acme", &[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 32]);
        let mut rd = t.to_vec();
        rd.extend_from_slice(&[0; 16]);
        assert!(report_data_matches(&hex::encode(&rd), &t));
        rd[0] ^= 1;
        assert!(!report_data_matches(&hex::encode(&rd), &t));
        rd[0] ^= 1;
        rd[63] = 1;
        assert!(!report_data_matches(&hex::encode(&rd), &t));
    }

    /// Golden DER vector shared with TEErminator's `workloadext_test.go`,
    /// c8s pkg/ratls and c8s-verify-js: the one canonical encoding of
    /// {v1, "api", "7", 0x11*32}.
    const GOLDEN_STAMP_DER: &[u8] =
        include_bytes!("../tests/fixtures/c8s/matched-workload-stamp-v1.der");

    fn stamped_leaf_bundle(stamp_values: Vec<Vec<u8>>) -> (serde_json::Value, Vec<u8>) {
        let p384 = &rcgen::PKCS_ECDSA_P384_SHA384;
        let ca_key = rcgen::KeyPair::generate_for(p384).unwrap();
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("valid CA parameters");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        ca_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        ca_params.not_after = rcgen::date_time_ymd(2050, 1, 1);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate_for(p384).unwrap();
        let mut leaf_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("valid leaf parameters");
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(2050, 1, 1);
        for value in stamp_values {
            leaf_params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    OID_MATCHED_WORKLOAD,
                    value,
                ));
        }
        let leaf = leaf_params
            .signed_by(
                &leaf_key,
                &rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key).unwrap(),
            )
            .unwrap();
        let nonce = [9u8; 32];
        let bundle = serde_json::json!({
            "version": "c8s/attest-lb/v1",
            "platform": "tdx",
            "nonce": B64URL.encode(nonce),
            "front_door_mode": "acme",
            "route_digest": "ab".repeat(32),
            "cds_cert_pem": format!("{}{}", leaf.pem(), ca.pem()),
            "identity_proof": {
                "algorithm": "ecdsa-sha384",
                "leaf_sha256": B64URL.encode(Sha256::digest(leaf.der())),
                "mesh_ca_sha256": B64URL.encode(Sha256::digest(ca.der())),
            },
        });
        (bundle, nonce.to_vec())
    }

    #[test]
    fn matched_workload_golden_vector_parses() {
        let stamp = unmarshal_matched_workload(GOLDEN_STAMP_DER).expect("golden vector parses");
        assert_eq!(stamp.name, "api");
        assert_eq!(stamp.allowlist_version, "7");
        assert_eq!(stamp.allowlist_digest, [0x11u8; 32]);

        assert_eq!(
            marshal_matched_workload(1, "api", "7", &[0x11u8; 32]),
            GOLDEN_STAMP_DER,
            "re-encoded DER must equal the golden vector"
        );
    }

    #[test]
    fn matched_workload_rejected_boundaries() {
        let digest = [0x11u8; 32];
        let golden = GOLDEN_STAMP_DER;
        let mut non_minimal = vec![0x30, 0x81, golden[1]];
        non_minimal.extend_from_slice(&golden[2..]);

        let mut truncated = golden.to_vec();
        truncated.pop();
        let mut trailing = golden.to_vec();
        trailing.push(0x00);
        let mut long_digest = digest.to_vec();
        long_digest.push(0x11);
        let long_name = "a".repeat(64);
        let name_63 = "a".repeat(63);
        for (name, der) in [
            ("empty", Vec::new()),
            ("truncated", truncated),
            ("trailing byte", trailing),
            (
                "unknown version 2",
                marshal_matched_workload(2, "api", "7", &digest),
            ),
            (
                "version zero",
                marshal_matched_workload(0, "api", "7", &digest),
            ),
            (
                "64-byte name",
                marshal_matched_workload(1, &long_name, "7", &digest),
            ),
            ("empty name", marshal_matched_workload(1, "", "7", &digest)),
            (
                "name bad grammar",
                marshal_matched_workload(1, ".api", "7", &digest),
            ),
            (
                "leading-zero version",
                marshal_matched_workload(1, "api", "07", &digest),
            ),
            (
                "31-byte digest",
                marshal_matched_workload(1, "api", "7", &digest[..31]),
            ),
            (
                "33-byte digest",
                marshal_matched_workload(1, "api", "7", &long_digest),
            ),
            ("non-minimal length", non_minimal),
            ("not a sequence", vec![0x02, 0x01, 0x01]),
        ] {
            assert!(
                unmarshal_matched_workload(&der).is_err(),
                "unmarshal accepted a rejected boundary: {name}"
            );
        }
        assert!(
            unmarshal_matched_workload(&marshal_matched_workload(1, &name_63, "7", &digest))
                .is_ok()
        );
    }

    #[test]
    fn mesh_leaf_stamp_is_scored_after_the_chain_verifies() {
        let (bundle, nonce) = stamped_leaf_bundle(vec![GOLDEN_STAMP_DER.to_vec()]);
        let (out, _, _) = check_bindings(&parse(&bundle), &nonce, None, capture_time());
        assert!(out.leaf_signed_by_ca);
        let stamp = out.matched_workload.as_ref().expect("stamp parsed");
        assert_eq!(stamp.name, "api");
        assert_eq!(out.matched_workload_error, None);

        let (bundle, nonce) = stamped_leaf_bundle(vec![]);
        let (out, _, _) = check_bindings(&parse(&bundle), &nonce, None, capture_time());
        assert!(out.matched_workload.is_none());
        assert!(out.matched_workload_error.is_some());

        let mut bad = GOLDEN_STAMP_DER.to_vec();
        bad.pop();
        let (bundle, nonce) = stamped_leaf_bundle(vec![bad]);
        let (out, _, _) = check_bindings(&parse(&bundle), &nonce, None, capture_time());
        assert!(out.matched_workload.is_none());
        assert!(
            out.matched_workload_error
                .as_deref()
                .is_some_and(|e| e.contains("matched-workload stamp")),
            "{:?}",
            out.matched_workload_error
        );
        let (bundle, nonce) =
            stamped_leaf_bundle(vec![GOLDEN_STAMP_DER.to_vec(), GOLDEN_STAMP_DER.to_vec()]);
        let (out, _, _) = check_bindings(&parse(&bundle), &nonce, None, capture_time());
        assert!(out.matched_workload.is_none());
        assert!(out.matched_workload_error.is_some());

        let (bundle, nonce) =
            stamped_leaf_bundle(vec![marshal_matched_workload(2, "api", "7", &[0x11u8; 32])]);
        let (out, _, _) = check_bindings(&parse(&bundle), &nonce, None, capture_time());
        assert!(out.matched_workload.is_none());
        assert!(out
            .matched_workload_error
            .as_deref()
            .is_some_and(|e| e.contains("unsupported version 2")));
    }

    #[tokio::test]
    async fn nonce_mismatch_is_a_replay_failure() {
        let body = br#"{"version":"c8s/attest-lb/v1","nonce":"wrong-challenge"}"#.to_vec();
        let (origin, task) = serve_once(
            "GET /.well-known/c8s/attest-lb?nonce=",
            "200 OK",
            Some("application/json"),
            body,
        );
        let result = verify_front_door(&origin, &TdxPolicy::default()).await;
        task.join().unwrap();
        assert!(matches!(result, Err(VerifyError::NonceMismatch { .. })));
    }
}

#[cfg(test)]
mod release_pin_tests {
    use super::*;

    const LIVE: &str = include_str!("../tests/fixtures/c8s/live-tdx-2026-11-23.json");
    const BUNDLE: &[u8] = include_bytes!("../tests/fixtures/c8s/release-bundle-v0.16.9.json");
    const SIGSTORE: &[u8] =
        include_bytes!("../tests/fixtures/c8s/release-bundle.sigstore-v0.16.9.json");
    const ALLOWLIST: &[u8] = include_bytes!("../tests/fixtures/c8s/allowlist-v0.16.9.json");
    const ROUTES: &str = include_str!("../tests/fixtures/c8s/routes-2026-11-23.json");

    const BUNDLE_SHA256: &str = "639bfd2d46c53f58de4ed99364a88cb961ebcb09a294d5bbda940575712fc94c";

    fn live() -> serde_json::Value {
        serde_json::from_str(LIVE).expect("live measurement fixture parses")
    }

    fn bundle() -> serde_json::Value {
        serde_json::from_slice(BUNDLE).expect("release bundle fixture parses")
    }

    #[test]
    fn pinned_release_bundle_names_the_live_node_image() {
        let live = live();
        let bundle = bundle();
        assert_eq!(bundle["release"]["name"], "v0.16.9");
        assert_eq!(bundle["schema"], "confidential.ai/release-manifest/v1");
        assert_eq!(hex::encode(Sha256::digest(BUNDLE)), BUNDLE_SHA256);
        for (key, field) in [("mrtd", "mr_td"), ("rtmr1", "rtmr1"), ("rtmr2", "rtmr2")] {
            assert_eq!(
                bundle[key].as_str().unwrap().to_ascii_lowercase(),
                live[field].as_str().unwrap().to_ascii_lowercase(),
                "{key} must equal the live quote's {field}"
            );
        }
        // RTMR3 is launch configuration and is not part of the release pin.
        assert_ne!(
            bundle["rtmr1"].as_str().unwrap(),
            live["rtmr3"].as_str().unwrap()
        );
    }

    #[test]
    fn release_allowlist_digests_to_the_bundle_reference() {
        let bundle = bundle();
        let expected = bundle["allowlist"]["sha256"]
            .as_str()
            .unwrap()
            .trim_start_matches("sha256:");
        let digest = hex::encode(Sha256::digest(ALLOWLIST));
        assert_eq!(
            digest,
            "251eaf57d70dda5b2f6e292bf898cb339993a81a99381d195d45f580708da113"
        );
        assert_eq!(digest, expected);
    }

    #[test]
    fn release_identity_is_the_release_bundle_workflow_at_the_tag() {
        assert_eq!(
            release_identity("v0.16.9"),
            "https://github.com/confidential-dot-ai/confidential-inference/.github/workflows/release-bundle.yml@refs/tags/v0.16.9"
        );
        assert_eq!(
            release_asset_url("v0.16.9", "release-bundle.sigstore.json"),
            "https://github.com/confidential-dot-ai/confidential-inference/releases/download/v0.16.9/release-bundle.sigstore.json"
        );
    }

    #[test]
    fn sigstore_bundle_fixture_parses_with_the_verifier_crate() {
        let raw: serde_json::Value = serde_json::from_slice(SIGSTORE).unwrap();
        assert_eq!(
            raw["mediaType"],
            "application/vnd.dev.sigstore.bundle.v0.3+json"
        );
        assert!(raw.get("messageSignature").is_some() && raw.get("dsseEnvelope").is_none());
        let _parsed: sigstore::bundle::Bundle =
            serde_json::from_slice(SIGSTORE).expect("fixture parses as a sigstore Bundle");
    }

    #[tokio::test]
    #[ignore = "live network: Sigstore TUF trust root"]
    async fn stored_release_bundle_verifies_only_under_the_pinned_identity() {
        assert!(
            verify_release_signature(BUNDLE, SIGSTORE, &release_identity("v0.16.9"))
                .await
                .unwrap()
                .is_ok()
        );
        assert!(
            verify_release_signature(BUNDLE, SIGSTORE, &release_identity("v0.16.3"))
                .await
                .unwrap()
                .is_err(),
            "the same bundle must not verify under another tag's identity"
        );
        let mut tampered = BUNDLE.to_vec();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'1' { b'2' } else { b'1' };
        assert!(
            verify_release_signature(&tampered, SIGSTORE, &release_identity("v0.16.9"))
                .await
                .unwrap()
                .is_err(),
            "a modified release bundle must not verify"
        );
    }

    #[test]
    fn routes_manifest_digest_equals_the_attested_route_digest() {
        let response: serde_json::Value = serde_json::from_str(ROUTES).unwrap();
        let manifest = decode_manifest(&response).expect("manifest decodes");
        assert_eq!(
            hex::encode(Sha256::digest(&manifest)),
            live()["attested_route_digest"].as_str().unwrap()
        );
        assert!(route_manifest_pinned(&manifest, "api.confidential.ai", "gateway", &[]).unwrap());
        assert!(!route_manifest_pinned(&manifest, "api.confidential.ai", "worker", &[]).unwrap());
        assert!(route_manifest_pinned(&manifest, "other.confidential.ai", "gateway", &[]).is_err());

        let blue_green = String::from_utf8(manifest.clone())
            .unwrap()
            .replace("\"gateway\"", "\"gateway-b\"");
        let aliases = ["gateway-b".to_string()];
        assert!(!route_manifest_pinned(
            blue_green.as_bytes(),
            "api.confidential.ai",
            "gateway",
            &[]
        )
        .unwrap());
        assert!(route_manifest_pinned(
            blue_green.as_bytes(),
            "api.confidential.ai",
            "gateway",
            &aliases
        )
        .unwrap());
        let other = blue_green.replace("gateway-b", "gateway-c");
        assert!(!route_manifest_pinned(
            other.as_bytes(),
            "api.confidential.ai",
            "gateway",
            &aliases
        )
        .unwrap());
        let aliases = crate::policy::ConfidentialAiPolicy::default().route_workload_aliases;
        assert!(["gateway-a", "gateway-b"]
            .iter()
            .all(|alias| aliases.contains(&alias.to_string())));

        let mut edited: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        edited["hosts"]["api.confidential.ai"]["routes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"path": "/admin", "backend": {"workload": "gateway"}}));
        assert!(!route_manifest_pinned(
            &serde_json::to_vec(&edited).unwrap(),
            "api.confidential.ai",
            "gateway",
            &[]
        )
        .unwrap());
    }

    fn routes_fixture() -> (String, Vec<u8>) {
        let response: serde_json::Value = serde_json::from_str(ROUTES).unwrap();
        let manifest = decode_manifest(&response).expect("manifest decodes");
        (response["token"].as_str().unwrap().to_string(), manifest)
    }

    fn live_rtmr3() -> String {
        live()["rtmr3"].as_str().unwrap().to_string()
    }

    /// `(SPKI SHA-256 hex, launch seed hex)` of both keys the fixture token's signature verifies under.
    fn fixture_signers() -> Vec<(String, String)> {
        let (token, _) = routes_fixture();
        let (signing_input, signature) = token.rsplit_once('.').unwrap();
        let signature =
            p256::ecdsa::Signature::from_slice(&B64URL.decode(signature).unwrap()).unwrap();
        recover_p256_signers(signing_input.as_bytes(), &signature)
            .iter()
            .map(|key| {
                let spki = p256_spki_der(key);
                (
                    hex::encode(Sha256::digest(&spki)),
                    hex::encode(operator_rtmr3_seed(spki_pem(&spki).as_bytes())),
                )
            })
            .collect()
    }

    fn receipt_with_rtmr3(rtmr3: &str) -> C8sReceiptOutcome {
        C8sReceiptOutcome {
            tdx: Some(crate::tdx::TdxVerificationResult {
                rtmr3: rtmr3.to_string(),
                ..Default::default()
            }),
            nonce_echo: true,
            transcript_binds_report_data: true,
            cert_fingerprints_match: true,
            leaf_signed_by_ca: true,
            identity_proof_verified: true,
            serving_leaf_match: Some(true),
            leaf_spki_sha256: None,
            matched_workload: None,
            matched_workload_error: None,
            route_digest: None,
            mesh_ca_sha256: None,
            measured_policies: Vec::new(),
            errors: Vec::new(),
        }
    }

    const NO_ORIGIN: &str = "http://127.0.0.1:1";

    #[tokio::test]
    async fn routes_token_is_signed_by_the_rtmr3_bound_operator_key() {
        let (token, manifest) = routes_fixture();
        let signers = fixture_signers();
        assert_eq!(
            signers.len(),
            2,
            "an ECDSA signature has two candidate signers"
        );
        let rtmr3 = live_rtmr3();
        let bound: Vec<_> = signers.iter().filter(|(_, seed)| *seed == rtmr3).collect();
        assert_eq!(
            bound.len(),
            1,
            "exactly one candidate is the launch-bound key"
        );
        assert_eq!(
            verify_routes_token(&token, &manifest, &rtmr3),
            RoutesToken::OperatorBound {
                operator_key_sha256: bound[0].0.clone()
            }
        );

        let mut pins = C8sReleasePins::unevaluated("");
        let response: serde_json::Value = serde_json::from_str(ROUTES).unwrap();
        note_routes_token(
            &mut pins,
            &response,
            &manifest,
            &receipt_with_rtmr3(&rtmr3),
            NO_ORIGIN,
            &TdxPolicy::default(),
        )
        .await;
        assert_eq!(pins.route_token_verified, Some(true));
        assert_eq!(
            pins.route_token_key_binding,
            Some(OperatorKeyBinding::Rtmr3LaunchSeed)
        );
        assert_eq!(
            pins.route_token_operator_key_sha256.as_ref(),
            Some(&bound[0].0)
        );
        assert!(pins.route_token_error.is_none());
    }

    #[test]
    fn only_the_candidate_key_that_rtmr3_seeds_is_accepted() {
        let (token, manifest) = routes_fixture();
        let rtmr3 = live_rtmr3();
        let signers = fixture_signers();
        let (other_key, other_seed) = signers.iter().find(|(_, seed)| *seed != rtmr3).unwrap();
        assert_eq!(
            verify_routes_token(&token, &manifest, other_seed),
            RoutesToken::OperatorBound {
                operator_key_sha256: other_key.clone()
            }
        );
        let mut extended = hex::decode(&rtmr3).unwrap();
        extended.extend_from_slice(&Sha384::digest(b"sha256:policy"));
        let extended = hex::encode(Sha384::digest(&extended));
        let zero = "00".repeat(48);
        let rtmr2 = live()["rtmr2"].as_str().unwrap().to_string();
        for rtmr3 in [&extended, &zero, &rtmr2] {
            assert!(matches!(
                verify_routes_token(&token, &manifest, rtmr3),
                RoutesToken::Unbound(_)
            ));
        }
    }

    #[tokio::test]
    async fn an_unbound_key_without_trust_authority_evidence_is_not_credited() {
        let (_, manifest) = routes_fixture();
        let response: serde_json::Value = serde_json::from_str(ROUTES).unwrap();
        let mut pins = C8sReleasePins::unevaluated("");
        let receipt = receipt_with_rtmr3(&"00".repeat(48));
        note_routes_token(
            &mut pins,
            &response,
            &manifest,
            &receipt,
            NO_ORIGIN,
            &TdxPolicy::default(),
        )
        .await;
        assert_eq!(pins.route_token_verified, None);
        assert_eq!(pins.route_token_key_binding, None);
        let error = pins.route_token_error.unwrap();
        assert!(
            error.contains("not the launch seed") && error.contains("Trust Authority"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_routes_token_for_another_manifest_or_with_edited_claims_is_not_credited() {
        let (token, manifest) = routes_fixture();
        let rtmr3 = live_rtmr3();
        let mut tampered = manifest.clone();
        tampered.push(b' ');
        assert!(matches!(
            verify_routes_token(&token, &tampered, &rtmr3),
            RoutesToken::OtherManifest { .. }
        ));
        let mut pins = C8sReleasePins::unevaluated("");
        let response: serde_json::Value = serde_json::from_str(ROUTES).unwrap();
        note_routes_token(
            &mut pins,
            &response,
            &tampered,
            &receipt_with_rtmr3(&rtmr3),
            NO_ORIGIN,
            &TdxPolicy::default(),
        )
        .await;
        assert_eq!(pins.route_token_verified, Some(false));

        let parts: Vec<&str> = token.split('.').collect();
        let mut claims: serde_json::Value =
            serde_json::from_slice(&B64URL.decode(parts[1]).unwrap()).unwrap();
        claims["pbh"] = B64URL.encode(Sha256::digest(&tampered)).into();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            B64URL.encode(serde_json::to_vec(&claims).unwrap()),
            parts[2]
        );
        assert!(matches!(
            verify_routes_token(&forged, &tampered, &rtmr3),
            RoutesToken::Unbound(_)
        ));
        let short_signature = format!("{}.{}.AAAA", parts[0], parts[1]);
        for malformed in ["", "a.b", short_signature.as_str()] {
            assert!(matches!(
                verify_routes_token(malformed, &manifest, &rtmr3),
                RoutesToken::NotProven(_)
            ));
        }
    }

    #[tokio::test]
    async fn a_routes_token_is_not_scored_against_an_unverified_quote() {
        let (_, manifest) = routes_fixture();
        let response: serde_json::Value = serde_json::from_str(ROUTES).unwrap();
        let mut receipt = receipt_with_rtmr3(&live_rtmr3());
        receipt
            .errors
            .push("TDX quote verification failed: policy".to_string());
        let mut pins = C8sReleasePins::unevaluated("");
        note_routes_token(
            &mut pins,
            &response,
            &manifest,
            &receipt,
            NO_ORIGIN,
            &TdxPolicy::default(),
        )
        .await;
        assert_eq!(pins.route_token_verified, None);
        assert!(pins.route_token_operator_key_sha256.is_none() && pins.route_token_error.is_some());

        let mut pins = C8sReleasePins::unevaluated("");
        let tokenless = serde_json::json!({ "manifest": response["manifest"] });
        note_routes_token(
            &mut pins,
            &tokenless,
            &manifest,
            &receipt_with_rtmr3(&live_rtmr3()),
            NO_ORIGIN,
            &TdxPolicy::default(),
        )
        .await;
        assert_eq!(pins.route_token_verified, None);
        assert!(pins.route_token_error.is_some());
    }

    #[test]
    fn routes_response_without_a_manifest_is_a_decode_error() {
        assert!(decode_manifest(&serde_json::json!({"token": "x"})).is_err());
        assert!(decode_manifest(&serde_json::json!({"manifest": "***"})).is_err());
    }

    #[test]
    fn pin_scoring_fails_closed_only_on_a_verified_release() {
        let mut pins = C8sReleasePins::unevaluated("v0.16.9");
        assert!(!pins.node_image_pinned() && !pins.node_image_mismatch());
        assert!(!pins.route_pinned() && !pins.route_failed());
        assert_eq!(pins.transient_error(), None);

        pins.sigstore_verified = Some(true);
        pins.mrtd_match = Some(true);
        pins.rtmr1_match = Some(true);
        pins.rtmr2_match = Some(true);
        assert!(!pins.node_image_pinned() && pins.node_image_mismatch());
        pins.bundle_release_name = Some("v0.18.4".to_string());
        pins.bundle_schema = Some(RELEASE_BUNDLE_SCHEMA.to_string());
        assert!(!pins.node_image_pinned() && pins.node_image_mismatch());
        pins.bundle_release_name = Some("v0.16.9".to_string());
        assert!(pins.node_image_pinned());

        pins.bundle_names_allowlist = true;
        assert!(!pins.node_image_pinned() && !pins.node_image_mismatch());
        pins.release_allowlist_sha256_match = Some(false);
        assert!(!pins.node_image_pinned() && pins.node_image_mismatch());
        pins.release_allowlist_sha256_match = Some(true);
        assert!(pins.node_image_pinned());

        pins.live_allowlist_sha256 = Some("cd".repeat(32));
        pins.live_allowlist_matches_release = Some(false);
        assert!(pins.node_image_pinned() && !pins.node_image_mismatch());
        assert!(pins.live_allowlist_mismatch());
        pins.live_allowlist_matches_release = None;
        assert!(!pins.live_allowlist_mismatch());
        pins.live_allowlist_matches_release = Some(true);
        assert!(!pins.live_allowlist_mismatch());
        pins.live_allowlist_matches_release = Some(false);

        pins.rtmr2_match = Some(false);
        assert!(!pins.node_image_pinned() && pins.node_image_mismatch());

        pins.sigstore_verified = Some(false);
        assert!(!pins.node_image_mismatch() && !pins.node_image_pinned());
        assert!(!pins.live_allowlist_mismatch());

        pins.route_digest_match = Some(true);
        pins.route_manifest_pinned = Some(true);
        assert!(pins.route_pinned() && !pins.route_failed());
        pins.route_manifest_pinned = Some(false);
        assert!(!pins.route_pinned() && pins.route_failed());

        pins.sigstore_error = Some("trust root unreachable".to_string());
        pins.sigstore_error_is_transient = Some(true);
        assert_eq!(pins.transient_error(), Some("trust root unreachable"));
        pins.sigstore_error_is_transient = Some(false);
        pins.route_error = Some("HTTP 503".to_string());
        pins.route_error_is_transient = Some(true);
        assert_eq!(pins.transient_error(), Some("HTTP 503"));
    }

    async fn live_allowlist_from(
        status: &'static str,
        content_type: Option<&'static str>,
        body: &[u8],
    ) -> LiveAllowlist {
        let (origin, task) = serve_once("GET /allowlist", status, content_type, body.to_vec());
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let live = fetch_live_allowlist(&client, &origin).await;
        task.join().unwrap();
        live
    }

    #[tokio::test]
    async fn json_live_allowlist_is_served_for_the_comparison() {
        let live = live_allowlist_from("200 OK", Some("application/json"), ALLOWLIST).await;
        assert_eq!(live.body.as_deref(), Some(ALLOWLIST));
        assert_eq!(
            live.sha256.as_deref(),
            Some("251eaf57d70dda5b2f6e292bf898cb339993a81a99381d195d45f580708da113")
        );
        assert_eq!(live.error, None);
    }

    #[tokio::test]
    async fn live_allowlist_fetch_error_and_non_json_leave_nothing_to_compare() {
        let live = live_allowlist_from("503 Service Unavailable", None, b"").await;
        assert!(live.body.is_none() && live.sha256.is_none());
        assert!(live.error.as_deref().is_some_and(|e| e.contains("503")));

        let live = live_allowlist_from("200 OK", Some("text/html"), b"<html></html>").await;
        assert!(live.body.is_none() && live.sha256.is_none());
        assert!(live.error.is_some());
    }

    #[tokio::test]
    async fn live_allowlist_digest_is_scored_against_the_stamp() {
        let stamp = MatchedWorkload {
            name: "api".to_string(),
            allowlist_version: "7".to_string(),
            allowlist_digest: Sha256::digest(ALLOWLIST).into(),
        };
        let live = live_allowlist_from("200 OK", Some("application/json"), ALLOWLIST).await;
        assert_eq!(
            stamp_matches_live(&stamp, live.sha256.as_deref()),
            Some(true)
        );

        let mut other = ALLOWLIST.to_vec();
        other[0] = if other[0] == b' ' { b'\t' } else { b' ' };
        let live = live_allowlist_from("200 OK", Some("application/json"), &other).await;
        assert_eq!(
            stamp_matches_live(&stamp, live.sha256.as_deref()),
            Some(false)
        );
        assert_eq!(stamp_matches_live(&stamp, None), None);
    }
}

#[cfg(test)]
mod release_search_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    const IMAGE: [&str; 3] = ["aa", "bb", "cc"];
    const OTHER_IMAGE: [&str; 3] = ["dd", "ee", "ff"];
    const ALLOWLIST_A: &[u8] = b"{\"workloads\":{\"a\":1}}";
    const ALLOWLIST_B: &[u8] = b"{\"workloads\":{\"b\":2}}";

    #[derive(Clone, Copy)]
    struct Release {
        image: [&'static str; 3],
        allowlist: Option<&'static [u8]>,
        signed: bool,
        corrupt: bool,
        tampered_allowlist: bool,
        names: Option<&'static str>,
    }

    impl Release {
        fn signed(image: [&'static str; 3], allowlist: Option<&'static [u8]>) -> Self {
            Self {
                image,
                allowlist,
                signed: true,
                corrupt: false,
                tampered_allowlist: false,
                names: None,
            }
        }

        fn unsigned(image: [&'static str; 3]) -> Self {
            Self {
                image,
                allowlist: None,
                signed: false,
                corrupt: false,
                tampered_allowlist: false,
                names: None,
            }
        }
    }

    fn bundle(tag: &str, release: &Release) -> Vec<u8> {
        let mut json = serde_json::json!({
            "schema": RELEASE_BUNDLE_SCHEMA,
            "release": { "name": release.names.unwrap_or(tag) },
            "mrtd": release.image[0],
            "rtmr1": release.image[1],
            "rtmr2": release.image[2],
        });
        if let Some(allowlist) = release.allowlist {
            json["allowlist"] = serde_json::json!({
                "sha256": format!("sha256:{}", hex::encode(Sha256::digest(allowlist)))
            });
        }
        serde_json::to_vec(&json).unwrap()
    }

    fn served_allowlist(release: &Release) -> Vec<u8> {
        let allowlist = release.allowlist.expect("the bundle names an allowlist");
        if release.tampered_allowlist {
            [allowlist, b" "].concat()
        } else {
            allowlist.to_vec()
        }
    }

    struct StubReleases {
        releases: HashMap<&'static str, Release>,
        listed: Vec<&'static str>,
        list_unavailable: bool,
        unreachable: Vec<&'static str>,
        unreachable_allowlist: Vec<&'static str>,
        fail_once: RefCell<Vec<&'static str>>,
        fetched: RefCell<Vec<String>>,
        list_requests: Cell<usize>,
    }

    impl StubReleases {
        fn new(releases: &[(&'static str, Release)], listed: &[&'static str]) -> Self {
            Self {
                releases: releases
                    .iter()
                    .map(|(tag, release)| (*tag, *release))
                    .collect(),
                listed: listed.to_vec(),
                list_unavailable: false,
                unreachable: Vec::new(),
                unreachable_allowlist: Vec::new(),
                fail_once: RefCell::new(Vec::new()),
                fetched: RefCell::new(Vec::new()),
                list_requests: Cell::new(0),
            }
        }

        fn fetched(&self, asset: &str) -> Vec<String> {
            self.fetched
                .borrow()
                .iter()
                .filter(|fetched| fetched.ends_with(asset))
                .cloned()
                .collect()
        }
    }

    impl ReleaseSource for StubReleases {
        async fn fetch_asset(
            &self,
            url: &str,
            kind: &str,
            _max_bytes: u64,
        ) -> Result<Fetched, VerifyError> {
            let mut parts = url.rsplitn(3, '/');
            let asset = parts.next().unwrap();
            let tag = parts.next().unwrap();
            self.fetched.borrow_mut().push(format!("{tag}/{asset}"));
            let fails_once = self.fail_once.borrow().contains(&tag);
            if fails_once {
                self.fail_once
                    .borrow_mut()
                    .retain(|failing| *failing != tag);
            }
            if self.unreachable.contains(&tag)
                || fails_once
                || (asset == "allowlist.json" && self.unreachable_allowlist.contains(&tag))
            {
                return Err(VerifyError::Network {
                    reason: format!("{kind} fetch failed: stub unreachable"),
                });
            }
            let release = self.releases.get(tag).expect("a release the stub knows");
            let bytes = match asset {
                "release-bundle.json" => {
                    if release.corrupt {
                        return Err(VerifyError::Decode {
                            reason: "release-bundle.json parse failed: stub".to_string(),
                        });
                    }
                    bundle(tag, release)
                }
                "release-bundle.sigstore.json" => b"stub sigstore".to_vec(),
                "allowlist.json" => match release.allowlist {
                    Some(_) => served_allowlist(release),
                    None => {
                        return Err(VerifyError::Network {
                            reason: format!("{kind} endpoint returned HTTP 404 Not Found"),
                        })
                    }
                },
                _ => unreachable!("unknown asset {asset}"),
            };
            Ok((
                reqwest::StatusCode::OK,
                reqwest::header::HeaderMap::new(),
                bytes,
            ))
        }

        async fn listed_releases(&self) -> Result<Vec<String>, VerifyError> {
            self.list_requests.set(self.list_requests.get() + 1);
            if self.list_unavailable {
                return Err(VerifyError::Network {
                    reason: "GitHub request failed: 403 Rate Limited".to_string(),
                });
            }
            Ok(self.listed.iter().map(|tag| tag.to_string()).collect())
        }

        async fn verify_signature(
            &self,
            bundle: &[u8],
            _sigstore: &[u8],
            _identity: &str,
        ) -> Result<std::result::Result<(), String>, VerifyError> {
            let tag = serde_json::from_slice::<serde_json::Value>(bundle).unwrap()["release"]
                ["name"]
                .as_str()
                .unwrap()
                .to_string();
            Ok(
                if self
                    .releases
                    .get(tag.as_str())
                    .is_none_or(|release| release.signed)
                {
                    Ok(())
                } else {
                    Err("stub: rejected".to_string())
                },
            )
        }
    }

    fn gateways() -> Vec<String> {
        vec!["gateway".to_string(), "gateway-b".to_string()]
    }

    async fn search(
        stub: &StubReleases,
        image: [&str; 3],
        live: Option<&[u8]>,
        remembered: Option<&str>,
    ) -> C8sReleasePins {
        let tdx = crate::tdx::TdxVerificationResult {
            mr_td: image[0].to_string(),
            rtmr1: image[1].to_string(),
            rtmr2: image[2].to_string(),
            ..Default::default()
        };
        let gateways = gateways();
        let live = live.map(|bytes| LivePolicy {
            bytes,
            gateway_workloads: &gateways,
        });
        conclude_search(
            search_releases(stub, Some(&tdx), live, remembered.map(str::to_string)).await,
        )
    }

    fn outcomes(pins: &C8sReleasePins) -> Vec<(&str, ReleaseMatch)> {
        pins.release_candidates
            .iter()
            .map(|candidate| (candidate.tag.as_str(), candidate.outcome))
            .collect()
    }

    #[tokio::test]
    async fn a_remembered_release_that_still_matches_costs_no_release_list() {
        let stub = StubReleases::new(
            &[("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A)))],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), Some("v1.1.0")).await;
        assert!(pins.node_image_pinned() && !pins.live_allowlist_mismatch());
        assert_eq!(pins.release_tag, "v1.1.0");
        assert_eq!(stub.list_requests.get(), 0);
        assert_eq!(
            stub.fetched.borrow().as_slice(),
            [
                "v1.1.0/release-bundle.json",
                "v1.1.0/release-bundle.sigstore.json",
                "v1.1.0/allowlist.json",
            ]
        );
    }

    #[tokio::test]
    async fn a_new_release_with_the_same_image_and_another_allowlist_is_skipped() {
        let stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(IMAGE, Some(ALLOWLIST_B))),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned() && !pins.live_allowlist_mismatch());
        assert_eq!(pins.release_tag, "v1.1.0");
        assert_eq!(
            outcomes(&pins),
            [
                ("v1.2.0", ReleaseMatch::AllowlistDiffers),
                ("v1.1.0", ReleaseMatch::Matched)
            ]
        );
    }

    #[tokio::test]
    async fn a_rollout_is_followed_from_the_remembered_release() {
        let stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(IMAGE, Some(ALLOWLIST_B))),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_B), Some("v1.1.0")).await;
        assert!(pins.node_image_pinned() && !pins.live_allowlist_mismatch());
        assert_eq!(pins.release_tag, "v1.2.0");
        assert_eq!(
            outcomes(&pins),
            [
                ("v1.1.0", ReleaseMatch::AllowlistDiffers),
                ("v1.2.0", ReleaseMatch::Matched)
            ]
        );
    }

    #[tokio::test]
    async fn a_new_node_image_is_followed_from_the_remembered_release() {
        let stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_B))),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, OTHER_IMAGE, Some(ALLOWLIST_B), Some("v1.1.0")).await;
        assert!(pins.node_image_pinned() && !pins.live_allowlist_mismatch());
        assert_eq!(pins.release_tag, "v1.2.0");
    }

    #[tokio::test]
    async fn releases_naming_another_image_need_no_signature_check() {
        let stub = StubReleases::new(
            &[
                ("v1.3.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v1.2.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.3.0", "v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.release_tag, "v1.1.0");
        assert_eq!(
            stub.fetched("release-bundle.sigstore.json"),
            [
                "v1.3.0/release-bundle.sigstore.json",
                "v1.1.0/release-bundle.sigstore.json"
            ]
        );
    }

    #[tokio::test]
    async fn a_live_allowlist_that_no_signed_release_ships_fails_closed() {
        let stub = StubReleases::new(
            &[("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A)))],
            &["v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_B), None).await;
        assert!(
            pins.node_image_pinned(),
            "the node image is that signed release"
        );
        assert!(pins.live_allowlist_mismatch());
        assert!(!pins.release_search_inconclusive());
        assert_eq!(
            outcomes(&pins),
            [("v1.1.0", ReleaseMatch::AllowlistDiffers)]
        );
    }

    #[tokio::test]
    async fn a_node_image_no_signed_release_names_fails_closed() {
        let stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(OTHER_IMAGE, None)),
                ("v1.1.0", Release::signed(OTHER_IMAGE, None)),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, None, None).await;
        assert!(pins.node_image_mismatch() && !pins.node_image_pinned());
        assert_eq!(pins.release_tag, "v1.2.0");
        assert_eq!(pins.sigstore_verified, Some(true));
        assert_eq!(
            outcomes(&pins),
            [
                ("v1.2.0", ReleaseMatch::ImageDiffers),
                ("v1.1.0", ReleaseMatch::ImageDiffers)
            ]
        );
    }

    #[tokio::test]
    async fn an_unreachable_release_list_is_inconclusive_never_a_mismatch() {
        let mut stub = StubReleases::new(&[], &[]);
        stub.list_unavailable = true;
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.release_search_inconclusive());
        assert_eq!(pins.release_search_error_is_transient, Some(true));
        assert!(pins.transient_error().is_some());
        assert!(!pins.node_image_mismatch() && !pins.node_image_pinned());
    }

    #[tokio::test]
    async fn an_unreachable_release_after_an_uncompared_v2_match_stays_incomplete() {
        let mut stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(IMAGE, None)),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_B))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        stub.unreachable = vec!["v1.1.0"];
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_B), None).await;
        assert!(
            pins.node_image_pinned(),
            "the node image is provably v1.2.0"
        );
        assert!(pins.release_search_inconclusive());
        assert!(!pins.live_allowlist_mismatch());
    }

    #[tokio::test]
    async fn a_drift_followed_by_an_unreachable_release_is_inconclusive_not_a_mismatch() {
        let mut stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_B))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        stub.unreachable = vec!["v1.1.0"];
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_B), None).await;
        assert_eq!(
            outcomes(&pins),
            [("v1.2.0", ReleaseMatch::AllowlistDiffers)]
        );
        assert!(!pins.live_allowlist_mismatch() && pins.release_search_inconclusive());
    }

    #[tokio::test]
    async fn the_cited_drifting_release_does_not_depend_on_the_remembered_hint() {
        let releases: [(&'static str, Release); 2] = [
            ("v1.2.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
        ];
        for remembered in [None, Some("v1.2.0"), Some("v1.1.0")] {
            let stub = StubReleases::new(&releases, &["v1.2.0", "v1.1.0"]);
            let pins = search(&stub, IMAGE, Some(ALLOWLIST_B), remembered).await;
            assert!(pins.live_allowlist_mismatch());
            assert_eq!(pins.release_tag, "v1.2.0", "remembered {remembered:?}");
        }
    }

    #[tokio::test]
    async fn a_drifting_release_is_reported_over_a_wrong_identity_one() {
        let mut wrong = Release::signed(IMAGE, None);
        wrong.names = Some("v1.9.9");
        let stub = StubReleases::new(
            &[
                ("v1.2.0", wrong),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_B), None).await;
        assert!(pins.live_allowlist_mismatch());
        assert_eq!(pins.release_tag, "v1.1.0");
    }

    #[tokio::test]
    async fn an_unparsable_first_listed_release_does_not_stop_the_signature_check() {
        let mut corrupt = Release::signed(OTHER_IMAGE, None);
        corrupt.corrupt = true;
        let stub = StubReleases::new(
            &[
                ("v1.3.0", corrupt),
                ("v1.2.0", Release::signed(OTHER_IMAGE, None)),
                ("v1.1.0", Release::signed(OTHER_IMAGE, None)),
            ],
            &["v1.3.0", "v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_mismatch());
        assert_eq!(pins.release_tag, "v1.2.0");
        assert_eq!(pins.sigstore_verified, Some(true));
    }

    #[tokio::test]
    async fn an_unparsable_remembered_release_in_the_list_is_skipped_once() {
        let mut corrupt = Release::signed(IMAGE, Some(ALLOWLIST_A));
        corrupt.corrupt = true;
        let stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
                ("v1.1.0", corrupt),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), Some("v1.1.0")).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.release_tag, "v1.2.0");
        assert_eq!(
            stub.fetched("release-bundle.json"),
            ["v1.1.0/release-bundle.json", "v1.2.0/release-bundle.json"]
        );
    }

    #[tokio::test]
    async fn an_out_of_lookback_remembered_match_still_verifies() {
        let stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v0.9.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), Some("v0.9.0")).await;
        assert!(pins.node_image_pinned() && !pins.live_allowlist_mismatch());
        assert_eq!(pins.release_tag, "v0.9.0");
        assert!(!pins.release_search_inconclusive());
    }

    #[tokio::test]
    async fn a_release_whose_signature_does_not_verify_is_skipped() {
        let stub = StubReleases::new(
            &[
                (
                    "v1.2.0",
                    Release {
                        signed: false,
                        ..Release::signed(IMAGE, Some(ALLOWLIST_A))
                    },
                ),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.release_tag, "v1.1.0");
        assert_eq!(
            outcomes(&pins)[0],
            ("v1.2.0", ReleaseMatch::SignatureRejected)
        );
    }

    #[tokio::test]
    async fn an_allowlist_that_does_not_digest_to_its_bundle_is_not_a_match() {
        let mut stub = StubReleases::new(
            &[("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A)))],
            &["v1.1.0"],
        );
        stub.releases.get_mut("v1.1.0").unwrap().tampered_allowlist = true;
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(!pins.node_image_pinned() && pins.node_image_mismatch());
        assert_eq!(
            outcomes(&pins),
            [("v1.1.0", ReleaseMatch::AllowlistAssetUnverified)]
        );
    }

    #[tokio::test]
    async fn an_unparsable_bundle_rules_out_only_that_release() {
        let mut stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(IMAGE, None)),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        stub.releases.get_mut("v1.2.0").unwrap().corrupt = true;
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.release_tag, "v1.1.0");
        assert_eq!(
            outcomes(&pins),
            [
                ("v1.2.0", ReleaseMatch::Unusable),
                ("v1.1.0", ReleaseMatch::Matched)
            ]
        );
    }

    #[tokio::test]
    async fn a_v2_release_pins_the_node_image_when_the_allowlist_names_no_release() {
        let stub = StubReleases::new(&[("v0.19.0", Release::signed(IMAGE, None))], &["v0.19.0"]);
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.live_allowlist_matches_release, None);
        assert_eq!(pins.live_allowlist_names_release, None);
        assert_eq!(
            outcomes(&pins),
            [("v0.19.0", ReleaseMatch::AllowlistNotCompared)]
        );
        assert!(pins
            .live_allowlist_compare_error
            .as_deref()
            .is_some_and(|reason| reason.contains("gateway or gateway-b workload")));
        assert!(stub.fetched("component-set-tdx.json").is_empty());
    }

    #[tokio::test]
    async fn without_a_served_live_allowlist_the_comparison_stays_unevaluated() {
        let stub = StubReleases::new(
            &[("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A)))],
            &["v1.1.0"],
        );
        let pins = search(&stub, IMAGE, None, None).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.live_allowlist_matches_release, None);
    }

    #[tokio::test]
    async fn an_unreadable_allowlist_after_a_drift_is_inconclusive_not_a_mismatch() {
        let mut stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(IMAGE, Some(ALLOWLIST_B))),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        stub.unreachable_allowlist = vec!["v1.2.0"];
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_B), Some("v1.1.0")).await;
        assert!(!pins.node_image_mismatch() && !pins.live_allowlist_mismatch());
        assert!(pins.release_search_inconclusive());
        assert!(pins
            .release_search_error
            .as_deref()
            .is_some_and(|error| error.contains("v1.2.0")));
    }

    #[tokio::test]
    async fn an_unreadable_allowlist_does_not_hide_a_match_elsewhere() {
        let mut stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(IMAGE, Some(ALLOWLIST_B))),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        stub.unreachable_allowlist = vec!["v1.2.0"];
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned() && !pins.live_allowlist_mismatch());
        assert_eq!(pins.release_tag, "v1.1.0");
        assert!(!pins.release_search_inconclusive());
    }

    #[tokio::test]
    async fn an_unfetchable_remembered_release_does_not_end_the_search() {
        let mut stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
                ("v0.9.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        stub.unreachable = vec!["v0.9.0"];
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), Some("v0.9.0")).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.release_tag, "v1.1.0");
        assert_eq!(
            outcomes(&pins),
            [
                ("v1.2.0", ReleaseMatch::ImageDiffers),
                ("v1.1.0", ReleaseMatch::Matched)
            ]
        );
    }

    #[tokio::test]
    async fn an_unfetchable_remembered_release_outside_the_list_keeps_a_no_match_inconclusive() {
        let mut stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v0.9.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0"],
        );
        stub.unreachable = vec!["v0.9.0"];
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), Some("v0.9.0")).await;
        assert!(!pins.node_image_pinned() && !pins.node_image_mismatch());
        assert!(pins.release_search_inconclusive());
    }

    #[tokio::test]
    async fn a_remembered_release_that_stays_unreachable_keeps_the_search_inconclusive() {
        let mut stub = StubReleases::new(
            &[
                ("v1.1.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v1.0.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.1.0", "v1.0.0"],
        );
        stub.unreachable = vec!["v1.0.0"];
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), Some("v1.0.0")).await;
        assert!(pins.release_search_inconclusive());
        assert_eq!(outcomes(&pins), [("v1.1.0", ReleaseMatch::ImageDiffers)]);
    }

    #[tokio::test]
    async fn a_remembered_release_in_the_list_is_re_examined_and_matches() {
        let mut stub = StubReleases::new(
            &[
                ("v1.1.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v1.0.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.1.0", "v1.0.0"],
        );
        stub.fail_once = RefCell::new(vec!["v1.0.0"]);
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), Some("v1.0.0")).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.release_tag, "v1.0.0");
        assert!(!pins.release_search_inconclusive());
        assert_eq!(
            stub.fetched
                .borrow()
                .iter()
                .filter(|f| f.starts_with("v1.0.0/"))
                .count(),
            4
        );
    }

    #[tokio::test]
    async fn an_unreachable_remembered_release_in_the_list_does_not_hide_a_match() {
        let mut stub = StubReleases::new(
            &[
                ("v1.3.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v1.2.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
                ("v1.0.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.3.0", "v1.2.0", "v1.0.0"],
        );
        stub.unreachable = vec!["v1.0.0"];
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), Some("v1.0.0")).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.release_tag, "v1.2.0");
        assert!(!pins.release_search_inconclusive());
    }

    #[tokio::test]
    async fn an_uncompared_v2_match_is_reported_over_a_rejected_image_naming_release() {
        let stub = StubReleases::new(
            &[
                ("v1.2.0", Release::unsigned(IMAGE)),
                ("v1.1.0", Release::signed(IMAGE, None)),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned() && !pins.node_image_mismatch());
        assert_eq!(pins.release_tag, "v1.1.0");
    }

    #[tokio::test]
    async fn an_uncompared_v2_match_is_reported_over_a_wrong_identity_release() {
        let mut wrong = Release::signed(IMAGE, None);
        wrong.names = Some("v1.9.9");
        let stub = StubReleases::new(
            &[("v1.2.0", wrong), ("v1.1.0", Release::signed(IMAGE, None))],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned() && !pins.node_image_mismatch());
        assert_eq!(pins.release_tag, "v1.1.0");
    }

    #[tokio::test]
    async fn an_uncompared_v2_match_outranks_a_remembered_drift() {
        let releases: [(&'static str, Release); 2] = [
            ("v1.2.0", Release::signed(IMAGE, None)),
            ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A))),
        ];
        let listed = ["v1.2.0", "v1.1.0"];
        let hint = StubReleases::new(&releases, &listed);
        let pins = search(&hint, IMAGE, Some(ALLOWLIST_B), Some("v1.1.0")).await;
        assert!(pins.node_image_pinned() && !pins.live_allowlist_mismatch());
        assert_eq!(pins.release_tag, "v1.2.0");
        let bare = StubReleases::new(&releases, &listed);
        let pins = search(&bare, IMAGE, Some(ALLOWLIST_B), None).await;
        assert_eq!(pins.release_tag, "v1.2.0");
    }

    #[tokio::test]
    async fn a_failing_allowlist_authentication_still_records_the_asset() {
        let mut release = Release::signed(IMAGE, Some(ALLOWLIST_A));
        release.tampered_allowlist = true;
        let stub = StubReleases::new(&[("v1.1.0", release)], &["v1.1.0"]);
        let tdx = crate::tdx::TdxVerificationResult {
            mr_td: IMAGE[0].to_string(),
            rtmr1: IMAGE[1].to_string(),
            rtmr2: IMAGE[2].to_string(),
            ..Default::default()
        };
        let gateways = gateways();
        let live = LivePolicy {
            bytes: ALLOWLIST_A,
            gateway_workloads: &gateways,
        };
        let examined = examine_release(&stub, "v1.1.0", Some(&tdx), Some(live), true)
            .await
            .expect("a fetched release examines");
        assert_eq!(examined.outcome(), ReleaseMatch::AllowlistAssetUnverified);
        assert!(examined
            .trace
            .iter()
            .any(|(kind, _, _)| *kind == "c8s-release-allowlist"));
    }

    #[tokio::test]
    async fn when_nothing_matches_the_newest_listed_release_is_reported_and_verified() {
        let stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v1.1.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
                ("v1.0.0", Release::signed(OTHER_IMAGE, Some(ALLOWLIST_A))),
            ],
            &["v1.2.0", "v1.1.0", "v1.0.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), Some("v1.0.0")).await;
        assert!(pins.node_image_mismatch() && !pins.release_search_inconclusive());
        assert_eq!(pins.release_tag, "v1.2.0");
        assert_eq!(pins.sigstore_verified, Some(true));
        assert_eq!(
            stub.fetched("release-bundle.sigstore.json"),
            [
                "v1.0.0/release-bundle.sigstore.json",
                "v1.2.0/release-bundle.sigstore.json"
            ]
        );
    }

    #[test]
    fn only_the_newest_production_releases_with_a_signed_bundle_are_candidates() {
        let with_bundle = || {
            serde_json::json!([
                {"name": "release-bundle.json"},
                {"name": "release-bundle.sigstore.json"}
            ])
        };
        let page = serde_json::json!([
            {"tag_name": "v0.16.9-staging", "draft": false, "published_at": "2026-11-06T11:23:59Z", "assets": with_bundle()},
            {"tag_name": "v0.19.4-rc1", "draft": false, "published_at": "2026-11-26T00:00:00Z", "assets": with_bundle()},
            {"tag_name": "v0.19.5", "draft": false, "prerelease": true, "published_at": "2026-11-27T00:00:00Z", "assets": with_bundle()},
            {"tag_name": "v0.20.0", "draft": true, "published_at": "2026-11-27T00:00:00Z", "assets": with_bundle()},
            {"tag_name": "v0.18.0", "draft": false, "published_at": "2026-11-20T12:50:51Z", "assets": with_bundle()},
            {"tag_name": "v0.19.3", "draft": false, "published_at": "2026-11-25T14:14:07Z", "assets": with_bundle()},
            {"tag_name": "v0.19.2", "draft": false, "published_at": "2026-11-23T15:54:21Z", "assets": [{"name": "cds-manifest.json"}]},
            {"tag_name": "v0.19.1", "draft": false, "published_at": "2026-11-23T13:38:46Z", "assets": [{"name": "release-bundle.json"}]},
        ]);
        assert_eq!(
            production_releases_with_bundle(&page).unwrap(),
            ["v0.19.3", "v0.18.0"]
        );

        let mut page = vec![serde_json::json!({
            "tag_name": "v9.0.0-staging", "draft": false,
            "published_at": "2027-01-01T00:00:00Z", "assets": with_bundle()
        })];
        for minor in 0..40u32 {
            page.push(serde_json::json!({
                "tag_name": format!("v1.{minor}.0"), "draft": false,
                "published_at": format!("2026-01-01T00:{:02}:00Z", 59 - minor),
                "assets": with_bundle()
            }));
        }
        let tags = production_releases_with_bundle(&serde_json::Value::Array(page)).unwrap();
        assert_eq!(tags.len(), RELEASE_LOOKBACK);
        assert_eq!(tags[0], "v1.0.0");
        assert_eq!(tags[RELEASE_LOOKBACK - 1], "v1.29.0");

        assert!(production_releases_with_bundle(&serde_json::json!({})).is_err());
    }

    #[test]
    fn the_matched_release_is_remembered_across_runs() {
        let dir = std::env::temp_dir().join(format!("c8s-remembered-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c8s-matched-release.json");
        set_remembered_release_path(&path);
        assert_eq!(remembered_release(), None, "nothing remembered yet");

        remember_release("v0.16.9");
        assert_eq!(remembered_release().as_deref(), Some("v0.16.9"));

        std::fs::write(&path, br#"{"version":1,"tag":"v0.16.9-staging"}"#).unwrap();
        assert_eq!(
            remembered_release(),
            None,
            "only a production tag is a hint"
        );
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(remembered_release(), None, "a malformed file is ignored");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod release_v2_tests {
    use super::*;
    use std::cell::RefCell;

    /// Schema v2; its node image ran on the production front door on 15 Dec 2026.
    const BUNDLE: &[u8] = include_bytes!("../tests/fixtures/c8s/release-bundle-v0.23.7.json");
    const LIVE: &[u8] = include_bytes!("../tests/fixtures/c8s/allowlist-live-2026-12-15.json");
    const COMPONENT_SET: &[u8] =
        include_bytes!("../tests/fixtures/c8s/component-set-tdx-v0.137.4.json");
    const BUNDLE_SHA256: &str = "f74e44d196aae930309f1fb55afdcdc0752710c310a802478dc4aba161135fae";
    const LIVE_SHA256: &str = "f5354be44e8c429c78ce728c66febe89fab8c023237a869091433e2c0c76ead5";
    const COMPONENT_SET_SHA256: &str =
        "c0fe79a03aef173494dd3d807611fed1423f62b2363c0e0d3d6a883ada181d9d";

    /// Signatures always verify: the Sigstore check has its own tests.
    struct Fixtures {
        bundles: Vec<(String, Vec<u8>)>,
        listed: Vec<String>,
        component_set: Option<Vec<u8>>,
        fetched: RefCell<Vec<String>>,
    }

    impl Fixtures {
        fn new(bundles: Vec<(&str, Vec<u8>)>, listed: &[&str]) -> Self {
            Self {
                bundles: bundles
                    .into_iter()
                    .map(|(tag, bundle)| (tag.to_string(), bundle))
                    .collect(),
                listed: listed.iter().map(|tag| tag.to_string()).collect(),
                component_set: Some(COMPONENT_SET.to_vec()),
                fetched: RefCell::new(Vec::new()),
            }
        }

        fn production() -> Self {
            Self::new(vec![("v0.23.7", BUNDLE.to_vec())], &["v0.23.7"])
        }

        fn fetches(&self, needle: &str) -> usize {
            self.fetched
                .borrow()
                .iter()
                .filter(|url| url.contains(needle))
                .count()
        }
    }

    impl ReleaseSource for Fixtures {
        async fn fetch_asset(
            &self,
            url: &str,
            kind: &str,
            _max_bytes: u64,
        ) -> Result<Fetched, VerifyError> {
            self.fetched.borrow_mut().push(url.to_string());
            let not_found = || -> Result<Fetched, VerifyError> {
                Err(VerifyError::Network {
                    reason: format!("{kind} endpoint returned HTTP 404 Not Found"),
                })
            };
            let body = if url == c8s_asset_url("v0.137.4", "component-set-tdx.json") {
                match &self.component_set {
                    Some(set) => set.clone(),
                    None => {
                        return Err(VerifyError::Network {
                            reason: format!("{kind} fetch failed: stub unreachable"),
                        })
                    }
                }
            } else {
                let mut parts = url.rsplitn(3, '/');
                let asset = parts.next().unwrap();
                let tag = parts.next().unwrap();
                let Some((_, bundle)) = self.bundles.iter().find(|(known, _)| known == tag) else {
                    return not_found();
                };
                match asset {
                    "release-bundle.json" => bundle.clone(),
                    "release-bundle.sigstore.json" => b"stub sigstore".to_vec(),
                    _ => return not_found(),
                }
            };
            Ok((
                reqwest::StatusCode::OK,
                reqwest::header::HeaderMap::new(),
                body,
            ))
        }

        async fn listed_releases(&self) -> Result<Vec<String>, VerifyError> {
            Ok(self.listed.clone())
        }

        async fn verify_signature(
            &self,
            _bundle: &[u8],
            _sigstore: &[u8],
            _identity: &str,
        ) -> Result<std::result::Result<(), String>, VerifyError> {
            Ok(Ok(()))
        }
    }

    fn bundle_json() -> serde_json::Value {
        serde_json::from_slice(BUNDLE).expect("the v0.23.7 bundle fixture parses")
    }

    fn tdx() -> crate::tdx::TdxVerificationResult {
        let bundle = bundle_json();
        crate::tdx::TdxVerificationResult {
            mr_td: bundle["mrtd"].as_str().unwrap().to_string(),
            rtmr1: bundle["rtmr1"].as_str().unwrap().to_string(),
            rtmr2: bundle["rtmr2"].as_str().unwrap().to_string(),
            ..Default::default()
        }
    }

    /// The fixture bundle re-issued under `tag`: same content, another SHA-256.
    fn sibling(tag: &str) -> Vec<u8> {
        let mut bundle = bundle_json();
        bundle["release"]["name"] = tag.into();
        serde_json::to_vec(&bundle).unwrap()
    }

    fn edited(edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut live: serde_json::Value = serde_json::from_slice(LIVE).unwrap();
        edit(&mut live);
        serde_json::to_vec(&live).unwrap()
    }

    fn gateway_env(live: &mut serde_json::Value) -> &mut serde_json::Value {
        &mut live["workloads"]["gateway"]["containers"][0]["env"]["values"]
    }

    async fn run(fixtures: &Fixtures, live: &[u8], remembered: Option<&str>) -> C8sReleasePins {
        let gateways = vec!["gateway".to_string(), "gateway-b".to_string()];
        let tdx = tdx();
        let live = LivePolicy {
            bytes: live,
            gateway_workloads: &gateways,
        };
        conclude_search(
            search_releases(
                fixtures,
                Some(&tdx),
                Some(live),
                remembered.map(str::to_string),
            )
            .await,
        )
    }

    fn outcomes(pins: &C8sReleasePins) -> Vec<(&str, ReleaseMatch)> {
        pins.release_candidates
            .iter()
            .map(|candidate| (candidate.tag.as_str(), candidate.outcome))
            .collect()
    }

    #[test]
    fn fixtures_are_the_stored_evidence_of_15_dec() {
        assert_eq!(hex::encode(Sha256::digest(BUNDLE)), BUNDLE_SHA256);
        assert_eq!(hex::encode(Sha256::digest(LIVE)), LIVE_SHA256);
        assert_eq!(
            hex::encode(Sha256::digest(COMPONENT_SET)),
            COMPONENT_SET_SHA256
        );
        let bundle = bundle_json();
        assert_eq!(bundle["schema"], RELEASE_BUNDLE_SCHEMA_V2);
        assert!(
            bundle.get("allowlist").is_none(),
            "v2 bundles ship no allowlist.json"
        );
        let set = component_set_pin(&bundle).expect("the bundle pins a component set");
        assert_eq!(set.sha256, COMPONENT_SET_SHA256);
        assert_eq!(
            c8s_asset_url(&set.c8s_release, &set.asset),
            "https://github.com/confidential-dot-ai/confidential-kubernetes/releases/download/v0.137.4/component-set-tdx.json"
        );
        let live: serde_json::Value = serde_json::from_slice(LIVE).unwrap();
        let named = named_release(&live, &["gateway".to_string()]).unwrap();
        assert_eq!(named.release.as_deref(), Some("v0.23.7"));
        assert_eq!(named.bundle_sha256, BUNDLE_SHA256);
    }

    #[tokio::test]
    async fn the_15_dec_live_allowlist_passes_the_step_5_checks_against_v0_23_7() {
        let fixtures = Fixtures::production();
        let pins = run(&fixtures, LIVE, None).await;
        assert_eq!(pins.release_tag, "v0.23.7");
        assert!(pins.node_image_pinned() && !pins.live_allowlist_mismatch());
        assert!(!pins.release_search_inconclusive());
        assert_eq!(pins.live_allowlist_matches_release, Some(true));
        assert_eq!(
            pins.live_allowlist_method,
            Some(LiveAllowlistMethod::ReleaseBundleChecks)
        );
        assert_eq!(pins.live_allowlist_names_release, Some(true));
        assert_eq!(pins.live_allowlist_release.as_deref(), Some("v0.23.7"));
        assert_eq!(
            pins.live_allowlist_release_bundle_sha256.as_deref(),
            Some(BUNDLE_SHA256)
        );
        assert_eq!(pins.c8s_release.as_deref(), Some("v0.137.4"));
        assert_eq!(
            pins.release_component_set_sha256.as_deref(),
            Some(COMPONENT_SET_SHA256)
        );
        assert_eq!(pins.release_component_set_sha256_match, Some(true));
        assert!(pins.live_allowlist_differences.is_empty());
        assert_eq!(pins.live_allowlist_compare_error, None);
        assert_eq!(outcomes(&pins), [("v0.23.7", ReleaseMatch::Matched)]);
        let note = pins
            .notes
            .iter()
            .find(|note| note.starts_with("Allowlist: "))
            .expect("a passing comparison is noted");
        assert!(
            note.contains("v0.23.7") && note.contains("8 distinct digests"),
            "{note}"
        );
        assert!(note.contains("does not review"), "{note}");
        assert_eq!(fixtures.fetches("component-set-tdx.json"), 1);
    }

    #[tokio::test]
    async fn an_image_the_named_release_does_not_name_fails_closed() {
        let zero = format!("sha256:{}", "0".repeat(64));
        let live = edited(|live| {
            live["workloads"]["gateway"]["containers"][0]["digest"] = zero.clone().into();
        });
        let pins = run(&Fixtures::production(), &live, None).await;
        assert_eq!(pins.live_allowlist_matches_release, Some(false));
        assert!(pins.live_allowlist_mismatch() && pins.node_image_pinned());
        assert!(!pins.release_search_inconclusive());
        assert_eq!(
            outcomes(&pins),
            [("v0.23.7", ReleaseMatch::AllowlistDiffers)]
        );
        assert_eq!(
            pins.live_allowlist_differences,
            [format!(
                "its workload gateway runs image {zero}, which the bundle does not name"
            )]
        );
    }

    #[tokio::test]
    async fn components_other_than_the_pinned_set_fail_closed() {
        let live = edited(|live| {
            live["components"]["0.137.4"]["entries"]["c8s-acme"]["label"] = "edited".into();
        });
        let pins = run(&Fixtures::production(), &live, None).await;
        assert_eq!(pins.live_allowlist_matches_release, Some(false));
        assert!(pins.live_allowlist_mismatch());
        assert_eq!(
            pins.live_allowlist_differences,
            ["its components differ from the C8s v0.137.4 component-set-tdx.json the bundle pins (entry c8s-acme of 0.137.4 differs)"]
        );
    }

    #[tokio::test]
    async fn a_workload_unlike_its_component_set_entry_fails_closed() {
        let live = edited(|live| {
            live["workloads"]["c8s-volumed-b110e6610de4"]["hostPorts"] = serde_json::json!([8443]);
        });
        let pins = run(&Fixtures::production(), &live, None).await;
        assert_eq!(pins.live_allowlist_matches_release, Some(false));
        assert_eq!(
            pins.live_allowlist_differences,
            ["its workload c8s-volumed-b110e6610de4 differs from the component-set entry of that name"]
        );
    }

    #[tokio::test]
    async fn a_release_name_beside_another_bundle_hash_fails_closed() {
        let live = edited(|live| gateway_env(live)["CI_FRAMEWORK_RELEASE"] = "v0.23.6".into());
        let pins = run(&Fixtures::production(), &live, None).await;
        assert_eq!(pins.live_allowlist_matches_release, Some(false));
        assert_eq!(
            pins.live_allowlist_differences,
            ["its gateway workload names release v0.23.6 beside the bundle hash of v0.23.7"]
        );
    }

    #[tokio::test]
    async fn a_bundle_no_examined_release_has_is_not_compared() {
        let other = "ab".repeat(32);
        let live = edited(|live| {
            gateway_env(live)["CI_FRAMEWORK_RELEASE_BUNDLE_SHA256"] =
                format!("sha256:{other}").into();
        });
        let fixtures = Fixtures::production();
        let pins = run(&fixtures, &live, None).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.live_allowlist_matches_release, None);
        assert_eq!(pins.live_allowlist_names_release, Some(false));
        assert!(!pins.live_allowlist_mismatch() && !pins.release_search_inconclusive());
        assert_eq!(
            outcomes(&pins),
            [("v0.23.7", ReleaseMatch::AllowlistNamesOtherRelease)]
        );
        let reason = pins.live_allowlist_compare_error.as_deref().unwrap();
        assert!(
            reason.contains(&other) && reason.contains("none of the 1 releases it examined"),
            "{reason}"
        );
        assert_eq!(fixtures.fetches("component-set-tdx.json"), 0);
    }

    #[tokio::test]
    async fn an_unreachable_component_set_leaves_the_allowlist_not_compared() {
        let mut fixtures = Fixtures::production();
        fixtures.component_set = None;
        let pins = run(&fixtures, LIVE, None).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.live_allowlist_matches_release, None);
        assert_eq!(pins.release_component_set_sha256_match, None);
        assert!(!pins.live_allowlist_mismatch() && !pins.release_search_inconclusive());
        assert_eq!(
            outcomes(&pins),
            [("v0.23.7", ReleaseMatch::AllowlistNotCompared)]
        );
        assert!(pins
            .live_allowlist_compare_error
            .as_deref()
            .is_some_and(|reason| reason
                .starts_with("it could not fetch the C8s v0.137.4 component-set-tdx.json")));
    }

    #[tokio::test]
    async fn a_component_set_that_does_not_digest_to_its_pin_is_not_compared() {
        let mut fixtures = Fixtures::production();
        fixtures.component_set = Some([COMPONENT_SET, b" "].concat());
        let pins = run(&fixtures, LIVE, None).await;
        assert_eq!(pins.release_component_set_sha256_match, Some(false));
        assert_eq!(pins.live_allowlist_matches_release, None);
        assert!(!pins.live_allowlist_mismatch());
        assert!(pins
            .live_allowlist_compare_error
            .as_deref()
            .is_some_and(|reason| reason.contains("digests to sha256:")
                && reason.contains(COMPONENT_SET_SHA256)));
    }

    #[tokio::test]
    async fn the_release_the_allowlist_names_is_chosen_among_releases_with_one_node_image() {
        let releases = || {
            Fixtures::new(
                vec![
                    ("v0.23.8", sibling("v0.23.8")),
                    ("v0.23.7", BUNDLE.to_vec()),
                    ("v0.23.6", sibling("v0.23.6")),
                ],
                &["v0.23.8", "v0.23.7", "v0.23.6"],
            )
        };
        let fixtures = releases();
        let pins = run(&fixtures, LIVE, None).await;
        assert_eq!(pins.release_tag, "v0.23.7");
        assert_eq!(pins.live_allowlist_matches_release, Some(true));
        assert_eq!(
            outcomes(&pins),
            [
                ("v0.23.8", ReleaseMatch::AllowlistNamesOtherRelease),
                ("v0.23.7", ReleaseMatch::Matched)
            ]
        );
        assert_eq!(
            fixtures.fetches("/v0.23.6/"),
            0,
            "the search ends at the named release"
        );

        let fixtures = releases();
        let pins = run(&fixtures, LIVE, Some("v0.23.6")).await;
        assert_eq!(pins.release_tag, "v0.23.7");
        assert_eq!(
            outcomes(&pins)[0],
            ("v0.23.6", ReleaseMatch::AllowlistNamesOtherRelease)
        );

        let v0_23_6 = hex::encode(Sha256::digest(sibling("v0.23.6")));
        let live = edited(|live| {
            gateway_env(live)["CI_FRAMEWORK_RELEASE"] = "v0.23.6".into();
            gateway_env(live)["CI_FRAMEWORK_RELEASE_BUNDLE_SHA256"] =
                format!("sha256:{v0_23_6}").into();
        });
        let pins = run(&releases(), &live, None).await;
        assert_eq!(pins.release_tag, "v0.23.6");
        assert_eq!(pins.live_allowlist_matches_release, Some(true));
    }

    #[tokio::test]
    async fn a_remembered_named_release_needs_no_release_list() {
        let mut fixtures = Fixtures::production();
        fixtures.listed = vec!["v9.9.9".to_string()];
        let pins = run(&fixtures, LIVE, Some("v0.23.7")).await;
        assert_eq!(pins.live_allowlist_matches_release, Some(true));
        assert_eq!(outcomes(&pins), [("v0.23.7", ReleaseMatch::Matched)]);
        assert_eq!(fixtures.fetches("v9.9.9"), 0);
    }

    #[tokio::test]
    async fn the_blue_green_gateway_name_is_read_too() {
        let live = edited(|live| {
            let workloads = live["workloads"].as_object_mut().unwrap();
            let gateway = workloads.remove("gateway").unwrap();
            workloads.insert("gateway-b".to_string(), gateway);
        });
        let pins = run(&Fixtures::production(), &live, None).await;
        assert_eq!(pins.live_allowlist_matches_release, Some(true));
    }

    #[tokio::test]
    async fn shapes_outside_the_checks_are_not_compared_and_say_why() {
        let cases: [(Vec<u8>, &str); 4] = [
            (
                edited(|live| {
                    live["workloads"].as_object_mut().unwrap().remove("gateway");
                }),
                "no gateway or gateway-b workload",
            ),
            (
                edited(|live| live["routes"] = serde_json::json!({})),
                "and the live allowlist has components, routes, schema, workloads",
            ),
            (
                edited(|live| {
                    live["workloads"]["gateway"]["containers"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("digest");
                }),
                "a container of the live allowlist's workload gateway has none",
            ),
            (b"{not json".to_vec(), "could not parse the live allowlist"),
        ];
        for (live, expected) in cases {
            let pins = run(&Fixtures::production(), &live, None).await;
            assert_eq!(pins.live_allowlist_matches_release, None, "{expected}");
            assert!(!pins.live_allowlist_mismatch(), "{expected}");
            assert_eq!(
                outcomes(&pins)[0].1,
                ReleaseMatch::AllowlistNotCompared,
                "{expected}"
            );
            let reason = pins
                .live_allowlist_compare_error
                .as_deref()
                .unwrap_or_default();
            assert!(reason.contains(expected), "{reason}");
        }
    }

    #[test]
    fn differences_are_bounded_and_joined_without_semicolons() {
        let many: Vec<String> = (0..8).map(|n| format!("d{n}")).collect();
        let bounded = bounded(many);
        assert_eq!(bounded.len(), MAX_DIFFERENCES + 1);
        assert_eq!(bounded.last().map(String::as_str), Some("3 more"));
        assert_eq!(join_phrases(&bounded[..3]), "d0, d1 and d2");
        assert!(!join_phrases(&bounded).contains(';'));
        assert!(is_safe_asset_name("component-set-tdx.json"));
        for unsafe_name in ["", "../x.json", "a/b.json", ".hidden", "x.json?y=1", "x#y"] {
            assert!(!is_safe_asset_name(unsafe_name), "{unsafe_name}");
        }
    }
}
