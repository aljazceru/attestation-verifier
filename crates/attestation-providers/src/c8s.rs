//! Verification of Confidential AI's documented c8s front-door attestation.
//! Not verified here: the route manifest's operator signature, RTMR3 and GPU state.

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
    cds_cert_pem: Option<String>,
    front_door_mode: Option<String>,
    identity_proof: Option<IdentityProof>,
    serving_leaf_sha256: Option<String>,
    route_digest: Option<String>,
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
    if value.len() != 64 || !value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    hex::decode(value).ok()?.try_into().ok()
}

// Ported from TEErminator `internal/verifier/workloadext.go` @ 9dd8caa
// (itself vendored from c8s pkg/ratls).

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
            len = len.checked_mul(256).and_then(|l| l.checked_add(b as usize)).ok_or_else(err)?;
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
    if tag != TAG_IA5STRING || tag2 != TAG_IA5STRING || tag3 != TAG_OCTETSTRING || !rest.is_empty() {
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
    let (_, cert) = x509_parser::parse_x509_certificate(leaf_der).map_err(|e| {
        VerifyError::Certificate {
            reason: format!("mesh leaf parse failed: {e}"),
        }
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
        errors: Vec::new(),
    };
    let mut fail = |msg: String| out.errors.push(msg);

    let version = bundle.version.as_deref().unwrap_or_default();
    if version != LB_BINDING {
        fail(format!("unexpected receipt version '{version}' (want {LB_BINDING})"));
        return (out, None, None);
    }
    if bundle.platform.as_deref() != Some("tdx") {
        fail(format!("unsupported platform {:?}", bundle.platform));
        return (out, None, None);
    }
    out.nonce_echo = bundle.nonce.as_deref().and_then(|n| b64url_decode(n).ok()).as_deref()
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
        fail(format!("unsupported identity-proof algorithm {:?}", proof.algorithm));
    }

    let certs = bundle.cds_cert_pem.as_deref().map(parse_pem_chain).unwrap_or_default();
    let Some(leaf_der) = certs.first() else {
        fail("cds_cert_pem contains no certificate".to_string());
        return (out, None, None);
    };
    let leaf_hash = Sha256::digest(leaf_der);
    let committed_ca = proof.mesh_ca_sha256.as_deref().and_then(|v| b64url_decode(v).ok());
    let ca_der = certs[1..]
        .iter()
        .find(|der| committed_ca.as_deref() == Some(Sha256::digest(der).as_slice()));
    let leaf_ok = proof.leaf_sha256.as_deref().and_then(|v| b64url_decode(v).ok()).as_deref()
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
                out.matched_workload_error =
                    Some("the mesh-leaf chain did not verify, so the stamp is untrusted".to_string());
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
    let committed = bundle.serving_leaf_sha256.as_deref().and_then(|v| b64url_decode(v).ok());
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
    let (mut out, transcript, leaf_der) =
        check_bindings(bundle, expected_nonce, serving_leaf_der, x509_parser::time::ASN1Time::now());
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
                    out.errors
                        .push("report_data does not match the recomputed attest-lb transcript".to_string());
                }
                let signature = bundle.identity_proof.as_ref().and_then(|p| p.signature.as_deref());
                match (leaf_der.as_deref(), signature) {
                    (Some(leaf), Some(sig)) => match verify_identity_proof(leaf, &hash, sig) {
                        Ok(true) => out.identity_proof_verified = true,
                        Ok(false) => out
                            .errors
                            .push("mesh identity proof signature did not verify".to_string()),
                        Err(e) => out.errors.push(format!("identity proof check failed: {e}")),
                    },
                    _ => out.errors.push("identity_proof.signature missing".to_string()),
                }
            }
            out.tdx = Some(tdx);
        }
        Err(e) => {
            // A policy rejection still carries the authenticated quote; keep it for the record.
            if let Some(crate::error::RejectedEvidence::Tdx(tdx)) = e.rejected_evidence() {
                out.tdx = Some(tdx.clone());
            }
            out.errors.push(format!("TDX quote verification failed: {e}"));
        }
    }
    out
}

pub async fn verify_front_door(
    origin: &str,
    policy: &TdxPolicy,
) -> Result<C8sFrontDoorResult, VerifyError> {
    let mut nonce_bytes = [0u8; 32];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce_b64 = B64URL.encode(nonce_bytes);
    let url = format!("{}{}?nonce={}", origin.trim_end_matches('/'), ATTEST_LB_PATH, nonce_b64);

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
        let host = reqwest::Url::parse(&url).ok().and_then(|u| u.host_str().map(str::to_string));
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
    let bundle: AttestLbBundle = serde_json::from_slice(&body).map_err(|e| VerifyError::Decode {
        reason: format!("attest-lb bundle parse failed: {e}"),
    })?;
    if bundle.nonce.as_deref() != Some(nonce_b64.as_str()) {
        return Err(VerifyError::NonceMismatch {
            expected: nonce_b64,
            actual: bundle.nonce.clone().unwrap_or_else(|| "<missing>".to_string()),
        });
    }

    let receipt = verify_bundle(&bundle, &nonce_bytes, serving_leaf_der.as_deref(), policy).await;
    let tls_leaf_bound = receipt.transcript_binds_report_data && receipt.serving_leaf_match == Some(true);
    Ok(C8sFrontDoorResult {
        source_url: url,
        generation: bundle.generation.filter(|g| !g.is_empty()),
        observed_tls_leaf_sha256: serving_leaf_der.as_ref().map(|der| hex::encode(Sha256::digest(der))),
        tls_leaf_bound,
        receipt,
    })
}

pub const RELEASE_REPO: &str = "confidential-dot-ai/confidential-inference";
pub const RELEASE_WORKFLOW: &str = "release-bundle.yml";
pub const OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
pub const RELEASE_BUNDLE_SCHEMA: &str = "confidential.ai/release-manifest/v1";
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
    pub live_allowlist_error: Option<String>,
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
            live_allowlist_error: None,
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
            notes: vec![],
            release_candidates: Vec::new(),
            release_search_error: None,
            release_search_error_is_transient: None,
        }
    }

    pub fn bundle_identity_matches(&self) -> bool {
        self.bundle_release_name.as_deref() == Some(self.release_tag.as_str())
            && self.bundle_schema.as_deref() == Some(RELEASE_BUNDLE_SCHEMA)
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
    let response = client
        .get(url)
        .header("User-Agent", "attestation-verifier")
        .send()
        .await
        .map_err(|e| VerifyError::Network {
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
    crate::evidence::record_http_response(
        kind,
        url,
        fetched.0.as_u16(),
        &fetched.1,
        &fetched.2,
    );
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
    use sigstore::bundle::verify::policy::Identity;
    use sigstore::bundle::verify::Verifier;
    use sigstore::bundle::Bundle;

    let sigstore: Bundle =
        serde_json::from_slice(sigstore_json).map_err(|e| VerifyError::Decode {
            reason: format!("sigstore bundle parse failed: {e}"),
        })?;
    let verifier = Verifier::production()
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("sigstore trust root unavailable: {e}"),
        })?;
    let policy = Identity::new(identity, OIDC_ISSUER);
    let input = std::io::Cursor::new(bundle);
    match verifier.verify(input, sigstore, &policy, true).await {
        Ok(()) => Ok(Ok(())),
        Err(e) => {
            log::warn!("sigstore bundle verification failed for {identity}: {e}");
            Ok(Err(e.to_string()))
        }
    }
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
        let page =
            crate::tinfoil::fetch_github_json_cached(&self.client, &url, None, None).await?;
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
    MatchedWithoutAllowlist,
    Matched,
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
}

impl Examined {
    fn outcome(&self) -> ReleaseMatch {
        self.pins
            .as_ref()
            .map_or(ReleaseMatch::Unusable, classify)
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
        return ReleaseMatch::MatchedWithoutAllowlist;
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
    live_allowlist: Option<&[u8]>,
    check_signature: bool,
) -> Result<Examined, VerifyError> {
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
    let measurement = |key: &str| {
        parsed[key]
            .as_str()
            .map(|value| value.to_ascii_lowercase())
    };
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
                }
                trace.push(("c8s-release-allowlist", allowlist_url, allowlist));
            }
            Err(e) => {
                pins.sigstore_error = Some(e.to_string());
                pins.sigstore_error_is_transient = Some(e.is_transient());
            }
        }
    }
    Ok(Examined {
        tag: tag.to_string(),
        pins: Some(pins),
        trace,
        listed: false,
    })
}

fn is_json_content_type(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let media_type = value.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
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
    let (_, headers, body) = match fetch_bounded(
        client,
        &url,
        "c8s-live-allowlist",
        4 * 1024 * 1024,
    )
    .await
    {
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

fn route_manifest_pinned(manifest: &[u8], host: &str, workload: &str) -> Result<bool, VerifyError> {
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
        && routes[0]["backend"]["workload"] == workload)
}

async fn pin_routes(
    client: &reqwest::Client,
    origin: &str,
    attested_route_digest: Option<&str>,
    policy: &ConfidentialAiPolicy,
    pins: &mut C8sReleasePins,
) -> Result<(), VerifyError> {
    let url = format!("{}{}", origin.trim_end_matches('/'), ROUTES_PATH);
    let (_, _, body) = fetch_bounded(client, &url, "c8s-routes-manifest", 1024 * 1024).await?;
    let response: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| VerifyError::Decode {
            reason: format!("routes response parse failed: {e}"),
        })?;
    let manifest = decode_manifest(&response)?;
    let attested = attested_route_digest.ok_or_else(|| VerifyError::Decode {
        reason: "front-door receipt carried no route digest".to_string(),
    })?;
    pins.route_digest_match =
        Some(attested.eq_ignore_ascii_case(&hex::encode(Sha256::digest(&manifest))));
    pins.route_manifest_pinned = Some(route_manifest_pinned(
        &manifest,
        &policy.route_host,
        &policy.route_workload,
    )?);
    Ok(())
}

/// One API page. It also holds staging and bundle-less releases, so it is filtered first.
const RELEASE_PAGE_SIZE: usize = 100;
pub const RELEASE_LOOKBACK: usize = 30;
const RELEASE_BUNDLE_ASSETS: [&str; 2] = ["release-bundle.json", "release-bundle.sigstore.json"];

/// `vMAJOR.MINOR.PATCH` only: staging and pre-release tags are never trust anchors.
fn is_production_release_tag(tag: &str) -> bool {
    let Some((major, rest)) = tag
        .strip_prefix('v')
        .and_then(|tag| tag.split_once('.'))
    else {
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
}

async fn examine_into(
    search: &mut ReleaseSearch,
    source: &impl ReleaseSource,
    tag: String,
    tdx: Option<&crate::tdx::TdxVerificationResult>,
    live_allowlist: Option<&[u8]>,
    check_signature: bool,
    listed: bool,
) {
    match examine_release(source, &tag, tdx, live_allowlist, check_signature).await {
        Ok(mut examined) => {
            let undecided = examined.outcome() == ReleaseMatch::AllowlistAssetUnverified
                && examined
                    .pins
                    .as_ref()
                    .is_some_and(|pins| pins.release_allowlist_sha256_match.is_none());
            if undecided {
                let pins = examined.pins.as_ref().expect("a classified release has pins");
                search.undecided = Some((
                    tag,
                    pins.sigstore_error
                        .clone()
                        .unwrap_or_else(|| "allowlist.json was not evaluated".to_string()),
                ));
            }
            search.matched |= examined.outcome() == ReleaseMatch::Matched;
            examined.listed = listed;
            search.examined.push(examined);
        }
        Err(e) if e.is_transient() => search.error = Some(e),
        Err(_) => search.examined.push(Examined {
            tag,
            pins: None,
            trace: Trace::new(),
            listed,
        }),
    }
}

async fn search_releases(
    source: &impl ReleaseSource,
    tdx: Option<&crate::tdx::TdxVerificationResult>,
    live_allowlist: Option<&[u8]>,
    remembered: Option<String>,
) -> ReleaseSearch {
    let mut search = ReleaseSearch {
        examined: Vec::new(),
        error: None,
        undecided: None,
        matched: false,
    };
    let mut remembered_examined = false;
    if let Some(tag) = remembered.clone() {
        examine_into(&mut search, source, tag, tdx, live_allowlist, true, false).await;
        remembered_examined = search.examined.len() == 1;
        if search.matched {
            return search;
        }
    }
    match source.listed_releases().await {
        Ok(tags) => {
            // An error from the remembered release is dropped if the list re-examines that tag
            // and restored after the loop otherwise, so the search stays inconclusive.
            let carried = search.error.take().filter(|_| {
                !remembered.as_ref().is_some_and(|tag| tags.contains(tag))
            });
            for tag in tags {
                if remembered_examined && Some(&tag) == remembered.as_ref() {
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
                examine_into(&mut search, source, tag, tdx, live_allowlist, first_listed, true)
                    .await;
                if search.matched || search.error.is_some() {
                    break;
                }
            }
            if !search.matched && search.error.is_none() {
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
    } = search;
    let image_named = |examined: &&Examined| {
        examined
            .pins
            .as_ref()
            .is_some_and(C8sReleasePins::names_node_image)
    };
    let rank = |examined: &Examined| {
        match examined.outcome() {
            ReleaseMatch::AllowlistDiffers => 0,
            ReleaseMatch::AllowlistAssetUnverified => 1,
            ReleaseMatch::WrongIdentity => 2,
            _ => 3,
        }
    };
    let naming = examined
        .iter()
        .enumerate()
        .filter(|(_, examined)| signature_verified(examined) && image_named(&examined))
        .min_by_key(|(position, examined)| (rank(examined), usize::from(!examined.listed), *position))
        .map(|(position, _)| position);
    let position = examined
        .iter()
        .position(|examined| matched && examined.outcome() == ReleaseMatch::Matched)
        .or_else(|| {
            examined
                .iter()
                .position(|examined| examined.outcome() == ReleaseMatch::MatchedWithoutAllowlist)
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
    REMEMBERED_RELEASE_PATH.lock().ok().and_then(|slot| slot.clone())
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
    let search = search_releases(
        &source,
        receipt.tdx.as_ref(),
        live.body.as_deref(),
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
    if let Err(e) = pin_routes(&routes_client, origin, receipt.route_digest.as_deref(), policy, &mut pins).await {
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
            serving_leaf: B64.decode(v["serving_leaf_der_b64"].as_str().unwrap()).unwrap(),
            bundle: v["bundle"].clone(),
        }
    }

    fn parse(v: &serde_json::Value) -> AttestLbBundle {
        serde_json::from_value(v.clone()).unwrap()
    }

    fn quote_report_data_hex(bundle: &serde_json::Value) -> String {
        let quote = B64.decode(bundle["evidence"]["quote"].as_str().unwrap()).unwrap();
        // TDX v4 quote: 48-byte header, report_data at TD report offset 520.
        hex::encode(&quote[568..632])
    }

    fn capture_time() -> x509_parser::time::ASN1Time {
        x509_parser::time::ASN1Time::from_timestamp(1_793_693_700).unwrap() // 2026-11-03T08:15Z
    }

    #[test]
    fn live_capture_binds_nonce_serving_leaf_mesh_identity_and_route() {
        let c = capture();
        let (out, transcript, leaf) =
            check_bindings(&parse(&c.bundle), &c.nonce, Some(&c.serving_leaf), capture_time());
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert!(out.nonce_echo && out.cert_fingerprints_match && out.leaf_signed_by_ca);
        assert_eq!(out.serving_leaf_match, Some(true));
        let transcript = transcript.unwrap();
        assert!(report_data_matches(&quote_report_data_hex(&c.bundle), &transcript));
        let sig = c.bundle["identity_proof"]["signature"].as_str().unwrap();
        assert!(verify_identity_proof(&leaf.unwrap(), &transcript, sig).unwrap());
        // The stamp digest is the sha256 of the v0.16.2 release allowlist.
        let stamp = out.matched_workload.as_ref().expect("capture leaf carries the stamp");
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
        let (out, transcript, _) =
            check_bindings(&parse(&c.bundle), &c.nonce, Some(&other_leaf), capture_time());
        assert_eq!(out.serving_leaf_match, Some(false));
        assert!(!report_data_matches(&rd, &transcript.unwrap()));

        let mut bundle = c.bundle.clone();
        bundle["route_digest"] = "00".repeat(32).into();
        let (_, transcript, _) =
            check_bindings(&parse(&bundle), &c.nonce, Some(&c.serving_leaf), capture_time());
        assert!(!report_data_matches(&rd, &transcript.unwrap()));
    }

    #[test]
    fn missing_tls_leaf_or_unsupported_shape_is_reported_not_passed() {
        let c = capture();
        let (out, transcript, _) = check_bindings(&parse(&c.bundle), &c.nonce, None, capture_time());
        assert!(transcript.is_none());
        assert!(out.errors.iter().any(|e| e.contains("TLS serving leaf")));

        for (field, value) in [
            ("version", serde_json::json!("c8s/attest-pq/v1")),
            ("front_door_mode", serde_json::json!("cds")),
            ("route_digest", serde_json::json!("AB".repeat(32))),
        ] {
            let mut bundle = c.bundle.clone();
            bundle[field] = value;
            let (out, _, _) =
                check_bindings(&parse(&bundle), &c.nonce, Some(&c.serving_leaf), capture_time());
            assert!(!out.errors.is_empty(), "{field} change must be reported");
        }
        let (out, _, _) = check_bindings(&parse(&c.bundle), &[0; 32], Some(&c.serving_leaf), capture_time());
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
                .push(rcgen::CustomExtension::from_oid_content(OID_MATCHED_WORKLOAD, value));
        }
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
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
            ("unknown version 2", marshal_matched_workload(2, "api", "7", &digest)),
            ("version zero", marshal_matched_workload(0, "api", "7", &digest)),
            ("64-byte name", marshal_matched_workload(1, &long_name, "7", &digest)),
            ("empty name", marshal_matched_workload(1, "", "7", &digest)),
            ("name bad grammar", marshal_matched_workload(1, ".api", "7", &digest)),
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
        assert!(unmarshal_matched_workload(&marshal_matched_workload(1, &name_63, "7", &digest)).is_ok());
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

        let (bundle, nonce) = stamped_leaf_bundle(vec![marshal_matched_workload(
            2,
            "api",
            "7",
            &[0x11u8; 32],
        )]);
        let (out, _, _) = check_bindings(&parse(&bundle), &nonce, None, capture_time());
        assert!(out.matched_workload.is_none());
        assert!(
            out.matched_workload_error
                .as_deref()
                .is_some_and(|e| e.contains("unsupported version 2"))
        );
    }

    #[tokio::test]
    async fn nonce_mismatch_is_a_replay_failure() {
        let body =
            br#"{"version":"c8s/attest-lb/v1","nonce":"wrong-challenge"}"#.to_vec();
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
        assert_eq!(digest, "251eaf57d70dda5b2f6e292bf898cb339993a81a99381d195d45f580708da113");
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
        assert!(route_manifest_pinned(&manifest, "api.confidential.ai", "gateway").unwrap());
        assert!(!route_manifest_pinned(&manifest, "api.confidential.ai", "worker").unwrap());
        assert!(route_manifest_pinned(&manifest, "other.confidential.ai", "gateway").is_err());

        let mut edited: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        edited["hosts"]["api.confidential.ai"]["routes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"path": "/admin", "backend": {"workload": "gateway"}}));
        assert!(!route_manifest_pinned(
            &serde_json::to_vec(&edited).unwrap(),
            "api.confidential.ai",
            "gateway"
        )
        .unwrap());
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
        assert_eq!(stamp_matches_live(&stamp, live.sha256.as_deref()), Some(true));

        let mut other = ALLOWLIST.to_vec();
        other[0] = if other[0] == b' ' { b'\t' } else { b' ' };
        let live = live_allowlist_from("200 OK", Some("application/json"), &other).await;
        assert_eq!(stamp_matches_live(&stamp, live.sha256.as_deref()), Some(false));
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
                releases: releases.iter().map(|(tag, release)| (*tag, *release)).collect(),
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
                self.fail_once.borrow_mut().retain(|failing| *failing != tag);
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
            let tag = serde_json::from_slice::<serde_json::Value>(bundle).unwrap()["release"]["name"]
                .as_str()
                .unwrap()
                .to_string();
            Ok(if self.releases.get(tag.as_str()).map_or(true, |release| release.signed) {
                Ok(())
            } else {
                Err("stub: rejected".to_string())
            })
        }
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
        conclude_search(search_releases(stub, Some(&tdx), live, remembered.map(str::to_string)).await)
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
            [("v1.2.0", ReleaseMatch::AllowlistDiffers), ("v1.1.0", ReleaseMatch::Matched)]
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
            [("v1.1.0", ReleaseMatch::AllowlistDiffers), ("v1.2.0", ReleaseMatch::Matched)]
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
            ["v1.3.0/release-bundle.sigstore.json", "v1.1.0/release-bundle.sigstore.json"]
        );
    }

    #[tokio::test]
    async fn a_live_allowlist_that_no_signed_release_ships_fails_closed() {
        let stub = StubReleases::new(
            &[("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_A)))],
            &["v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_B), None).await;
        assert!(pins.node_image_pinned(), "the node image is that signed release");
        assert!(pins.live_allowlist_mismatch());
        assert!(!pins.release_search_inconclusive());
        assert_eq!(outcomes(&pins), [("v1.1.0", ReleaseMatch::AllowlistDiffers)]);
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
            [("v1.2.0", ReleaseMatch::ImageDiffers), ("v1.1.0", ReleaseMatch::ImageDiffers)]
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
    async fn an_unreachable_release_after_an_allowless_match_stays_incomplete() {
        let mut stub = StubReleases::new(
            &[
                ("v1.2.0", Release::signed(IMAGE, None)),
                ("v1.1.0", Release::signed(IMAGE, Some(ALLOWLIST_B))),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        stub.unreachable = vec!["v1.1.0"];
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_B), None).await;
        assert!(pins.node_image_pinned(), "the node image is provably v1.2.0");
        assert!(pins.release_search_inconclusive());
        assert!(!pins.live_allowlist_mismatch());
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
        assert_eq!(outcomes(&pins)[0], ("v1.2.0", ReleaseMatch::SignatureRejected));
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
        assert_eq!(outcomes(&pins), [("v1.1.0", ReleaseMatch::AllowlistAssetUnverified)]);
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
            [("v1.2.0", ReleaseMatch::Unusable), ("v1.1.0", ReleaseMatch::Matched)]
        );
    }

    #[tokio::test]
    async fn a_release_shipping_no_allowlist_pins_the_node_image_only() {
        let stub = StubReleases::new(&[("v0.19.0", Release::signed(IMAGE, None))], &["v0.19.0"]);
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned());
        assert_eq!(pins.live_allowlist_matches_release, None);
        assert_eq!(outcomes(&pins), [("v0.19.0", ReleaseMatch::MatchedWithoutAllowlist)]);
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
            [("v1.2.0", ReleaseMatch::ImageDiffers), ("v1.1.0", ReleaseMatch::Matched)]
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
            stub.fetched.borrow().iter().filter(|f| f.starts_with("v1.0.0/")).count(),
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
    async fn a_match_without_allowlist_is_reported_over_a_rejected_image_naming_release() {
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
    async fn a_match_without_allowlist_is_reported_over_a_wrong_identity_release() {
        let mut wrong = Release::signed(IMAGE, None);
        wrong.names = Some("v1.9.9");
        let stub = StubReleases::new(
            &[
                ("v1.2.0", wrong),
                ("v1.1.0", Release::signed(IMAGE, None)),
            ],
            &["v1.2.0", "v1.1.0"],
        );
        let pins = search(&stub, IMAGE, Some(ALLOWLIST_A), None).await;
        assert!(pins.node_image_pinned() && !pins.node_image_mismatch());
        assert_eq!(pins.release_tag, "v1.1.0");
    }

    #[tokio::test]
    async fn a_match_without_allowlist_outranks_a_remembered_drift() {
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
        let examined = examine_release(&stub, "v1.1.0", Some(&tdx), Some(ALLOWLIST_A), true)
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
            ["v1.0.0/release-bundle.sigstore.json", "v1.2.0/release-bundle.sigstore.json"]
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
        assert_eq!(remembered_release(), None, "only a production tag is a hint");
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(remembered_release(), None, "a malformed file is ignored");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
