//! PPQ private-mode attestation verification.
//! PPQ's private proxy serves Tinfoil router attestation bundles.

use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer;

use crate::error::VerifyError;
use crate::policy::Policy;

const PPQ_ATTESTATION_URL: &str = "https://api.ppq.ai/private/attestation";
const PPQ_CONFIG_REPO: &str = "tinfoilsh/confidential-model-router";
const SNP_GUEST_V2: &str = "https://tinfoil.sh/predicate/sev-snp-guest/v2";
const SNP_TDX_MULTIPLATFORM_V1: &str = "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1";
const PPQ_RETRY_LIMIT: u8 = 3;
/// The attestation's `domain` is dialed only if listed here, so a hostile attestation cannot
/// pick the capture's destination.
const PPQ_ROUTER_TLS_HOSTS: &[&str] = &["inference.tinfoil.sh"];

tokio::task_local! {
    static ROUTER_TLS_CAPTURES: RefCell<HashMap<String, Option<crate::tls::TlsLeafCapture>>>;
}

pub async fn scope_router_tls_captures<F: Future>(future: F) -> F::Output {
    ROUTER_TLS_CAPTURES
        .scope(RefCell::new(HashMap::new()), future)
        .await
}

#[derive(Debug, serde::Serialize, Default)]
pub struct PpqVerificationResult {
    pub model: Option<String>,
    pub domain: String,
    pub digest: String,
    pub format: String,
    pub snp: Option<crate::snp::SnpVerificationResult>,
    pub hpke_public_key: Option<String>,
    pub cert_domain_matches: Option<bool>,
    /// True when the live WebPKI-validated leaf for `domain` has the same SPKI as `enclaveCert`.
    pub cert_chain_trusted: Option<bool>,
    /// True when the live router leaf's SPKI hash is the key the quote binds in `report_data`.
    pub router_tls_live: Option<bool>,
    pub certificate_binds_hpke: Option<bool>,
    pub certificate_binds_attestation: Option<bool>,
    pub router_key_mismatch: bool,
    pub sigstore_match: Option<bool>,
    pub sigstore_bundle_verified: Option<bool>,
    pub sigstore_tag: Option<String>,
    pub router_config_images: Option<Vec<String>>,
    pub config_images: Option<Vec<String>>,
    pub images_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admission: Option<crate::tinfoil::RouterAdmission>,
    pub source_url: String,
}

#[derive(Debug, Deserialize)]
struct PpqBundle {
    domain: String,
    #[serde(rename = "enclaveAttestationReport")]
    enclave_attestation_report: AttestationDoc,
    digest: String,
    #[serde(rename = "sigstoreBundle")]
    sigstore_bundle: serde_json::Value,
    vcek: String,
    #[serde(rename = "enclaveCert")]
    enclave_cert: String,
}

#[derive(Debug, Deserialize)]
struct AttestationDoc {
    format: String,
    body: String,
}

pub async fn verify(policy: &Policy) -> Result<PpqVerificationResult, VerifyError> {
    verify_model(None, policy).await
}

/// Backend model enclaves are not verified directly: their endpoints are not publicly
/// reachable, so that is left to the router's chained attestation.
pub async fn verify_model(
    model: Option<&str>,
    policy: &Policy,
) -> Result<PpqVerificationResult, VerifyError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // Never follow redirects on identity and token-bearing fetches.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;
    let gh_token = std::env::var("GITHUB_TOKEN")
        .ok()
        .or_else(|| std::env::var("GH_TOKEN").ok());

    // PPQ's client takes its encryption key from this address, without naming
    // a model, so that is the bundle to check.
    let source_url = PPQ_ATTESTATION_URL.to_string();

    verify_with_one_refresh(
        || fetch_ppq_bundle(&client, &source_url),
        |bundle| {
            verify_ppq_bundle(
                &client,
                bundle,
                model,
                &source_url,
                policy,
                gh_token.as_deref(),
            )
        },
    )
    .await
}

/// PPQ serves its own copy of the router attestation, which can lag a router redeploy or key
/// rotation, so a router key mismatch gets one re-fetch before it is reported.
async fn verify_with_one_refresh<F, FutF, V, FutV>(
    mut fetch: F,
    mut verify: V,
) -> Result<PpqVerificationResult, VerifyError>
where
    F: FnMut() -> FutF,
    FutF: Future<Output = Result<PpqBundle, VerifyError>>,
    V: FnMut(PpqBundle) -> FutV,
    FutV: Future<Output = Result<PpqVerificationResult, VerifyError>>,
{
    let result = verify(fetch().await?).await?;
    if !result.router_key_mismatch {
        return Ok(result);
    }
    match fetch().await {
        Ok(bundle) => Ok(match verify(bundle).await {
            Ok(refreshed) if !refreshed.router_key_mismatch => refreshed,
            _ => result,
        }),
        Err(e) => {
            log::warn!(
                "[ppq] attestation re-fetch after router key mismatch failed: {}",
                e
            );
            Ok(result)
        }
    }
}

async fn fetch_ppq_bundle(
    client: &reqwest::Client,
    source_url: &str,
) -> Result<PpqBundle, VerifyError> {
    let resp = fetch_ppq_attestation(client, source_url).await?;
    let http_status = resp.status();
    let status = http_status.as_u16();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, 8 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Decode {
            reason: format!("Failed to read PPQ attestation response: {}", e),
        })?;
    crate::evidence::record_http_response(
        "provider-attestation-response",
        source_url,
        status,
        &headers,
        &body,
    );
    if !http_status.is_success() {
        return Err(VerifyError::Network {
            reason: format!(
                "PPQ attestation request returned {} for {}",
                http_status, source_url
            ),
        });
    }
    let bundle: PpqBundle = serde_json::from_slice(&body).map_err(|e| VerifyError::Decode {
        reason: format!("Invalid PPQ attestation JSON: {}", e),
    })?;

    if bundle.enclave_attestation_report.format != SNP_GUEST_V2 {
        return Err(VerifyError::Decode {
            reason: format!(
                "Unsupported PPQ attestation format: {}",
                bundle.enclave_attestation_report.format
            ),
        });
    }
    Ok(bundle)
}

async fn verify_ppq_bundle(
    client: &reqwest::Client,
    bundle: PpqBundle,
    model: Option<&str>,
    source_url: &str,
    policy: &Policy,
    gh_token: Option<&str>,
) -> Result<PpqVerificationResult, VerifyError> {
    let report_blob = crate::tinfoil::decode_body(&bundle.enclave_attestation_report.body)?;
    let vcek_der = base64::engine::general_purpose::STANDARD
        .decode(&bundle.vcek)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Invalid PPQ VCEK base64: {}", e),
        })?;
    let snp = crate::snp::verify_snp_report(
        &report_blob,
        Some(&vcek_der),
        &bundle.domain,
        &policy.snp,
        None,
        crate::snp::PlatformEndorsement::NotApplicable,
    )
    .await?;
    let hpke_public_key = hpke_key_from_report_data(&snp.report_data);

    let cert_result = verify_enclave_certificate(
        &bundle.enclave_cert,
        &bundle.domain,
        &bundle.enclave_attestation_report,
        hpke_public_key.as_deref().unwrap_or_default(),
    )?;

    // PPQ's attestation carries no verifier nonce, so freshness rests on the live TLS leaf
    // holding the key the router quote binds in report_data.
    let router_capture = router_tls_capture(&bundle.domain).await;
    let (cert_chain_trusted, router_tls_live) = router_key_appraisal(
        router_capture.as_ref(),
        &cert_result.spki_sha256,
        &snp.report_data,
    );
    let router_key_mismatch = cert_chain_trusted == Some(false) || router_tls_live == Some(false);

    let code = verify_code_measurement(client, &bundle, &snp.measurement, gh_token).await?;
    let router_config_images = code.config_images.clone();

    let router_bundle_verified =
        code.bundle_verified && code.measurement_matches && code.digest_matches;
    let admission = match model {
        Some(model) => Some(match upstream_model(client, model).await {
            Ok(upstream) => match crate::tinfoil::verify_router_admission(
                client,
                &upstream,
                router_bundle_verified,
                code.router_commit.clone(),
                code.deployment_config.as_deref(),
                policy,
            )
            .await
            {
                Ok(mut admission) => {
                    admission
                        .confirm_replica_listing(Some(&snp.report_data))
                        .await;
                    admission
                }
                Err(e) => {
                    log::warn!(
                        "[ppq] router admission evidence for {} failed: {}",
                        model,
                        e
                    );
                    crate::tinfoil::RouterAdmission::failed(format!("admission_check_error: {e}"))
                }
            },
            Err(reason) => {
                crate::tinfoil::RouterAdmission::failed(format!("upstream_model_unknown: {reason}"))
            }
        }),
        None => None,
    };

    Ok(PpqVerificationResult {
        model: model.map(str::to_string),
        domain: bundle.domain,
        digest: bundle.digest,
        format: bundle.enclave_attestation_report.format,
        snp: Some(snp),
        hpke_public_key,
        cert_domain_matches: Some(cert_result.domain_matches),
        cert_chain_trusted,
        router_tls_live,
        certificate_binds_hpke: Some(cert_result.hpke_matches),
        certificate_binds_attestation: Some(cert_result.attestation_hash_matches),
        router_key_mismatch,
        sigstore_match: Some(code.measurement_matches && code.digest_matches),
        sigstore_bundle_verified: Some(code.bundle_verified),
        sigstore_tag: Some(code.tag),
        router_config_images,
        config_images: code.config_images,
        images_verified: code.images_verified,
        admission,
        source_url: source_url.to_string(),
    })
}

const PPQ_MODELS_URL: &str = "https://api.ppq.ai/v1/models";

static PPQ_CATALOG: Mutex<Option<Arc<serde_json::Value>>> = Mutex::new(None);

async fn upstream_model(client: &reqwest::Client, model: &str) -> Result<String, String> {
    let cached = PPQ_CATALOG.lock().ok().and_then(|cache| cache.clone());
    let catalog = match cached {
        Some(catalog) => catalog,
        None => {
            let resp = client
                .get(PPQ_MODELS_URL)
                .header("User-Agent", "attestation-verifier")
                .send()
                .await
                .map_err(|e| format!("PPQ model catalog request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("PPQ model catalog returned HTTP {}", resp.status()));
            }
            let body = crate::evidence::bounded_response_body(resp, 16 * 1024 * 1024)
                .await
                .map_err(|e| format!("PPQ model catalog read failed: {e}"))?;
            let catalog = Arc::new(
                serde_json::from_slice::<serde_json::Value>(&body)
                    .map_err(|_| "PPQ model catalog is not JSON".to_string())?,
            );
            if let Ok(mut cache) = PPQ_CATALOG.lock() {
                *cache = Some(Arc::clone(&catalog));
            }
            catalog
        }
    };
    let (entry, upstream) = upstream_from_catalog(&catalog, model)?;
    crate::evidence::record_bytes(
        "provider-catalog-entry",
        "application/json",
        Some(PPQ_MODELS_URL),
        entry.to_string().as_bytes(),
        std::collections::BTreeMap::new(),
    );
    Ok(upstream)
}

fn upstream_from_catalog<'a>(
    catalog: &'a serde_json::Value,
    model: &str,
) -> Result<(&'a serde_json::Value, String), String> {
    let well_formed = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !model.strip_prefix("private/").is_some_and(well_formed) {
        return Err(format!("{model} is not a private-mode model id"));
    }
    let mut found: Option<(&serde_json::Value, &str)> = None;
    for entry in catalog["data"].as_array().into_iter().flatten() {
        let chat = entry
            .get("type")
            .is_none_or(|kind| kind.as_str() == Some("chat"));
        if entry["id"].as_str() != Some(model) || !chat {
            continue;
        }
        let upstream = entry["upstream_model"]
            .as_str()
            .filter(|name| well_formed(name))
            .unwrap_or_else(|| crate::tinfoil::router_admission_model_name(model));
        if found.is_some_and(|(_, first)| first != upstream) {
            return Err(format!(
                "PPQ's model catalog lists {model} for two different models"
            ));
        }
        found = Some((entry, upstream));
    }
    let (entry, upstream) = found
        .ok_or_else(|| format!("PPQ's model catalog does not list {model} for private chat"))?;
    Ok((entry, upstream.to_string()))
}

async fn router_tls_capture(domain: &str) -> Option<crate::tls::TlsLeafCapture> {
    if !PPQ_ROUTER_TLS_HOSTS.contains(&domain) {
        log::warn!(
            "[ppq] attestation domain {:?} is not an allowlisted router host",
            domain
        );
        return None;
    }
    if let Ok(Some(capture)) =
        ROUTER_TLS_CAPTURES.try_with(|captures| captures.borrow().get(domain).cloned())
    {
        if let Some(leaf) = capture.as_ref() {
            record_router_leaf_provenance(leaf);
        }
        return capture;
    }
    let capture = match crate::tls::fetch_tls_leaf_capture(domain, "enclave").await {
        Ok(capture) => Some(capture),
        Err(e) => {
            log::warn!(
                "[ppq] router TLS leaf capture for {} failed: {:?}",
                domain,
                e
            );
            None
        }
    };
    let _ = ROUTER_TLS_CAPTURES.try_with(|captures| {
        captures
            .borrow_mut()
            .insert(domain.to_string(), capture.clone())
    });
    capture
}

fn record_router_leaf_provenance(capture: &crate::tls::TlsLeafCapture) {
    let url = format!("https://{}/", capture.endpoint.host);
    crate::evidence::record_bytes(
        "tls-leaf-certificate",
        "application/pkix-cert",
        Some(url.as_str()),
        &capture.leaf_der,
        std::collections::BTreeMap::from([
            ("host".to_string(), capture.endpoint.host.clone()),
            ("sni".to_string(), capture.endpoint.sni.clone()),
            ("port".to_string(), capture.endpoint.port.to_string()),
            (
                "route_scope".to_string(),
                capture.endpoint.route_scope.clone(),
            ),
            ("captured_at".to_string(), capture.captured_at.clone()),
        ]),
    );
}

fn router_key_appraisal(
    capture: Option<&crate::tls::TlsLeafCapture>,
    enclave_spki_sha256: &str,
    report_data: &str,
) -> (Option<bool>, Option<bool>) {
    let Some(capture) = capture else {
        return (None, None);
    };
    let leaf_spki = crate::tls::certificate_public_key_fp(&capture.leaf_der).ok();
    let cert_chain_trusted = leaf_spki.as_ref().map(|fp| fp == enclave_spki_sha256);
    let router_tls_live = leaf_spki
        .zip(report_data.get(..64))
        .map(|(fp, attested)| fp == attested);
    (cert_chain_trusted, router_tls_live)
}

fn is_ppq_retryable_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
    )
}

async fn fetch_ppq_attestation(
    client: &reqwest::Client,
    source_url: &str,
) -> Result<reqwest::Response, VerifyError> {
    let mut attempt = 0u8;
    let mut delay = Duration::from_millis(250);

    loop {
        let resp = client
            .get(source_url)
            .header("User-Agent", "attestation-verifier")
            .send()
            .await
            .map_err(|e| VerifyError::Network {
                reason: format!("PPQ attestation request failed: {}", e),
            })?;

        if resp.status().is_success() || !is_ppq_retryable_status(resp.status()) {
            return Ok(resp);
        }

        if attempt >= PPQ_RETRY_LIMIT {
            return Ok(resp);
        }

        log::warn!(
            "[ppq] {} retrying in {:?} after {}",
            source_url,
            delay,
            resp.status()
        );
        tokio::time::sleep(delay).await;
        delay = delay.saturating_mul(2);
        attempt += 1;
    }
}

fn hpke_key_from_report_data(report_data_hex: &str) -> Option<String> {
    if report_data_hex.len() < 128 {
        return None;
    }
    let hpke = report_data_hex[64..128].to_string();
    if hpke.chars().all(|c| c == '0') {
        None
    } else {
        Some(hpke)
    }
}

#[derive(Debug)]
struct CertificateBinding {
    domain_matches: bool,
    hpke_matches: bool,
    attestation_hash_matches: bool,
    spki_sha256: String,
}

fn verify_enclave_certificate(
    cert_pem: &str,
    expected_domain: &str,
    attestation_doc: &AttestationDoc,
    expected_hpke_key: &str,
) -> Result<CertificateBinding, VerifyError> {
    let (_, pem) = parse_x509_pem(cert_pem.as_bytes()).map_err(|e| VerifyError::Certificate {
        reason: format!("Failed to parse PPQ enclave cert PEM: {}", e),
    })?;
    let (_, cert) =
        x509_parser::certificate::X509Certificate::from_der(&pem.contents).map_err(|e| {
            VerifyError::Certificate {
                reason: format!("Failed to parse PPQ enclave certificate: {}", e),
            }
        })?;

    let spki_sha256 = crate::tls::certificate_public_key_fp(&pem.contents).map_err(|e| {
        VerifyError::Certificate {
            reason: format!("Failed to hash PPQ enclave certificate key: {:?}", e),
        }
    })?;
    let sans = certificate_dns_sans(&cert);
    if sans.is_empty() {
        return Err(VerifyError::Certificate {
            reason: "PPQ enclave certificate has no DNS Subject Alternative Names".to_string(),
        });
    }

    let domain_matches = domain_matches_sans(&sans, expected_domain);
    let hpke_public_key = decode_domains(&sans, "hpke").map(hex::encode)?;
    let cert_attestation_hash = decode_domains(&sans, "hatt").and_then(|bytes| {
        String::from_utf8(bytes).map_err(|e| VerifyError::Certificate {
            reason: format!("Invalid PPQ attestation hash SAN utf8: {}", e),
        })
    })?;
    let computed_attestation_hash = hash_attestation_document(attestation_doc);

    Ok(CertificateBinding {
        domain_matches,
        hpke_matches: hpke_public_key == expected_hpke_key,
        attestation_hash_matches: cert_attestation_hash == computed_attestation_hash,
        spki_sha256,
    })
}

fn certificate_dns_sans(cert: &x509_parser::certificate::X509Certificate<'_>) -> Vec<String> {
    cert.extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => Some(
                san.general_names
                    .iter()
                    .filter_map(|name| match name {
                        GeneralName::DNSName(dns) => Some(dns.to_string()),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .unwrap_or_default()
}

fn domain_matches_sans(sans: &[String], expected_domain: &str) -> bool {
    let parent = expected_domain
        .split_once('.')
        .map(|(_, rest)| rest)
        .unwrap_or(expected_domain);

    sans.iter().any(|san| {
        san == expected_domain
            || san
                .strip_prefix("*.")
                .is_some_and(|wildcard| wildcard == parent && expected_domain != parent)
    })
}

fn decode_domains(domains: &[String], prefix: &str) -> Result<Vec<u8>, VerifyError> {
    let pattern = format!(".{}.", prefix);
    let mut chunks = domains
        .iter()
        .filter(|domain| domain.contains(&pattern))
        .filter_map(|domain| {
            let first_label = domain.split('.').next()?;
            if first_label.len() < 2 {
                return None;
            }
            let index = first_label[..2].parse::<u32>().ok()?;
            Some((index, first_label[2..].to_string()))
        })
        .collect::<Vec<_>>();
    chunks.sort_by_key(|(index, _)| *index);

    let encoded = chunks
        .into_iter()
        .map(|(_, chunk)| chunk)
        .collect::<String>();
    if encoded.is_empty() {
        return Err(VerifyError::Certificate {
            reason: format!("PPQ enclave certificate missing {} SAN", prefix),
        });
    }

    base32_decode(&encoded).map_err(|reason| VerifyError::Certificate { reason })
}

fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut bits = 0u32;
    let mut val = 0u32;

    for c in input.chars() {
        let normalized = c.to_ascii_uppercase();
        let Some(idx) = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".find(normalized) else {
            return Err(format!(
                "Invalid PPQ certificate base32 character {:?}",
                normalized
            ));
        };
        val = (val << 5) | idx as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((val >> bits) & 0xff) as u8);
        }
    }

    Ok(out)
}

fn hash_attestation_document(doc: &AttestationDoc) -> String {
    hex::encode(Sha256::digest(format!("{}{}", doc.format, doc.body)))
}

#[derive(Debug)]
struct CodeVerification {
    tag: String,
    bundle_verified: bool,
    digest_matches: bool,
    measurement_matches: bool,
    config_images: Option<Vec<String>>,
    images_verified: Option<bool>,
    router_commit: Option<String>,
    deployment_config: Option<String>,
}

async fn verify_code_measurement(
    client: &reqwest::Client,
    bundle: &PpqBundle,
    snp_measurement: &str,
    gh_token: Option<&str>,
) -> Result<CodeVerification, VerifyError> {
    // The scan is pinned to the bundle's deployment digest: a newer release that reuses the
    // same SNP measurement must not shadow the release the bundle actually signs.
    let live = crate::tinfoil::LiveMeasurements::Snp {
        measurement: snp_measurement.to_string(),
    };
    let list =
        crate::tinfoil::fetch_release_candidate_tags(client, PPQ_CONFIG_REPO, gh_token).await?;
    let selection =
        crate::tinfoil::select_matching_release(&list.tags, &live, Some(&bundle.digest), |tag| {
            crate::tinfoil::fetch_candidate_assets(PPQ_CONFIG_REPO, tag)
        })
        .await?;
    let (tag, digest, deployment, matched) = match selection {
        crate::tinfoil::ReleaseSelection::Matched { tag, assets } => {
            (tag, assets.digest, assets.deployment, true)
        }
        crate::tinfoil::ReleaseSelection::NoMatch {
            fallback,
            candidates,
        } => {
            if let crate::tinfoil::ReleaseListSource::Stale { .. } = &list.source {
                return Err(VerifyError::Network {
                    reason: format!(
                        "{}: a newer signed {} release cannot be ruled out",
                        list.source.describe(),
                        PPQ_CONFIG_REPO
                    ),
                });
            }
            log::warn!(
                "[ppq] no signed release among {} candidates matched the live router measurement",
                candidates
            );
            let Some((tag, assets)) = fallback else {
                return Err(VerifyError::Decode {
                    reason: format!(
                        "no signed {} release among {} candidates was usable",
                        PPQ_CONFIG_REPO, candidates
                    ),
                });
            };
            (tag, assets.digest, assets.deployment, false)
        }
    };

    let digest_matches = digest == bundle.digest;
    let bundle_json =
        serde_json::to_string(&bundle.sigstore_bundle).map_err(|e| VerifyError::Decode {
            reason: format!("PPQ Sigstore bundle serialization failed: {}", e),
        })?;
    let bundle_verified =
        crate::tinfoil::verify_sigstore_bundle(&bundle_json, PPQ_CONFIG_REPO, &deployment)
            .await
            .unwrap_or(false);

    let router_commit = if bundle_verified {
        crate::tinfoil::bundle_fulcio_string(
            &bundle.sigstore_bundle,
            crate::tinfoil::FULCIO_GITHUB_WORKFLOW_SHA_SUFFIX,
        )
    } else {
        None
    };

    let payload = dsse_payload(&bundle.sigstore_bundle)?;
    let sigstore_subject_digest = payload["subject"]
        .as_array()
        .and_then(|subjects| subjects.first())
        .and_then(|subject| subject.get("digest"))
        .and_then(|digest| digest.get("sha256"))
        .and_then(|sha| sha.as_str())
        .unwrap_or_default();
    let digest_matches = digest_matches && sigstore_subject_digest == bundle.digest;

    let predicate_type = payload["predicateType"].as_str().unwrap_or_default();
    let expected_snp = payload["predicate"]["snp_measurement"]
        .as_str()
        .unwrap_or_default();
    let measurement_matches =
        matched && predicate_type == SNP_TDX_MULTIPLATFORM_V1 && expected_snp == snp_measurement;

    let mut config_images = None;
    let mut images_verified = None;
    let mut deployment_config: Option<String> = None;
    if let Some(config_b64) = payload["predicate"]["config"].as_str() {
        if let Ok(config_bytes) = base64::engine::general_purpose::STANDARD.decode(config_b64) {
            let config = String::from_utf8_lossy(&config_bytes).into_owned();
            deployment_config = Some(config.clone());
            let images = crate::tinfoil::extract_config_images(&config);
            if !images.is_empty() {
                images_verified = crate::tinfoil::verify_tinfoil_images(&images).await;
                config_images = Some(images);
            }
        }
    }

    Ok(CodeVerification {
        tag,
        bundle_verified,
        digest_matches,
        measurement_matches,
        config_images,
        images_verified,
        router_commit,
        deployment_config,
    })
}

fn dsse_payload(bundle: &serde_json::Value) -> Result<serde_json::Value, VerifyError> {
    let payload_b64 =
        bundle["dsseEnvelope"]["payload"]
            .as_str()
            .ok_or_else(|| VerifyError::Decode {
                reason: "PPQ Sigstore bundle has no DSSE payload".to_string(),
            })?;
    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(payload_b64)
        .map_err(|e| VerifyError::Decode {
            reason: format!("PPQ DSSE payload base64 decode failed: {}", e),
        })?;
    serde_json::from_slice(&payload_bytes).map_err(|e| VerifyError::Decode {
        reason: format!("PPQ DSSE payload JSON decode failed: {}", e),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_checked_model_is_the_one_ppq_encrypts_requests_for() {
        let catalog = serde_json::json!({"data": [
            {"id": "deepseek-v4-1-flash", "upstream_model": "public-model"},
            {"id": "private/deepseek-v4-1-flash", "upstream_model": "deepseek-v4-1-flash-1214"},
            {"id": "private/gemma4-31b"},
            {"id": "private/odd", "upstream_model": "../x"},
            {"id": "private/voice", "type": "audio"},
            {"id": "private/twice", "type": "chat", "upstream_model": "a"},
            {"id": "private/twice", "upstream_model": "b"},
        ]});
        let upstream =
            |model: &str| super::upstream_from_catalog(&catalog, model).map(|(_, name)| name);
        assert_eq!(
            upstream("private/deepseek-v4-1-flash").unwrap(),
            "deepseek-v4-1-flash-1214"
        );
        assert_eq!(upstream("private/gemma4-31b").unwrap(), "gemma4-31b");
        assert_eq!(upstream("private/odd").unwrap(), "odd");
        for unusable in [
            "private/unlisted",
            "private/voice",
            "private/twice",
            "deepseek-v4-1-flash",
        ] {
            assert!(upstream(unusable).is_err(), "{unusable}");
        }
    }

    #[tokio::test]
    async fn release_downloads_reject_unsafe_origins_instead_of_reusing_api_client() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/release", listener.local_addr().unwrap());
        let task = std::thread::spawn(move || {
            for _ in 0..100 {
                if let Ok((mut stream, _)) = listener.accept() {
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    let mut request = [0; 8192];
                    let _ = stream.read(&mut request);
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                    .unwrap();
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            false
        });
        let result = crate::tinfoil::fetch_github_release_bytes_optional(
            &url,
            1024,
            "release-digest-response",
        )
        .await;
        let contacted_unapproved_host = task.join().unwrap();
        assert!(
            result.is_err(),
            "public release downloads must reject HTTP/unapproved origins"
        );
        assert!(
            !contacted_unapproved_host,
            "must reject before any request or token can escape"
        );
    }

    #[test]
    fn extracts_hpke_key_from_second_half_of_report_data() {
        let report_data = format!("{}{}", "aa".repeat(32), "bb".repeat(32));

        assert_eq!(
            super::hpke_key_from_report_data(&report_data).as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn decodes_tinfoil_certificate_dcode_chunks() {
        let domains = vec![
            "00mfrggzdf.hatt.tinfoil.sh".to_string(),
            "01mztwq2lk.hatt.tinfoil.sh".to_string(),
        ];

        let decoded = super::decode_domains(&domains, "hatt").unwrap();

        assert_eq!(String::from_utf8(decoded).unwrap(), "abcdefghij");
    }

    const FIXTURE_BUNDLE: &str = include_str!("../tests/fixtures/ppq/attestation-2026-11-26.json");
    const FIXTURE_LEAF: &[u8] = include_bytes!("../tests/fixtures/ppq/router-leaf.der");

    fn fixture_bundle() -> super::PpqBundle {
        serde_json::from_str(FIXTURE_BUNDLE).unwrap()
    }

    fn fixture_report_data() -> String {
        let bundle = fixture_bundle();
        let blob = crate::tinfoil::decode_body(&bundle.enclave_attestation_report.body).unwrap();
        let report = crate::snp::parse_report(&blob).unwrap();
        hex::encode(&report.report_data[..])
    }

    fn fixture_leaf_capture() -> crate::tls::TlsLeafCapture {
        crate::tls::TlsLeafCapture {
            leaf_der: FIXTURE_LEAF.to_vec(),
            endpoint: crate::tls::TlsEndpoint {
                host: "inference.tinfoil.sh".to_string(),
                port: 443,
                sni: "inference.tinfoil.sh".to_string(),
                route_scope: "enclave".to_string(),
            },
            captured_at: "2026-11-26T00:00:00Z".to_string(),
        }
    }

    fn test_leaf(key: &rcgen::KeyPair, cn: &str, serial: u8) -> Vec<u8> {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "ppq test CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(key).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::NoCa;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
        params
            .signed_by(
                key,
                &rcgen::Issuer::from_ca_cert_der(ca.der(), key).unwrap(),
            )
            .unwrap()
            .der()
            .to_vec()
    }

    fn capture_with_leaf(leaf_der: Vec<u8>) -> crate::tls::TlsLeafCapture {
        crate::tls::TlsLeafCapture {
            leaf_der,
            endpoint: crate::tls::TlsEndpoint {
                host: "inference.tinfoil.sh".to_string(),
                port: 443,
                sni: "inference.tinfoil.sh".to_string(),
                route_scope: "enclave".to_string(),
            },
            captured_at: "2026-11-26T00:00:00Z".to_string(),
        }
    }

    const TEST_KEY_PEM: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWX/hXXiA39B8c/CC\n",
        "ZwtxAJn0O3JPNCtazZOI9V/BEI2hRANCAAR1/WnMrMukkiTxEgQhCfHU9l8gs7iE\n",
        "+Y7Lc70PPwH18KzqiaLl3Dp/6jHBm0xt2vX+CYya/wE7wXZC2Yfl5GHS\n",
        "-----END PRIVATE KEY-----\n"
    );

    #[test]
    fn fixture_bundle_matches_live_router_key() {
        let bundle = fixture_bundle();
        let report_data = fixture_report_data();
        let hpke = super::hpke_key_from_report_data(&report_data).unwrap();
        let binding = super::verify_enclave_certificate(
            &bundle.enclave_cert,
            &bundle.domain,
            &bundle.enclave_attestation_report,
            &hpke,
        )
        .unwrap();

        let (cert_chain_trusted, router_tls_live) = super::router_key_appraisal(
            Some(&fixture_leaf_capture()),
            &binding.spki_sha256,
            &report_data,
        );

        assert!(binding.domain_matches);
        assert!(binding.hpke_matches);
        assert!(binding.attestation_hash_matches);
        assert_eq!(cert_chain_trusted, Some(true));
        assert_eq!(router_tls_live, Some(true));
    }

    #[test]
    fn renewed_certificate_with_same_key_still_matches() {
        let key = rcgen::KeyPair::from_pem(TEST_KEY_PEM).unwrap();
        let enclave_der = test_leaf(&key, "inference.tinfoil.sh", 7);
        let live_der = test_leaf(&key, "inference.tinfoil.sh", 8);
        assert_ne!(
            enclave_der, live_der,
            "renewed certificate must differ in DER while keeping the key"
        );
        let enclave_spki = crate::tls::certificate_public_key_fp(&enclave_der).unwrap();
        let live_fp = crate::tls::certificate_public_key_fp(&live_der).unwrap();
        let report_data = format!("{}{}", live_fp, "bb".repeat(32));

        let (cert_chain_trusted, router_tls_live) = super::router_key_appraisal(
            Some(&capture_with_leaf(live_der)),
            &enclave_spki,
            &report_data,
        );

        assert_eq!(cert_chain_trusted, Some(true));
        assert_eq!(router_tls_live, Some(true));
    }

    #[test]
    fn different_live_key_reports_stale_router_attestation() {
        let key = rcgen::KeyPair::from_pem(TEST_KEY_PEM).unwrap();
        let live_der = test_leaf(&key, "inference.tinfoil.sh", 3);
        let report_data = format!("{}{}", "cc".repeat(32), "bb".repeat(32));

        let (cert_chain_trusted, router_tls_live) = super::router_key_appraisal(
            Some(&capture_with_leaf(live_der)),
            &"dd".repeat(64),
            &report_data,
        );

        assert_eq!(cert_chain_trusted, Some(false));
        assert_eq!(router_tls_live, Some(false));
    }

    #[test]
    fn missing_capture_leaves_verdicts_unproven() {
        let (cert_chain_trusted, router_tls_live) =
            super::router_key_appraisal(None, &"00".repeat(64), &"00".repeat(128));

        assert_eq!(cert_chain_trusted, None);
        assert_eq!(router_tls_live, None);
    }

    #[tokio::test]
    async fn non_allowlisted_domain_is_rejected_before_any_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let domain = listener.local_addr().unwrap().to_string();

        let capture = super::router_tls_capture(&domain).await;

        assert!(capture.is_none());
        match listener.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("no connection may be attempted for {domain}: {other:?}"),
        }
    }

    #[tokio::test]
    async fn validated_handshake_leaf_feeds_router_key_appraisal() {
        let pki = crate::tls::tests::test_pki();
        let addr = crate::tls::tests::serve_tls(
            &pki.a.0,
            &pki.a.1,
            vec![crate::tls::tests::OK_RESPONSE.to_string()],
        );
        let capture = crate::tls::fetch_tls_leaf_capture_with_roots(
            &format!("127.0.0.1:{}", addr.port()),
            "enclave",
            std::slice::from_ref(&pki.root),
        )
        .await
        .unwrap();
        assert_eq!(capture.leaf_der, pki.a.0);

        let fp = crate::tls::certificate_public_key_fp(&capture.leaf_der).unwrap();
        let report_data = format!("{}{}", fp, "bb".repeat(32));
        let (_, router_tls_live) = super::router_key_appraisal(Some(&capture), &fp, &report_data);
        assert_eq!(router_tls_live, Some(true));
    }

    #[tokio::test]
    async fn memoised_leaf_is_recorded_into_each_consuming_check() {
        let domain = "inference.tinfoil.sh";
        let (first, second) = super::scope_router_tls_captures(async {
            super::ROUTER_TLS_CAPTURES.with(|captures| {
                captures
                    .borrow_mut()
                    .insert(domain.to_string(), Some(fixture_leaf_capture()));
            });
            let ((), first) = crate::evidence::capture_artifacts(async {
                assert!(super::router_tls_capture(domain).await.is_some());
            })
            .await;
            let ((), second) = crate::evidence::capture_artifacts(async {
                assert!(super::router_tls_capture(domain).await.is_some());
            })
            .await;
            (first, second)
        })
        .await;

        for artifacts in [&first, &second] {
            let leaves: Vec<_> = artifacts
                .iter()
                .filter(|a| a.kind == "tls-leaf-certificate")
                .collect();
            assert_eq!(leaves.len(), 1);
            assert_eq!(leaves[0].content, FIXTURE_LEAF);
            assert_eq!(
                leaves[0].metadata.get("host").map(String::as_str),
                Some(domain)
            );
        }
    }

    fn appraised(router_key_mismatch: bool, marker: &str) -> super::PpqVerificationResult {
        super::PpqVerificationResult {
            router_key_mismatch,
            source_url: marker.to_string(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn router_key_mismatch_refetches_once() {
        use std::cell::Cell;

        let bundle = || super::PpqBundle {
            domain: "inference.tinfoil.sh".to_string(),
            enclave_attestation_report: super::AttestationDoc {
                format: String::new(),
                body: String::new(),
            },
            digest: String::new(),
            sigstore_bundle: serde_json::Value::Null,
            vcek: String::new(),
            enclave_cert: String::new(),
        };

        let fetches = Cell::new(0);
        let outcome = super::verify_with_one_refresh(
            || {
                fetches.set(fetches.get() + 1);
                std::future::ready(Ok::<_, super::VerifyError>(bundle()))
            },
            |_| std::future::ready(Ok(appraised(true, "first"))),
        )
        .await
        .unwrap();
        assert!(outcome.router_key_mismatch);
        assert_eq!(outcome.source_url, "first");
        assert_eq!(fetches.get(), 2);

        let fetches = Cell::new(0);
        let mut results = [appraised(true, "first"), appraised(false, "refreshed")].into_iter();
        let outcome = super::verify_with_one_refresh(
            || {
                fetches.set(fetches.get() + 1);
                std::future::ready(Ok::<_, super::VerifyError>(bundle()))
            },
            |_| std::future::ready(Ok(results.next().unwrap())),
        )
        .await
        .unwrap();
        assert!(!outcome.router_key_mismatch);
        assert_eq!(outcome.source_url, "refreshed");
        assert_eq!(fetches.get(), 2);

        let fetches = Cell::new(0);
        let outcome = super::verify_with_one_refresh(
            || {
                fetches.set(fetches.get() + 1);
                std::future::ready(if fetches.get() == 1 {
                    Ok::<_, super::VerifyError>(bundle())
                } else {
                    Err(super::VerifyError::Network {
                        reason: "unreachable".to_string(),
                    })
                })
            },
            |_| std::future::ready(Ok(appraised(true, "first"))),
        )
        .await
        .unwrap();
        assert!(outcome.router_key_mismatch);
        assert_eq!(outcome.source_url, "first");
        assert_eq!(fetches.get(), 2);

        let fetches = Cell::new(0);
        let outcome = super::verify_with_one_refresh(
            || {
                fetches.set(fetches.get() + 1);
                std::future::ready(Ok::<_, super::VerifyError>(bundle()))
            },
            |_| std::future::ready(Ok(appraised(false, "only"))),
        )
        .await
        .unwrap();
        assert_eq!(outcome.source_url, "only");
        assert_eq!(fetches.get(), 1);
    }
}
