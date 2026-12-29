//! Tinfoil attestation verification.

use base64::Engine;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::VerifyError;
use crate::policy::Policy;

#[derive(Debug, serde::Serialize)]
pub struct TinfoilVerificationResult {
    pub enclave_host: String,
    pub format: String,
    pub tdx: Option<crate::tdx::TdxVerificationResult>,
    pub snp: Option<crate::snp::SnpVerificationResult>,
    pub tls_fingerprint: Option<String>,
    pub tls_matches_attested_key: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_endpoint: Option<crate::tls::TlsEndpoint>,
    pub version: Option<String>,
    pub sigstore_match: Option<bool>,
    pub sigstore_bundle_verified: Option<bool>,
    pub sigstore_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sigstore_workflow_sha: Option<String>,
    pub sigstore_error: Option<String>,
    pub sigstore_error_is_transient: bool,
    pub release_digest: Option<String>,
    pub config_images: Option<Vec<String>>,
    pub images_verified: Option<bool>,
    #[serde(skip_serializing)]
    pub deployment_config: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AttestationDoc {
    format: String,
    body: String,
}

#[derive(Debug, Deserialize)]
struct HealthResponse {
    status: String,
    version: Option<String>,
}

const GITHUB_RETRY_LIMIT: u8 = 3;
const TINFOIL_RETRY_LIMIT: u8 = 3;
/// A rate-limit wait longer than this fails fast instead of running into the check deadline.
const GITHUB_RATE_LIMIT_MAX_WAIT: Duration = Duration::from_secs(30);
/// Every candidate a stale list names is still hash- and Sigstore-verified, so staleness can
/// only miss a newer release, never prove a wrong one.
const RELEASE_LIST_MAX_STALE_SECS: u64 = 72 * 60 * 60;
static RELEASE_LIST_CACHE_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);
const RELEASE_LIST_FILE_VERSION: u32 = 1;
const RELEASE_LIST_FILE_MAX_BYTES: u64 = 1024 * 1024;

static GITHUB_RATE_LIMIT_UNTIL_UNIX: AtomicU64 = AtomicU64::new(0);
static GITHUB_JSON_CACHE: LazyLock<Mutex<HashMap<String, Arc<serde_json::Value>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn github_release_url_allowed(url: &reqwest::Url, redirects: usize) -> bool {
    redirects <= 3
        && url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(
            url.host_str(),
            Some(
                "github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
            )
        )
}

fn github_release_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if github_release_url_allowed(attempt.url(), attempt.previous().len()) {
                attempt.follow()
            } else {
                attempt.error("Unapproved public GitHub release redirect")
            }
        }))
}

static GITHUB_RELEASE_CLIENT: LazyLock<Result<reqwest::Client, reqwest::Error>> =
    LazyLock::new(|| github_release_client_builder().build());

fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn github_rate_limit_backoff() -> Option<Duration> {
    let blocked_until = GITHUB_RATE_LIMIT_UNTIL_UNIX.load(Ordering::Relaxed);
    let now = now_unix_seconds();
    if blocked_until > now {
        Some(Duration::from_secs(blocked_until.saturating_sub(now)))
    } else {
        None
    }
}

fn update_github_rate_limit(headers: &reqwest::header::HeaderMap) {
    let reset = headers
        .get("x-ratelimit-reset")
        .and_then(|v| v.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());

    if let Some(reset_at) = reset {
        let previous = GITHUB_RATE_LIMIT_UNTIL_UNIX.load(Ordering::Relaxed);
        if reset_at > previous {
            GITHUB_RATE_LIMIT_UNTIL_UNIX.store(reset_at, Ordering::Relaxed);
        }
        return;
    }

    let wait = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(60);
    let reset_at = now_unix_seconds().saturating_add(wait);

    let previous = GITHUB_RATE_LIMIT_UNTIL_UNIX.load(Ordering::Relaxed);
    if reset_at > previous {
        GITHUB_RATE_LIMIT_UNTIL_UNIX.store(reset_at, Ordering::Relaxed);
    }
}

/// GitHub sends `x-ratelimit-*` on every API response, plain 403s included, so the remaining
/// count (or 429 / `Retry-After`) decides, not the status alone.
fn github_rate_limited(status: reqwest::StatusCode, headers: &reqwest::header::HeaderMap) -> bool {
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || headers.contains_key(reqwest::header::RETRY_AFTER)
    {
        return true;
    }
    status == reqwest::StatusCode::FORBIDDEN
        && headers
            .get("x-ratelimit-remaining")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            == Some(0)
}

/// Public release downloads do not spend the REST API quota, so an exhausted quota must
/// neither block them nor be recorded by them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GithubQuota {
    RestApi,
    ReleaseDownload,
}

async fn send_github_request_attempt(
    quota: GithubQuota,
    make_request: impl Fn() -> reqwest::RequestBuilder,
) -> Result<Result<reqwest::Response, reqwest::StatusCode>, VerifyError> {
    if quota == GithubQuota::RestApi {
        if let Some(backoff) = github_rate_limit_backoff() {
            return Err(VerifyError::Network {
                reason: format!("GitHub API rate limit in effect for {}s", backoff.as_secs()),
            });
        }
    }

    let mut attempt = 0u8;
    let mut delay = Duration::from_secs(1);

    loop {
        let resp = make_request()
            .send()
            .await
            .map_err(|e| VerifyError::Network {
                reason: e.to_string(),
            })?;

        if resp.status().is_success() {
            return Ok(Ok(resp));
        }

        let status = resp.status();

        if is_retryable_github_status(status) && attempt < GITHUB_RETRY_LIMIT {
            if quota == GithubQuota::RestApi && github_rate_limited(status, resp.headers()) {
                update_github_rate_limit(resp.headers());
                let backoff = github_rate_limit_backoff().unwrap_or(delay);
                if backoff > GITHUB_RATE_LIMIT_MAX_WAIT {
                    return Err(VerifyError::Network {
                        reason: format!(
                            "GitHub API rate limit in effect for {}s",
                            backoff.as_secs()
                        ),
                    });
                }
                tokio::time::sleep(backoff.max(delay)).await;
            } else {
                tokio::time::sleep(delay).await;
            }
            attempt += 1;
            delay *= 2;
            continue;
        }

        return Ok(Err(status));
    }
}

fn is_tinfoil_retryable_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE,
    )
}

pub(crate) async fn send_tinfoil_request_with_retries(
    _client: &reqwest::Client,
    make_request: impl Fn() -> reqwest::RequestBuilder,
    label: &str,
    url: &str,
) -> Result<reqwest::Response, VerifyError> {
    let mut attempt = 0u8;
    let mut delay = Duration::from_millis(250);

    loop {
        let resp = make_request()
            .send()
            .await
            .map_err(|e| VerifyError::Network {
                reason: format!("{}: {}", label, e),
            })?;

        if resp.status().is_success() {
            return Ok(resp);
        }

        if is_tinfoil_retryable_status(resp.status()) && attempt < TINFOIL_RETRY_LIMIT {
            log::warn!(
                "[tinfoil] {} retrying in {:?} after {}",
                url,
                delay,
                resp.status()
            );
            tokio::time::sleep(delay).await;
            delay = delay.saturating_mul(2);
            attempt += 1;
            continue;
        }
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = crate::evidence::bounded_response_body(resp, 256 * 1024)
            .await
            .unwrap_or_default();
        crate::evidence::record_http_response(
            "provider-http-error-response",
            url,
            status.as_u16(),
            &headers,
            &body,
        );
        return Err(VerifyError::Network {
            reason: format!("{} returned HTTP {}", label, status),
        });
    }
}

pub(crate) async fn fetch_github_json_cached(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
    accept: Option<&str>,
) -> Result<Arc<serde_json::Value>, VerifyError> {
    match fetch_github_json_status(client, url, token, accept).await? {
        Ok(json) => Ok(json),
        Err(status) => Err(VerifyError::Network {
            reason: format!("GitHub request failed: {}", status),
        }),
    }
}

pub(crate) async fn fetch_github_json_status(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
    accept: Option<&str>,
) -> Result<Result<Arc<serde_json::Value>, reqwest::StatusCode>, VerifyError> {
    let cache = &*GITHUB_JSON_CACHE;
    if let Some(cached) = cache.lock().ok().and_then(|cache| cache.get(url).cloned()) {
        return Ok(Ok(cached));
    }

    let response = match send_github_request_attempt(GithubQuota::RestApi, || {
        let mut req = client.get(url).header("User-Agent", "attestation-verifier");
        if let Some(accept) = accept {
            req = req.header("Accept", accept);
        }
        if let Some(token) = token {
            req = req.header("Authorization", format!("token {}", token));
        }
        req
    })
    .await?
    {
        Ok(response) => response,
        Err(status) => return Ok(Err(status)),
    };

    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = crate::evidence::bounded_response_body(response, 16 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Decode {
            reason: e.to_string(),
        })?;
    crate::evidence::record_http_response(
        "source-provenance-response",
        url,
        status,
        &headers,
        &body,
    );
    let json = Arc::new(
        serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| VerifyError::Decode {
            reason: e.to_string(),
        })?,
    );

    if body.len() <= 256 * 1024 {
        if let Ok(mut cache) = cache.lock() {
            if cache.len() >= 32 {
                cache.clear();
            }
            cache.insert(url.to_string(), Arc::clone(&json));
        }
    }

    Ok(Ok(json))
}

pub(crate) fn is_retryable_github_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::FORBIDDEN
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
    )
}

#[derive(Debug, Clone)]
pub(crate) struct AssetFetch {
    pub(crate) bytes: Vec<u8>,
    pub(crate) meta: AssetResponseMeta,
}

/// Public release assets only. No token enters this path, and the initial URL and every
/// redirect must pass the same host policy.
pub(crate) async fn fetch_github_release_bytes_optional(
    url: &str,
    max_bytes: u64,
    evidence_role: &str,
) -> Result<Option<AssetFetch>, VerifyError> {
    let parsed = reqwest::Url::parse(url).map_err(|e| VerifyError::Network {
        reason: format!("Invalid public GitHub release URL: {e}"),
    })?;
    if !github_release_url_allowed(&parsed, 0) {
        return Err(VerifyError::Network {
            reason: "Unapproved public GitHub release URL".to_string(),
        });
    }
    let client = GITHUB_RELEASE_CLIENT
        .as_ref()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;
    match send_github_request_attempt(GithubQuota::ReleaseDownload, || {
        client
            .get(parsed.clone())
            .header("User-Agent", "attestation-verifier")
    })
    .await?
    {
        Ok(response) => {
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let body = crate::evidence::bounded_response_body(response, max_bytes)
                .await
                .map_err(|e| VerifyError::Decode {
                    reason: format!("Release asset decode failed for {}: {}", url, e),
                })?;
            crate::evidence::record_http_response(evidence_role, url, status, &headers, &body);
            Ok(Some(AssetFetch {
                bytes: body,
                meta: AssetResponseMeta {
                    url: url.to_string(),
                    status,
                    headers,
                },
            }))
        }
        Err(status) if status == reqwest::StatusCode::NOT_FOUND => Ok(None),
        Err(status) => Err(VerifyError::Network {
            reason: format!("GitHub release download failed: {}", status),
        }),
    }
}

#[derive(Debug)]
pub enum RelayedRouterReport {
    Snp(crate::snp::SnpVerificationResult),
    Tdx(crate::tdx::TdxVerificationResult),
}

/// No TLS binding or signed-release check is done for a relayed document: the enclave host
/// is not contacted.
pub async fn verify_relayed_router_report(
    format: &str,
    report_b64: &str,
    vcek_b64: Option<&str>,
    backend_id: &str,
    policy: &Policy,
) -> Result<RelayedRouterReport, VerifyError> {
    use base64::Engine as _;

    let report_bytes = decode_body(report_b64)?;
    let vcek_der = match vcek_b64 {
        Some(value) => {
            if value.len() > MAX_ATTESTATION_B64_LEN {
                return Err(VerifyError::Decode {
                    reason: format!(
                        "Relayed VCEK exceeds the {}-byte base64 limit",
                        MAX_ATTESTATION_B64_LEN
                    ),
                });
            }
            Some(
                base64::engine::general_purpose::STANDARD
                    .decode(value)
                    .map_err(|e| VerifyError::Decode {
                        reason: format!("Invalid base64 in relayed VCEK: {}", e),
                    })?,
            )
        }
        None => None,
    };

    match format {
        "https://tinfoil.sh/predicate/sev-snp-guest/v2" => Ok(RelayedRouterReport::Snp(
            crate::snp::verify_snp_report(
                &report_bytes,
                vcek_der.as_deref(),
                backend_id,
                &policy.snp,
                None,
                tinfoil_platform_endorsement(&policy.snp).await,
            )
            .await?,
        )),
        "https://tinfoil.sh/predicate/tdx-guest/v2" => Ok(RelayedRouterReport::Tdx(
            crate::tdx::verify_tdx_quote(&report_bytes, None, backend_id, &policy.tdx).await?,
        )),
        other => Err(VerifyError::Decode {
            reason: format!("Unknown relayed Tinfoil attestation format: {}", other),
        }),
    }
}

pub async fn verify(
    enclave_host: &str,
    check_health: bool,
    policy: &Policy,
    repo: Option<&str>,
) -> Result<TinfoilVerificationResult, VerifyError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // Identity-bearing attestation fetches never follow redirects.
        .redirect(reqwest::redirect::Policy::none())
        // The TLS binding is checked against the peer certificate of this same connection,
        // not a second, unrelated one.
        .tls_info(true)
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;

    let url = format!("https://{}/.well-known/tinfoil-attestation", enclave_host);
    log::info!("[tinfoil] Fetching attestation from {}", url);
    let resp = send_tinfoil_request_with_retries(
        &client,
        || client.get(&url),
        &format!("Tinfoil attestation request to {enclave_host}"),
        &url,
    )
    .await?;

    let tls_capture = resp
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate())
        .map(|der| attestation_connection_leaf(enclave_host, &url, der));

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, MAX_ATTESTATION_B64_LEN as u64 * 2)
        .await
        .map_err(|e| VerifyError::Decode {
            reason: format!(
                "Failed to read attestation response from {}: {}",
                enclave_host, e
            ),
        })?;
    crate::evidence::record_http_response(
        "provider-attestation-response",
        &url,
        status,
        &headers,
        &body,
    );
    let doc: AttestationDoc = serde_json::from_slice(&body).map_err(|e| VerifyError::Decode {
        reason: format!("Invalid attestation JSON from {}: {}", enclave_host, e),
    })?;

    let report_blob = decode_body(&doc.body)?;

    let version = if check_health {
        let health_url = format!("https://{}/health", enclave_host);
        match send_tinfoil_request_with_retries(
            &client,
            || client.get(&health_url),
            &format!("Tinfoil health request to {enclave_host}"),
            &health_url,
        )
        .await
        {
            Ok(r) if r.status().is_success() => {
                let body = crate::evidence::bounded_response_body(r, 64 * 1024)
                    .await
                    .unwrap_or_default();
                serde_json::from_slice::<HealthResponse>(&body)
                    .ok()
                    .and_then(|h| if h.status == "ok" { h.version } else { None })
            }
            _ => None,
        }
    } else {
        None
    };

    let mut result = match doc.format.as_str() {
        "https://tinfoil.sh/predicate/tdx-guest/v2" => {
            verify_tdx_enclave(
                enclave_host,
                &report_blob,
                &doc.format,
                policy,
                version,
                tls_capture.as_ref(),
            )
            .await?
        }
        "https://tinfoil.sh/predicate/sev-snp-guest/v2" => {
            verify_snp_enclave(
                enclave_host,
                &report_blob,
                &doc.format,
                policy,
                version,
                tls_capture.as_ref(),
            )
            .await?
        }
        other => {
            return Err(VerifyError::Decode {
                reason: format!("Unknown attestation format: {}", other),
            })
        }
    };

    if let Some(repo) = repo {
        if let Err(e) = verify_sigstore_measurements(&mut result, repo).await {
            log::warn!(
                "[tinfoil] Sigstore verification failed for {}: {}",
                enclave_host,
                e
            );
            result.sigstore_error = Some(e.to_string());
            result.sigstore_error_is_transient = e.is_transient();
        }
    }

    Ok(result)
}

fn attestation_connection_leaf(
    enclave_host: &str,
    url: &str,
    leaf_der: &[u8],
) -> crate::tls::TlsLeafCapture {
    let (sni, port) = crate::tls::split_host_port(enclave_host);
    let captured_at = chrono::Utc::now().to_rfc3339();
    crate::evidence::record_bytes(
        "tls-leaf-certificate",
        "application/pkix-cert",
        Some(url),
        leaf_der,
        std::collections::BTreeMap::from([
            ("host".to_string(), enclave_host.to_string()),
            ("sni".to_string(), sni.clone()),
            ("port".to_string(), port.to_string()),
            ("connection".to_string(), "attestation response".to_string()),
            ("captured_at".to_string(), captured_at.clone()),
        ]),
    );
    crate::tls::TlsLeafCapture {
        leaf_der: leaf_der.to_vec(),
        endpoint: crate::tls::TlsEndpoint {
            host: enclave_host.to_string(),
            port,
            sni,
            route_scope: "enclave".to_string(),
        },
        captured_at,
    }
}

fn attested_tls_binding(
    tls_capture: Option<&crate::tls::TlsLeafCapture>,
    report_data: &str,
) -> (
    Option<String>,
    Option<bool>,
    Option<crate::tls::TlsEndpoint>,
) {
    match tls_capture {
        Some(capture) => {
            let fp = crate::tls::certificate_public_key_fp(&capture.leaf_der).ok();
            let attested_fp = report_data.get(..64);
            (
                fp.clone(),
                attested_fp.map(|a| fp.as_deref() == Some(a)),
                Some(capture.endpoint.clone()),
            )
        }
        None => (None, None, None),
    }
}

async fn verify_tdx_enclave(
    enclave_host: &str,
    quote_bytes: &[u8],
    format: &str,
    policy: &Policy,
    version: Option<String>,
    tls_capture: Option<&crate::tls::TlsLeafCapture>,
) -> Result<TinfoilVerificationResult, VerifyError> {
    let tdx = crate::tdx::verify_tdx_quote(quote_bytes, None, enclave_host, &policy.tdx).await?;

    let (tls_fp, tls_matches, tls_endpoint) = attested_tls_binding(tls_capture, &tdx.report_data);

    Ok(TinfoilVerificationResult {
        enclave_host: enclave_host.to_string(),
        format: format.to_string(),
        tdx: Some(tdx),
        snp: None,
        tls_fingerprint: tls_fp,
        tls_matches_attested_key: tls_matches,
        tls_endpoint,
        version,
        sigstore_match: None,
        sigstore_bundle_verified: None,
        sigstore_error: None,
        sigstore_error_is_transient: false,
        sigstore_workflow_sha: None,
        sigstore_tag: None,
        release_digest: None,
        config_images: None,
        images_verified: None,
        deployment_config: None,
    })
}

async fn verify_snp_enclave(
    enclave_host: &str,
    report_bytes: &[u8],
    format: &str,
    policy: &Policy,
    version: Option<String>,
    tls_capture: Option<&crate::tls::TlsLeafCapture>,
) -> Result<TinfoilVerificationResult, VerifyError> {
    let snp = crate::snp::verify_snp_report(
        report_bytes,
        None,
        enclave_host,
        &policy.snp,
        None,
        tinfoil_platform_endorsement(&policy.snp).await,
    )
    .await?;

    let (tls_fp, tls_matches, tls_endpoint) = attested_tls_binding(tls_capture, &snp.report_data);

    Ok(TinfoilVerificationResult {
        enclave_host: enclave_host.to_string(),
        format: format.to_string(),
        tdx: None,
        snp: Some(snp),
        tls_fingerprint: tls_fp,
        tls_matches_attested_key: tls_matches,
        tls_endpoint,
        version,
        sigstore_match: None,
        sigstore_bundle_verified: None,
        sigstore_error: None,
        sigstore_error_is_transient: false,
        sigstore_workflow_sha: None,
        sigstore_tag: None,
        release_digest: None,
        config_images: None,
        images_verified: None,
        deployment_config: None,
    })
}

const MAX_ATTESTATION_B64_LEN: usize = 4 * 1024 * 1024;
const MAX_DECOMPRESSED_DOC_BYTES: usize = 16 * 1024 * 1024;

pub(crate) fn decode_body(body: &str) -> Result<Vec<u8>, VerifyError> {
    if body.len() > MAX_ATTESTATION_B64_LEN {
        return Err(VerifyError::Decode {
            reason: format!(
                "Attestation body exceeds the {}-byte base64 limit",
                MAX_ATTESTATION_B64_LEN
            ),
        });
    }
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Invalid base64 in attestation body: {}", e),
        })?;

    let mut decoder = GzDecoder::new(compressed.as_slice());
    let mut out = Vec::new();
    let mut limited = decoder.by_ref().take(MAX_DECOMPRESSED_DOC_BYTES as u64 + 1);
    limited
        .read_to_end(&mut out)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Invalid gzip in attestation body: {}", e),
        })?;
    if out.len() > MAX_DECOMPRESSED_DOC_BYTES {
        return Err(VerifyError::Decode {
            reason: format!(
                "Attestation body expands beyond the {}-byte limit",
                MAX_DECOMPRESSED_DOC_BYTES
            ),
        });
    }

    Ok(out)
}

/// GitHub's "latest" flag is often stale for Tinfoil repos (several signed builds ship in
/// parallel), so the newest signed releases are scanned instead of one tag.
const MAX_RELEASE_CANDIDATES: usize = 20;
const RELEASE_LIST_PAGE_SIZE: usize = 30;
const RELEASE_CACHE_BOUND: usize = 32;

const REQUIRED_RELEASE_ASSETS: [&str; 2] = ["tinfoil.hash", "tinfoil-deployment.json"];

/// Tinfoil's signed per-machine SNP PLATFORM_INFO endorsement. The bundle is pinned to the
/// repository only: any GitHub Actions workflow or ref in it can sign.
const PLATFORM_ENDORSEMENTS_REPO: &str = "tinfoilsh/cvmimage";
const PLATFORM_RELEASE_TAG_PREFIX: &str = "platform-v";
const PLATFORM_ENDORSEMENTS_ASSET: &str = "platform-endorsements.json";
const PLATFORM_ENDORSEMENTS_PREDICATE: &str =
    "https://tinfoil.sh/predicate/platform-endorsements/v2";

static RELEASE_TAG_CACHE: LazyLock<Mutex<HashMap<String, Arc<ReleaseCandidateList>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReleaseListSource {
    Current,
    Stale { age_secs: u64, reason: String },
}

impl ReleaseListSource {
    pub(crate) fn describe(&self) -> String {
        match self {
            ReleaseListSource::Current => "current GitHub release list".to_string(),
            ReleaseListSource::Stale { age_secs, reason } => format!(
                "release list retained {}s earlier because the GitHub API was unavailable ({})",
                age_secs, reason
            ),
        }
    }
}

#[derive(Debug)]
pub(crate) struct ReleaseCandidateList {
    pub(crate) tags: Arc<Vec<String>>,
    pub(crate) source: ReleaseListSource,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReleaseListEntry {
    tags: Vec<String>,
    #[serde(default)]
    etag: Option<String>,
    confirmed_at: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct ReleaseListFile {
    version: u32,
    lists: HashMap<String, ReleaseListEntry>,
}

pub fn set_release_list_cache_path(path: impl Into<PathBuf>) {
    if let Ok(mut slot) = RELEASE_LIST_CACHE_PATH.lock() {
        *slot = Some(path.into());
    }
}

fn release_list_cache_path() -> Option<PathBuf> {
    RELEASE_LIST_CACHE_PATH
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

fn load_release_lists(path: &Path) -> ReleaseListFile {
    let Ok(metadata) = std::fs::metadata(path) else {
        return ReleaseListFile::default();
    };
    if metadata.len() > RELEASE_LIST_FILE_MAX_BYTES {
        log::warn!(
            "[sigstore] release-list cache {} is unexpectedly large; ignoring it",
            path.display()
        );
        return ReleaseListFile::default();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return ReleaseListFile::default();
    };
    match serde_json::from_slice::<ReleaseListFile>(&bytes) {
        Ok(file) if file.version == RELEASE_LIST_FILE_VERSION => file,
        Ok(_) => ReleaseListFile::default(),
        Err(e) => {
            log::warn!(
                "[sigstore] ignoring unreadable release-list cache {}: {}",
                path.display(),
                e
            );
            ReleaseListFile::default()
        }
    }
}

fn store_release_list(path: &Path, repo: &str, entry: &ReleaseListEntry) {
    let mut file = load_release_lists(path);
    file.version = RELEASE_LIST_FILE_VERSION;
    if file.lists.len() >= RELEASE_CACHE_BOUND {
        file.lists.clear();
    }
    file.lists.insert(repo.to_string(), entry.clone());
    let tmp = PathBuf::from(format!("{}.tmp-{}", path.display(), std::process::id()));
    let written = serde_json::to_vec(&file)
        .map_err(|e| e.to_string())
        .and_then(|bytes| std::fs::write(&tmp, bytes).map_err(|e| e.to_string()))
        .and_then(|_| std::fs::rename(&tmp, path).map_err(|e| e.to_string()));
    if let Err(e) = written {
        log::warn!(
            "[sigstore] could not retain the release list in {}: {}",
            path.display(),
            e
        );
        let _ = std::fs::remove_file(&tmp);
    }
}

type ReleaseAssetCache = HashMap<(String, String), Arc<CandidateAssets>>;

static RELEASE_ASSET_CACHE: LazyLock<Mutex<ReleaseAssetCache>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Clone)]
pub(crate) enum LiveMeasurements {
    Snp { measurement: String },
    Tdx { rtmr1: String, rtmr2: String },
}

impl LiveMeasurements {
    fn from_result(result: &TinfoilVerificationResult) -> Option<Self> {
        if let Some(snp) = &result.snp {
            Some(LiveMeasurements::Snp {
                measurement: snp.measurement.clone(),
            })
        } else {
            result.tdx.as_ref().map(|tdx| LiveMeasurements::Tdx {
                rtmr1: tdx.rtmr1.clone(),
                rtmr2: tdx.rtmr2.clone(),
            })
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CandidateAssets {
    pub(crate) digest: String,
    pub(crate) deployment: Arc<Vec<u8>>,
    pub(crate) evidence: Option<ReleaseAssetEvidence>,
}

#[derive(Debug, Clone)]
pub(crate) struct AssetResponseMeta {
    url: String,
    status: u16,
    headers: reqwest::header::HeaderMap,
}

impl AssetResponseMeta {
    fn record(&self, evidence_role: &str, body: &[u8]) {
        crate::evidence::record_http_response(
            evidence_role,
            &self.url,
            self.status,
            &self.headers,
            body,
        );
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ReleaseAssetEvidence {
    hash_bytes: Arc<Vec<u8>>,
    hash: AssetResponseMeta,
    deployment: AssetResponseMeta,
}

impl ReleaseAssetEvidence {
    pub(crate) fn record(&self, deployment_body: &[u8]) {
        self.hash
            .record("release-digest-response", &self.hash_bytes);
        self.deployment
            .record("source-release-artifact", deployment_body);
    }
}

#[derive(Debug)]
pub(crate) enum ReleaseSelection {
    Matched {
        tag: String,
        assets: CandidateAssets,
    },
    NoMatch {
        fallback: Option<(String, CandidateAssets)>,
        candidates: usize,
    },
}

/// Tags come from untrusted release JSON and are embedded in download URLs.
pub(crate) fn is_safe_release_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && tag != "."
        && !tag.contains("..")
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

pub(crate) fn is_safe_repo(repo: &str) -> bool {
    let parts: Vec<&str> = repo.split('/').collect();
    parts.len() == 2
        && parts.iter().all(|part| {
            !part.is_empty()
                && !part.contains("..")
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
}

/// Repo identifiers come from untrusted catalog/config input, so only lookups for these owners
/// may carry the ambient GitHub token.
const CREDENTIALED_GITHUB_OWNERS: &[&str] = &["tinfoilsh"];

fn github_token_for_repo<'a>(repo: &str, token: Option<&'a str>) -> Option<&'a str> {
    let owner = repo.split('/').next().unwrap_or_default();
    if is_safe_repo(repo) && CREDENTIALED_GITHUB_OWNERS.contains(&owner) {
        token
    } else {
        None
    }
}

pub(crate) fn ambient_github_token() -> Option<String> {
    std::env::var("GITHUB_TOKEN")
        .ok()
        .or_else(|| std::env::var("GH_TOKEN").ok())
}

/// GitHub's own browser_download_url encodes '+' as %2B; github.com accepts both forms.
pub(crate) fn release_candidate_asset_urls(repo: &str, tag: &str) -> Option<(String, String)> {
    if !is_safe_repo(repo) || !is_safe_release_tag(tag) {
        return None;
    }
    let segment = tag.replace('+', "%2B");
    Some((
        format!(
            "https://github.com/{}/releases/download/{}/{}",
            repo, segment, REQUIRED_RELEASE_ASSETS[0]
        ),
        format!(
            "https://github.com/{}/releases/download/{}/{}",
            repo, segment, REQUIRED_RELEASE_ASSETS[1]
        ),
    ))
}

fn release_candidates_matching(
    releases_json: &serde_json::Value,
    latest_tag: Option<&str>,
    include: impl Fn(&str, &[serde_json::Value]) -> bool,
) -> Vec<String> {
    let Some(releases) = releases_json.as_array() else {
        return Vec::new();
    };

    let mut candidates: Vec<(String, Option<String>)> = releases
        .iter()
        .filter_map(|release| {
            if release["draft"].as_bool().unwrap_or(false) {
                return None;
            }
            let tag = release["tag_name"].as_str()?;
            if !is_safe_release_tag(tag) {
                return None;
            }
            let assets = release["assets"].as_array()?;
            if !include(tag, assets) {
                return None;
            }
            Some((
                tag.to_string(),
                release["published_at"].as_str().map(str::to_string),
            ))
        })
        .collect();

    // ISO-8601 Z timestamps sort lexicographically; missing ones sort last.
    candidates.sort_by(|a, b| b.1.cmp(&a.1));

    let mut ordered = Vec::with_capacity(candidates.len() + 1);
    if let Some(latest) = latest_tag.filter(|t| is_safe_release_tag(t)) {
        if let Some(position) = candidates.iter().position(|(tag, _)| tag == latest) {
            ordered.push(candidates.remove(position).0);
        }
    }
    ordered.extend(candidates.into_iter().map(|(tag, _)| tag));
    ordered.truncate(MAX_RELEASE_CANDIDATES);
    ordered
}

pub(crate) fn release_candidates_for_assets(
    releases_json: &serde_json::Value,
    latest_tag: Option<&str>,
    required_assets: &[&str],
) -> Vec<String> {
    release_candidates_matching(releases_json, latest_tag, |_tag, assets| {
        required_assets.iter().all(|required| {
            assets
                .iter()
                .any(|asset| asset["name"].as_str() == Some(*required))
        })
    })
}

pub(crate) fn release_candidates_from_list(
    releases_json: &serde_json::Value,
    latest_tag: Option<&str>,
) -> Vec<String> {
    release_candidates_for_assets(releases_json, latest_tag, &REQUIRED_RELEASE_ASSETS)
}

fn platform_release_candidate(tag: &str, assets: &[serde_json::Value]) -> bool {
    tag.starts_with(PLATFORM_RELEASE_TAG_PREFIX)
        && assets
            .iter()
            .any(|asset| asset["name"].as_str() == Some(PLATFORM_ENDORSEMENTS_ASSET))
}

/// Only the newest release is used; a freshness witness is not implemented.
fn platform_release_candidates_from_list(releases_json: &serde_json::Value) -> Vec<String> {
    release_candidates_matching(releases_json, None, platform_release_candidate)
}

pub(crate) fn deployment_matches(deployment: &serde_json::Value, live: &LiveMeasurements) -> bool {
    match live {
        LiveMeasurements::Snp { measurement } => deployment["snp_measurement"]
            .as_str()
            .is_some_and(|expected| {
                !expected.is_empty() && expected.eq_ignore_ascii_case(measurement)
            }),
        LiveMeasurements::Tdx { rtmr1, rtmr2 } => {
            let tdx = &deployment["tdx_measurement"];
            tdx["rtmr1"].as_str().is_some_and(|expected| {
                !expected.is_empty() && expected.eq_ignore_ascii_case(rtmr1)
            }) && tdx["rtmr2"].as_str().is_some_and(|expected| {
                !expected.is_empty() && expected.eq_ignore_ascii_case(rtmr2)
            })
        }
    }
}

pub(crate) fn dsse_subject_digest_matches(payload: &serde_json::Value, digest: &str) -> bool {
    payload["subject"].as_array().is_some_and(|subjects| {
        subjects.iter().any(|subject| {
            subject["digest"]["sha256"]
                .as_str()
                .is_some_and(|subject_digest| subject_digest.eq_ignore_ascii_case(digest))
        })
    })
}

/// Fail closed: a failed or missing bundle verification is `Some(false)`, never `None`.
pub(crate) fn decide_sigstore_match(
    bundle_verified: Option<bool>,
    subject_digest_matches: bool,
    predicate_matches: bool,
) -> Option<bool> {
    match bundle_verified {
        Some(true) if subject_digest_matches && predicate_matches => Some(true),
        Some(_) => Some(false),
        None => Some(false),
    }
}

pub(crate) fn candidate_assets_from_parts(
    hash_text: &str,
    deployment: &[u8],
    tag: &str,
) -> Result<Option<CandidateAssets>, VerifyError> {
    use sha2::Digest as _;

    let digest = match validate_release_sha256(hash_text.trim()) {
        Ok(digest) => digest,
        Err(e) => {
            log::warn!(
                "[sigstore] candidate {} has a malformed tinfoil.hash ({}); skipping",
                tag,
                e
            );
            return Ok(None);
        }
    };
    let actual = hex::encode(sha2::Sha256::digest(deployment));
    if actual != digest {
        log::warn!(
            "[sigstore] candidate {} deployment sha256 mismatch: expected {} got {}; skipping",
            tag,
            &digest[..16],
            &actual[..16]
        );
        return Ok(None);
    }
    Ok(Some(CandidateAssets {
        digest,
        deployment: Arc::new(deployment.to_vec()),
        evidence: None,
    }))
}

/// With `required_digest`, a candidate matches only if its digest equals it too, so another
/// release with the same measurement cannot shadow the pinned one.
pub(crate) async fn select_matching_release<F, Fut>(
    candidates: &[String],
    live: &LiveMeasurements,
    required_digest: Option<&str>,
    mut fetch: F,
) -> Result<ReleaseSelection, VerifyError>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<CandidateAssets>, VerifyError>>,
{
    let mut fallback: Option<(String, CandidateAssets)> = None;
    let mut downloaded = 0usize;
    let mut last_error: Option<VerifyError> = None;

    for tag in candidates {
        match fetch(tag.clone()).await {
            Ok(Some(assets)) => {
                downloaded += 1;
                if fallback.is_none() {
                    fallback = Some((tag.clone(), assets.clone()));
                }
                let deployment_json =
                    match serde_json::from_slice::<serde_json::Value>(&assets.deployment) {
                        Ok(json) => json,
                        Err(e) => {
                            log::warn!(
                            "[sigstore] candidate {} deployment JSON unparseable ({}); skipping",
                            tag,
                            e
                        );
                            continue;
                        }
                    };
                if deployment_matches(&deployment_json, live)
                    && required_digest
                        .is_none_or(|required| assets.digest.eq_ignore_ascii_case(required))
                {
                    log::info!(
                        "[sigstore] release {} matches the live enclave measurements",
                        tag
                    );
                    return Ok(ReleaseSelection::Matched {
                        tag: tag.clone(),
                        assets,
                    });
                }
            }
            Ok(None) => {}
            Err(e) => {
                log::warn!(
                    "[sigstore] candidate {} could not be fetched ({}); continuing",
                    tag,
                    e
                );
                last_error = Some(e);
            }
        }
    }

    // A failed fetch leaves the scan incomplete, so report it instead of a definitive NoMatch.
    if let Some(error) = last_error {
        return Err(error);
    }

    if downloaded == 0 {
        return Err(VerifyError::Decode {
            reason: format!(
                "no signed release among {} candidates was usable",
                candidates.len()
            ),
        });
    }

    log::warn!(
        "[sigstore] no signed release among {} candidates matched",
        candidates.len()
    );
    Ok(ReleaseSelection::NoMatch {
        fallback,
        candidates: candidates.len(),
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ReleaseListFetch {
    Fresh {
        tags: Vec<String>,
        etag: Option<String>,
    },
    NotModified,
}

async fn fetch_release_list(
    client: &reqwest::Client,
    url: &str,
    gh_token: Option<&str>,
    etag: Option<&str>,
    extract: impl Fn(&serde_json::Value) -> Vec<String>,
) -> Result<ReleaseListFetch, VerifyError> {
    let response = match send_github_request_attempt(GithubQuota::RestApi, || {
        let mut req = client.get(url).header("User-Agent", "attestation-verifier");
        if let Some(etag) = etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        if let Some(token) = gh_token {
            req = req.header("Authorization", format!("token {}", token));
        }
        req
    })
    .await?
    {
        Ok(response) => response,
        Err(reqwest::StatusCode::NOT_MODIFIED) => {
            crate::evidence::record_http_response(
                "source-provenance-response",
                url,
                reqwest::StatusCode::NOT_MODIFIED.as_u16(),
                &reqwest::header::HeaderMap::new(),
                &[],
            );
            return Ok(ReleaseListFetch::NotModified);
        }
        Err(status) => {
            return Err(VerifyError::Network {
                reason: format!("GitHub request failed: {}", status),
            });
        }
    };
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = crate::evidence::bounded_response_body(response, 16 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Decode {
            reason: e.to_string(),
        })?;
    crate::evidence::record_http_response(
        "source-provenance-response",
        url,
        status,
        &headers,
        &body,
    );
    let releases: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| VerifyError::Decode {
            reason: e.to_string(),
        })?;
    let etag = headers
        .get(reqwest::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    Ok(ReleaseListFetch::Fresh {
        tags: extract(&releases),
        etag,
    })
}

fn resolve_release_list(
    fetch: Result<ReleaseListFetch, VerifyError>,
    retained: Option<ReleaseListEntry>,
    now: u64,
) -> Result<(ReleaseListEntry, ReleaseListSource), VerifyError> {
    match fetch {
        Ok(ReleaseListFetch::Fresh { tags, etag }) => Ok((
            ReleaseListEntry {
                tags,
                etag,
                confirmed_at: now,
            },
            ReleaseListSource::Current,
        )),
        Ok(ReleaseListFetch::NotModified) => match retained {
            Some(entry) => Ok((
                ReleaseListEntry {
                    confirmed_at: now,
                    ..entry
                },
                ReleaseListSource::Current,
            )),
            None => Err(VerifyError::Network {
                reason: "GitHub API returned 304 without a retained release list".to_string(),
            }),
        },
        Err(VerifyError::Network { reason }) => match retained {
            Some(entry)
                if now.saturating_sub(entry.confirmed_at) <= RELEASE_LIST_MAX_STALE_SECS =>
            {
                let age_secs = now.saturating_sub(entry.confirmed_at);
                log::warn!(
                    "[sigstore] GitHub API unavailable ({}); using the release list retained {}s ago",
                    reason,
                    age_secs
                );
                Ok((entry, ReleaseListSource::Stale { age_secs, reason }))
            }
            _ => Err(VerifyError::Network { reason }),
        },
        Err(other) => Err(other),
    }
}

fn record_release_list_provenance(repo: &str, url: &str, source: &ReleaseListSource) {
    let ReleaseListSource::Stale { age_secs, reason } = source else {
        return;
    };
    let mut metadata = std::collections::BTreeMap::new();
    metadata.insert("repo".to_string(), repo.to_string());
    metadata.insert("stale_for_secs".to_string(), age_secs.to_string());
    metadata.insert("reason".to_string(), reason.clone());
    crate::evidence::record_text(
        "release-list-provenance",
        "text/plain",
        Some(url),
        &source.describe(),
        metadata,
    );
}

async fn fetch_release_tags(
    client: &reqwest::Client,
    repo: &str,
    filter: &str,
    gh_token: Option<&str>,
    extract: impl Fn(&serde_json::Value) -> Vec<String>,
) -> Result<Arc<ReleaseCandidateList>, VerifyError> {
    if !is_safe_repo(repo) {
        return Err(VerifyError::Decode {
            reason: format!("Unsafe GitHub repo identifier: {:?}", repo),
        });
    }
    let url = format!(
        "https://api.github.com/repos/{}/releases?per_page={}",
        repo, RELEASE_LIST_PAGE_SIZE
    );
    // The retained list belongs to one (repo, filter) pair: a different
    // filter on the same repo must not inherit another scan's candidates.
    let cache_key = format!("{repo}|{filter}");
    if let Some(cached) = RELEASE_TAG_CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.get(&cache_key).cloned())
    {
        record_release_list_provenance(repo, &url, &cached.source);
        return Ok(cached);
    }

    let cache_path = release_list_cache_path();
    let retained = cache_path
        .as_deref()
        .and_then(|path| load_release_lists(path).lists.remove(&cache_key));
    let etag = retained.as_ref().and_then(|entry| entry.etag.as_deref());
    log::info!(
        "[sigstore] Listing recent releases for {}{}",
        repo,
        if etag.is_some() {
            " (revalidating the retained list)"
        } else {
            ""
        }
    );
    let fetch = fetch_release_list(client, &url, gh_token, etag, extract).await;
    let (entry, source) = resolve_release_list(fetch, retained, now_unix_seconds())?;
    if source == ReleaseListSource::Current {
        if let Some(path) = cache_path.as_deref() {
            store_release_list(path, &cache_key, &entry);
        }
    }
    record_release_list_provenance(repo, &url, &source);
    let list = Arc::new(ReleaseCandidateList {
        tags: Arc::new(entry.tags),
        source,
    });
    if let Ok(mut cache) = RELEASE_TAG_CACHE.lock() {
        if cache.len() >= RELEASE_CACHE_BOUND {
            cache.clear();
        }
        cache.insert(cache_key, Arc::clone(&list));
    }
    Ok(list)
}

pub(crate) async fn fetch_release_candidate_tags_for_assets(
    client: &reqwest::Client,
    repo: &str,
    gh_token: Option<&str>,
    required_assets: &[&str],
) -> Result<Arc<ReleaseCandidateList>, VerifyError> {
    let filter = format!("assets:{}", required_assets.join("+"));
    fetch_release_tags(client, repo, &filter, gh_token, move |releases| {
        release_candidates_for_assets(releases, None, required_assets)
    })
    .await
}

pub(crate) async fn fetch_release_candidate_tags(
    client: &reqwest::Client,
    repo: &str,
    gh_token: Option<&str>,
) -> Result<Arc<ReleaseCandidateList>, VerifyError> {
    fetch_release_tags(client, repo, "tinfoil-deployment", gh_token, |releases| {
        release_candidates_from_list(releases, None)
    })
    .await
}

async fn fetch_platform_release_tags(
    client: &reqwest::Client,
    gh_token: Option<&str>,
) -> Result<Arc<ReleaseCandidateList>, VerifyError> {
    fetch_release_tags(
        client,
        PLATFORM_ENDORSEMENTS_REPO,
        "platform-v-endorsements",
        gh_token,
        platform_release_candidates_from_list,
    )
    .await
}

pub(crate) async fn fetch_candidate_assets(
    repo: &str,
    tag: String,
) -> Result<Option<CandidateAssets>, VerifyError> {
    let cache_key = (repo.to_string(), tag.to_string());
    if let Some(cached) = RELEASE_ASSET_CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.get(&cache_key).cloned())
    {
        if let Some(evidence) = &cached.evidence {
            evidence.record(&cached.deployment);
        }
        return Ok(Some((*cached).clone()));
    }

    let Some((hash_url, deployment_url)) = release_candidate_asset_urls(repo, &tag) else {
        return Ok(None);
    };
    let Some(hash_asset) =
        fetch_github_release_bytes_optional(&hash_url, 1024, "release-digest-response").await?
    else {
        log::warn!(
            "[sigstore] candidate {} has no downloadable tinfoil.hash; skipping",
            tag
        );
        return Ok(None);
    };
    let hash_text = match std::str::from_utf8(&hash_asset.bytes) {
        Ok(text) => text,
        Err(e) => {
            log::warn!(
                "[sigstore] candidate {} tinfoil.hash is not UTF-8 ({}); skipping",
                tag,
                e
            );
            return Ok(None);
        }
    };
    let Some(deployment_asset) = fetch_github_release_bytes_optional(
        &deployment_url,
        4 * 1024 * 1024,
        "source-release-artifact",
    )
    .await?
    else {
        log::warn!(
            "[sigstore] candidate {} has no downloadable tinfoil-deployment.json; skipping",
            tag
        );
        return Ok(None);
    };

    let Some(mut assets) = candidate_assets_from_parts(hash_text, &deployment_asset.bytes, &tag)?
    else {
        return Ok(None);
    };
    assets.evidence = Some(ReleaseAssetEvidence {
        hash_bytes: Arc::new(hash_asset.bytes),
        hash: hash_asset.meta,
        deployment: deployment_asset.meta,
    });
    let assets = Arc::new(assets);
    if let Ok(mut cache) = RELEASE_ASSET_CACHE.lock() {
        if cache.len() >= RELEASE_CACHE_BOUND {
            cache.clear();
        }
        cache.insert(cache_key, Arc::clone(&assets));
    }
    Ok(Some((*assets).clone()))
}

async fn verify_sigstore_measurements(
    result: &mut TinfoilVerificationResult,
    repo: &str,
) -> Result<(), VerifyError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        // Evidence fetch may carry a GitHub token: never follow redirects.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;

    let ambient_token = ambient_github_token();
    let gh_token = github_token_for_repo(repo, ambient_token.as_deref());

    let Some(live) = LiveMeasurements::from_result(result) else {
        return Ok(());
    };

    let list = fetch_release_candidate_tags(&client, repo, gh_token).await?;
    let selection = select_matching_release(&list.tags, &live, None, |tag| {
        fetch_candidate_assets(repo, tag)
    })
    .await?;

    let (tag, assets, matched) = match selection {
        ReleaseSelection::Matched { tag, assets } => (tag, assets, true),
        ReleaseSelection::NoMatch { fallback, .. } => {
            let Some((tag, assets)) = fallback else {
                return Err(VerifyError::Decode {
                    reason: format!("no signed release for {} could be verified", repo),
                });
            };
            (tag, assets, false)
        }
    };
    if !matched {
        if let ReleaseListSource::Stale { .. } = &list.source {
            // A stale list cannot rule out a newer signed release, so no mismatch is reported.
            return Err(VerifyError::Network {
                reason: format!(
                    "{}: a newer signed {} release cannot be ruled out",
                    list.source.describe(),
                    repo
                ),
            });
        }
    }
    result.sigstore_tag = Some(tag.clone());
    let digest = assets.digest.clone();

    let att_url = format!(
        "https://api.github.com/repos/{}/attestations/sha256:{}",
        repo, digest
    );
    let att_data = fetch_github_json_cached(
        &client,
        &att_url,
        gh_token,
        Some("application/vnd.github+json"),
    )
    .await?;

    let attestations = att_data["attestations"]
        .as_array()
        .ok_or_else(|| VerifyError::Decode {
            reason: "No attestations array".into(),
        })?;
    if attestations.is_empty() {
        return Err(VerifyError::Decode {
            reason: "Empty attestations".into(),
        });
    }

    let bundle_json =
        serde_json::to_string(&attestations[0]["bundle"]).map_err(|e| VerifyError::Decode {
            reason: format!("Bundle serialize: {}", e),
        })?;

    let sigstore_verified = verify_sigstore_bundle(&bundle_json, repo, &assets.deployment).await;
    match &sigstore_verified {
        Ok(true) => log::info!(
            "[sigstore] Bundle signature VERIFIED for {}@{}",
            repo,
            &digest[..16]
        ),
        Ok(false) => log::warn!(
            "[sigstore] Bundle verification FAILED for {}@{}",
            repo,
            &digest[..16]
        ),
        Err(e) => log::warn!("[sigstore] Verification error for {}: {}", repo, e),
    }

    // Only the signed predicate is trusted for the verdict; the deployment file is unsigned.
    let envelope = &attestations[0]["bundle"]["dsseEnvelope"];
    let payload_b64 = envelope["payload"]
        .as_str()
        .ok_or_else(|| VerifyError::Decode {
            reason: "No payload in DSSE envelope".into(),
        })?;
    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(payload_b64)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Invalid base64 in DSSE payload: {}", e),
        })?;
    let payload: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|e| VerifyError::Decode {
            reason: format!("Invalid DSSE payload JSON: {}", e),
        })?;

    let subject_digest_matches = dsse_subject_digest_matches(&payload, &digest);
    let pred = &payload["predicate"];
    let predicate_matches = deployment_matches(pred, &live);
    log::info!(
        "[sigstore] {}@{} signed predicate match={} subject_digest_match={}",
        tag,
        &digest[..16],
        predicate_matches,
        subject_digest_matches
    );

    let bundle_ok = sigstore_verified.ok();
    result.sigstore_workflow_sha = match bundle_ok {
        Some(true) => serde_json::from_str::<serde_json::Value>(&bundle_json)
            .ok()
            .and_then(|bundle| bundle_fulcio_string(&bundle, FULCIO_GITHUB_WORKFLOW_SHA_SUFFIX)),
        _ => None,
    };

    result.sigstore_bundle_verified = match bundle_ok {
        Some(true) => Some(true),
        Some(false) => Some(false),
        None => None,
    };

    // When no signed release matched the live enclave, the verdict stays false whatever the
    // fallback release's bundle says.
    result.sigstore_match = if matched {
        decide_sigstore_match(bundle_ok, subject_digest_matches, predicate_matches)
    } else {
        Some(false)
    };
    result.release_digest = Some(digest);

    if let Some(config_b64) = pred["config"].as_str() {
        if let Ok(config_bytes) = base64::engine::general_purpose::STANDARD.decode(config_b64) {
            let config_str = String::from_utf8_lossy(&config_bytes).into_owned();
            result.deployment_config = Some(config_str.clone());
            let images = extract_config_images(&config_str);
            if !images.is_empty() {
                let images_ok = verify_tinfoil_images(&images).await;
                result.images_verified = images_ok;
                result.config_images = Some(images);
            }
        }
    }

    Ok(())
}

pub(crate) fn validate_release_sha256(value: &str) -> Result<String, VerifyError> {
    if value.len() != 64 || !value.is_ascii() || !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(VerifyError::Decode {
            reason: format!(
                "Release hash is not a 64-char hex SHA-256 (got {} chars): {:?}",
                value.chars().count(),
                value.chars().take(16).collect::<String>()
            ),
        });
    }
    Ok(value.to_ascii_lowercase())
}

pub(crate) fn extract_config_images(config: &str) -> Vec<String> {
    fn collect(value: &serde_norway::Value, images: &mut Vec<String>) {
        match value {
            serde_norway::Value::Mapping(mapping) => {
                for (key, value) in mapping {
                    if key.as_str() == Some("image") {
                        if let Some(image) = value.as_str() {
                            images.push(image.trim().to_string());
                        }
                    }
                    collect(value, images);
                }
            }
            serde_norway::Value::Sequence(sequence) => {
                for value in sequence {
                    collect(value, images);
                }
            }
            _ => {}
        }
    }

    let Ok(document) = serde_norway::from_str::<serde_norway::Value>(config) else {
        return Vec::new();
    };
    let mut images = Vec::new();
    collect(&document, &mut images);
    images
}

pub(crate) fn all_images_are_digest_pinned(images: &[String]) -> bool {
    !images.is_empty()
        && images.iter().all(|image| {
            crate::registry::parse_image_digest_ref(image)
                .map(|parsed| {
                    !parsed
                        .digest
                        .trim_start_matches("sha256:")
                        .chars()
                        .all(|character| character == '0')
                })
                .unwrap_or(false)
        })
}

pub(crate) async fn verify_tinfoil_images(images: &[String]) -> Option<bool> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;

    if images.is_empty() {
        return None;
    }
    if !all_images_are_digest_pinned(images) {
        return Some(false);
    }

    let mut all_ok = true;
    for img in images {
        match crate::registry::verify_image_digest(&client, img).await {
            Some(true) => {}
            _ => {
                log::warn!("[registry] Image NOT found: {}", img);
                all_ok = false;
            }
        }
    }

    Some(all_ok)
}

/// Clients verify this router enclave; the router verifies the model enclaves behind it, which
/// are not reachable from the public internet.
pub const TINFOIL_ROUTER_HOST: &str = "inference.tinfoil.sh";

#[derive(Debug, serde::Serialize)]
pub struct TinfoilModelRouteResult {
    pub router: TinfoilVerificationResult,
    pub model: String,
    pub enclave_host: Option<String>,
    pub predicates: Vec<String>,
    pub inference_served: Option<bool>,
    pub inference_status: Option<u16>,
    pub inference_error: Option<String>,
    pub inference_probe_skipped_reason: Option<String>,
    pub hpke_public_key: Option<String>,
    pub hpke_binds_report: Option<bool>,
    pub hpke_fetch_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admission: Option<RouterAdmission>,
}

/// From Tinfoil's unauthenticated model config: provider-stated metadata, not attested.
#[derive(Debug, Clone, Deserialize)]
struct TinfoilCatalogModel {
    #[serde(default, rename = "modelName")]
    model_name: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    repo: Option<String>,
}

const TINFOIL_CONFIG_MODELS_URL: &str = "https://api.tinfoil.sh/api/config/models";
const TINFOIL_CONFIG_MAX_BYTES: u64 = 4 * 1024 * 1024;
const TINFOIL_CONFIG_MAX_MODELS: usize = 1000;

type TinfoilModelConfigCache = Mutex<Option<Result<Vec<TinfoilCatalogModel>, String>>>;
static TINFOIL_MODEL_CONFIG_CACHE: OnceLock<TinfoilModelConfigCache> = OnceLock::new();

fn tinfoil_model_config_cache() -> &'static Mutex<Option<Result<Vec<TinfoilCatalogModel>, String>>>
{
    TINFOIL_MODEL_CONFIG_CACHE.get_or_init(|| Mutex::new(None))
}

async fn tinfoil_model_config() -> Result<Vec<TinfoilCatalogModel>, String> {
    if let Some(cached) = tinfoil_model_config_cache()
        .lock()
        .map_err(|_| "Tinfoil model config cache is poisoned".to_string())?
        .clone()
    {
        return cached;
    }

    let fetched = fetch_tinfoil_model_config().await;
    let mut guard = tinfoil_model_config_cache()
        .lock()
        .map_err(|_| "Tinfoil model config cache is poisoned".to_string())?;
    *guard = Some(fetched.clone());
    fetched
}

async fn fetch_tinfoil_model_config() -> Result<Vec<TinfoilCatalogModel>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        // No redirects: a redirected catalog must not be attributed to Tinfoil.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("Tinfoil model config client failed: {e}"))?;
    let resp = client
        .get(TINFOIL_CONFIG_MODELS_URL)
        .header("User-Agent", "attestation-verifier")
        .send()
        .await
        .map_err(|e| format!("Tinfoil model config fetch failed: {e}"))?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, TINFOIL_CONFIG_MAX_BYTES)
        .await
        .map_err(|e| format!("Tinfoil model config read failed: {e}"))?;
    crate::evidence::record_http_response(
        "provider-catalog-response",
        TINFOIL_CONFIG_MODELS_URL,
        status,
        &headers,
        &body,
    );
    if !(200..300).contains(&status) {
        return Err(format!("Tinfoil model config returned HTTP {status}"));
    }
    parse_catalog(&body)
}

fn catalog_entry<'a>(
    models: &'a [TinfoilCatalogModel],
    model: &str,
) -> Option<&'a TinfoilCatalogModel> {
    models
        .iter()
        .find(|entry| entry.model_name.as_deref() == Some(model))
}

fn parse_catalog(bytes: &[u8]) -> Result<Vec<TinfoilCatalogModel>, String> {
    let models: Vec<TinfoilCatalogModel> =
        serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if models.len() > TINFOIL_CONFIG_MAX_MODELS {
        return Err(format!(
            "catalog exceeds {} entries",
            TINFOIL_CONFIG_MAX_MODELS
        ));
    }
    Ok(models)
}

fn probe_plan_for(entry: Option<&TinfoilCatalogModel>) -> TinfoilProbePlan {
    let Some(entry) = entry else {
        return TinfoilProbePlan::default();
    };
    if entry.endpoint.as_deref() == Some("/redact") {
        return TinfoilProbePlan::DirectEnclave {
            host: format!(
                "{}.tinfoil.sh",
                entry.model_name.as_deref().unwrap_or_default()
            ),
            repo: entry.repo.clone(),
        };
    }
    TinfoilProbePlan::Router {
        endpoint: entry
            .endpoint
            .clone()
            .unwrap_or_else(|| "/v1/chat/completions".to_string()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TinfoilProbePlan {
    Router { endpoint: String },
    DirectEnclave { host: String, repo: Option<String> },
}

impl Default for TinfoilProbePlan {
    fn default() -> Self {
        Self::Router {
            endpoint: "/v1/chat/completions".to_string(),
        }
    }
}

pub const BILLABLE_PROBE_DISABLED_REASON: &str =
    "Billable inference probe not enabled (needs TINFOIL_BILLABLE_PROBES=1)";

/// `/v1/decisions` and the `/redact` enclave API are priced per request, so they are probed
/// only with TINFOIL_BILLABLE_PROBES=1.
static BILLABLE_PROBES_ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var("TINFOIL_BILLABLE_PROBES").ok().as_deref() == Some("1"));

pub(crate) fn billable_probes_enabled() -> bool {
    *BILLABLE_PROBES_ENABLED
}

const BILLABLE_ROUTER_PROBE_ENDPOINTS: &[&str] = &[
    "/v1/decisions",
    "/v1/embeddings",
    "/v1/audio/transcriptions",
    "/v1/audio/speech",
    "/v1/realtime",
];

fn router_probe_is_billable(endpoint: &str) -> bool {
    BILLABLE_ROUTER_PROBE_ENDPOINTS.contains(&endpoint)
}

pub(crate) fn billable_probe_skip(billable: bool, gate_enabled: bool) -> Option<&'static str> {
    (billable && !gate_enabled).then_some(BILLABLE_PROBE_DISABLED_REASON)
}

pub async fn tinfoil_probe_plan(model: &str) -> TinfoilProbePlan {
    let models = match tinfoil_model_config().await {
        Ok(models) => models,
        Err(error) => {
            log::info!(
                "[tinfoil] model config unavailable for {}: {}",
                model,
                error
            );
            return TinfoilProbePlan::default();
        }
    };
    probe_plan_for(catalog_entry(&models, model))
}

pub async fn verify_model_route(
    model: &str,
    api_key: Option<&str>,
    policy: &Policy,
    router_repo: Option<&str>,
    probe_endpoint: &str,
) -> Result<TinfoilModelRouteResult, VerifyError> {
    let mut router = verify(TINFOIL_ROUTER_HOST, true, policy, router_repo).await?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // Credential-bearing probes and identity fetches never follow redirects.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;

    let (mut hpke_public_key, mut hpke_binds_report, mut hpke_fetch_error) =
        fetch_and_bind_hpke_key(&client, &router).await;

    // The quote and the key config are separate fetches, so an EHBP key rotation between them
    // gives a false mismatch; retry once with a fresh pair.
    if hpke_binds_report == Some(false) {
        if let Ok(fresh_router) = verify(TINFOIL_ROUTER_HOST, true, policy, router_repo).await {
            let (key, binds, error) = fetch_and_bind_hpke_key(&client, &fresh_router).await;
            // Only a fresh positive binding clears the mismatch; an indeterminate retry does not.
            if binds == Some(true) {
                router = fresh_router;
                hpke_public_key = key;
                hpke_binds_report = binds;
                hpke_fetch_error = error;
            }
        }
    }

    let billable_skip = billable_probe_skip(
        router_probe_is_billable(probe_endpoint),
        billable_probes_enabled(),
    );
    let inference_probe_skipped_reason = api_key
        .filter(|key| !key.is_empty())
        .and(billable_skip)
        .map(str::to_string);
    let (inference_served, inference_status, inference_error, enclave_host, predicates) =
        match api_key {
            Some(key) if !key.is_empty() && billable_skip.is_none() => {
                probe_inference_route(&client, model, key, probe_endpoint).await
            }
            _ => (None, None, None, None, Vec::new()),
        };

    let router_bundle_verified =
        router.sigstore_match == Some(true) && router.sigstore_bundle_verified == Some(true);
    let router_commit = router.sigstore_workflow_sha.clone();
    let admission = match verify_router_admission(
        &client,
        model,
        router_bundle_verified,
        router_commit,
        router.deployment_config.as_deref(),
        policy,
    )
    .await
    {
        Ok(mut admission) => {
            admission
                .confirm_replica_listing(router_report_data(&router))
                .await;
            Some(admission)
        }
        Err(e) => {
            log::warn!(
                "[tinfoil] router admission evidence for {} failed: {}",
                model,
                e
            );
            Some(RouterAdmission::failed(format!(
                "admission_check_error: {e}"
            )))
        }
    };

    Ok(TinfoilModelRouteResult {
        router,
        model: model.to_string(),
        enclave_host,
        predicates,
        inference_served,
        inference_status,
        inference_error,
        inference_probe_skipped_reason,
        hpke_public_key,
        hpke_binds_report,
        hpke_fetch_error,
        admission,
    })
}

#[derive(Debug, serde::Serialize)]
pub struct TinfoilDirectEnclaveResult {
    pub host: String,
    pub enclave: TinfoilVerificationResult,
    pub model: String,
    pub repo: Option<String>,
    pub inference_served: Option<bool>,
    pub inference_status: Option<u16>,
    pub inference_error: Option<String>,
    pub inference_probe_skipped_reason: Option<String>,
    pub probe_tls_fingerprint: Option<String>,
    pub probe_tls_matches_report: Option<bool>,
    pub probe_tls_note: Option<String>,
}

fn probe_tls_binding(
    fingerprint: Option<&str>,
    attested: Option<&str>,
    probe_served: Option<bool>,
    probe_error: Option<&str>,
    probe_not_run_reason: Option<&str>,
) -> (Option<bool>, Option<String>) {
    match fingerprint {
        Some(fingerprint) => match attested {
            Some(attested) => (Some(fingerprint == attested), None),
            None => (
                None,
                Some("the verified quote's report_data does not bind a TLS key".to_string()),
            ),
        },
        None => {
            let note = if probe_served.is_some() {
                "the probe connection did not expose its peer certificate".to_string()
            } else if let Some(error) = probe_error {
                format!("inference probe transport failed: {error}")
            } else if let Some(reason) = probe_not_run_reason {
                format!("inference probe was not run ({reason})")
            } else {
                "inference probe was not run (TINFOIL_API_KEY not configured)".to_string()
            };
            (None, Some(note))
        }
    }
}

pub async fn verify_direct_enclave_model(
    model: &str,
    host: &str,
    api_key: Option<&str>,
    policy: &Policy,
    repo: Option<&str>,
) -> Result<TinfoilDirectEnclaveResult, VerifyError> {
    // Validate the untrusted catalog host before `verify` makes the first requests to it.
    enclave_probe_url(host, "/redact").map_err(|reason| VerifyError::Network { reason })?;

    let enclave = verify(host, true, policy, repo).await?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        // Credential-bearing probes never follow redirects.
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(true)
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;

    let billable_skip = billable_probe_skip(true, billable_probes_enabled());
    let inference_probe_skipped_reason = api_key
        .filter(|key| !key.is_empty())
        .and(billable_skip)
        .map(str::to_string);
    let probe = match api_key {
        Some(key) if !key.is_empty() && billable_skip.is_none() => {
            probe_direct_enclave(&client, host, model, key, "/redact").await
        }
        _ => DirectEnclaveProbe::default(),
    };

    // The TLS key of the connection that answered the probe must equal the key bound in the
    // quote; a hardware report plus plain HTTPS does not prove the attested enclave served it.
    let (probe_tls_matches_report, probe_tls_note) = probe_tls_binding(
        probe.tls_fingerprint.as_deref(),
        attested_tls_key_fp(&enclave),
        probe.served,
        probe.error.as_deref(),
        inference_probe_skipped_reason.as_deref(),
    );

    Ok(TinfoilDirectEnclaveResult {
        host: host.to_string(),
        enclave,
        model: model.to_string(),
        repo: repo.map(str::to_string),
        inference_served: probe.served,
        inference_status: probe.status,
        inference_error: probe.error,
        inference_probe_skipped_reason,
        probe_tls_fingerprint: probe.tls_fingerprint,
        probe_tls_matches_report,
        probe_tls_note,
    })
}

#[derive(Debug, Default)]
struct DirectEnclaveProbe {
    served: Option<bool>,
    status: Option<u16>,
    error: Option<String>,
    tls_fingerprint: Option<String>,
}

async fn probe_direct_enclave(
    client: &reqwest::Client,
    host: &str,
    model: &str,
    api_key: &str,
    path: &str,
) -> DirectEnclaveProbe {
    let url = match enclave_probe_url(host, path) {
        Ok(url) => url,
        Err(reason) => {
            return DirectEnclaveProbe {
                error: Some(reason),
                ..DirectEnclaveProbe::default()
            }
        }
    };
    let payload = serde_json::json!({ "text": "ping" });

    for attempt in 0..3 {
        let resp = match client
            .post(url.clone())
            .bearer_auth(api_key)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                log::warn!("[tinfoil] direct-enclave probe failed for {model} on {host}: {e}");
                return DirectEnclaveProbe {
                    error: Some(e.to_string()),
                    ..DirectEnclaveProbe::default()
                };
            }
        };

        let status = resp.status().as_u16();
        let peer_leaf = resp
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|info| info.peer_certificate())
            .map(|der| der.to_vec());
        let tls_fingerprint = peer_leaf
            .as_deref()
            .and_then(|leaf| crate::tls::certificate_public_key_fp(leaf).ok());
        if let Some(leaf) = peer_leaf.as_deref() {
            crate::evidence::record_bytes(
                "tls-leaf-certificate",
                "application/pkix-cert",
                Some(url.as_str()),
                leaf,
                std::collections::BTreeMap::from([
                    ("host".to_string(), host.to_string()),
                    ("source".to_string(), "direct-enclave-probe".to_string()),
                    ("captured_at".to_string(), chrono::Utc::now().to_rfc3339()),
                ]),
            );
        }
        let headers = resp.headers().clone();
        let body = crate::evidence::bounded_response_body(resp, 1024 * 1024)
            .await
            .unwrap_or_default();
        crate::evidence::record_http_response_with_method(
            "provider-inference-probe-response",
            url.as_str(),
            "POST",
            status,
            &headers,
            &body,
        );

        if attempt < 2 && (status == 429 || status >= 500) {
            let delay = Duration::from_secs(if attempt == 0 { 3 } else { 8 });
            tokio::time::sleep(delay).await;
            continue;
        }

        let served = (200..300).contains(&status);
        let error = (!served).then(|| format!("HTTP {status}"));
        return DirectEnclaveProbe {
            served: Some(served),
            status: Some(status),
            error,
            tls_fingerprint,
        };
    }

    unreachable!("direct-enclave probe loop returns on the final attempt")
}

/// report_data is a hex string; the first 32 bytes bind the TLS key, the
/// second 32 bytes bind the EHBP HPKE public key.
fn router_report_data(router: &TinfoilVerificationResult) -> Option<&str> {
    router
        .snp
        .as_ref()
        .map(|s| s.report_data.as_str())
        .or_else(|| router.tdx.as_ref().map(|t| t.report_data.as_str()))
}

fn attested_tls_key_fp(result: &TinfoilVerificationResult) -> Option<&str> {
    router_report_data(result).and_then(|report_data| report_data.get(..64))
}

async fn fetch_and_bind_hpke_key(
    client: &reqwest::Client,
    router: &TinfoilVerificationResult,
) -> (Option<String>, Option<bool>, Option<String>) {
    let url = format!("https://{}/.well-known/hpke-keys", TINFOIL_ROUTER_HOST);
    let resp = match client.get(&url).send().await {
        Ok(resp) => resp,
        Err(e) => {
            log::warn!("[tinfoil] HPKE key config fetch failed: {}", e);
            return (None, None, Some(e.to_string()));
        }
    };
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = match crate::evidence::bounded_response_body(resp, 64 * 1024).await {
        Ok(body) => body,
        Err(e) => return (None, None, Some(e.to_string())),
    };
    crate::evidence::record_http_response(
        "provider-ehbp-keys-response",
        &url,
        status,
        &headers,
        &body,
    );
    if !(200..300).contains(&status) {
        return (None, None, Some(format!("HTTP {}", status)));
    }
    let key = hpke_pubkey_from_key_config(&body);
    let binds = match (&key, router_report_data(router)) {
        (Some(key), Some(report_data)) => Some(
            report_data
                .get(64..128)
                .is_some_and(|slot| slot.eq_ignore_ascii_case(key)),
        ),
        _ => None,
    };
    (key, binds, None)
}

/// RFC 9458 key config: key_id || kem_id || public_key || cipher_suites_len || cipher_suites.
/// Tinfoil's EHBP spec requires KEM 0x0020 (X25519) and exactly one suite, HKDF-SHA256 (0x0001)
/// with AES-256-GCM (0x0002); trailing configs are ignored.
pub(crate) fn hpke_pubkey_from_key_config(config: &[u8]) -> Option<String> {
    const X25519_KEM: [u8; 2] = [0x00, 0x20];
    // 1 (key_id) + 2 (kem_id) + 32 (key) + 2 (cipher_suites len)
    // + 4 (one suite: kdf || aead) = 41
    const FIRST_CONFIG_LEN: usize = 41;
    if config.len() < FIRST_CONFIG_LEN || config[1..3] != X25519_KEM {
        return None;
    }
    let suites_len = u16::from_be_bytes([config[35], config[36]]) as usize;
    if suites_len != 4 {
        return None;
    }
    if config[37..41] != [0x00, 0x01, 0x00, 0x02] {
        return None;
    }
    Some(hex::encode(&config[3..35]))
}

#[allow(clippy::type_complexity)]
fn probe_payload(model: &str, endpoint: &str) -> serde_json::Value {
    match endpoint {
        "/v1/embeddings" => serde_json::json!({ "model": model, "input": "ping" }),
        "/v1/audio/speech" => serde_json::json!({
            "model": model,
            "input": "hi",
            "voice": speech_probe_voice(model),
        }),
        "/v1/decisions" => serde_json::json!({
            "model": model,
            "input": "ping",
            "questions": [{
                "type": "predicate",
                "name": "probe",
                "instructions": "Is this text a greeting?",
            }],
        }),
        _ => serde_json::json!({
            "model": model,
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 1,
            "stream": false,
        }),
    }
}

/// Each TTS model accepts only its own preset voices.
fn speech_probe_voice(model: &str) -> &'static str {
    match model {
        "voxtral-tts" => "neutral_male",
        _ => "ryan",
    }
}

fn silent_wav() -> Vec<u8> {
    const RATE: u32 = 16_000;
    const DATA_LEN: u32 = RATE; // RATE / 2 samples x 2 bytes
    let mut wav = Vec::with_capacity(44 + DATA_LEN as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + DATA_LEN).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&RATE.to_le_bytes());
    wav.extend_from_slice(&(RATE * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&DATA_LEN.to_le_bytes());
    wav.resize(44 + DATA_LEN as usize, 0);
    wav
}

fn transcription_form(model: &str) -> (String, Vec<u8>) {
    const BOUNDARY: &str = "ci-attestation-probe";
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\n{model}\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"probe.wav\"\r\n\
         Content-Type: audio/wav\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(&silent_wav());
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={BOUNDARY}"), body)
}

fn probe_served(endpoint: &str, status: u16) -> bool {
    if endpoint == "/v1/realtime" {
        status == 101
    } else {
        (200..300).contains(&status)
    }
}

fn probe_request(
    client: &reqwest::Client,
    url: &reqwest::Url,
    model: &str,
    endpoint: &str,
) -> Result<reqwest::RequestBuilder, String> {
    use reqwest::header::{CONNECTION, CONTENT_TYPE, UPGRADE};
    Ok(match endpoint {
        "/v1/audio/transcriptions" => {
            let (content_type, body) = transcription_form(model);
            client
                .post(url.clone())
                .header(CONTENT_TYPE, content_type)
                .body(body)
        }
        "/v1/realtime" => {
            let http1 = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::none())
                .http1_only()
                .build()
                .map_err(|e| e.to_string())?;
            let mut url = url.clone();
            url.query_pairs_mut().append_pair("model", model);
            let key: [u8; 16] = rand::random();
            http1
                .get(url)
                .header(CONNECTION, "Upgrade")
                .header(UPGRADE, "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header(
                    "Sec-WebSocket-Key",
                    base64::engine::general_purpose::STANDARD.encode(key),
                )
        }
        _ => client
            .post(url.clone())
            .json(&probe_payload(model, endpoint)),
    })
}

/// The only paths the Tinfoil API key is ever sent to. Catalog-supplied endpoints are
/// untrusted, so anything else is refused before a request is built.
const CREDENTIAL_PROBE_PATHS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/decisions",
    "/v1/embeddings",
    "/v1/audio/transcriptions",
    "/v1/audio/speech",
    "/v1/realtime",
    "/redact",
];

/// Concatenated raw, an endpoint could rehost the request (`@evil.example/x`,
/// `//evil.example/x`) and leak the bearer key, so the joined URL must stay on the router origin.
fn router_probe_url(endpoint: &str) -> Result<reqwest::Url, String> {
    if !CREDENTIAL_PROBE_PATHS.contains(&endpoint) {
        return Err(format!(
            "catalog endpoint {endpoint:?} is not an allowlisted Tinfoil probe path"
        ));
    }
    let origin = reqwest::Url::parse(&format!("https://{TINFOIL_ROUTER_HOST}/"))
        .map_err(|e| format!("Tinfoil router origin is not a valid URL: {e}"))?;
    let url = origin.join(endpoint).map_err(|e| {
        format!("catalog endpoint {endpoint:?} does not join onto the router origin: {e}")
    })?;
    if url.scheme() != origin.scheme()
        || url.host_str() != origin.host_str()
        || url.port_or_known_default() != origin.port_or_known_default()
    {
        return Err(format!(
            "catalog endpoint {endpoint:?} does not stay on the {TINFOIL_ROUTER_HOST} origin"
        ));
    }
    Ok(url)
}

/// The host is untrusted catalog input: only a single `[a-z0-9-]` label under tinfoil.sh is
/// accepted, before any request or credential is built.
fn enclave_probe_url(host: &str, path: &str) -> Result<reqwest::Url, String> {
    if !CREDENTIAL_PROBE_PATHS.contains(&path) {
        return Err(format!(
            "probe path {path:?} is not an allowlisted Tinfoil probe path"
        ));
    }
    let enclave_host_label_ok = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let label = host.strip_suffix(".tinfoil.sh").unwrap_or_default();
    if !enclave_host_label_ok(label) {
        return Err(format!(
            "catalog enclave host {host:?} is not a <model>.tinfoil.sh enclave host"
        ));
    }
    let url = reqwest::Url::parse(&format!("https://{host}{path}"))
        .map_err(|e| format!("enclave probe URL for {host:?} is not valid: {e}"))?;
    // `Url` normalization could hide userinfo or an explicit port in the raw host, so the
    // parsed host must equal the raw host exactly.
    if url.host_str() != Some(host) || url.scheme() != "https" || url.port().is_some() {
        return Err(format!(
            "catalog enclave host {host:?} is not a <model>.tinfoil.sh enclave host"
        ));
    }
    Ok(url)
}

async fn probe_inference_route(
    client: &reqwest::Client,
    model: &str,
    api_key: &str,
    endpoint: &str,
) -> (
    Option<bool>,
    Option<u16>,
    Option<String>,
    Option<String>,
    Vec<String>,
) {
    let url = match router_probe_url(endpoint) {
        Ok(url) => url,
        Err(reason) => return (None, None, Some(reason), None, Vec::new()),
    };

    for attempt in 0..3 {
        let request = match probe_request(client, &url, model, endpoint) {
            Ok(request) => request,
            Err(e) => return (None, None, Some(e), None, Vec::new()),
        };
        let resp = match request.bearer_auth(api_key).send().await {
            Ok(resp) => resp,
            Err(e) => {
                log::warn!(
                    "[tinfoil] Inference route probe failed for {}: {}",
                    model,
                    e
                );
                return (None, None, Some(e.to_string()), None, Vec::new());
            }
        };

        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let enclave_host: Option<String> = headers
            .get("tinfoil-enclave")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let predicates: Vec<String> = headers
            .get_all("tinfoil-pt")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        let body = if status == 101 {
            Vec::new()
        } else {
            crate::evidence::bounded_response_body(resp, 1024 * 1024)
                .await
                .unwrap_or_default()
        };
        let method = if endpoint == "/v1/realtime" {
            "GET"
        } else {
            "POST"
        };
        crate::evidence::record_http_response_with_method(
            "provider-inference-probe-response",
            url.as_str(),
            method,
            status,
            &headers,
            &body,
        );

        if attempt < 2 && (status == 429 || status >= 500) {
            let delay = std::time::Duration::from_secs(if attempt == 0 { 3 } else { 8 });
            tokio::time::sleep(delay).await;
            continue;
        }

        let mut disclosure = format!(
            "tinfoil-enclave: {}\n",
            enclave_host.as_deref().unwrap_or("")
        );
        for predicate in &predicates {
            disclosure.push_str(&format!("tinfoil-pt: {}\n", predicate));
        }
        crate::evidence::record_bytes(
            "provider-inference-route-headers",
            "text/plain; charset=utf-8",
            Some(url.as_str()),
            disclosure.as_bytes(),
            std::collections::BTreeMap::from([("model".to_string(), model.to_string())]),
        );

        let served = probe_served(endpoint, status);
        let error = (!served).then(|| format!("HTTP {}", status));
        return (Some(served), Some(status), error, enclave_host, predicates);
    }

    unreachable!("probe loop returns on the final attempt")
}

/// The `sigstore` crate does not verify the transparency log's Merkle inclusion proof or the
/// signed entry timestamp (SET).
pub(crate) async fn verify_sigstore_bundle(
    bundle_json: &str,
    repo: &str,
    artifact_content: &[u8],
) -> Result<bool, VerifyError> {
    use sigstore::bundle::verify::policy::{
        AllOf, GitHubWorkflowRepository, OIDCIssuer, SingleX509ExtPolicy,
    };
    use sigstore::bundle::verify::Verifier;
    use sigstore::bundle::Bundle;

    let bundle: Bundle = serde_json::from_str(bundle_json).map_err(|e| VerifyError::Decode {
        reason: format!("Failed to parse Sigstore bundle: {}", e),
    })?;

    let verifier = Verifier::production()
        .await
        .map_err(|e| VerifyError::Decode {
            reason: format!("Failed to create Sigstore verifier: {}", e),
        })?;

    let issuer = OIDCIssuer::new("https://token.actions.githubusercontent.com");
    let repository = GitHubWorkflowRepository::new(repo);
    let policy = AllOf::new(vec![
        &issuer as &dyn sigstore::bundle::verify::policy::VerificationPolicy,
        &repository as &dyn sigstore::bundle::verify::policy::VerificationPolicy,
    ])
    .expect("AllOf policy construction");

    let cursor = std::io::Cursor::new(artifact_content);
    match verifier.verify(cursor, bundle, &policy, true).await {
        Ok(()) => {
            log::info!("[sigstore] Bundle signature verified for {}", repo);
            Ok(true)
        }
        Err(e) => {
            log::warn!("[sigstore] Bundle verification failed for {}: {}", repo, e);
            Ok(false)
        }
    }
}

struct VerifiedEndorsementFetch {
    endorsements: Arc<crate::snp::VerifiedPlatformEndorsements>,
    artifact: AssetFetch,
    attestation_url: String,
    bundle_json: String,
}

impl VerifiedEndorsementFetch {
    fn record(&self) {
        self.artifact
            .meta
            .record("platform-endorsements-artifact", &self.artifact.bytes);
        crate::evidence::record_text(
            "platform-endorsements-attestation",
            "application/vnd.sigstore.bundle+json",
            Some(&self.attestation_url),
            &self.bundle_json,
            std::collections::BTreeMap::from([("tag".to_string(), self.endorsements.tag.clone())]),
        );
    }
}

/// Resolved once per process; a failure is memoized too, so a run makes one fetch attempt.
pub(crate) async fn tinfoil_platform_endorsement(
    policy: &crate::policy::SnpPolicy,
) -> crate::snp::PlatformEndorsement {
    if !policy.tinfoil_platform_endorsements {
        return crate::snp::PlatformEndorsement::NotApplicable;
    }
    enum Resolution {
        Verified(Arc<VerifiedEndorsementFetch>),
        Unavailable(String),
    }
    impl Clone for Resolution {
        fn clone(&self) -> Self {
            match self {
                Resolution::Verified(fetch) => Resolution::Verified(Arc::clone(fetch)),
                Resolution::Unavailable(reason) => Resolution::Unavailable(reason.clone()),
            }
        }
    }
    static CELL: tokio::sync::OnceCell<Resolution> = tokio::sync::OnceCell::const_new();
    match CELL
        .get_or_init(|| async {
            match fetch_platform_endorsements().await {
                Ok(fetch) => Resolution::Verified(Arc::new(fetch)),
                Err(reason) => Resolution::Unavailable(reason),
            }
        })
        .await
        .clone()
    {
        Resolution::Verified(fetch) => {
            fetch.record();
            crate::snp::PlatformEndorsement::Verified(Arc::clone(&fetch.endorsements))
        }
        Resolution::Unavailable(reason) => crate::snp::PlatformEndorsement::Unavailable { reason },
    }
}

fn attestation_payload(attestation: &serde_json::Value) -> Option<Vec<u8>> {
    use base64::Engine;
    let payload_b64 = attestation["bundle"]["dsseEnvelope"]["payload"].as_str()?;
    base64::engine::general_purpose::STANDARD
        .decode(payload_b64)
        .ok()
}

fn endorsements_from_signed_payload(
    payload_bytes: &[u8],
    digest: &str,
    tag: &str,
) -> Result<Option<crate::snp::VerifiedPlatformEndorsements>, VerifyError> {
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(payload_bytes) else {
        return Ok(None);
    };
    if !dsse_subject_digest_matches(&payload, digest) {
        log::warn!("[sigstore] platform endorsements subject digest mismatch for {tag}");
        return Ok(None);
    }
    if payload["predicateType"].as_str() != Some(PLATFORM_ENDORSEMENTS_PREDICATE) {
        log::warn!(
            "[sigstore] platform endorsements predicate type {} != {PLATFORM_ENDORSEMENTS_PREDICATE}",
            payload["predicateType"]
        );
        return Ok(None);
    }
    Ok(Some(
        crate::snp::VerifiedPlatformEndorsements::from_signed_predicate(
            &payload["predicate"],
            tag,
        )?,
    ))
}

async fn fetch_platform_endorsements() -> Result<VerifiedEndorsementFetch, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        // Evidence fetch may carry a GitHub token: never follow redirects.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;

    let ambient_token = std::env::var("GITHUB_TOKEN")
        .ok()
        .or_else(|| std::env::var("GH_TOKEN").ok());
    let gh_token = github_token_for_repo(PLATFORM_ENDORSEMENTS_REPO, ambient_token.as_deref());

    let list = fetch_platform_release_tags(&client, gh_token)
        .await
        .map_err(|e| e.to_string())?;
    let Some(tag) = list.tags.first().cloned() else {
        log::warn!(
            "[sigstore] no platform-v* release of {PLATFORM_ENDORSEMENTS_REPO} on the newest \
             releases page"
        );
        return Err(format!(
            "no platform-v* release of {PLATFORM_ENDORSEMENTS_REPO} on the newest releases page"
        ));
    };

    let asset_url = format!(
        "https://github.com/{}/releases/download/{}/{}",
        PLATFORM_ENDORSEMENTS_REPO,
        tag.replace('+', "%2B"),
        PLATFORM_ENDORSEMENTS_ASSET
    );
    let Some(asset) =
        fetch_github_release_bytes_optional(&asset_url, 1024 * 1024, "source-release-artifact")
            .await
            .map_err(|e| e.to_string())?
    else {
        return Err(format!("platform endorsements asset missing on {tag}"));
    };

    let digest = {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(&asset.bytes))
    };

    let att_url = format!(
        "https://api.github.com/repos/{}/attestations/sha256:{}",
        PLATFORM_ENDORSEMENTS_REPO, digest
    );
    let att_data = fetch_github_json_cached(
        &client,
        &att_url,
        gh_token,
        Some("application/vnd.github+json"),
    )
    .await
    .map_err(|e| e.to_string())?;
    let attestations = att_data["attestations"]
        .as_array()
        .filter(|attestations| !attestations.is_empty())
        .ok_or_else(|| "no attestations for the platform endorsements digest".to_string())?;

    for attestation in attestations {
        let Some(payload_bytes) = attestation_payload(attestation) else {
            continue;
        };
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&payload_bytes) else {
            continue;
        };
        if payload["predicateType"].as_str() != Some(PLATFORM_ENDORSEMENTS_PREDICATE) {
            continue;
        }
        let bundle_json =
            serde_json::to_string(&attestation["bundle"]).map_err(|e| e.to_string())?;
        let verified =
            verify_sigstore_bundle(&bundle_json, PLATFORM_ENDORSEMENTS_REPO, &asset.bytes)
                .await
                .unwrap_or(false);
        if !verified {
            log::warn!("[sigstore] platform endorsements bundle did not verify for {tag}");
            continue;
        }
        // Subject digest and predicate type are checked against the signed payload, never the
        // unsigned response envelope.
        match endorsements_from_signed_payload(&payload_bytes, &digest, &tag) {
            Ok(Some(endorsements)) => {
                log::info!(
                    "[sigstore] platform endorsements {tag} verified ({} machines)",
                    endorsements.machine_count()
                );
                return Ok(VerifiedEndorsementFetch {
                    endorsements: Arc::new(endorsements),
                    artifact: asset,
                    attestation_url: att_url,
                    bundle_json,
                });
            }
            Ok(None) => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(format!(
        "no attestation bound and verified the platform endorsements asset on {tag}"
    ))
}

/// Fulcio extension OIDs (sigstore/fulcio docs/oid-info.md): .1.3 is the GitHub workflow SHA,
/// .1.5 the workflow repository. .1.1 to .1.6 hold a raw UTF-8 string, .1.8+ a DER UTF8String.
pub(crate) const FULCIO_GITHUB_WORKFLOW_SHA_SUFFIX: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 3];
#[cfg(test)]
const FULCIO_GITHUB_WORKFLOW_REPO_SUFFIX: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 5];

pub(crate) fn bundle_fulcio_string(
    bundle: &serde_json::Value,
    oid_suffix: &[u64],
) -> Option<String> {
    let leaf_der = bundle_leaf_certificate_der(bundle)?;
    cert_fulcio_string(&leaf_der, oid_suffix).unwrap_or_default()
}

/// GitHub returns two bundle layouts: v0.3 `verificationMaterial.certificate.rawBytes` and
/// v0.1/v0.2 `x509CertificateChain.certificates[0].rawBytes`.
fn bundle_leaf_certificate_der(bundle: &serde_json::Value) -> Option<Vec<u8>> {
    let material = &bundle["verificationMaterial"];
    let raw = material["certificate"]["rawBytes"].as_str().or_else(|| {
        material["x509CertificateChain"]["certificates"]
            .as_array()?
            .first()?["rawBytes"]
            .as_str()
    })?;
    base64::engine::general_purpose::STANDARD.decode(raw).ok()
}

pub(crate) fn cert_fulcio_string(
    leaf_der: &[u8],
    oid_suffix: &[u64],
) -> Result<Option<String>, VerifyError> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(leaf_der).map_err(|e| VerifyError::Decode {
            reason: format!("Sigstore leaf certificate is not parseable X.509: {e}"),
        })?;
    let oid = x509_parser::asn1_rs::Oid::from(oid_suffix).map_err(|e| VerifyError::Decode {
        reason: format!("Fulcio OID {oid_suffix:?} is not a valid OID: {e}"),
    })?;
    let Some(ext) = cert
        .get_extension_unique(&oid)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Sigstore leaf certificate extensions are malformed: {e}"),
        })?
    else {
        return Ok(None);
    };
    // DER first: a DER UTF8String body is itself valid UTF-8, so the raw
    // check must come second to avoid misreading tag+length bytes.
    if let Ok((rest, text)) =
        <x509_parser::asn1_rs::Utf8String as x509_parser::prelude::FromDer>::from_der(ext.value)
    {
        if rest.is_empty() {
            return Ok(Some(text.as_ref().to_string()));
        }
    }
    match std::str::from_utf8(ext.value) {
        Ok(text) => Ok(Some(text.to_string())),
        Err(e) => Err(VerifyError::Decode {
            reason: format!("Fulcio extension {oid_suffix:?} is not a UTF-8 string: {e}"),
        }),
    }
}

/// `verified`: the verified router measurement pins the model to a repository with a Sigstore-signed release
/// (backend measurement not observed) or to a registry project with a replica attested under this run's nonce.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RouterAdmission {
    pub verified: bool,
    /// From the verified bundle's Fulcio workflow-SHA extension, never from a release tag.
    pub router_commit: Option<String>,
    pub model_repo: Option<String>,
    pub model_project: Option<String>,
    pub replica: Option<crate::tinfoil_v3::ReplicaEvidence>,
    pub release_tag: Option<String>,
    pub release_digest: Option<String>,
    pub catalog_repo_mismatch: bool,
    /// `clean`, `absent` or `blocked:<detail>`; `None` when the guard was not reached.
    pub deployment_env_guard: Option<String>,
    pub failure_reason: Option<String>,
    pub router_model: Option<String>,
    /// `None` when no replica was attested.
    pub replica_listed: Option<bool>,
    pub replica_listing_gap: Option<String>,
}

impl RouterAdmission {
    fn unverified() -> Self {
        RouterAdmission {
            verified: false,
            router_commit: None,
            model_repo: None,
            model_project: None,
            replica: None,
            release_tag: None,
            release_digest: None,
            catalog_repo_mismatch: false,
            deployment_env_guard: None,
            failure_reason: None,
            router_model: None,
            replica_listed: None,
            replica_listing_gap: None,
        }
    }

    pub fn failed(reason: impl Into<String>) -> Self {
        RouterAdmission {
            failure_reason: Some(reason.into()),
            ..RouterAdmission::unverified()
        }
    }

    pub(crate) async fn confirm_replica_listing(&mut self, router_report_data: Option<&str>) {
        let (Some(model), Some(replica)) = (self.router_model.as_deref(), self.replica.as_ref())
        else {
            return;
        };
        // The first 32 bytes are the router's TLS key.
        let key = router_report_data.and_then(|data| data.get(..64));
        let listed = crate::tinfoil_v3::router_lists_replica(key, model, replica).await;
        self.replica_listed = Some(listed.is_ok());
        self.replica_listing_gap = listed.err();
    }
}

/// PPQ catalog ids carry a `private/` prefix that the router's config.yml keys do not.
pub(crate) fn router_admission_model_name(model: &str) -> &str {
    model.strip_prefix("private/").unwrap_or(model)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RouterModelPin {
    Repo(String),
    Project(String),
}

pub(crate) fn router_model_pin(
    config_yml: &[u8],
    model: &str,
) -> Result<Option<RouterModelPin>, VerifyError> {
    let document = serde_norway::from_slice::<serde_norway::Value>(config_yml).map_err(|e| {
        VerifyError::Decode {
            reason: format!("router config.yml is not parseable YAML: {e}"),
        }
    })?;
    let Some(entry) = document.get("models").and_then(|models| models.get(model)) else {
        return Ok(None);
    };
    let field = |key: &str| -> Result<Option<String>, VerifyError> {
        match entry.get(key) {
            None => Ok(None),
            Some(value) => {
                value
                    .as_str()
                    .map(|v| Some(v.to_string()))
                    .ok_or_else(|| VerifyError::Decode {
                        reason: format!("router config.yml models.{model}.{key} is not a string"),
                    })
            }
        }
    };
    match (field("repo")?, field("project")?) {
        (Some(repo), None) => Ok(Some(RouterModelPin::Repo(repo))),
        (None, Some(project)) => Ok(Some(RouterModelPin::Project(project))),
        (Some(_), Some(_)) => Err(VerifyError::Decode {
            reason: format!("router config.yml models.{model} names both a repo and a project"),
        }),
        (None, None) => Err(VerifyError::Decode {
            reason: format!("router config.yml models.{model} names neither a repo nor a project"),
        }),
    }
}

fn env_var_names(
    value: &serde_norway::Value,
    names: &mut Vec<String>,
    malformed: &mut Vec<String>,
) {
    // A YAML merge key could pull a guarded variable in from an anchor this scan never sees,
    // so any `<<` key is treated as malformed.
    let merge_key = serde_norway::Value::String("<<".to_string());
    match value {
        serde_norway::Value::Sequence(items) => {
            for item in items {
                match item {
                    serde_norway::Value::Mapping(entry) => {
                        let name_key = serde_norway::Value::String("name".to_string());
                        let value_key = serde_norway::Value::String("value".to_string());
                        if entry.contains_key(&merge_key) {
                            malformed.push("env entry uses a YAML merge key (<<)".to_string());
                        } else if entry.len() == 2
                            && entry.contains_key(&name_key)
                            && entry.contains_key(&value_key)
                        {
                            match entry.get(&name_key).and_then(|n| n.as_str()) {
                                Some(name) => names.push(name.to_string()),
                                None => malformed
                                    .push("env name/value entry has a non-string name".to_string()),
                            }
                        } else if entry.len() == 1 {
                            let (key, _) = entry.iter().next().unwrap();
                            if key == &name_key {
                                malformed.push(
                                    "env entry is a lone `name` key without `value`".to_string(),
                                );
                            } else if let Some(name) = key.as_str() {
                                names.push(name.to_string());
                            } else {
                                malformed.push("non-string env key".to_string());
                            }
                        } else {
                            malformed.push(
                                "env entry is a multi-key map (neither KEY: value nor name/value)"
                                    .to_string(),
                            );
                        }
                    }
                    serde_norway::Value::String(text) => {
                        let name = text.split('=').next().unwrap_or_default().trim();
                        if name.is_empty() {
                            malformed.push(format!("env entry {text:?} has no name"));
                        } else {
                            names.push(name.to_string());
                        }
                    }
                    _ => malformed.push("env entry is not a scalar or KEY: value map".to_string()),
                }
            }
        }
        serde_norway::Value::Mapping(entries) => {
            for (key, _) in entries {
                if key == &merge_key {
                    malformed.push("env mapping uses a YAML merge key (<<)".to_string());
                } else if let Some(name) = key.as_str() {
                    names.push(name.to_string());
                } else {
                    malformed.push("non-string env key".to_string());
                }
            }
        }
        serde_norway::Value::Null => {}
        _ => malformed.push("env is not a list or map".to_string()),
    }
}

/// `secrets` names are injected as variables by the deployer, so they are scanned like `env`.
/// Tagged values are descended into so a tag cannot hide an override.
fn collect_env_keys(value: &serde_norway::Value, found: &mut Vec<serde_norway::Value>) {
    match value {
        serde_norway::Value::Mapping(mapping) => {
            for (key, item) in mapping {
                if key.as_str() == Some("env") || key.as_str() == Some("secrets") {
                    found.push(item.clone());
                }
                collect_env_keys(item, found);
            }
        }
        serde_norway::Value::Sequence(items) => {
            for item in items {
                collect_env_keys(item, found);
            }
        }
        serde_norway::Value::Tagged(tagged) => collect_env_keys(&tagged.value, found),
        _ => {}
    }
}

/// `INIT_CONFIG_URL` replaces the router's model→repo map at runtime and `DEBUG` enables
/// non-production overrides, so either one, or anything malformed, denies admission credit.
pub(crate) fn deployment_env_guard(deployment_config: Option<&str>) -> String {
    let Some(config) = deployment_config else {
        return "absent".to_string();
    };
    let document = match serde_norway::from_str::<serde_norway::Value>(config) {
        Ok(document) => document,
        Err(e) => return format!("blocked: deployment config is not parseable YAML: {e}"),
    };
    let mut env_docs = Vec::new();
    collect_env_keys(&document, &mut env_docs);
    let mut names = Vec::new();
    let mut malformed = Vec::new();
    for env in &env_docs {
        env_var_names(env, &mut names, &mut malformed);
    }
    if !malformed.is_empty() {
        return format!("blocked: {}", malformed.join("; "));
    }
    let mut set = names
        .iter()
        .filter(|name| name.as_str() == "INIT_CONFIG_URL" || name.as_str() == "DEBUG")
        .cloned()
        .collect::<Vec<_>>();
    set.sort();
    set.dedup();
    if !set.is_empty() {
        return format!("blocked: deployment env sets {}", set.join(", "));
    }
    // "Nothing found" is not "proven absent": only a document with a `containers` section
    // can be certified clean.
    let has_containers = matches!(&document, serde_norway::Value::Mapping(mapping) if mapping
        .contains_key(serde_norway::Value::String("containers".to_string())));
    if has_containers {
        "clean".to_string()
    } else {
        "blocked: deployment config has no containers section".to_string()
    }
}

static ROUTER_CONFIG_CACHE: LazyLock<Mutex<HashMap<String, Arc<Vec<u8>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Only successes are cached: a transient failure must not deny admission credit to every
/// other router-served check in the run.
async fn router_config_at_commit(
    commit: &str,
) -> Result<Result<Arc<Vec<u8>>, String>, VerifyError> {
    if let Some(cached) = ROUTER_CONFIG_CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.get(commit).cloned())
    {
        return Ok(Ok(cached));
    }
    match fetch_router_config(commit).await {
        Ok(bytes) => {
            let result = Arc::new(bytes);
            if let Ok(mut cache) = ROUTER_CONFIG_CACHE.lock() {
                if cache.len() >= RELEASE_CACHE_BOUND {
                    cache.clear();
                }
                cache.insert(commit.to_string(), Arc::clone(&result));
            }
            Ok(Ok(result))
        }
        Err(reason) => Ok(Err(reason)),
    }
}

fn is_safe_source_commit(commit: &str) -> bool {
    commit.len() == 40
        && commit
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

const ROUTER_CONFIG_MAX_BYTES: u64 = 256 * 1024;

async fn fetch_router_config(commit: &str) -> Result<Vec<u8>, String> {
    if !is_safe_source_commit(commit) {
        return Err(format!(
            "router source commit {commit:?} is not a SHA-1 hex value"
        ));
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        // The pinned commit is the trust anchor: never follow a redirect onto another host.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("router config client failed: {e}"))?;
    let url = format!(
        "https://raw.githubusercontent.com/tinfoilsh/confidential-model-router/{commit}/config.yml"
    );
    let response = send_github_request_attempt(GithubQuota::ReleaseDownload, || {
        client
            .get(&url)
            .header("User-Agent", "attestation-verifier")
    })
    .await
    .map_err(|e| format!("router config.yml fetch failed: {e}"))?;
    let response = match response {
        Ok(response) => response,
        Err(status) => {
            return Err(format!("router config.yml fetch returned HTTP {status}"));
        }
    };
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = crate::evidence::bounded_response_body(response, ROUTER_CONFIG_MAX_BYTES)
        .await
        .map_err(|e| format!("router config.yml read failed: {e}"))?;
    crate::evidence::record_http_response(
        "source-provenance-response",
        &url,
        status,
        &headers,
        &body,
    );
    Ok(body)
}

const MAX_RELEASE_ATTEMPTS: usize = 3;

/// An existence proof that the repository publishes signed releases: which release the router
/// actually admits is a router-side decision this verifier does not observe.
async fn newest_verified_release(
    client: &reqwest::Client,
    model_repo: &str,
) -> Result<Option<(String, String)>, VerifyError> {
    let ambient_token = std::env::var("GITHUB_TOKEN")
        .ok()
        .or_else(|| std::env::var("GH_TOKEN").ok());
    let gh_token = github_token_for_repo(model_repo, ambient_token.as_deref());

    let list = fetch_release_candidate_tags(client, model_repo, gh_token).await?;
    newest_verified_release_in(
        model_repo,
        &list.tags,
        |tag| fetch_candidate_assets(model_repo, tag),
        |url| release_attestation(client, url, gh_token),
        |bundle_json, artifact| async move {
            verify_sigstore_bundle(&bundle_json, model_repo, &artifact).await
        },
    )
    .await
}

/// A 404 means the release was published before its attestation; the scan tries the next one.
async fn release_attestation(
    client: &reqwest::Client,
    url: String,
    token: Option<&str>,
) -> Result<Option<Arc<serde_json::Value>>, VerifyError> {
    match fetch_github_json_status(client, &url, token, Some("application/vnd.github+json")).await?
    {
        Ok(json) => Ok(Some(json)),
        Err(reqwest::StatusCode::NOT_FOUND) => Ok(None),
        Err(status) => Err(VerifyError::Network {
            reason: format!("GitHub request failed: {}", status),
        }),
    }
}

async fn newest_verified_release_in<F, FutF, L, FutL, V, FutV>(
    model_repo: &str,
    tags: &[String],
    mut fetch_assets: F,
    mut lookup: L,
    mut verify: V,
) -> Result<Option<(String, String)>, VerifyError>
where
    F: FnMut(String) -> FutF,
    FutF: std::future::Future<Output = Result<Option<CandidateAssets>, VerifyError>>,
    L: FnMut(String) -> FutL,
    FutL: std::future::Future<Output = Result<Option<Arc<serde_json::Value>>, VerifyError>>,
    V: FnMut(String, Arc<Vec<u8>>) -> FutV,
    FutV: std::future::Future<Output = Result<bool, VerifyError>>,
{
    let mut attempts = 0usize;
    for tag in tags.iter() {
        let Some(assets) = fetch_assets(tag.clone()).await? else {
            continue;
        };
        let att_url = format!(
            "https://api.github.com/repos/{}/attestations/sha256:{}",
            model_repo, assets.digest
        );
        let Some(att_data) = lookup(att_url).await? else {
            log::info!(
                "[sigstore] {} release {} has no attestation yet; trying the next candidate",
                model_repo,
                tag
            );
            continue;
        };
        let attestations =
            att_data["attestations"]
                .as_array()
                .ok_or_else(|| VerifyError::Decode {
                    reason: "No attestations array".into(),
                })?;
        let Some(bundle_value) = attestations.iter().find_map(|entry| entry.get("bundle")) else {
            continue;
        };
        if attempts >= MAX_RELEASE_ATTEMPTS {
            break;
        }
        attempts += 1;
        let bundle_json = serde_json::to_string(bundle_value).map_err(|e| VerifyError::Decode {
            reason: format!("Bundle serialize: {}", e),
        })?;
        // A verifier error (trust root unavailable, malformed bundle input)
        // propagates: evidence must not claim a check ran that did not.
        if !verify(bundle_json, Arc::clone(&assets.deployment)).await? {
            log::warn!(
                "[sigstore] {} release {} bundle did not verify; trying the next candidate",
                model_repo,
                tag
            );
            continue;
        }
        let payload_b64 = bundle_value["dsseEnvelope"]["payload"]
            .as_str()
            .ok_or_else(|| VerifyError::Decode {
                reason: "No payload in DSSE envelope".into(),
            })?;
        let payload_bytes = base64::engine::general_purpose::STANDARD
            .decode(payload_b64)
            .map_err(|e| VerifyError::Decode {
                reason: format!("Invalid base64 in DSSE payload: {}", e),
            })?;
        let payload: serde_json::Value =
            serde_json::from_slice(&payload_bytes).map_err(|e| VerifyError::Decode {
                reason: format!("Invalid DSSE payload JSON: {}", e),
            })?;
        if dsse_subject_digest_matches(&payload, &assets.digest) {
            return Ok(Some((tag.clone(), assets.digest.clone())));
        }
        log::warn!(
            "[sigstore] {} release {} signed a different digest; trying the next candidate",
            model_repo,
            tag
        );
    }
    Ok(None)
}
type NewestVerifiedReleaseCache = Mutex<HashMap<String, Arc<Option<(String, String)>>>>;
static NEWEST_VERIFIED_RELEASE_CACHE: LazyLock<NewestVerifiedReleaseCache> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

async fn verified_release_for(
    client: &reqwest::Client,
    model_repo: &str,
) -> Result<Option<(String, String)>, VerifyError> {
    if let Some(cached) = NEWEST_VERIFIED_RELEASE_CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.get(model_repo).cloned())
    {
        return Ok((*cached).clone());
    }
    let found = newest_verified_release(client, model_repo).await?;
    let result = Arc::new(found.clone());
    if let Ok(mut cache) = NEWEST_VERIFIED_RELEASE_CACHE.lock() {
        if cache.len() >= RELEASE_CACHE_BOUND {
            cache.clear();
        }
        cache.insert(model_repo.to_string(), result);
    }
    Ok(found)
}

pub(crate) async fn verify_router_admission(
    client: &reqwest::Client,
    model: &str,
    router_bundle_verified: bool,
    router_commit: Option<String>,
    deployment_config: Option<&str>,
    policy: &Policy,
) -> Result<RouterAdmission, VerifyError> {
    let mut admission = RouterAdmission::unverified();
    if !router_bundle_verified {
        admission.failure_reason = Some(
            "router_release_unverified: the router's signed release was not verified this run"
                .to_string(),
        );
        return Ok(admission);
    }
    // Evaluated before any network step so the evidence carries the guard outcome on early exits.
    admission.deployment_env_guard = Some(deployment_env_guard(deployment_config));
    let Some(commit) = router_commit else {
        admission.failure_reason = Some(
            "router_commit_extension_absent: the verified router release certificate carries no \
             GitHub-workflow-SHA extension, so the config.yml commit cannot be pinned"
                .to_string(),
        );
        return Ok(admission);
    };
    admission.router_commit = Some(commit.clone());
    // Only a full SHA-1 pins config.yml: a tag, short sha or branch is rejected.
    if !is_safe_source_commit(&commit) {
        admission.failure_reason = Some(format!(
            "router_config_unusable: router source commit {commit:?} is not a SHA-1 hex value"
        ));
        return Ok(admission);
    }

    let config = match router_config_at_commit(&commit).await? {
        Ok(bytes) => bytes,
        Err(reason) => {
            admission.failure_reason = Some(format!("router_config_unusable: {reason}"));
            return Ok(admission);
        }
    };

    // The router looks names up literally.
    let model_key = model;
    admission.router_model = Some(model_key.to_string());
    let repo = match router_model_pin(&config[..], model_key) {
        Ok(Some(RouterModelPin::Repo(repo))) => repo,
        Ok(Some(RouterModelPin::Project(project))) => {
            // The pinned project, not the gateway catalog, decides which replica configs are acceptable.
            admission.model_project = Some(project.clone());
            match crate::tinfoil_v3::verify_project_replica(model_key, &project, policy).await {
                Ok(replica) => {
                    admission.replica = Some(replica);
                    admission.verified = true;
                }
                Err(reason) => {
                    admission.failure_reason = Some(format!("replica_unverified: {reason}"));
                }
            }
            return Ok(admission);
        }
        Ok(None) => {
            admission.failure_reason = Some(format!(
                "model_not_in_router_map: config.yml at {commit} has no models.{model_key} entry"
            ));
            return Ok(admission);
        }
        Err(e) => {
            admission.failure_reason = Some(format!("router_config_unusable: {e}"));
            return Ok(admission);
        }
    };
    admission.model_repo = Some(repo.clone());

    // The public catalog is untrusted and disagrees with config.yml for some models, so a
    // mismatch is recorded but is never a failure.
    if let Ok(models) = tinfoil_model_config().await {
        if let Some(entry) = catalog_entry(&models, model_key) {
            if let Some(catalog_repo) = entry.repo.as_deref() {
                admission.catalog_repo_mismatch = catalog_repo != repo;
            }
        }
    }

    match verified_release_for(client, &repo).await? {
        Some((tag, digest)) => {
            admission.release_tag = Some(tag);
            admission.release_digest = Some(digest);
            admission.verified = true;
        }
        None => {
            admission.failure_reason = Some(format!(
                "model_repo_release_unverified: no Sigstore-verified release found for {repo}"
            ));
        }
    }
    Ok(admission)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_pin(config_yml: &[u8], model: &str) -> Result<Option<String>, VerifyError> {
        Ok(match router_model_pin(config_yml, model)? {
            Some(RouterModelPin::Repo(repo)) => Some(repo),
            _ => None,
        })
    }

    fn release_list_body(tags: &[&str]) -> String {
        let releases: Vec<serde_json::Value> = tags
            .iter()
            .enumerate()
            .map(|(index, tag)| {
                serde_json::json!({
                    "tag_name": tag,
                    "published_at": format!("2026-11-{:02}T00:00:00Z", 22 - index),
                    "draft": false,
                    "prerelease": false,
                    "assets": [{"name": "tinfoil.hash"}, {"name": "tinfoil-deployment.json"}],
                })
            })
            .collect();
        serde_json::to_string(&releases).unwrap()
    }

    fn spawn_scripted_http(
        respond: impl Fn(usize, &str) -> (&'static str, Vec<(&'static str, String)>, String)
            + Send
            + 'static,
    ) -> std::net::SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for (n, stream) in listener.incoming().enumerate() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 8192];
                let read = std::io::Read::read(&mut stream, &mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..read]).to_string();
                let (status, headers, body) = respond(n + 1, &head);
                let mut response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (name, value) in &headers {
                    response.push_str(name);
                    response.push_str(": ");
                    response.push_str(value);
                    response.push_str("\r\n");
                }
                response.push_str("\r\n");
                response.push_str(&body);
                let _ = std::io::Write::write_all(&mut stream, response.as_bytes());
            }
        });
        addr
    }

    #[test]
    fn github_rate_limited_distinguishes_quota_from_plain_forbidden() {
        let mut exhausted = reqwest::header::HeaderMap::new();
        exhausted.insert("x-ratelimit-remaining", "0".parse().unwrap());
        assert!(github_rate_limited(
            reqwest::StatusCode::FORBIDDEN,
            &exhausted
        ));
        assert!(github_rate_limited(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            &reqwest::header::HeaderMap::new()
        ));
        let mut retry_after = reqwest::header::HeaderMap::new();
        retry_after.insert(reqwest::header::RETRY_AFTER, "60".parse().unwrap());
        assert!(github_rate_limited(
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            &retry_after
        ));

        let mut remaining = reqwest::header::HeaderMap::new();
        remaining.insert("x-ratelimit-remaining", "59".parse().unwrap());
        assert!(!github_rate_limited(
            reqwest::StatusCode::FORBIDDEN,
            &remaining
        ));
        assert!(!github_rate_limited(
            reqwest::StatusCode::FORBIDDEN,
            &reqwest::header::HeaderMap::new()
        ));
        assert!(!github_rate_limited(
            reqwest::StatusCode::BAD_GATEWAY,
            &reqwest::header::HeaderMap::new()
        ));
    }

    #[test]
    fn resolve_release_list_prefers_a_fresh_list_and_revalidates_the_retained_one() {
        let retained = ReleaseListEntry {
            tags: vec!["v2".into(), "v1".into()],
            etag: Some("W/\"list-7\"".into()),
            confirmed_at: 1_700_000_000,
        };

        let (entry, source) = resolve_release_list(
            Ok(ReleaseListFetch::Fresh {
                tags: vec!["v3".into()],
                etag: Some("W/\"list-8\"".into()),
            }),
            Some(retained.clone()),
            1_700_000_100,
        )
        .unwrap();
        assert_eq!(entry.tags, vec!["v3"]);
        assert_eq!(entry.etag.as_deref(), Some("W/\"list-8\""));
        assert_eq!(entry.confirmed_at, 1_700_000_100);
        assert_eq!(source, ReleaseListSource::Current);
        assert_eq!(source.describe(), "current GitHub release list");

        let (entry, source) = resolve_release_list(
            Ok(ReleaseListFetch::NotModified),
            Some(retained.clone()),
            1_700_000_200,
        )
        .unwrap();
        assert_eq!(entry.tags, vec!["v2", "v1"]);
        assert_eq!(entry.etag.as_deref(), Some("W/\"list-7\""));
        assert_eq!(entry.confirmed_at, 1_700_000_200);
        assert_eq!(source, ReleaseListSource::Current);

        let (entry, _) = resolve_release_list(
            Ok(ReleaseListFetch::Fresh {
                tags: Vec::new(),
                etag: None,
            }),
            Some(ReleaseListEntry {
                etag: None,
                ..retained.clone()
            }),
            1_700_000_300,
        )
        .unwrap();
        assert!(entry.tags.is_empty() && entry.etag.is_none());

        match resolve_release_list(Ok(ReleaseListFetch::NotModified), None, 1_700_000_400) {
            Err(VerifyError::Network { reason }) => assert!(reason.contains("304"), "{reason}"),
            other => panic!("304 without a retained list must not pass, got {other:?}"),
        }
    }

    #[test]
    fn resolve_release_list_falls_back_only_to_a_recent_retained_list() {
        let now = 1_700_000_000u64;
        let retained = ReleaseListEntry {
            tags: vec!["v2".into(), "v1".into()],
            etag: Some("W/\"list-7\"".into()),
            confirmed_at: now - 3600,
        };
        let limited = || VerifyError::Network {
            reason: "GitHub API rate limit in effect for 1142s".to_string(),
        };

        let (entry, source) =
            resolve_release_list(Err(limited()), Some(retained.clone()), now).unwrap();
        assert_eq!(entry.tags, vec!["v2", "v1"]);
        assert_eq!(entry.etag.as_deref(), Some("W/\"list-7\""));
        assert_eq!(
            source,
            ReleaseListSource::Stale {
                age_secs: 3600,
                reason: "GitHub API rate limit in effect for 1142s".to_string(),
            }
        );
        assert!(source.describe().contains("retained 3600s earlier"));

        let too_old = ReleaseListEntry {
            confirmed_at: now - RELEASE_LIST_MAX_STALE_SECS - 1,
            ..retained.clone()
        };
        assert!(matches!(
            resolve_release_list(Err(limited()), Some(too_old), now),
            Err(VerifyError::Network { .. })
        ));
        assert!(matches!(
            resolve_release_list(Err(limited()), None, now),
            Err(VerifyError::Network { .. })
        ));
        let malformed = VerifyError::Decode {
            reason: "expected value at line 1 column 1".to_string(),
        };
        assert!(matches!(
            resolve_release_list(Err(malformed), Some(retained), now),
            Err(VerifyError::Decode { .. })
        ));
    }

    #[test]
    fn release_list_file_round_trip_and_ignores_unknown_or_oversized_files() {
        let path = std::env::temp_dir().join(format!(
            "attestation-verifier-release-list-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let entry = ReleaseListEntry {
            tags: vec!["v2".into(), "v1".into()],
            etag: Some("W/\"list-7\"".into()),
            confirmed_at: 1_700_000_000,
        };

        store_release_list(&path, "owner/repo", &entry);
        let loaded = load_release_lists(&path);
        assert_eq!(loaded.version, RELEASE_LIST_FILE_VERSION);
        assert_eq!(loaded.lists.get("owner/repo"), Some(&entry));

        std::fs::write(
            &path,
            br#"{"version":99,"lists":{"owner/repo":{"tags":["v0"],"confirmed_at":1}}}"#,
        )
        .unwrap();
        assert!(load_release_lists(&path).lists.is_empty());
        let mut oversized = Vec::new();
        oversized.resize(RELEASE_LIST_FILE_MAX_BYTES as usize + 1, b' ');
        std::fs::write(&path, oversized).unwrap();
        assert!(load_release_lists(&path).lists.is_empty());
        std::fs::remove_file(&path).unwrap();
    }

    static GITHUB_GATE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn with_github_gate<T>(test: impl std::future::Future<Output = T>) -> T {
        let _serial = GITHUB_GATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        GITHUB_RATE_LIMIT_UNTIL_UNIX.store(0, Ordering::Relaxed);
        let output = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test);
        GITHUB_RATE_LIMIT_UNTIL_UNIX.store(0, Ordering::Relaxed);
        output
    }

    #[test]
    fn release_list_fails_fast_when_the_quota_window_outlasts_the_check() {
        with_github_gate(async {
            let reset = (now_unix_seconds() + 1200).to_string();
            let addr = spawn_scripted_http(move |_, _| {
                (
                    "403 Forbidden",
                    vec![
                        ("x-ratelimit-remaining", "0".to_string()),
                        ("x-ratelimit-reset", reset.clone()),
                    ],
                    r#"{"message":"API rate limit exceeded for 203.0.113.7. (But here's the good news: Authenticated requests get a higher rate limit. Check out the documentation for more details.)"}"#.to_string(),
                )
            });
            let started = std::time::Instant::now();
            let result = fetch_release_list(
                &reqwest::Client::new(),
                &format!("http://{addr}/repos/o/r/releases"),
                None,
                None,
                |releases| release_candidates_for_assets(releases, None, &REQUIRED_RELEASE_ASSETS),
            )
            .await;
            match result {
                Err(VerifyError::Network { reason }) => {
                    assert!(
                        reason.starts_with("GitHub API rate limit in effect for "),
                        "{reason}"
                    );
                    let seconds: u64 = reason
                        .rsplit(' ')
                        .next()
                        .unwrap()
                        .trim_end_matches('s')
                        .parse()
                        .unwrap();
                    assert!((1190..=1200).contains(&seconds), "{reason}");
                }
                other => panic!("expected a rate-limit Network error, got {other:?}"),
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "must not wait for the quota window inside the check"
            );
        });
    }
    #[test]
    fn release_list_waits_out_a_short_quota_window_then_uses_the_new_list() {
        with_github_gate(async {
            let reset = (now_unix_seconds() + 2).to_string();
            let addr = spawn_scripted_http(move |n, _| {
                if n == 1 {
                    (
                        "403 Forbidden",
                        vec![
                            ("x-ratelimit-remaining", "0".to_string()),
                            ("x-ratelimit-reset", reset.clone()),
                        ],
                        r#"{"message":"API rate limit exceeded"}"#.to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        vec![("ETag", "W/\"list-7\"".to_string())],
                        release_list_body(&["v3", "v2", "v1"]),
                    )
                }
            });
            let fetch = fetch_release_list(
                &reqwest::Client::new(),
                &format!("http://{addr}/repos/o/r/releases"),
                None,
                None,
                |releases| release_candidates_for_assets(releases, None, &REQUIRED_RELEASE_ASSETS),
            )
            .await;
            match fetch {
                Ok(ReleaseListFetch::Fresh { tags, etag }) => {
                    assert_eq!(tags, vec!["v3", "v2", "v1"]);
                    assert_eq!(etag.as_deref(), Some("W/\"list-7\""));
                }
                other => panic!(
                    "expected a fresh list after waiting out the short window, got {other:?}"
                ),
            }
        });
    }
    #[test]
    fn release_list_revalidates_a_retained_list_with_if_none_match() {
        with_github_gate(async {
            let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
            let captured = std::sync::Arc::clone(&seen);
            let addr = spawn_scripted_http(move |_, head| {
                *captured.lock().unwrap() = head.to_string();
                ("304 Not Modified", Vec::new(), String::new())
            });
            let fetch = fetch_release_list(
                &reqwest::Client::new(),
                &format!("http://{addr}/repos/o/r/releases"),
                None,
                Some("W/\"list-7\""),
                |releases| release_candidates_for_assets(releases, None, &REQUIRED_RELEASE_ASSETS),
            )
            .await;
            assert!(matches!(fetch, Ok(ReleaseListFetch::NotModified)));
            let head = seen.lock().unwrap().to_ascii_lowercase();
            assert!(
                head.contains("if-none-match: w/\"list-7\""),
                "the retained ETag must turn the call into a revalidation: {head}"
            );
            assert!(!head.contains("authorization:"), "no token was configured");
        });
    }

    #[test]
    fn exhausted_api_quota_does_not_block_public_release_downloads() {
        with_github_gate(async {
            GITHUB_RATE_LIMIT_UNTIL_UNIX.store(now_unix_seconds() + 1200, Ordering::Relaxed);
            let addr = spawn_scripted_http(move |_, _| ("200 OK", Vec::new(), "ab".repeat(32)));
            let url = format!("http://{addr}/o/r/releases/download/v1/tinfoil.hash");
            let client = reqwest::Client::new();

            let download =
                send_github_request_attempt(GithubQuota::ReleaseDownload, || client.get(&url))
                    .await;
            assert!(
                matches!(&download, Ok(Ok(response)) if response.status() == reqwest::StatusCode::OK),
                "a release download must not be gated by the API quota: {download:?}"
            );

            match send_github_request_attempt(GithubQuota::RestApi, || client.get(&url)).await {
                Err(VerifyError::Network { reason }) => {
                    assert!(
                        reason.starts_with("GitHub API rate limit in effect for "),
                        "{reason}"
                    )
                }
                other => panic!("an API call must stay gated, got {other:?}"),
            }
        });
    }

    #[test]
    fn rate_limited_release_download_does_not_close_the_api_gate() {
        with_github_gate(async {
            let reset = (now_unix_seconds() + 1200).to_string();
            let addr = spawn_scripted_http(move |n, _| {
                if n == 1 {
                    (
                        "429 Too Many Requests",
                        vec![
                            ("x-ratelimit-remaining", "0".to_string()),
                            ("x-ratelimit-reset", reset.clone()),
                        ],
                        String::new(),
                    )
                } else {
                    ("200 OK", Vec::new(), "ok".to_string())
                }
            });
            let url = format!("http://{addr}/o/r/releases/download/v1/tinfoil.hash");
            let client = reqwest::Client::new();
            let download =
                send_github_request_attempt(GithubQuota::ReleaseDownload, || client.get(&url))
                    .await;
            assert!(
                matches!(&download, Ok(Ok(_))),
                "retried after a short delay: {download:?}"
            );
            assert_eq!(
                github_rate_limit_backoff(),
                None,
                "a download's throttle must not be recorded as the REST API quota"
            );
        });
    }

    /// Fixture captured from Tinfoil's public model config.
    #[test]
    fn catalog_probe_plan_routes_each_real_model_correctly() {
        let models = parse_catalog(include_bytes!(
            "../tests/fixtures/tinfoil/config-models.json"
        ))
        .expect("captured catalog must parse");

        let pii = catalog_entry(&models, "pii-filter").unwrap();
        assert_eq!(
            probe_plan_for(Some(pii)),
            TinfoilProbePlan::DirectEnclave {
                host: "pii-filter.tinfoil.sh".to_string(),
                repo: Some("tinfoilsh/confidential-pii-cpu".to_string()),
            }
        );

        for decision in ["decision-large", "decision-medium", "decision-small"] {
            let entry = catalog_entry(&models, decision).unwrap();
            assert_eq!(
                probe_plan_for(Some(entry)),
                TinfoilProbePlan::Router {
                    endpoint: "/v1/decisions".to_string(),
                },
                "{decision} must probe /v1/decisions, not chat/completions"
            );
        }

        let glm = catalog_entry(&models, "glm-5-3");
        if let Some(glm) = glm {
            assert_eq!(
                probe_plan_for(Some(glm)),
                TinfoilProbePlan::Router {
                    endpoint: "/v1/chat/completions".to_string(),
                }
            );
        }

        assert_eq!(
            probe_plan_for(None),
            TinfoilProbePlan::Router {
                endpoint: "/v1/chat/completions".to_string(),
            }
        );
        assert_eq!(
            probe_plan_for(catalog_entry(&models, "not-a-model")),
            TinfoilProbePlan::Router {
                endpoint: "/v1/chat/completions".to_string(),
            }
        );
    }

    #[test]
    fn probe_payload_matches_each_endpoint_contract() {
        let decisions = probe_payload("decision-small", "/v1/decisions");
        assert_eq!(decisions["model"], "decision-small");
        assert_eq!(decisions["input"], "ping");
        assert!(decisions["questions"].is_array());
        assert!(decisions.get("messages").is_none());

        let chat = probe_payload("glm-5-3", "/v1/chat/completions");
        assert_eq!(chat["model"], "glm-5-3");
        assert!(chat["messages"].is_array());
        assert_eq!(chat["max_tokens"], 1);

        let embeddings = probe_payload("nomic-embed-text", "/v1/embeddings");
        assert_eq!(embeddings["input"], "ping");
        assert!(embeddings.get("messages").is_none());

        assert_eq!(
            probe_payload("qwen3-tts", "/v1/audio/speech")["voice"],
            "ryan"
        );
        assert_eq!(
            probe_payload("voxtral-tts", "/v1/audio/speech")["voice"],
            "neutral_male"
        );
    }

    #[test]
    fn transcription_probe_sends_a_valid_silent_wav_form() {
        let (content_type, body) = transcription_form("whisper-large-v3-turbo");
        let boundary = content_type
            .strip_prefix("multipart/form-data; boundary=")
            .unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("name=\"model\"\r\n\r\nwhisper-large-v3-turbo\r\n"));
        assert!(text.ends_with(&format!("\r\n--{boundary}--\r\n")));
        let wav = silent_wav();
        assert_eq!(&wav[..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(
            u32::from_le_bytes(wav[4..8].try_into().unwrap()) as usize,
            wav.len() - 8
        );
        assert_eq!(
            u32::from_le_bytes(wav[40..44].try_into().unwrap()) as usize,
            wav.len() - 44
        );
        assert!(body
            .windows(wav.len())
            .any(|window| window == wav.as_slice()));
    }

    #[test]
    fn realtime_probe_is_served_only_by_the_websocket_handshake() {
        assert!(probe_served("/v1/realtime", 101));
        assert!(!probe_served("/v1/realtime", 200));
        assert!(probe_served("/v1/audio/speech", 200));
        assert!(!probe_served("/v1/audio/speech", 101));
        assert!(!probe_served("/v1/embeddings", 400));
    }

    #[test]
    fn every_non_chat_router_probe_is_billable() {
        for endpoint in [
            "/v1/decisions",
            "/v1/embeddings",
            "/v1/audio/transcriptions",
            "/v1/audio/speech",
            "/v1/realtime",
        ] {
            assert!(router_probe_is_billable(endpoint), "{endpoint}");
            assert!(router_probe_url(endpoint).is_ok(), "{endpoint}");
        }
        assert!(!router_probe_is_billable("/v1/chat/completions"));
    }

    #[test]
    fn credential_probe_urls_only_allowlisted_paths_on_the_intended_origin() {
        for path in ["/v1/chat/completions", "/v1/decisions"] {
            let url = router_probe_url(path).unwrap();
            assert_eq!(url.as_str(), format!("https://{TINFOIL_ROUTER_HOST}{path}"));
        }
        let url = enclave_probe_url("pii-filter.tinfoil.sh", "/redact").unwrap();
        assert_eq!(url.as_str(), "https://pii-filter.tinfoil.sh/redact");
    }

    #[test]
    fn malicious_catalog_endpoints_are_refused_before_any_request() {
        for endpoint in [
            "@evil.example/probe",
            "//evil.example/x",
            "http://evil.example/x",
            "https://evil.example/x",
            "/../x",
            "/v1/chat/completions/../../admin",
            "v1/chat/completions",
            "/v1/convert/file",
            "",
        ] {
            let error = router_probe_url(endpoint).expect_err(endpoint);
            assert!(error.contains("not an allowlisted"), "{endpoint}: {error}");
        }
    }

    #[test]
    fn malicious_direct_enclave_hosts_are_refused_before_any_request() {
        for host in [
            "evil.example",
            "evil.com/x",
            "user@evil.example",
            "user@pii-filter.tinfoil.sh",
            "pii-filter.tinfoil.sh/attest",
            "pii-filter.tinfoil.sh#attestation",
            "PII-FILTER.tinfoil.sh",
            "pii-filter.tinfoil.sh:8443",
            "a.b.tinfoil.sh",
            "tinfoil.sh",
            "pii-filter.tinfoil.sh.evil.com",
            "",
        ] {
            let error = enclave_probe_url(host, "/redact").expect_err(host);
            assert!(error.contains("enclave host"), "{host}: {error}");
        }
    }

    #[test]
    fn hostile_catalog_model_ids_never_leave_the_tinfoil_sh_origin() {
        for model in [
            "internal.example/status#",
            "a@b",
            "a:1",
            "a/b",
            "..",
            "PII-Filter",
            "",
        ] {
            let entry = serde_json::from_value::<TinfoilCatalogModel>(serde_json::json!({
                "modelName": model,
                "endpoint": "/redact",
            }))
            .unwrap();
            let TinfoilProbePlan::DirectEnclave { host, .. } = probe_plan_for(Some(&entry)) else {
                panic!("{model:?} must plan a direct enclave");
            };
            let error = enclave_probe_url(&host, "/redact").expect_err(model);
            assert!(error.contains("enclave host"), "{model}: {error}");
        }
        assert!(enclave_probe_url("pii-filter.tinfoil.sh", "/redact").is_ok());
    }

    #[tokio::test]
    async fn hostile_direct_enclave_hosts_are_refused_before_any_attestation_request() {
        for model in [
            "internal.example/status#",
            "a@b",
            "a:1",
            "a/b",
            "..",
            "PII-Filter",
            "",
        ] {
            let host = format!("{model}.tinfoil.sh");
            let error = verify_direct_enclave_model(
                model,
                &host,
                Some("secret-key"),
                &crate::Policy::default(),
                None,
            )
            .await
            .expect_err(model);
            assert!(
                matches!(error, VerifyError::Network { .. }),
                "{model}: {error}"
            );
            assert!(
                error.to_string().contains("enclave host"),
                "{model}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn refused_probe_targets_never_build_a_request_or_send_the_key() {
        let client = reqwest::Client::new();
        for endpoint in [
            "@evil.example/probe",
            "//evil.example/x",
            "http://evil.example/x",
            "/../x",
        ] {
            let (served, status, error, enclave_host, predicates) =
                probe_inference_route(&client, "glm-5-3", "secret-key", endpoint).await;
            assert_eq!(served, None, "{endpoint}");
            assert_eq!(status, None, "{endpoint}");
            let error = error.unwrap_or_else(|| panic!("{endpoint} refused without a reason"));
            assert!(error.contains("not an allowlisted"), "{endpoint}: {error}");
            assert_eq!(enclave_host, None, "{endpoint}");
            assert!(predicates.is_empty(), "{endpoint}");
        }
        for host in [
            "evil.com/x",
            "user@evil.example",
            "pii-filter.tinfoil.sh:8443",
        ] {
            let probe =
                probe_direct_enclave(&client, host, "pii-filter", "secret-key", "/redact").await;
            assert_eq!(probe.served, None, "{host}");
            assert_eq!(probe.status, None, "{host}");
            assert!(
                probe
                    .error
                    .as_deref()
                    .is_some_and(|e| e.contains("enclave host")),
                "{host}: {:?}",
                probe.error
            );
        }
    }

    #[test]
    fn redact_entry_without_repo_keeps_the_plan_repo_empty() {
        let entry = serde_json::from_value::<TinfoilCatalogModel>(serde_json::json!({
            "modelName": "pii-filter",
            "endpoint": "/redact",
        }))
        .unwrap();
        assert_eq!(
            probe_plan_for(Some(&entry)),
            TinfoilProbePlan::DirectEnclave {
                host: "pii-filter.tinfoil.sh".to_string(),
                repo: None,
            }
        );
    }

    #[test]
    fn probe_tls_binding_matches_only_the_quote_bound_key() {
        let attested = "aa".repeat(32);
        let (matches, note) =
            probe_tls_binding(Some(&attested), Some(&attested), Some(true), None, None);
        assert_eq!(matches, Some(true));
        assert!(note.is_none());

        let (matches, note) = probe_tls_binding(
            Some(&"ff".repeat(32)),
            Some(&attested),
            Some(true),
            None,
            None,
        );
        assert_eq!(matches, Some(false));
        assert!(note.is_none());
    }

    #[test]
    fn probe_tls_binding_missing_evidence_is_explicitly_undetermined() {
        let (matches, note) =
            probe_tls_binding(None, Some(&"aa".repeat(32)), Some(true), None, None);
        assert_eq!(matches, None);
        assert!(note
            .as_deref()
            .is_some_and(|note| note.contains("did not expose its peer certificate")));

        let (matches, note) =
            probe_tls_binding(Some(&"aa".repeat(32)), None, Some(true), None, None);
        assert_eq!(matches, None);
        assert!(note
            .as_deref()
            .is_some_and(|note| note.contains("does not bind a TLS key")));

        let (matches, note) = probe_tls_binding(None, Some(&"aa".repeat(32)), None, None, None);
        assert_eq!(matches, None);
        assert!(note.as_deref().is_some_and(|note| note.contains("not run")));

        let (matches, note) = probe_tls_binding(
            None,
            Some(&"aa".repeat(32)),
            None,
            Some("connection reset"),
            None,
        );
        assert_eq!(matches, None);
        assert!(note
            .as_deref()
            .is_some_and(|note| note.contains("connection reset")));
    }

    #[test]
    fn billable_probe_gate_off_blocks_only_the_new_priced_probes() {
        assert_eq!(
            billable_probe_skip(router_probe_is_billable("/v1/decisions"), false),
            Some(BILLABLE_PROBE_DISABLED_REASON)
        );
        assert_eq!(
            billable_probe_skip(true, false),
            Some(BILLABLE_PROBE_DISABLED_REASON)
        );
        assert_eq!(
            billable_probe_skip(router_probe_is_billable("/v1/chat/completions"), false),
            None,
            "the chat/completions probe must stay ungated"
        );
        assert_eq!(
            billable_probe_skip(router_probe_is_billable("/v1/decisions"), true),
            None
        );
        assert_eq!(billable_probe_skip(true, true), None);
        assert_eq!(
            BILLABLE_PROBE_DISABLED_REASON,
            "Billable inference probe not enabled (needs TINFOIL_BILLABLE_PROBES=1)"
        );
    }

    #[test]
    fn billable_probe_gate_matches_the_catalog_plans_for_real_models() {
        let models = parse_catalog(include_bytes!(
            "../tests/fixtures/tinfoil/config-models.json"
        ))
        .expect("captured catalog must parse");
        for decision in ["decision-large", "decision-medium", "decision-small"] {
            let TinfoilProbePlan::Router { endpoint } =
                probe_plan_for(catalog_entry(&models, decision))
            else {
                panic!("{decision} must plan a router probe");
            };
            assert!(
                router_probe_is_billable(&endpoint),
                "{decision} planned {endpoint}, which must be billable-gated"
            );
        }
        let glm = catalog_entry(&models, "glm-5-3").expect("glm-5-3 is in the catalog");
        let TinfoilProbePlan::Router { endpoint } = probe_plan_for(Some(glm)) else {
            panic!("glm-5-3 must plan a router probe");
        };
        assert!(!router_probe_is_billable(&endpoint));
        assert!(matches!(
            probe_plan_for(catalog_entry(&models, "pii-filter")),
            TinfoilProbePlan::DirectEnclave { .. }
        ));
    }

    #[test]
    fn probe_tls_binding_gate_off_note_names_the_opt_in() {
        let (matches, note) = probe_tls_binding(
            None,
            Some(&"aa".repeat(32)),
            None,
            None,
            Some(BILLABLE_PROBE_DISABLED_REASON),
        );
        assert_eq!(matches, None);
        assert!(note
            .as_deref()
            .is_some_and(|note| note.contains("Billable inference probe not enabled")));
        assert!(!note
            .as_deref()
            .is_some_and(|note| note.contains("TINFOIL_API_KEY not configured")));
    }

    #[test]
    fn catalog_lists_above_the_bound_are_rejected() {
        let oversized =
            vec![serde_json::json!({ "modelName": "m" }); TINFOIL_CONFIG_MAX_MODELS + 1];
        let error = parse_catalog(serde_json::to_vec(&oversized).unwrap().as_slice())
            .expect_err("oversized catalog must be rejected");
        assert!(error.contains("exceeds"));
    }

    fn release_redirect_fixture(
        location: &str,
        expected_requests: usize,
    ) -> (
        std::net::SocketAddr,
        Vec<u8>,
        std::thread::JoinHandle<Vec<String>>,
    ) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::io::{Read, Write};
        let cert = rcgen::generate_simple_self_signed(vec![
            "github.com".to_string(),
            "release-assets.githubusercontent.com".to_string(),
        ])
        .unwrap();
        let der = cert.cert.der().to_vec();
        let config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(der.clone())],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())),
        )
        .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let location = location.to_string();
        let task = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut requests = Vec::new();
            while requests.len() < expected_requests && std::time::Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut conn =
                    rustls::ServerConnection::new(std::sync::Arc::new(config.clone())).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") && request.len() < 16384 {
                    if tls.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    request.push(byte[0]);
                }
                requests.push(String::from_utf8(request).unwrap());
                let response = if requests.len() == 1 {
                    format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .to_string()
                };
                tls.write_all(response.as_bytes()).unwrap();
                tls.flush().unwrap();
            }
            requests
        });
        (addr, der, task)
    }

    #[tokio::test]
    async fn public_release_client_follows_github_302_without_authorization() {
        let (addr, cert, task) =
            release_redirect_fixture("https://release-assets.githubusercontent.com/asset", 2);
        let client = super::github_release_client_builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_der(&cert).unwrap())
            .resolve("github.com", addr)
            .resolve("release-assets.githubusercontent.com", addr)
            .build()
            .unwrap();
        let result = client.get("https://github.com/release").send().await;
        let requests = task.join().unwrap();
        let response = result.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(response.bytes().await.unwrap().as_ref(), b"ok");
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("GET /release "));
        assert!(requests[1].starts_with("GET /asset "));
        for request in requests {
            let request = request.to_ascii_lowercase();
            assert!(!request.contains("authorization:"));
            assert!(!request.contains("cookie:"));
        }
    }

    #[tokio::test]
    async fn public_release_client_rejects_unapproved_302_targets() {
        for location in [
            "http://release-assets.githubusercontent.com/asset",
            "https://example.invalid/asset",
            "https://release-assets.githubusercontent.com:444/asset",
            "https://user:synthetic@release-assets.githubusercontent.com/asset",
        ] {
            let (addr, cert, task) = release_redirect_fixture(location, 1);
            let client = super::github_release_client_builder()
                .no_proxy()
                .add_root_certificate(reqwest::Certificate::from_der(&cert).unwrap())
                .resolve("github.com", addr)
                .build()
                .unwrap();
            let result = client.get("https://github.com/release").send().await;
            assert_eq!(task.join().unwrap().len(), 1);
            assert!(
                result.unwrap_err().is_redirect(),
                "must be a policy rejection, not a failed destination connection"
            );
        }
    }

    #[test]
    fn extracts_quoted_image_before_inline_comment() {
        let config = r#"
services:
  model:
    image: "ghcr.io/tinfoilsh/confidential-gemma4-31b@sha256:149806fdf6a375ee80322c8d9a32cdba4c018f782866d78580491a4292d8ffb2" # v0.0.15
"#;

        let images = super::extract_config_images(config);

        assert_eq!(
            images,
            vec![
                "ghcr.io/tinfoilsh/confidential-gemma4-31b@sha256:149806fdf6a375ee80322c8d9a32cdba4c018f782866d78580491a4292d8ffb2"
            ]
        );
    }

    #[test]
    fn every_workload_image_must_be_digest_pinned() {
        let images = vec![
            "ghcr.io/example/pinned@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            "ghcr.io/example/unpinned:latest".to_string(),
        ];

        assert!(!super::all_images_are_digest_pinned(&images));
        assert!(super::all_images_are_digest_pinned(&images[..1]));
    }

    #[test]
    fn extracts_x25519_pubkey_from_ohttp_key_config() {
        let mut config = vec![0x00, 0x00, 0x20];
        config.extend_from_slice(&[0xab; 32]);
        config.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x02]);

        assert_eq!(
            super::hpke_pubkey_from_key_config(&config).as_deref(),
            Some(hex::encode([0xab; 32]).as_str())
        );
    }

    #[test]
    fn rejects_non_x25519_or_truncated_key_configs() {
        assert!(super::hpke_pubkey_from_key_config(&[]).is_none());
        let mut config = vec![0x00, 0x00, 0x10];
        config.extend_from_slice(&[0xab; 32]);
        assert!(super::hpke_pubkey_from_key_config(&config).is_none());
        let mut config = vec![0x00, 0x00, 0x20];
        config.extend_from_slice(&[0xab; 10]);
        assert!(super::hpke_pubkey_from_key_config(&config).is_none());
    }

    #[test]
    fn github_retries_include_403_502_503() {
        assert!(super::is_retryable_github_status(
            reqwest::StatusCode::FORBIDDEN
        ));
        assert!(super::is_retryable_github_status(
            reqwest::StatusCode::BAD_GATEWAY
        ));
        assert!(super::is_retryable_github_status(
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        ));
    }

    fn valid_ehbp_config() -> Vec<u8> {
        let mut config = vec![0x00, 0x00, 0x20];
        config.extend_from_slice(&[0xab; 32]);
        config.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x02]);
        config
    }

    #[test]
    fn ehbp_config_with_truncated_cipher_suites_is_rejected() {
        let mut config = valid_ehbp_config();
        config.truncate(config.len() - 2);
        assert!(super::hpke_pubkey_from_key_config(&config).is_none());
    }

    #[test]
    fn ehbp_config_with_zero_cipher_suites_is_rejected() {
        let mut config = vec![0x00, 0x00, 0x20];
        config.extend_from_slice(&[0xab; 32]);
        config.extend_from_slice(&[0x00, 0x00]);
        assert!(super::hpke_pubkey_from_key_config(&config).is_none());
    }

    #[test]
    fn ehbp_config_with_unsupported_cipher_suite_is_rejected() {
        let mut config = vec![0x00, 0x00, 0x20];
        config.extend_from_slice(&[0xab; 32]);
        config.extend_from_slice(&[0x00, 0x04, 0x00, 0x02, 0x00, 0x02]);
        assert!(super::hpke_pubkey_from_key_config(&config).is_none());
    }

    #[test]
    fn ehbp_config_with_multiple_cipher_suites_is_rejected() {
        let mut config = valid_ehbp_config();
        config.truncate(35);
        config.extend_from_slice(&[0x00, 0x08, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x03]);
        assert!(super::hpke_pubkey_from_key_config(&config).is_none());
    }

    #[test]
    fn attestation_body_gzip_expansion_is_bounded() {
        let zeros = vec![0u8; 64 * 1024 * 1024];
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        use std::io::Write as _;
        encoder.write_all(&zeros).unwrap();
        let compressed = encoder.finish().unwrap();
        let body =
            base64::engine::Engine::encode(&base64::engine::general_purpose::STANDARD, &compressed);
        assert!(
            super::decode_body(&body).is_err(),
            "oversized gzip expansion must be rejected"
        );
    }

    #[test]
    fn release_hash_slice_never_panics_on_short_or_non_ascii() {
        for digest in ["abc", "zz", "", "１２３４"] {
            assert!(
                super::validate_release_sha256(digest).is_err(),
                "digest {digest:?} must be rejected"
            );
        }
        let valid = "a".repeat(64);
        assert!(super::validate_release_sha256(&valid).is_ok());
    }

    #[test]
    fn public_release_redirects_reject_credentials_and_unreviewed_origins() {
        let allowed =
            reqwest::Url::parse("https://release-assets.githubusercontent.com/asset").unwrap();
        assert!(super::github_release_url_allowed(&allowed, 1));
        for value in [
            "http://release-assets.githubusercontent.com/asset",
            "https://release-assets.githubusercontent.com:444/asset",
            "https://release-assets.githubusercontent.com.evil.test/asset",
            "https://user:secret@release-assets.githubusercontent.com/asset",
            "https://127.0.0.1/asset",
            "https://example.test/asset",
        ] {
            assert!(!super::github_release_url_allowed(
                &reqwest::Url::parse(value).unwrap(),
                1
            ));
        }
    }

    #[test]
    fn public_release_redirect_hops_are_bounded() {
        let url = reqwest::Url::parse("https://objects.githubusercontent.com/asset").unwrap();
        assert!(super::github_release_url_allowed(&url, 3));
        assert!(!super::github_release_url_allowed(&url, 4));
    }

    // Fixtures are trimmed copies of real GitHub responses captured on 2026-10-27 for
    // tinfoilsh/confidential-deepseek-v4-1-flash.
    const FIXTURE_RELEASES: &str =
        include_str!("../tests/fixtures/tinfoil/gh_releases_deepseek.json");
    const FIXTURE_DEPLOYMENT_07: &str =
        include_str!("../tests/fixtures/tinfoil/rel_v0.0.7+b200_deployment.json");
    const FIXTURE_HASH_07: &str =
        include_str!("../tests/fixtures/tinfoil/rel_v0.0.7+b200_tinfoil.hash");
    const FIXTURE_DEPLOYMENT_08: &str =
        include_str!("../tests/fixtures/tinfoil/rel_v0.0.8+b200_deployment.json");
    const FIXTURE_HASH_08: &str =
        include_str!("../tests/fixtures/tinfoil/rel_v0.0.8+b200_tinfoil.hash");

    /// Live TDX quote captured from deepseek-v4-1-flash-inf15-0 on 2026-10-27.
    const LIVE_RTMR1: &str = "7e57f9877b4533e7dcb8dd7419dfaf422f3c7cef6fd337a4eaf27ae90a751ff04945ef0d4fb6c3753285cb1f09ce048e";
    const LIVE_RTMR2: &str = "d2874f914be55a3b4f9cce518223a5c752190d2177313a2911e2979fc6881951ca0642e72a02127a7619bada9ed21f14";

    fn live_tdx_inf15() -> super::LiveMeasurements {
        super::LiveMeasurements::Tdx {
            rtmr1: LIVE_RTMR1.to_string(),
            rtmr2: LIVE_RTMR2.to_string(),
        }
    }

    fn fixture_releases() -> serde_json::Value {
        serde_json::from_str(FIXTURE_RELEASES).unwrap()
    }

    fn fixture_fetcher(tag: &str) -> Result<Option<super::CandidateAssets>, crate::VerifyError> {
        match tag {
            "v0.0.7+b200" => super::candidate_assets_from_parts(
                FIXTURE_HASH_07,
                FIXTURE_DEPLOYMENT_07.as_bytes(),
                tag,
            ),
            "v0.0.8+b200" => super::candidate_assets_from_parts(
                FIXTURE_HASH_08,
                FIXTURE_DEPLOYMENT_08.as_bytes(),
                tag,
            ),
            _ => Ok(None),
        }
    }

    #[tokio::test]
    async fn live_tdx_quote_selects_v0_0_7_b200_even_though_latest_is_v0_0_3() {
        let candidates = super::release_candidates_from_list(&fixture_releases(), None);
        assert_eq!(candidates[0], "v0.0.9+b300-throughput");

        let selection = super::select_matching_release(
            &candidates,
            &live_tdx_inf15(),
            None,
            |tag| async move { fixture_fetcher(&tag) },
        )
        .await
        .unwrap();

        match selection {
            super::ReleaseSelection::Matched { tag, assets } => {
                assert_eq!(tag, "v0.0.7+b200");
                assert_eq!(
                    assets.digest,
                    "83494c29a2f8d67b0a7c71f85c442363afd6b96f40b60be268c6b531d70c8210"
                );
            }
            other => panic!("expected a match, got {:?}", other),
        }
    }

    #[test]
    fn kernel_only_releases_and_drafts_are_never_candidates_prereleases_are() {
        let tags = super::release_candidates_from_list(&fixture_releases(), None);
        assert!(!tags.iter().any(|tag| tag.starts_with("b200-kernels")));
        assert!(!tags.iter().any(|tag| tag.contains("draft")));
        assert!(tags.contains(&"v0.0.6+b200".to_string()));
        assert!(tags.contains(&"v0.0.3".to_string()));
    }

    #[test]
    fn releases_carrying_only_the_manifest_are_candidates_with_a_custom_asset_set() {
        let releases = serde_json::json!([
            {
                "tag_name": "v1.64.0",
                "draft": false,
                "published_at": "2026-01-02T00:00:00Z",
                "assets": [{"name": "manifest.json"}],
            },
            {
                "tag_name": "v1.63.0",
                "draft": false,
                "published_at": "2026-01-01T00:00:00Z",
                "assets": [{"name": "tinfoil.hash"}, {"name": "tinfoil-deployment.json"}],
            },
            {
                "tag_name": "v1.62.0",
                "draft": true,
                "published_at": "2026-01-03T00:00:00Z",
                "assets": [{"name": "manifest.json"}],
            },
        ]);
        let tags = super::release_candidates_for_assets(&releases, None, &["manifest.json"]);
        assert_eq!(tags, vec!["v1.64.0".to_string()]);
        assert_eq!(
            super::release_candidates_from_list(&releases, None),
            vec!["v1.63.0".to_string()]
        );
    }

    #[test]
    fn candidate_order_puts_latest_first_then_newest_and_caps_size() {
        let plain = super::release_candidates_from_list(&fixture_releases(), None);
        assert_eq!(plain[0], "v0.0.9+b300-throughput");
        assert_eq!(plain[1], "v0.0.8+b200");

        let with_latest = super::release_candidates_from_list(&fixture_releases(), Some("v0.0.3"));
        assert_eq!(with_latest[0], "v0.0.3");
        assert_eq!(with_latest[1], "v0.0.9+b300-throughput");

        let mut many = Vec::new();
        for i in 0..30 {
            many.push(serde_json::json!({
                "tag_name": format!("v0.{}", i),
                "draft": false,
                "prerelease": false,
                "published_at": format!("2026-01-{:02}T00:00:00Z", i + 1),
                "assets": [
                    {"name": "tinfoil.hash"},
                    {"name": "tinfoil-deployment.json"}
                ],
            }));
        }
        let capped = super::release_candidates_from_list(&serde_json::Value::Array(many), None);
        assert_eq!(capped.len(), super::MAX_RELEASE_CANDIDATES);
        assert_eq!(capped[0], "v0.29");
        assert_eq!(capped[super::MAX_RELEASE_CANDIDATES - 1], "v0.10");
    }

    #[test]
    fn platform_release_candidates_keep_only_platform_tags_with_the_asset() {
        let releases = serde_json::json!([
            {
                "tag_name": "platform-v0.1.15",
                "draft": false,
                "published_at": "2026-11-19T00:00:00Z",
                "assets": [{"name": "platform-endorsements.json"}],
            },
            {
                "tag_name": "platform-v0.1.16",
                "draft": false,
                "published_at": "2026-11-20T00:00:00Z",
                "assets": [{"name": "other.json"}],
            },
            {
                "tag_name": "v1.0.0",
                "draft": false,
                "published_at": "2026-11-21T00:00:00Z",
                "assets": [{"name": "platform-endorsements.json"}],
            },
            {
                "tag_name": "platform-v0.1.14",
                "draft": true,
                "published_at": "2026-11-22T00:00:00Z",
                "assets": [{"name": "platform-endorsements.json"}],
            },
        ]);
        let candidates = super::platform_release_candidates_from_list(&releases);
        assert_eq!(candidates, vec!["platform-v0.1.15".to_string()]);
    }

    fn endorsement_payload(digest: &str, predicate_type: &str) -> Vec<u8> {
        serde_json::json!({
            "subject": [{"name": "platform-endorsements.json", "digest": {"sha256": digest}}],
            "predicateType": predicate_type,
            "predicate": {
                "format": "https://tinfoil.sh/predicate/platform-endorsements/v2",
                "machines": {"aa": "amd-turin-prod"},
                "policies": {
                    "amd-turin-prod": {
                        "platform": "sev-snp",
                        "sev_snp": {"platform_info": {"tsme_enabled": false}}
                    }
                }
            }
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn endorsement_binding_accepts_the_signed_payload_for_the_artifact() {
        let digest = "ab".repeat(32);
        let payload = endorsement_payload(&digest, PLATFORM_ENDORSEMENTS_PREDICATE);
        let endorsements =
            super::endorsements_from_signed_payload(&payload, &digest, "platform-v9")
                .expect("valid predicate must parse")
                .expect("a payload naming the artifact must bind");
        assert_eq!(endorsements.tag, "platform-v9");
    }

    #[test]
    fn endorsement_binding_rejects_a_wrong_predicate_type() {
        let digest = "ab".repeat(32);
        let payload = endorsement_payload(&digest, "https://example.test/other/v1");
        let bound = super::endorsements_from_signed_payload(&payload, &digest, "platform-v9")
            .expect("a wrong predicate type is not an error");
        assert!(bound.is_none());
    }

    #[test]
    fn endorsement_binding_rejects_a_wrong_subject_digest() {
        let payload = endorsement_payload(&"cd".repeat(32), PLATFORM_ENDORSEMENTS_PREDICATE);
        let bound =
            super::endorsements_from_signed_payload(&payload, &"ab".repeat(32), "platform-v9")
                .expect("a wrong subject digest is not an error");
        assert!(bound.is_none());
    }

    #[test]
    fn endorsement_binding_rejects_a_malformed_payload() {
        let bound =
            super::endorsements_from_signed_payload(b"not json", &"ab".repeat(32), "platform-v9")
                .expect("a malformed payload is not an error");
        assert!(bound.is_none());

        let payload = serde_json::json!({
            "subject": [{"digest": {"sha256": "ab".repeat(32)}}],
            "predicateType": PLATFORM_ENDORSEMENTS_PREDICATE,
            "predicate": {"policies": "not-an-object"}
        })
        .to_string();
        let malformed = super::endorsements_from_signed_payload(
            payload.as_bytes(),
            &"ab".repeat(32),
            "platform-v9",
        );
        assert!(
            malformed.map(|bound| bound.is_none()).unwrap_or(true),
            "a malformed predicate yields no endorsement"
        );
    }

    #[tokio::test]
    async fn deployment_hash_mismatch_is_rejected_even_when_measurement_matches() {
        let assets = super::candidate_assets_from_parts(
            FIXTURE_HASH_08,
            FIXTURE_DEPLOYMENT_07.as_bytes(),
            "v0.0.7+b200",
        )
        .unwrap();
        assert!(assets.is_none());

        let candidates = vec!["v0.0.8+b200".to_string(), "v0.0.7+b200".to_string()];
        let selection = super::select_matching_release(
            &candidates,
            &live_tdx_inf15(),
            None,
            |tag| async move {
                if tag == "v0.0.7+b200" {
                    super::candidate_assets_from_parts(
                        FIXTURE_HASH_08,
                        FIXTURE_DEPLOYMENT_07.as_bytes(),
                        &tag,
                    )
                } else {
                    fixture_fetcher(&tag)
                }
            },
        )
        .await
        .unwrap();
        match selection {
            super::ReleaseSelection::NoMatch { fallback, .. } => {
                let (tag, _) = fallback.expect("v0.0.8+b200 must remain the fallback");
                assert_eq!(tag, "v0.0.8+b200");
            }
            other => panic!("expected no match, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn no_match_falls_back_to_first_candidate_and_reports_false() {
        let live = super::LiveMeasurements::Tdx {
            rtmr1: "11".repeat(24),
            rtmr2: "22".repeat(24),
        };
        let candidates = vec!["v0.0.8+b200".to_string(), "v0.0.7+b200".to_string()];
        let selection =
            super::select_matching_release(&candidates, &live, None, |tag| async move {
                fixture_fetcher(&tag)
            })
            .await
            .unwrap();
        match selection {
            super::ReleaseSelection::NoMatch {
                fallback,
                candidates,
            } => {
                assert_eq!(candidates, 2);
                let (tag, _) = fallback.expect("newest candidate is the fallback");
                assert_eq!(tag, "v0.0.8+b200");
            }
            other => panic!("expected no match, got {:?}", other),
        }
        assert_eq!(
            super::decide_sigstore_match(Some(true), true, false),
            Some(false)
        );
    }

    #[tokio::test]
    async fn every_candidate_failing_to_download_surfaces_the_error() {
        let candidates = vec!["v0.0.7+b200".to_string()];
        let selection =
            super::select_matching_release(&candidates, &live_tdx_inf15(), None, |_tag| async {
                Err(crate::VerifyError::Network {
                    reason: "synthetic download failure".to_string(),
                })
            })
            .await;
        assert!(selection.is_err());
    }

    #[tokio::test]
    async fn partial_fetch_failure_without_a_match_surfaces_the_transient_error() {
        let candidates = vec!["v0.0.8+b200".to_string(), "v0.0.7+b200".to_string()];
        let error = super::select_matching_release(
            &candidates,
            &live_tdx_inf15(),
            None,
            |tag| async move {
                if tag == "v0.0.7+b200" {
                    Err(crate::VerifyError::Network {
                        reason: "synthetic transient download failure".to_string(),
                    })
                } else {
                    fixture_fetcher(&tag)
                }
            },
        )
        .await
        .unwrap_err();
        assert!(
            error.is_transient(),
            "partial-scan error must stay transient, got {error}"
        );
    }

    #[tokio::test]
    async fn required_digest_pins_selection_when_a_newer_release_reuses_the_measurement() {
        use sha2::Digest as _;

        let snp = "ab".repeat(16);
        let live = super::LiveMeasurements::Snp {
            measurement: snp.clone(),
        };
        let newer_deployment = format!(r#"{{"snp_measurement":"{snp}","version":"newer"}}"#);
        let older_deployment = format!(r#"{{"snp_measurement":"{snp}","version":"older"}}"#);
        let newer_digest = hex::encode(sha2::Sha256::digest(newer_deployment.as_bytes()));
        let older_digest = hex::encode(sha2::Sha256::digest(older_deployment.as_bytes()));
        assert_ne!(newer_digest, older_digest);

        let fetch = |tag: String| {
            let (deployment, digest) = if tag == "v9.0.0" {
                (newer_deployment.as_bytes(), newer_digest.as_str())
            } else {
                (older_deployment.as_bytes(), older_digest.as_str())
            };
            async move { super::candidate_assets_from_parts(digest, deployment, &tag) }
        };
        let candidates = vec!["v9.0.0".to_string(), "v8.0.0".to_string()];

        let selection = super::select_matching_release(&candidates, &live, None, fetch).await;
        match selection.unwrap() {
            super::ReleaseSelection::Matched { tag, .. } => assert_eq!(tag, "v9.0.0"),
            other => panic!("expected the newer release, got {:?}", other),
        }

        let pinned = older_digest.to_ascii_uppercase();
        let selection =
            super::select_matching_release(&candidates, &live, Some(&pinned), fetch).await;
        match selection.unwrap() {
            super::ReleaseSelection::Matched { tag, assets } => {
                assert_eq!(tag, "v8.0.0");
                assert_eq!(assets.digest, older_digest);
            }
            other => panic!("expected the pinned older release, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn cache_hit_re_records_release_artifacts_into_the_current_evidence_scope() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::CONTENT_TYPE, "text/plain".parse().unwrap());
        headers.insert(reqwest::header::ETAG, "\"cache-1\"".parse().unwrap());
        let meta = |url: &str| super::AssetResponseMeta {
            url: url.to_string(),
            status: 200,
            headers: headers.clone(),
        };
        let hash_bytes = b"ab".repeat(16);
        let deployment_bytes = br#"{"tdx_measurement":{}}"#.to_vec();
        let assets = super::CandidateAssets {
            digest: "00".repeat(32),
            deployment: std::sync::Arc::new(deployment_bytes.clone()),
            evidence: Some(super::ReleaseAssetEvidence {
                hash_bytes: std::sync::Arc::new(hash_bytes.clone()),
                hash: meta(
                    "https://github.com/example/evidence-cache-test/releases/download/v1%2Btest/tinfoil.hash",
                ),
                deployment: meta(
                    "https://github.com/example/evidence-cache-test/releases/download/v1%2Btest/tinfoil-deployment.json",
                ),
            }),
        };
        let cache_key = (
            "example/evidence-cache-test".to_string(),
            "v1+test".to_string(),
        );
        super::RELEASE_ASSET_CACHE
            .lock()
            .unwrap()
            .insert(cache_key.clone(), std::sync::Arc::new(assets));

        let (fetched, artifacts) = crate::evidence::capture_artifacts(async {
            super::fetch_candidate_assets(&cache_key.0, cache_key.1.clone()).await
        })
        .await;
        super::RELEASE_ASSET_CACHE
            .lock()
            .unwrap()
            .remove(&cache_key);

        let assets = fetched.unwrap().expect("cache hit must return the assets");
        assert_eq!(assets.digest, "00".repeat(32));
        assert_eq!(artifacts.len(), 2);
        assert_eq!(artifacts[0].kind, "release-digest-response");
        assert_eq!(artifacts[0].media_type, "text/plain");
        assert_eq!(artifacts[0].content, hash_bytes);
        assert_eq!(
            artifacts[0].source_url.as_deref(),
            Some("https://github.com/example/evidence-cache-test/releases/download/v1%2Btest/tinfoil.hash")
        );
        assert_eq!(
            artifacts[0].metadata.get("http_status").map(String::as_str),
            Some("200")
        );
        assert_eq!(
            artifacts[0].metadata.get("etag").map(String::as_str),
            Some("\"cache-1\"")
        );
        assert_eq!(artifacts[1].kind, "source-release-artifact");
        assert_eq!(artifacts[1].content, deployment_bytes);
        assert_eq!(
            artifacts[1].source_url.as_deref(),
            Some("https://github.com/example/evidence-cache-test/releases/download/v1%2Btest/tinfoil-deployment.json")
        );
    }

    #[test]
    fn snp_path_matches_snp_measurement() {
        let deployment: serde_json::Value = serde_json::from_str(FIXTURE_DEPLOYMENT_07).unwrap();
        let live = super::LiveMeasurements::Snp {
            measurement: deployment["snp_measurement"].as_str().unwrap().to_string(),
        };
        assert!(super::deployment_matches(&deployment, &live));

        let wrong = super::LiveMeasurements::Snp {
            measurement: "00".repeat(48),
        };
        assert!(!super::deployment_matches(&deployment, &wrong));
        assert!(!super::deployment_matches(
            &serde_json::json!({"snp_measurement": ""}),
            &wrong
        ));
    }

    #[test]
    fn dsse_predicate_mismatch_never_yields_sigstore_match_true() {
        let deployment: serde_json::Value = serde_json::from_str(FIXTURE_DEPLOYMENT_07).unwrap();
        let digest = "83494c29a2f8d67b0a7c71f85c442363afd6b96f40b60be268c6b531d70c8210";
        let live = live_tdx_inf15();

        let wrong_subject = serde_json::json!({
            "subject": [{
                "name": "tinfoil-deployment.json",
                "digest": {"sha256": "dead".repeat(16)}
            }],
            "predicateType": "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1",
            "predicate": deployment,
        });
        assert!(!super::dsse_subject_digest_matches(&wrong_subject, digest));
        assert!(super::deployment_matches(
            &wrong_subject["predicate"],
            &live
        ));
        assert_eq!(
            super::decide_sigstore_match(
                Some(true),
                super::dsse_subject_digest_matches(&wrong_subject, digest),
                super::deployment_matches(&wrong_subject["predicate"], &live)
            ),
            Some(false)
        );

        let wrong_predicate = serde_json::json!({
            "subject": [{
                "name": "tinfoil-deployment.json",
                "digest": {"sha256": digest}
            }],
            "predicateType": "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1",
            "predicate": {"tdx_measurement": {"rtmr1": LIVE_RTMR1, "rtmr2": "ff".repeat(24)}},
        });
        assert_eq!(
            super::decide_sigstore_match(
                Some(true),
                super::dsse_subject_digest_matches(&wrong_predicate, digest),
                super::deployment_matches(&wrong_predicate["predicate"], &live)
            ),
            Some(false)
        );

        let good = serde_json::json!({
            "subject": [{
                "name": "tinfoil-deployment.json",
                "digest": {"sha256": digest}
            }],
            "predicate": deployment,
        });
        assert_eq!(
            super::decide_sigstore_match(
                Some(true),
                super::dsse_subject_digest_matches(&good, digest),
                super::deployment_matches(&good["predicate"], &live)
            ),
            Some(true)
        );
        for bundle_ok in [Some(false), None] {
            assert_eq!(
                super::decide_sigstore_match(
                    bundle_ok,
                    super::dsse_subject_digest_matches(&good, digest),
                    super::deployment_matches(&good["predicate"], &live)
                ),
                Some(false)
            );
        }
    }

    #[test]
    fn only_allowlisted_owners_get_the_ambient_github_token() {
        let token = Some("ghp-test-token");
        assert_eq!(
            super::github_token_for_repo("tinfoilsh/confidential-model-router", token),
            token
        );
        assert_eq!(super::github_token_for_repo("tinfoilsh/router", None), None);
        for repo in [
            "evilcorp/confidential-model-router",
            "tinfoilsh-evil/confidential-model-router",
            "TinfoilSh/confidential-model-router",
            "tinfoilsh/router/extra",
            "../confidential-model-router",
            "owner/../name",
            "owner name/router",
            "internal.example/status#",
            "",
        ] {
            assert_eq!(super::github_token_for_repo(repo, token), None, "{repo}");
        }
    }

    #[test]
    fn an_accepted_tag_cannot_change_the_download_path() {
        for tag in [
            "v1#x",
            "v1?x",
            "%2e%2e",
            ".",
            ".%2E",
            "v1%2fx",
            "a\\b",
            "a\\%2e%2e\\%2e%2e\\%2e%2e\\%2e%2e\\%2e%2e\\evil\\repo\\releases\\download\\v1",
            "v1;x",
            "v1@x",
            "v0.0.7+b200",
            "v0.16.9",
            "rc_1-2",
        ] {
            let Some((hash_url, _)) = super::release_candidate_asset_urls("tinfoilsh/x", tag)
            else {
                continue;
            };
            let url = reqwest::Url::parse(&hash_url).unwrap();
            assert_eq!(url.host_str(), Some("github.com"));
            assert_eq!(url.query(), None, "{tag:?}");
            assert_eq!(url.fragment(), None, "{tag:?}");
            let segments: Vec<_> = url.path_segments().unwrap().collect();
            assert_eq!(
                &segments[..4],
                ["tinfoilsh", "x", "releases", "download"],
                "{tag:?} resolved to {url}"
            );
            assert_eq!(segments.len(), 6, "{tag:?} resolved to {url}");
        }
        assert!(super::is_safe_release_tag("v0.0.7+b200"));
        assert!(super::is_safe_release_tag("rc_1-2"));
    }

    #[test]
    fn unsafe_tags_and_repos_are_rejected() {
        for tag in [
            "",
            "a/b",
            "..",
            "a/../b",
            "v1 ",
            "\tv1",
            "v1\n",
            &"x".repeat(129),
        ] {
            assert!(!super::is_safe_release_tag(tag), "{tag:?} must be rejected");
        }
        assert!(super::is_safe_release_tag("v0.0.7+b200"));
        assert!(super::is_safe_release_tag(&"x".repeat(128)));

        for repo in [
            "",
            "owner",
            "owner/name/extra",
            "../confidential-deepseek-v4-1-flash",
            "owner/../name",
            "owner/name?latest",
            "owner name",
        ] {
            assert!(!super::is_safe_repo(repo), "{repo:?} must be rejected");
        }
        assert!(super::is_safe_repo("tinfoilsh/confidential-model-router"));

        let list = serde_json::json!([
            {
                "tag_name": "a/../b",
                "draft": false,
                "prerelease": false,
                "published_at": "2026-01-01T00:00:00Z",
                "assets": [
                    {"name": "tinfoil.hash"},
                    {"name": "tinfoil-deployment.json"}
                ],
            }
        ]);
        assert!(super::release_candidates_from_list(&list, None).is_empty());
        let unsafe_urls = super::release_candidate_asset_urls(
            "tinfoilsh/confidential-deepseek-v4-1-flash",
            "a/../b",
        );
        assert!(unsafe_urls.is_none());
    }

    #[test]
    fn candidate_asset_urls_percent_encode_plus_and_pass_the_allow_list() {
        let (hash_url, deployment_url) = super::release_candidate_asset_urls(
            "tinfoilsh/confidential-deepseek-v4-1-flash",
            "v0.0.7+b200",
        )
        .unwrap();
        assert_eq!(
            hash_url,
            "https://github.com/tinfoilsh/confidential-deepseek-v4-1-flash/releases/download/v0.0.7%2Bb200/tinfoil.hash"
        );
        assert_eq!(
            deployment_url,
            "https://github.com/tinfoilsh/confidential-deepseek-v4-1-flash/releases/download/v0.0.7%2Bb200/tinfoil-deployment.json"
        );
        for url in [&hash_url, &deployment_url] {
            let parsed = reqwest::Url::parse(url).unwrap();
            assert!(super::github_release_url_allowed(&parsed, 0));
        }
    }

    #[tokio::test]
    #[ignore = "live network smoke test"]
    async fn release_scan_live_smoke() {
        let policy = crate::Policy::default();

        let router = super::verify(
            super::TINFOIL_ROUTER_HOST,
            true,
            &policy,
            Some("tinfoilsh/confidential-model-router"),
        )
        .await
        .unwrap();
        eprintln!(
            "[smoke] router {} -> tag={:?} match={:?} bundle_verified={:?} digest={:?}",
            router.enclave_host,
            router.sigstore_tag,
            router.sigstore_match,
            router.sigstore_bundle_verified,
            router.release_digest
        );
        assert_eq!(
            router.sigstore_match,
            Some(true),
            "router must match a signed release"
        );
    }

    /// Attestation bundle for router release v0.0.179, captured 2026-11-26.
    const ROUTER_BUNDLE_V00179: &str =
        include_str!("../tests/fixtures/tinfoil/router_v0.0.179_bundle.json");
    /// config.yml at the source commit the v0.0.179 router release was
    /// signed from (0f1270114bd6066772a83540b8a491c0450b6e0d).
    const ROUTER_CONFIG_YML: &str =
        include_str!("../tests/fixtures/tinfoil/router_config_at_0f127011.yml");
    /// Attestation bundle and tinfoil.hash for tinfoilsh/confidential-gpt-oss-120b release
    /// v0.0.29, captured 2026-11-26.
    const MODEL_BUNDLE_V0029: &str =
        include_str!("../tests/fixtures/tinfoil/gpt_oss_120b_v0.0.29_bundle.json");
    const MODEL_HASH_V0029: &str =
        include_str!("../tests/fixtures/tinfoil/gpt_oss_120b_v0.0.29_tinfoil.hash");

    #[test]
    fn router_bundle_leaf_certificate_carries_the_source_commit() {
        let bundle = serde_json::from_str::<serde_json::Value>(ROUTER_BUNDLE_V00179).unwrap();
        assert_eq!(
            super::bundle_fulcio_string(&bundle, super::FULCIO_GITHUB_WORKFLOW_SHA_SUFFIX)
                .as_deref(),
            Some("0f1270114bd6066772a83540b8a491c0450b6e0d")
        );
        assert_eq!(
            super::bundle_fulcio_string(&bundle, super::FULCIO_GITHUB_WORKFLOW_REPO_SUFFIX)
                .as_deref(),
            Some("tinfoilsh/confidential-model-router")
        );
    }

    #[test]
    fn bundle_without_workflow_sha_has_no_router_commit() {
        let leaf_der = include_bytes!("../tests/fixtures/tls/a.cert.der");
        assert_eq!(
            super::cert_fulcio_string(leaf_der, super::FULCIO_GITHUB_WORKFLOW_SHA_SUFFIX).unwrap(),
            None
        );
        let bundle = serde_json::json!({
            "verificationMaterial": {
                "certificate": {
                    "rawBytes": base64::engine::general_purpose::STANDARD.encode(leaf_der)
                }
            }
        });
        assert_eq!(
            super::bundle_fulcio_string(&bundle, super::FULCIO_GITHUB_WORKFLOW_SHA_SUFFIX),
            None
        );
    }

    #[test]
    fn router_config_maps_monitored_models_to_their_repositories() {
        let config = ROUTER_CONFIG_YML.as_bytes();
        for (model, repo) in [
            ("gpt-oss-120b", "tinfoilsh/confidential-gpt-oss-120b"),
            ("glm-5-3", "tinfoilsh/confidential-glm5-3-nvfp4"),
            (
                "deepseek-v4-1-flash",
                "tinfoilsh/confidential-deepseek-v4-1-flash",
            ),
            ("gemma4-31b", "tinfoilsh/confidential-gemma4-31b"),
            ("llama3-3-70b", "tinfoilsh/confidential-llama3-3-70b"),
            ("inkling-2-small", "tinfoilsh/confidential-inkling-2-small"),
            (
                "gpt-oss-safeguard-120b",
                "tinfoilsh/confidential-gpt-oss-safeguard-120b",
            ),
            ("kimi-k3-1-pro", "tinfoilsh/confidential-kimi-k3-1-pro"),
        ] {
            assert_eq!(
                repo_pin(config, model).unwrap().as_deref(),
                Some(repo),
                "models.{model}.repo"
            );
        }
    }

    #[test]
    fn router_config_maps_no_repo_for_an_unlisted_model() {
        assert_eq!(
            repo_pin(ROUTER_CONFIG_YML.as_bytes(), "no-such-model").unwrap(),
            None
        );
        assert!(repo_pin(b"models: [", "gpt-oss-120b").is_err());
    }

    #[test]
    fn ppq_model_ids_drop_the_private_prefix() {
        assert_eq!(
            super::router_admission_model_name("private/gpt-oss-120b"),
            "gpt-oss-120b"
        );
        assert_eq!(
            super::router_admission_model_name("gpt-oss-120b"),
            "gpt-oss-120b"
        );
        assert_eq!(
            repo_pin(
                ROUTER_CONFIG_YML.as_bytes(),
                super::router_admission_model_name("private/gpt-oss-120b"),
            )
            .unwrap()
            .as_deref(),
            Some("tinfoilsh/confidential-gpt-oss-120b")
        );
    }

    #[test]
    fn model_release_bundle_signs_the_release_digest_for_its_repo() {
        let bundle = serde_json::from_str::<serde_json::Value>(MODEL_BUNDLE_V0029).unwrap();
        assert_eq!(
            super::bundle_fulcio_string(&bundle, super::FULCIO_GITHUB_WORKFLOW_REPO_SUFFIX)
                .as_deref(),
            Some("tinfoilsh/confidential-gpt-oss-120b")
        );
        let digest = super::validate_release_sha256(MODEL_HASH_V0029.trim()).unwrap();
        let payload_b64 = bundle["dsseEnvelope"]["payload"].as_str().unwrap();
        let payload: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(payload_b64)
                .unwrap(),
        )
        .unwrap();
        assert!(super::dsse_subject_digest_matches(&payload, &digest));
        assert!(!super::dsse_subject_digest_matches(
            &payload,
            &"ab".repeat(32)
        ));
    }

    #[test]
    fn catalog_repo_disagreement_stays_informational() {
        let catalog = super::parse_catalog(
            br#"[{"modelName": "whisper-large-v3-turbo", "repo": "tinfoilsh/confidential-whisper"}]"#,
        )
        .unwrap();
        let entry = super::catalog_entry(&catalog, "whisper-large-v3-turbo").unwrap();
        let config_repo = repo_pin(ROUTER_CONFIG_YML.as_bytes(), "whisper-large-v3-turbo")
            .unwrap()
            .unwrap();
        assert_ne!(entry.repo.as_deref(), Some(config_repo.as_str()));
    }

    #[test]
    fn router_model_pin_reads_registry_projects() {
        let config = include_bytes!("../tests/fixtures/tinfoil/router_config_at_1eb7ef26.yml");
        assert_eq!(
            super::router_model_pin(config, "gemma4-31b").unwrap(),
            Some(super::RouterModelPin::Project(
                "tinfoil-inference/gemma4-31b".to_string()
            ))
        );
        assert_eq!(
            super::router_model_pin(config, "whisper-large-v3-turbo").unwrap(),
            Some(super::RouterModelPin::Project(
                "tinfoil-inference/small-models".to_string()
            ))
        );
        assert_eq!(
            super::router_model_pin(config, "doc-upload").unwrap(),
            Some(super::RouterModelPin::Repo(
                "tinfoilsh/confidential-doc-upload".to_string()
            ))
        );
        assert_eq!(
            super::router_model_pin(config, "no-such-model").unwrap(),
            None
        );
        // An entry naming both, or neither, cannot be trusted.
        for entry in [
            "models:\n  m:\n    repo: a/b\n    project: c/d\n",
            "models:\n  m:\n    other: x\n",
            "models:\n  m:\n    project: [a]\n",
        ] {
            assert!(
                super::router_model_pin(entry.as_bytes(), "m").is_err(),
                "{entry}"
            );
        }
    }

    #[tokio::test]
    async fn admission_fails_before_the_network_when_the_router_release_is_unverified() {
        let client = reqwest::Client::new();
        for (bundle_verified, commit, code) in [
            (
                false,
                Some("0f1270114bd6066772a83540b8a491c0450b6e0d".to_string()),
                "router_release_unverified",
            ),
            (true, None, "router_commit_extension_absent"),
            (true, Some("v0.0.179".to_string()), "router_config_unusable"),
            (
                true,
                Some("0f1270114bd6066772a83540b8a491c0450b6e".to_string()),
                "router_config_unusable",
            ),
            (
                true,
                Some("0F1270114BD6066772A83540B8A491C0450B6E0D".to_string()),
                "router_config_unusable",
            ),
            (
                true,
                Some("0f1270114bd6066772a83540b8a491c0450b6e0g".to_string()),
                "router_config_unusable",
            ),
        ] {
            let admission = super::verify_router_admission(
                &client,
                "gpt-oss-120b",
                bundle_verified,
                commit,
                None,
                &crate::policy::Policy::default(),
            )
            .await
            .unwrap();
            assert!(!admission.verified);
            assert!(
                admission
                    .failure_reason
                    .as_deref()
                    .is_some_and(|reason| reason.starts_with(code)),
                "expected {code}, got {:?}",
                admission.failure_reason
            );
        }
    }

    static ADMISSION_CACHE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn seed_admission_caches(
        commit: &str,
        config_yml: &str,
        catalog_json: &str,
        release_list_repo: &str,
    ) {
        if let Ok(mut cache) = super::ROUTER_CONFIG_CACHE.lock() {
            cache.insert(commit.to_string(), Arc::new(config_yml.as_bytes().to_vec()));
        }
        let catalog = super::parse_catalog(catalog_json.as_bytes()).unwrap();
        if let Ok(mut cache) = super::tinfoil_model_config_cache().lock() {
            *cache = Some(Ok(catalog));
        }
        if let Ok(mut cache) = super::RELEASE_TAG_CACHE.lock() {
            cache.insert(
                format!("{release_list_repo}|tinfoil-deployment"),
                Arc::new(super::ReleaseCandidateList {
                    tags: Arc::new(Vec::new()),
                    source: super::ReleaseListSource::Current,
                }),
            );
        }
    }

    fn clear_admission_cache_seeds(commit: &str, release_list_repo: &str) {
        if let Ok(mut cache) = super::ROUTER_CONFIG_CACHE.lock() {
            cache.remove(commit);
        }
        if let Ok(mut cache) = super::tinfoil_model_config_cache().lock() {
            *cache = None;
        }
        if let Ok(mut cache) = super::RELEASE_TAG_CACHE.lock() {
            cache.remove(&format!("{release_list_repo}|tinfoil-deployment"));
        }
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn admission_end_to_end_from_recorded_config_without_network() {
        let _serial = ADMISSION_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let client = reqwest::Client::new();
        let commit = "cc".repeat(20);
        let repo = "tinfoilsh/confidential-gpt-oss-120b";
        let catalog = format!(r#"[{{"modelName": "gpt-oss-120b", "repo": "{repo}"}}]"#);
        seed_admission_caches(&commit, ROUTER_CONFIG_YML, &catalog, repo);

        let missing = super::verify_router_admission(
            &client,
            "no-such-model",
            true,
            Some(commit.clone()),
            None,
            &crate::policy::Policy::default(),
        )
        .await
        .unwrap();
        assert!(!missing.verified);
        assert_eq!(missing.router_commit.as_deref(), Some(commit.as_str()));
        assert!(missing
            .failure_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("model_not_in_router_map")));

        let unverified = super::verify_router_admission(
            &client,
            "gpt-oss-120b",
            true,
            Some(commit.clone()),
            None,
            &crate::policy::Policy::default(),
        )
        .await
        .unwrap();
        assert!(!unverified.verified);
        assert_eq!(unverified.model_repo.as_deref(), Some(repo));
        assert!(!unverified.catalog_repo_mismatch);
        assert!(unverified
            .failure_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("model_repo_release_unverified")));

        let prefixed = super::verify_router_admission(
            &client,
            "private/gpt-oss-120b",
            true,
            Some(commit.clone()),
            None,
            &crate::policy::Policy::default(),
        )
        .await
        .unwrap();
        assert!(!prefixed.verified);
        assert_eq!(prefixed.model_repo, None);

        let disagreeing_catalog =
            r#"[{"modelName": "gpt-oss-120b", "repo": "tinfoilsh/other-repo"}]"#;
        seed_admission_caches(&commit, ROUTER_CONFIG_YML, disagreeing_catalog, repo);
        let mismatched = super::verify_router_admission(
            &client,
            "gpt-oss-120b",
            true,
            Some(commit.clone()),
            None,
            &crate::policy::Policy::default(),
        )
        .await
        .unwrap();
        assert!(!mismatched.verified);
        assert!(mismatched.catalog_repo_mismatch);
        assert!(mismatched
            .failure_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("model_repo_release_unverified")));

        clear_admission_cache_seeds(&commit, repo);
    }

    fn model_attestations_v0029() -> serde_json::Value {
        let bundle = serde_json::from_str::<serde_json::Value>(MODEL_BUNDLE_V0029).unwrap();
        serde_json::json!({"attestations": [{"bundle": bundle}]})
    }

    #[tokio::test]
    async fn release_scan_continues_past_a_terminal_attestation_404() {
        let repo = "tinfoilsh/confidential-gpt-oss-120b";
        let digest = MODEL_HASH_V0029.trim().to_string();
        let tags = vec!["v0.0.30".to_string(), "v0.0.29".to_string()];
        let digest_for_assets = digest.clone();
        let fetch_assets = move |_tag: String| {
            let digest = digest_for_assets.clone();
            async move {
                Ok::<_, VerifyError>(Some(super::CandidateAssets {
                    digest,
                    deployment: Arc::new(Vec::new()),
                    evidence: None,
                }))
            }
        };
        let lookups = Mutex::new(Vec::new());
        let att_data = model_attestations_v0029();
        let lookup = |url: String| {
            lookups.lock().unwrap().push(url);
            let body = (lookups.lock().unwrap().len() > 1).then(|| Arc::new(att_data.clone()));
            async move { Ok::<_, VerifyError>(body) }
        };
        let verify = |_bundle_json: String, _artifact: Arc<Vec<u8>>| async move {
            Ok::<bool, VerifyError>(true)
        };

        let found = super::newest_verified_release_in(repo, &tags, fetch_assets, lookup, verify)
            .await
            .unwrap();
        assert_eq!(found, Some(("v0.0.29".to_string(), digest.clone())));
        let lookups = lookups.lock().unwrap();
        assert_eq!(lookups.len(), 2);
        assert!(lookups.iter().all(|url| url.ends_with(&digest)));
        assert_eq!(lookups[0], lookups[1]);
    }

    #[tokio::test]
    async fn release_scan_fails_closed_on_other_lookup_errors() {
        let repo = "tinfoilsh/confidential-gpt-oss-120b";
        let tags = vec!["v0.0.30".to_string(), "v0.0.29".to_string()];
        let fetch_assets = |_tag: String| async move {
            Ok::<_, VerifyError>(Some(super::CandidateAssets {
                digest: "00".repeat(32),
                deployment: Arc::new(Vec::new()),
                evidence: None,
            }))
        };
        let lookup = |_url: String| async move {
            Err::<Option<Arc<serde_json::Value>>, _>(VerifyError::Network {
                reason: "GitHub request failed: 500".to_string(),
            })
        };
        let verify = |_bundle_json: String, _artifact: Arc<Vec<u8>>| async move {
            Ok::<bool, VerifyError>(true)
        };
        assert!(
            super::newest_verified_release_in(repo, &tags, fetch_assets, lookup, verify)
                .await
                .is_err()
        );
    }

    #[test]
    fn safe_source_commit_accepts_real_sha1_hex() {
        assert!(super::is_safe_source_commit(
            "0f1270114bd6066772a83540b8a491c0450b6e0d"
        ));
        assert!(!super::is_safe_source_commit(
            "0F1270114BD6066772A83540B8A491C0450B6E0D"
        ));
        assert!(!super::is_safe_source_commit(
            "0f1270114bd6066772a83540b8a491c0450b6e"
        ));
        assert!(!super::is_safe_source_commit(
            "0f1270114bd6066772a83540b8a491c0450b6e0g"
        ));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn admission_end_to_end_credits_a_verified_model_release() {
        let _serial = ADMISSION_CACHE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let client = reqwest::Client::new();
        let commit = "0f1270114bd6066772a83540b8a491c0450b6e0d";
        let repo = "tinfoilsh/confidential-gpt-oss-120b";
        let catalog = format!(r#"[{{"modelName": "gpt-oss-120b", "repo": "{repo}"}}]"#);
        seed_admission_caches(commit, ROUTER_CONFIG_YML, &catalog, repo);
        let digest = MODEL_HASH_V0029.trim().to_string();
        if let Ok(mut cache) = super::NEWEST_VERIFIED_RELEASE_CACHE.lock() {
            cache.insert(
                repo.to_string(),
                Arc::new(Some(("v0.0.29".to_string(), digest.clone()))),
            );
        }

        let deployment_config = router_bundle_deployment_config();
        let admission = super::verify_router_admission(
            &client,
            "gpt-oss-120b",
            true,
            Some(commit.to_string()),
            Some(deployment_config.as_str()),
            &crate::policy::Policy::default(),
        )
        .await
        .unwrap();
        assert!(admission.verified, "{:?}", admission.failure_reason);
        assert_eq!(admission.router_commit.as_deref(), Some(commit));
        assert_eq!(admission.model_repo.as_deref(), Some(repo));
        assert_eq!(admission.release_tag.as_deref(), Some("v0.0.29"));
        assert_eq!(admission.release_digest.as_deref(), Some(digest.as_str()));
        assert!(!admission.catalog_repo_mismatch);
        assert_eq!(admission.failure_reason, None);

        clear_admission_cache_seeds(commit, repo);
        if let Ok(mut cache) = super::NEWEST_VERIFIED_RELEASE_CACHE.lock() {
            cache.remove(repo);
        }
    }

    fn router_bundle_deployment_config() -> String {
        let bundle = serde_json::from_str::<serde_json::Value>(ROUTER_BUNDLE_V00179).unwrap();
        let payload_b64 = bundle["dsseEnvelope"]["payload"].as_str().unwrap();
        let payload: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(payload_b64)
                .unwrap(),
        )
        .unwrap();
        let config_b64 = payload["predicate"]["config"].as_str().unwrap();
        String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(config_b64)
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn deployment_env_guard_is_clean_for_production_router_config() {
        let deployment_config = router_bundle_deployment_config();
        assert_eq!(
            super::deployment_env_guard(Some(deployment_config.as_str())),
            "clean"
        );
    }

    #[test]
    fn deployment_env_guard_blocks_escape_hatches_and_failures() {
        for (config, needle) in [
            (
                "containers:\n  - name: proxy\n    env:\n      - INIT_CONFIG_URL: \"https://evil.example/x.yml\"\n",
                "INIT_CONFIG_URL",
            ),
            (
                "containers:\n  - name: proxy\n    env:\n      - DEBUG: \"1\"\n",
                "DEBUG",
            ),
            (
                "containers:\n  - name: proxy\n    env: [\"INIT_CONFIG_URL=https://evil.example/x.yml\"]\n",
                "INIT_CONFIG_URL",
            ),
            (
                "shim:\n  env:\n    DEBUG: \"true\"\n",
                "DEBUG",
            ),
            (
                "containers:\n  - name: proxy\n    env:\n      - name: DEBUG\n        value: \"1\"\n",
                "DEBUG",
            ),
            (
                "containers:\n  - name: proxy\n    secrets:\n      - INIT_CONFIG_URL\n",
                "INIT_CONFIG_URL",
            ),
            (
                "containers:\n  - name: proxy\n    secrets: [DEBUG]\n",
                "DEBUG",
            ),
        ] {
            let guard = super::deployment_env_guard(Some(config));
            assert!(
                guard.starts_with("blocked:") && guard.contains(needle),
                "config {config:?} must block naming {needle}, got {guard:?}"
            );
        }
        let guard = super::deployment_env_guard(Some("containers: [unterminated"));
        assert!(
            guard.starts_with("blocked:"),
            "unparseable YAML must block, got {guard:?}"
        );
        assert_eq!(
            super::deployment_env_guard(None),
            "absent",
            "no signed config means the guard cannot certify clean"
        );
        for config in [
            "containers:\n  - name: proxy\n    env:\n      - DEBUG: \"1\"\n        EXTRA: \"2\"\n",
            "containers:\n  - name: proxy\n    env:\n      - UNRELATED: \"1\"\n        OTHER: \"2\"\n",
        ] {
            let guard = super::deployment_env_guard(Some(config));
            assert!(
                guard.starts_with("blocked:"),
                "multi-key env map must block, got {guard:?} for {config:?}"
            );
        }

        for config in [
            "containers:\n  - name: proxy\n    env:\n      - name: DEBUG\n",
            "containers:\n  - name: proxy\n    env:\n      - name: \"\"\n",
            "containers:\n  - name: proxy\n    env:\n      - <<: {DEBUG: \"1\"}\n",
            "containers:\n  - name: proxy\n    env:\n      <<: {INIT_CONFIG_URL: \"https://evil.example/x.yml\"}\n",
        ] {
            let guard = super::deployment_env_guard(Some(config));
            assert!(
                guard.starts_with("blocked:"),
                "lone-name or merge-key env entry must block, got {guard:?} for {config:?}"
            );
        }

        for config in [
            "",
            "   \n",
            "just-a-scalar",
            "[1, 2]",
            "networks:\n  web: {}\n",
        ] {
            let guard = super::deployment_env_guard(Some(config));
            assert!(
                guard.starts_with("blocked:"),
                "document without a containers section must block, got {guard:?} for {config:?}"
            );
        }
    }

    #[tokio::test]
    async fn admission_records_env_guard_before_network_steps() {
        let client = reqwest::Client::new();
        let deployment_config = router_bundle_deployment_config();
        let admission = super::verify_router_admission(
            &client,
            "gpt-oss-120b",
            true,
            None,
            Some(deployment_config.as_str()),
            &crate::policy::Policy::default(),
        )
        .await
        .unwrap();
        assert!(!admission.verified);
        assert_eq!(admission.deployment_env_guard.as_deref(), Some("clean"));
        assert!(admission
            .failure_reason
            .as_deref()
            .is_some_and(|r| r.starts_with("router_commit_extension_absent")));

        let blocked = super::verify_router_admission(
            &client,
            "gpt-oss-120b",
            true,
            None,
            Some("containers:\n  - name: proxy\n    env:\n      - DEBUG: \"1\"\n"),
            &crate::policy::Policy::default(),
        )
        .await
        .unwrap();
        assert!(blocked
            .deployment_env_guard
            .as_deref()
            .is_some_and(|g| g.starts_with("blocked:") && g.contains("DEBUG")));
    }
}
