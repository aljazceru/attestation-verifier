//! Per-check evidence capture and content-addressed artifact metadata.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;

use reqwest::header::HeaderMap;
use serde::Serialize;
use sha2::{Digest, Sha256};

tokio::task_local! {
    static CAPTURED_ARTIFACTS: RefCell<Vec<EvidenceArtifact>>;
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceArtifact {
    pub kind: String,
    pub media_type: String,
    pub collected_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    pub sha256: String,
    pub size_bytes: usize,
    pub encoding: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    #[serde(skip)]
    pub content: Vec<u8>,
}

impl EvidenceArtifact {
    pub fn from_bytes(
        kind: impl Into<String>,
        media_type: impl Into<String>,
        source_url: Option<String>,
        content: Vec<u8>,
        metadata: BTreeMap<String, String>,
    ) -> Self {
        let sha256 = hex::encode(Sha256::digest(&content));
        Self {
            kind: kind.into(),
            media_type: media_type.into(),
            collected_at: chrono::Utc::now().to_rfc3339(),
            source_url: source_url.map(|url| sanitize_url(&url)),
            sha256,
            size_bytes: content.len(),
            encoding: "binary".to_string(),
            metadata,
            content,
        }
    }

    pub fn from_text(
        kind: impl Into<String>,
        media_type: impl Into<String>,
        source_url: Option<String>,
        content: impl Into<String>,
        metadata: BTreeMap<String, String>,
    ) -> Self {
        let mut artifact = Self::from_bytes(
            kind,
            media_type,
            source_url,
            content.into().into_bytes(),
            metadata,
        );
        artifact.encoding = "utf-8".to_string();
        artifact
    }
}

pub fn sanitize_url(value: &str) -> String {
    let Ok(mut url) = reqwest::Url::parse(value) else {
        return value.to_string();
    };
    if !url.username().is_empty() {
        let _ = url.set_username("redacted");
    }
    if url.password().is_some() {
        let _ = url.set_password(Some("redacted"));
    }
    let query = url
        .query_pairs()
        .map(|(key, value)| {
            let value = if is_sensitive_key(&key) {
                "redacted".to_string()
            } else {
                value.into_owned()
            };
            (key.into_owned(), value)
        })
        .collect::<Vec<_>>();
    if url.query().is_some() {
        url.set_query(None);
        let mut pairs = url.query_pairs_mut();
        for (key, value) in query {
            pairs.append_pair(&key, &value);
        }
    }
    url.to_string()
}

fn is_sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.contains("api_key")
        || key.contains("apikey")
        || key.contains("token")
        || key.contains("secret")
        || key.contains("password")
        || key.contains("authorization")
}

pub async fn capture_artifacts<T>(future: impl Future<Output = T>) -> (T, Vec<EvidenceArtifact>) {
    CAPTURED_ARTIFACTS
        .scope(RefCell::new(Vec::new()), async move {
            let output = future.await;
            let artifacts = CAPTURED_ARTIFACTS.with(|items| items.take());
            (output, artifacts)
        })
        .await
}

pub fn record(artifact: EvidenceArtifact) {
    let _ = CAPTURED_ARTIFACTS.try_with(|items| items.borrow_mut().push(artifact));
}

pub fn record_bytes(
    kind: &str,
    media_type: &str,
    source_url: Option<&str>,
    content: &[u8],
    metadata: BTreeMap<String, String>,
) {
    record(EvidenceArtifact::from_bytes(
        kind,
        media_type,
        source_url.map(str::to_string),
        content.to_vec(),
        metadata,
    ));
}

pub fn record_text(
    kind: &str,
    media_type: &str,
    source_url: Option<&str>,
    content: &str,
    metadata: BTreeMap<String, String>,
) {
    record(EvidenceArtifact::from_text(
        kind,
        media_type,
        source_url.map(str::to_string),
        content,
        metadata,
    ));
}

pub async fn bounded_response_body(
    resp: reqwest::Response,
    limit: u64,
) -> Result<Vec<u8>, crate::error::VerifyError> {
    use futures_util::StreamExt;

    if let Some(len) = resp.content_length() {
        if len > limit {
            return Err(crate::error::VerifyError::Decode {
                reason: format!("response body exceeds the {}-byte limit", limit),
            });
        }
    }
    let mut stream = resp.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| crate::error::VerifyError::Network {
            reason: format!("failed to read response body: {e}"),
        })?;
        if body.len() as u64 + chunk.len() as u64 > limit {
            return Err(crate::error::VerifyError::Decode {
                reason: format!("response body exceeds the {}-byte limit", limit),
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub fn record_http_response(
    kind: &str,
    source_url: &str,
    status: u16,
    headers: &HeaderMap,
    body: &[u8],
) {
    record_http_response_with_method(kind, source_url, "GET", status, headers, body);
}

pub fn record_http_response_with_method(
    kind: &str,
    source_url: &str,
    method: &str,
    status: u16,
    headers: &HeaderMap,
    body: &[u8],
) {
    let media_type = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let mut metadata = BTreeMap::from([
        ("http_method".to_string(), method.to_string()),
        ("http_status".to_string(), status.to_string()),
    ]);
    for (header, key) in [
        (reqwest::header::DATE, "date"),
        (reqwest::header::ETAG, "etag"),
        (reqwest::header::LAST_MODIFIED, "last_modified"),
    ] {
        if let Some(value) = headers.get(header).and_then(|value| value.to_str().ok()) {
            metadata.insert(key.to_string(), value.to_string());
        }
    }
    record_bytes(kind, &media_type, Some(source_url), body, metadata);
}

pub async fn decode_captured_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    source_url: &str,
    kind: &str,
) -> Result<T, String> {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response
        .bytes()
        .await
        .map_err(|error| format!("reading response failed: {error}"))?;
    crate::evidence::record_http_response(kind, source_url, status, &headers, &body);
    serde_json::from_slice(&body).map_err(|error| error.to_string())
}

pub async fn record_http_error_response(
    response: reqwest::Response,
    source_url: &str,
    kind: &str,
) -> reqwest::StatusCode {
    let status = response.status();
    let headers = response.headers().clone();
    let body = crate::evidence::bounded_response_body(response, 256 * 1024)
        .await
        .unwrap_or_default();
    crate::evidence::record_http_response(kind, source_url, status.as_u16(), &headers, &body);
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_check_scopes_do_not_mix_artifacts() {
        let capture = |name: &'static str| {
            capture_artifacts(async move {
                tokio::task::yield_now().await;
                record_text(name, "text/plain", None, name, BTreeMap::new());
                tokio::task::yield_now().await;
                name
            })
        };

        let ((left, left_artifacts), (right, right_artifacts)) =
            tokio::join!(capture("left"), capture("right"));
        assert_eq!(left, "left");
        assert_eq!(right, "right");
        assert_eq!(left_artifacts.len(), 1);
        assert_eq!(right_artifacts.len(), 1);
        assert_eq!(left_artifacts[0].kind, "left");
        assert_eq!(right_artifacts[0].kind, "right");
    }

    #[test]
    fn source_urls_redact_credentials_but_preserve_reconstruction_parameters() {
        let sanitized = sanitize_url(
            "https://user:pass@example.test/attest?nonce=abc&api_key=secret&model=one",
        );
        assert!(sanitized.contains("redacted:redacted@"));
        assert!(sanitized.contains("nonce=abc"));
        assert!(sanitized.contains("api_key=redacted"));
        assert!(sanitized.contains("model=one"));
        assert!(!sanitized.contains("secret"));
    }
}
