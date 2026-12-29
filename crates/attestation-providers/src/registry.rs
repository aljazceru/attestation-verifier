//! OCI registry helpers for pinned image digest verification.

use sha2::Digest;

use crate::error::VerifyError;

const DOCKER_REGISTRY: &str = "registry-1.docker.io";
const DOCKER_AUTH: &str = "https://auth.docker.io/token";
const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageDigestRef {
    pub registry: String,
    pub repository: String,
    pub digest: String,
}

impl ImageDigestRef {
    fn manifest_url(&self) -> String {
        format!(
            "https://{}/v2/{}/manifests/{}",
            self.registry, self.repository, self.digest
        )
    }
}

pub fn parse_image_digest_ref(image: &str) -> Result<ImageDigestRef, VerifyError> {
    let image = clean_image_ref(image);
    let (name_and_tag, digest_hex) =
        image
            .split_once("@sha256:")
            .ok_or_else(|| VerifyError::Decode {
                reason: format!("Image is not pinned by digest: {}", image),
            })?;

    let digest_hex: String = digest_hex
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if digest_hex.len() != 64 {
        return Err(VerifyError::Decode {
            reason: format!("Image digest is not a sha256 hex digest: {}", image),
        });
    }

    let name = strip_tag(name_and_tag);
    let (registry, repository) = split_registry_and_repository(name)?;

    Ok(ImageDigestRef {
        registry,
        repository,
        digest: format!("sha256:{}", digest_hex),
    })
}

const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) async fn fetch_manifest_bytes(
    client: &reqwest::Client,
    parsed: &ImageDigestRef,
    evidence_kind: &str,
) -> Result<Option<Vec<u8>>, VerifyError> {
    let token = fetch_registry_token(client, parsed).await;
    let manifest_url = parsed.manifest_url();
    let mut req = client.get(&manifest_url).header("Accept", MANIFEST_ACCEPT);
    if let Some(token) = token {
        req = req.header("Authorization", format!("Bearer {}", token));
    }
    let resp = req.send().await.map_err(|e| VerifyError::Network {
        reason: format!("manifest fetch failed: {e}"),
    })?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, MAX_MANIFEST_BYTES)
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("manifest body read failed: {e}"),
        })?;
    crate::evidence::record_http_response(
        evidence_kind,
        &manifest_url,
        status.as_u16(),
        &headers,
        &body,
    );
    if !status.is_success() {
        return Err(VerifyError::Network {
            reason: format!("manifest fetch returned HTTP {status}"),
        });
    }
    let expected = parsed.digest.trim_start_matches("sha256:");
    if hex::encode(sha2::Sha256::digest(&body)).eq_ignore_ascii_case(expected) {
        Ok(Some(body))
    } else {
        Ok(None)
    }
}

/// A 200 response or a digest header is not proof: only the returned manifest bytes hashing
/// to the requested digest verify.
pub async fn verify_image_digest(client: &reqwest::Client, image: &str) -> Option<bool> {
    let parsed = match parse_image_digest_ref(image) {
        Ok(parsed) => parsed,
        Err(e) => {
            log::warn!("[registry] Invalid pinned image reference {}: {}", image, e);
            return Some(false);
        }
    };

    if parsed
        .digest
        .trim_start_matches("sha256:")
        .chars()
        .all(|c| c == '0')
    {
        return None;
    }

    match fetch_manifest_bytes(client, &parsed, "oci-manifest").await {
        Ok(Some(_)) => Some(true),
        Ok(None) => Some(false),
        Err(_) => None,
    }
}

async fn fetch_registry_token(client: &reqwest::Client, image: &ImageDigestRef) -> Option<String> {
    let token_url = if image.registry == DOCKER_REGISTRY {
        format!(
            "{}?service=registry.docker.io&scope=repository:{}:pull",
            DOCKER_AUTH, image.repository
        )
    } else if image.registry == "ghcr.io" {
        format!(
            "https://ghcr.io/token?service=ghcr.io&scope=repository:{}:pull",
            image.repository
        )
    } else {
        return None;
    };

    let token_resp = client.get(token_url).send().await.ok()?;
    let token_bytes = crate::evidence::bounded_response_body(token_resp, 64 * 1024)
        .await
        .ok()?;
    let token: serde_json::Value = serde_json::from_slice(&token_bytes).ok()?;
    token
        .get("token")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

pub(crate) fn clean_image_ref(image: &str) -> String {
    let before_comment = image.split('#').next().unwrap_or(image);
    let cleaned = before_comment
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'')
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'')
        .to_string();

    if let Some(default_image) = shell_parameter_default(&cleaned) {
        return clean_image_ref(default_image);
    }

    cleaned
}

fn shell_parameter_default(value: &str) -> Option<&str> {
    if !value.starts_with("${") || !value.ends_with('}') {
        return None;
    }

    let inner = &value[2..value.len() - 1];
    inner
        .split_once(":-")
        .or_else(|| inner.split_once('-'))
        .map(|(_, default)| default.trim())
        .filter(|default| !default.is_empty())
}

fn strip_tag(name_and_tag: &str) -> &str {
    let last_slash = name_and_tag.rfind('/');
    let last_colon = name_and_tag.rfind(':');

    match (last_slash, last_colon) {
        (_, None) => name_and_tag,
        (Some(slash), Some(colon)) if colon < slash => name_and_tag,
        (_, Some(colon)) => &name_and_tag[..colon],
    }
}

fn split_registry_and_repository(name: &str) -> Result<(String, String), VerifyError> {
    let mut parts = name.splitn(2, '/');
    let first = parts.next().unwrap_or_default();
    let rest = parts.next();

    let (registry, repository) =
        if first.contains('.') || first.contains(':') || first == "localhost" {
            let repository = rest.ok_or_else(|| VerifyError::Decode {
                reason: format!("Image reference missing repository: {}", name),
            })?;
            (normalize_registry(first), repository.to_string())
        } else {
            let repository = if let Some(rest) = rest {
                format!("{}/{}", first, rest)
            } else {
                format!("library/{}", first)
            };
            (DOCKER_REGISTRY.to_string(), repository)
        };

    if repository.is_empty() {
        return Err(VerifyError::Decode {
            reason: format!("Image reference missing repository: {}", name),
        });
    }

    Ok((registry, repository))
}

fn normalize_registry(registry: &str) -> String {
    match registry {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => DOCKER_REGISTRY.to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn parses_ghcr_digest_refs() {
        let image = format!(
            "ghcr.io/tinfoilsh/confidential-gemma4-31b@sha256:{}\" # v0.0.12",
            DIGEST
        );

        let parsed = parse_image_digest_ref(&image).unwrap();

        assert_eq!(parsed.registry, "ghcr.io");
        assert_eq!(parsed.repository, "tinfoilsh/confidential-gemma4-31b");
        assert_eq!(parsed.digest, format!("sha256:{}", DIGEST));
        assert_eq!(
            parsed.manifest_url(),
            format!(
                "https://ghcr.io/v2/tinfoilsh/confidential-gemma4-31b/manifests/sha256:{}",
                DIGEST
            )
        );
    }

    #[test]
    fn parses_docker_hub_digest_refs() {
        let image = format!("vllm/vllm-openai:v0.17.1@sha256:{}", DIGEST);

        let parsed = parse_image_digest_ref(&image).unwrap();

        assert_eq!(parsed.registry, DOCKER_REGISTRY);
        assert_eq!(parsed.repository, "vllm/vllm-openai");
        assert_eq!(parsed.digest, format!("sha256:{}", DIGEST));
    }

    #[test]
    fn maps_official_docker_images_to_library_namespace() {
        let image = format!("ubuntu@sha256:{}", DIGEST);

        let parsed = parse_image_digest_ref(&image).unwrap();

        assert_eq!(parsed.registry, DOCKER_REGISTRY);
        assert_eq!(parsed.repository, "library/ubuntu");
    }

    #[test]
    fn parses_shell_default_digest_refs() {
        let image = format!(
            "${{COMPOSE_MANAGER_IMAGE:-nearaidev/compose-manager@sha256:{}}}",
            DIGEST
        );

        let parsed = parse_image_digest_ref(&image).unwrap();

        assert_eq!(parsed.registry, DOCKER_REGISTRY);
        assert_eq!(parsed.repository, "nearaidev/compose-manager");
        assert_eq!(parsed.digest, format!("sha256:{}", DIGEST));
    }

    fn serve_https_once(body: Vec<u8>) -> std::net::SocketAddr {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::io::{Read as _, Write as _};
        use std::sync::Arc;

        let cert_der = std::fs::read("tests/fixtures/tls/reg.cert.der").unwrap();
        let key_der = std::fs::read("tests/fixtures/tls/reg.key.der").unwrap();
        let cert = CertificateDer::from(cert_der);
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_der));
        let config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
        let config = Arc::new(config);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                if let Ok(mut conn) = rustls::ServerConnection::new(config) {
                    let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                    let mut buf = [0u8; 8192];
                    let _ = tls.read(&mut buf);
                    let _ = tls.write_all(response.as_bytes());
                    let _ = tls.write_all(&body);
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        addr
    }

    fn trusting_client() -> reqwest::Client {
        let ca = std::fs::read("tests/fixtures/tls/ca.cert.der").unwrap();
        reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_der(&ca).unwrap())
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn wrong_registry_bytes_do_not_verify_the_requested_digest() {
        let wrong_body = b"{\"not\":\"the requested manifest\"}".to_vec();
        let addr = serve_https_once(wrong_body);
        let image = format!("127.0.0.1:{}/acme/model@sha256:{}", addr.port(), DIGEST);
        let client = trusting_client();
        let result = verify_image_digest(&client, &image).await;
        assert_eq!(
            result,
            Some(false),
            "digest mismatch must be a concrete negative result"
        );
    }

    #[tokio::test]
    async fn matching_registry_manifest_bytes_verify() {
        use sha2::Digest as _;
        let body =
            b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\"}"
                .to_vec();
        let digest = hex::encode(sha2::Sha256::digest(&body));
        let addr = serve_https_once(body);
        let image = format!("127.0.0.1:{}/acme/model@sha256:{}", addr.port(), digest);
        let client = trusting_client();
        let result = verify_image_digest(&client, &image).await;
        assert_eq!(result, Some(true), "exact digest match must verify");
    }
}
