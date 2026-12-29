//! TLS certificate public key fingerprint extraction.
//! Leaf capture never follows redirects: a leaf is attributed only to the endpoint that served it.

use sha2::{Digest, Sha256};
use x509_cert::der::{Decode, Encode};

#[derive(Debug)]
pub enum TlsPinError {
    InvalidCertificate(String),
    Network(String),
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TlsEndpoint {
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub route_scope: String,
}

#[derive(Debug, Clone)]
pub struct TlsLeafCapture {
    pub leaf_der: Vec<u8>,
    pub endpoint: TlsEndpoint,
    pub captured_at: String,
}

pub(crate) fn split_host_port(host: &str) -> (String, u16) {
    if let Some((name, port)) = host.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            return (name.to_string(), port);
        }
    }
    (host.to_string(), 443)
}

pub fn certificate_public_key_fp(der: &[u8]) -> Result<String, TlsPinError> {
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| TlsPinError::InvalidCertificate(e.to_string()))?;
    let spki = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| TlsPinError::InvalidCertificate(e.to_string()))?;
    Ok(hex::encode(Sha256::digest(spki)))
}

pub async fn fetch_tls_fingerprint(host: &str) -> Result<String, TlsPinError> {
    certificate_public_key_fp(&fetch_tls_leaf_der(host).await?)
}

pub async fn fetch_tls_leaf_der(host: &str) -> Result<Vec<u8>, TlsPinError> {
    Ok(fetch_tls_leaf_capture(host, "public-api").await?.leaf_der)
}

pub async fn fetch_tls_leaf_capture(
    host: &str,
    route_scope: &str,
) -> Result<TlsLeafCapture, TlsPinError> {
    fetch_tls_leaf_capture_with_roots(host, route_scope, &[]).await
}

pub(crate) async fn fetch_tls_leaf_capture_with_roots(
    host: &str,
    route_scope: &str,
    extra_roots: &[reqwest::Certificate],
) -> Result<TlsLeafCapture, TlsPinError> {
    let (sni, port) = split_host_port(host);
    // Certificate verification must stay on: with it off rustls also skips the handshake
    // signature check, so a peer could present a certificate whose key it does not hold.
    let mut builder = reqwest::Client::builder()
        .tls_info(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10));
    for root in extra_roots {
        builder = builder.add_root_certificate(root.clone());
    }
    let client = builder
        .build()
        .map_err(|e| TlsPinError::Network(e.to_string()))?;

    let url = format!("https://{}/", host);
    let resp = client
        .head(&url)
        .send()
        .await
        .map_err(|e| TlsPinError::Network(format!("TLS connect to {} failed: {}", host, e)))?;

    let captured_at = chrono::Utc::now().to_rfc3339();
    let tls_info = resp
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .ok_or_else(|| TlsPinError::InvalidCertificate(format!("No TLS info from {}", host)))?;

    let der = tls_info.peer_certificate().ok_or_else(|| {
        TlsPinError::InvalidCertificate(format!("No peer certificate from {}", host))
    })?;

    crate::evidence::record_bytes(
        "tls-leaf-certificate",
        "application/pkix-cert",
        Some(&url),
        der,
        std::collections::BTreeMap::from([
            ("host".to_string(), host.to_string()),
            ("sni".to_string(), sni.clone()),
            ("port".to_string(), port.to_string()),
            ("captured_at".to_string(), captured_at.clone()),
        ]),
    );

    Ok(TlsLeafCapture {
        leaf_der: der.to_vec(),
        endpoint: TlsEndpoint {
            host: host.to_string(),
            port,
            sni,
            route_scope: route_scope.to_string(),
        },
        captured_at,
    })
}

#[cfg(any(test, feature = "test-util"))]
pub mod test_util {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::Arc;

    pub fn serve_tls(
        cert_der: &[u8],
        key_der: &[u8],
        responses: Vec<String>,
    ) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let cert = CertificateDer::from(cert_der.to_vec());
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_der.to_vec()));
        let config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
        let config = Arc::new(config);
        std::thread::spawn(move || {
            for response in responses {
                let Ok((stream, _)) = listener.accept() else {
                    return;
                };
                let config = config.clone();
                std::thread::spawn(move || {
                    let Ok(mut conn) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    let mut stream = stream;
                    let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    while !buf.ends_with(b"\r\n\r\n") && buf.len() < 16384 {
                        if tls.read(&mut byte).is_err() {
                            return;
                        }
                        buf.push(byte[0]);
                    }
                    let _ = tls.write_all(response.as_bytes());
                    let _ = tls.flush();
                });
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
        addr
    }

    pub struct TestPki {
        pub root: reqwest::Certificate,
        pub a: (Vec<u8>, Vec<u8>),
        pub b: (Vec<u8>, Vec<u8>),
    }

    const TEST_KEY_PEM: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWX/hXXiA39B8c/CC\n",
        "ZwtxAJn0O3JPNCtazZOI9V/BEI2hRANCAAR1/WnMrMukkiTxEgQhCfHU9l8gs7iE\n",
        "+Y7Lc70PPwH18KzqiaLl3Dp/6jHBm0xt2vX+CYya/wE7wXZC2Yfl5GHS\n",
        "-----END PRIVATE KEY-----\n"
    );

    pub fn test_pki() -> TestPki {
        let key = rcgen::KeyPair::from_pem(TEST_KEY_PEM).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "tls capture test CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
        ];
        let ca = ca_params.self_signed(&key).unwrap();
        let leaf = |cn: &str, serial: u8| {
            let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, cn);
            params
                .subject_alt_names
                .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
                    std::net::Ipv4Addr::LOCALHOST,
                )));
            params.is_ca = rcgen::IsCa::NoCa;
            params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
            let cert = params
                .signed_by(
                    &key,
                    &rcgen::Issuer::from_ca_cert_der(ca.der(), &key).unwrap(),
                )
                .unwrap();
            (cert.der().to_vec(), key.serialize_der())
        };
        TestPki {
            root: reqwest::Certificate::from_der(ca.der()).unwrap(),
            a: leaf("a.test", 2),
            b: leaf("b.test", 3),
        }
    }

    pub const OK_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) use super::test_util::{serve_tls, test_pki, OK_RESPONSE};
    use super::*;
    async fn capture(port: u16, roots: &[reqwest::Certificate]) -> Result<Vec<u8>, TlsPinError> {
        fetch_tls_leaf_capture_with_roots(&format!("127.0.0.1:{port}"), "public-api", roots)
            .await
            .map(|capture| capture.leaf_der)
    }

    #[tokio::test]
    async fn leaf_capture_for_direct_host() {
        let pki = test_pki();
        let addr = serve_tls(&pki.a.0, &pki.a.1, vec![OK_RESPONSE.to_string()]);
        let der = capture(addr.port(), std::slice::from_ref(&pki.root))
            .await
            .expect("leaf capture from the requested endpoint");
        assert_eq!(der, pki.a.0, "must capture the requested endpoint's leaf");
    }

    #[tokio::test]
    async fn leaf_capture_requires_a_validated_handshake() {
        let pki = test_pki();
        let addr = serve_tls(&pki.a.0, &pki.a.1, vec![OK_RESPONSE.to_string()]);
        let result = capture(addr.port(), &[]).await;
        assert!(
            matches!(result, Err(TlsPinError::Network(_))),
            "an unvalidated endpoint must not produce a leaf capture: {result:?}"
        );
    }

    #[tokio::test]
    async fn redirected_tls_leaf_is_not_attributed_to_requested_host() {
        let pki = test_pki();
        let b_addr = serve_tls(&pki.b.0, &pki.b.1, vec![OK_RESPONSE.to_string()]);
        let redirect = format!(
            "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{}/\r\nContent-Length: 0\r\n\r\n",
            b_addr.port()
        );
        let a_addr = serve_tls(&pki.a.0, &pki.a.1, vec![redirect]);

        if let Ok(der) = capture(a_addr.port(), std::slice::from_ref(&pki.root)).await {
            assert_eq!(
                der, pki.a.0,
                "redirected endpoint's leaf must not be attributed to the requested host"
            );
        }
    }
}
