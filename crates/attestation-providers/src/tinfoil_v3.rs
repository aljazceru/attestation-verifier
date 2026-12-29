//! Direct attestation of one Tinfoil model replica through Tinfoil's gateway, over Tinfoil's v3
//! attestation document.
//! Not verified here: the config endorsement's RFC 3161 timestamps and Rekor entry, so the
//! registry signing certificate's validity window is unchecked; the freshness witnesses; the
//! NVIDIA GPU evidence; the runtime bundle's SCT.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::policy::Policy;

pub const GATEWAY_HOST: &str = "inference-gateway.tinfoil.sh";

const ATTESTATION_V3_FORMAT: &str = "https://tinfoil.sh/predicate/attestation/v3";
const REPORT_DATA_V1: &str = "https://tinfoil.sh/report-data/v1";
const CRYPTO_MATERIAL_V1: &str = "https://tinfoil.sh/crypto-material/v1";
const DEVICE_EVIDENCE_V1: &str = "https://tinfoil.sh/device-evidence/v1";
const TDX_QUOTE_V1: &str = "https://tinfoil.sh/format/tdx-quote/v1";
const SNP_REPORT_V1: &str = "https://tinfoil.sh/format/sev-snp-report/v1";
const TLS_KEY_V1: &str = "https://tinfoil.sh/key/spki-fp-sha256/v1";
const HPKE_KEY_V1: &str = "https://tinfoil.sh/key/x25519-hpke/v1";
const CONFIG_COLLATERAL_V2: &str = "https://tinfoil.sh/collateral/config-endorsement/v2";
const RUNTIME_COLLATERAL_V1: &str = "https://tinfoil.sh/collateral/igvm-runtime/v1";
const CONTAINER_COLLATERAL_V1: &str = "https://tinfoil.sh/collateral/container-provenance/v1";
const CONFIG_ENDORSEMENT_V2: &str = "https://tinfoil.sh/predicate/config-endorsement/v2";
const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";

pub const PUBLIC_REGISTRY_ID: &str = "https://registry.tinfoil.sh/scopes/public";

/// Tinfoil's config registry root key; its source is recorded in THIRD-PARTY.md.
const REGISTRY_ROOT_KEY_DER_B64: &str =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcadRPBdmNf1LPWYcY9AZ2Crrqxsy\
nqzLE7k3kahjPxIM42bgZbze0GnT/EmGqe1w6So5AhmXci8By8Azt8gAhw==";

const RUNTIME_REPO: &str = "tinfoilsh/cvmimage";
const CONTAINER_SOURCE_ORG: &str = "https://github.com/tinfoilsh/";

const MAX_DOC_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CATALOG_BYTES: u64 = 1024 * 1024;
const MAX_REPLICA_ATTEMPTS: usize = 3;
const TDX_MEASUREMENT_HEX_LEN: usize = 96;

const SNP_HOST_DATA: std::ops::Range<usize> = 0xC0..0xE0;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ReplicaEvidence {
    /// Untrusted catalog routing data: the document, not the host name, is what was verified.
    pub host: String,
    pub platform: String,
    pub nonce: String,
    pub project: String,
    pub config_name: String,
    pub config_digest: String,
    pub served_models: Vec<String>,
    pub model_weights: Vec<String>,
    pub container_images: Vec<String>,
    pub runtime_repo: String,
    pub runtime_tag: String,
    pub runtime_digest: String,
    pub launch_measurement: String,
    pub runtime_provenance: Option<String>,
    pub runtime_provenance_error: Option<String>,
    pub container_provenance: Vec<ContainerProvenance>,
    pub tls_key_fp: Option<String>,
    pub hpke_key: Option<String>,
    pub tcb_out_of_date: Option<String>,
    pub tcb_not_proven: Option<String>,
    pub tcb_endorsed_minimum: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ContainerProvenance {
    pub image: String,
    pub identity: Option<String>,
    pub error: Option<String>,
}

impl ReplicaEvidence {
    pub fn provenance_gap(&self) -> Option<String> {
        if let Some(error) = &self.runtime_provenance_error {
            return Some(format!(
                "runtime manifest {}@{}: {error}",
                self.runtime_repo, self.runtime_tag
            ));
        }
        if self.runtime_provenance.is_none() {
            return Some("runtime manifest provenance was not checked".to_string());
        }
        if self.container_provenance.is_empty() {
            return Some("the config names no container image".to_string());
        }
        self.container_provenance
            .iter()
            .find(|c| c.identity.is_none())
            .map(|c| {
                format!(
                    "container {}: {}",
                    c.image,
                    c.error.as_deref().unwrap_or("provenance not verified")
                )
            })
    }
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct Document {
    format: String,
    challenge: Challenge,
    cpu_evidence: CpuEvidence,
    crypto_material: String,
    device_evidence: String,
    #[serde(default)]
    collateral: Vec<Collateral>,
}

#[derive(Debug, serde::Deserialize)]
struct Challenge {
    #[serde(default)]
    nonce: Option<String>,
    report_data: String,
    report_data_algorithm: String,
}

#[derive(Debug, serde::Deserialize)]
struct CpuEvidence {
    format: String,
    report_base64: String,
    endorsed: Endorsed,
}

#[derive(Debug, serde::Deserialize)]
struct Endorsed {
    crypto_material_hash: String,
    device_evidence_hash: String,
}

#[derive(Debug, serde::Deserialize)]
struct Collateral {
    id: String,
    #[serde(default)]
    format: String,
    #[serde(default)]
    data: serde_json::Value,
}

impl Document {
    fn collateral(&self, id: &str, format: &str) -> Result<&serde_json::Value, String> {
        let mut matches = self.collateral.iter().filter(|c| c.id == id);
        let entry = matches
            .next()
            .ok_or_else(|| format!("the document carries no `{id}` collateral"))?;
        if matches.next().is_some() {
            return Err(format!(
                "the document carries more than one `{id}` collateral"
            ));
        }
        if entry.format != format {
            return Err(format!(
                "`{id}` collateral has format {:?}, not {format}",
                entry.format
            ));
        }
        Ok(&entry.data)
    }
}

pub(crate) fn parse_document(bytes: &[u8]) -> Result<Document, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("document is not a v3 attestation: {e}"))
}

fn decode_hex32(label: &str, value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || value.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("{label} is not 32 bytes of lowercase hex"));
    }
    let bytes = hex::decode(value).map_err(|_| format!("{label} is not hex"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} is not 32 bytes"))
}

/// The endorsed sections are hashed over their exact base64-decoded bytes, never re-serialized.
pub(crate) fn bind_challenge(doc: &Document, nonce: &[u8; 32]) -> Result<[u8; 64], String> {
    if doc.format != ATTESTATION_V3_FORMAT {
        return Err(format!("unsupported document format {:?}", doc.format));
    }
    if doc.challenge.report_data_algorithm != REPORT_DATA_V1 {
        return Err(format!(
            "unsupported report_data_algorithm {:?}",
            doc.challenge.report_data_algorithm
        ));
    }
    let echoed = doc
        .challenge
        .nonce
        .as_deref()
        .ok_or("the document echoes no nonce")?;
    if decode_hex32("challenge.nonce", echoed)? != *nonce {
        return Err("the document answers a different nonce than this run sent".to_string());
    }
    let crypto = B64
        .decode(&doc.crypto_material)
        .map_err(|_| "crypto_material is not base64")?;
    let device = B64
        .decode(&doc.device_evidence)
        .map_err(|_| "device_evidence is not base64")?;
    let crypto_hash: [u8; 32] = Sha256::digest(&crypto).into();
    let device_hash: [u8; 32] = Sha256::digest(&device).into();
    if crypto_hash
        != decode_hex32(
            "crypto_material_hash",
            &doc.cpu_evidence.endorsed.crypto_material_hash,
        )?
    {
        return Err(
            "crypto_material does not hash to the endorsed crypto_material_hash".to_string(),
        );
    }
    if device_hash
        != decode_hex32(
            "device_evidence_hash",
            &doc.cpu_evidence.endorsed.device_evidence_hash,
        )?
    {
        return Err(
            "device_evidence does not hash to the endorsed device_evidence_hash".to_string(),
        );
    }
    for (label, bytes, format) in [
        ("crypto_material", &crypto, CRYPTO_MATERIAL_V1),
        ("device_evidence", &device, DEVICE_EVIDENCE_V1),
    ] {
        let section: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| format!("{label} is not JSON"))?;
        if section["format"].as_str() != Some(format) {
            return Err(format!("{label} has an unsupported format"));
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(REPORT_DATA_V1.as_bytes());
    hasher.update(nonce);
    hasher.update(crypto_hash);
    hasher.update(device_hash);
    let mut expected = [0u8; 64];
    expected[..32].copy_from_slice(&hasher.finalize());
    if hex::encode(expected) != doc.challenge.report_data {
        return Err("challenge.report_data is not the v1 derivation of this nonce and the endorsed sections".to_string());
    }
    Ok(expected)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct RuntimePin {
    repo: String,
    tag: String,
    digest: String,
}

#[derive(Debug)]
pub(crate) struct EndorsedConfig {
    pub name: String,
    pub digest: [u8; 32],
    pub runtime: RuntimePin,
    pub bytes: Vec<u8>,
}

fn registry_root_key_der() -> Vec<u8> {
    B64.decode(REGISTRY_ROOT_KEY_DER_B64)
        .expect("embedded registry root key is base64")
}

fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    pae.extend_from_slice(payload);
    pae
}

fn verified_dsse_statement(
    bundle: &serde_json::Value,
    signer_spki_der: &[u8],
) -> Result<(serde_json::Value, Vec<u8>), String> {
    use sigstore::crypto::{CosignVerificationKey, Signature};

    let envelope = bundle
        .get("dsseEnvelope")
        .ok_or("the bundle carries no DSSE envelope")?;
    let payload_type = envelope["payloadType"].as_str().unwrap_or_default();
    if payload_type != IN_TOTO_PAYLOAD_TYPE {
        return Err(format!("DSSE payload type {payload_type:?} is not in-toto"));
    }
    let payload = B64
        .decode(envelope["payload"].as_str().unwrap_or_default())
        .map_err(|_| "DSSE payload is not base64")?;
    let [signature] = envelope["signatures"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    else {
        return Err("the DSSE envelope does not carry exactly one signature".to_string());
    };
    let sig = B64
        .decode(signature["sig"].as_str().unwrap_or_default())
        .map_err(|_| "DSSE signature is not base64")?;
    let key = CosignVerificationKey::try_from_der(signer_spki_der)
        .map_err(|e| format!("signing key is unusable: {e}"))?;
    key.verify_signature(Signature::Raw(&sig), &dsse_pae(payload_type, &payload))
        .map_err(|_| {
            "the DSSE signature does not verify under the signing certificate".to_string()
        })?;
    let statement: serde_json::Value =
        serde_json::from_slice(&payload).map_err(|_| "DSSE payload is not JSON")?;
    if statement["_type"].as_str() != Some(IN_TOTO_STATEMENT_V1) {
        return Err("DSSE payload is not an in-toto v1 statement".to_string());
    }
    Ok((statement, payload))
}

fn bundle_leaf_der(bundle: &serde_json::Value) -> Result<Vec<u8>, String> {
    let raw = bundle
        .pointer("/verificationMaterial/certificate/rawBytes")
        .and_then(|v| v.as_str())
        .ok_or("the bundle carries no signing certificate")?;
    B64.decode(raw)
        .map_err(|_| "signing certificate is not base64".to_string())
}

fn single_uri_san(cert: &x509_parser::certificate::X509Certificate<'_>) -> Result<String, String> {
    use x509_parser::extensions::GeneralName;
    let san = cert
        .subject_alternative_name()
        .map_err(|_| "signing certificate has a malformed SAN")?
        .ok_or("signing certificate has no SAN")?;
    match san.value.general_names.as_slice() {
        [GeneralName::URI(uri)] => Ok((*uri).to_string()),
        _ => Err("signing certificate SAN is not exactly one URI".to_string()),
    }
}

pub(crate) fn verify_config_endorsement(
    data: &serde_json::Value,
) -> Result<EndorsedConfig, String> {
    let config = B64
        .decode(data["config_base64"].as_str().unwrap_or_default())
        .map_err(|_| "config_base64 is not base64")?;
    if config.is_empty() || config.len() > 1024 * 1024 {
        return Err("the endorsed config is empty or larger than 1 MiB".to_string());
    }
    let issuer_der = B64
        .decode(data["issuer_certificate_der"].as_str().unwrap_or_default())
        .map_err(|_| "issuer_certificate_der is not base64")?;
    let (_, issuer) = x509_parser::parse_x509_certificate(&issuer_der)
        .map_err(|_| "issuer certificate is not X.509")?;
    if issuer.public_key().raw != registry_root_key_der().as_slice() {
        return Err("the issuer certificate does not hold Tinfoil's registry root key".to_string());
    }
    issuer
        .verify_signature(None)
        .map_err(|_| "the registry root certificate is not self-signed by its key")?;

    let bundle = match &data["sigstore_bundle"] {
        serde_json::Value::String(text) => {
            serde_json::from_str(text).map_err(|_| "sigstore_bundle is not JSON")?
        }
        other => other.clone(),
    };
    let leaf_der = bundle_leaf_der(&bundle)?;
    let (_, leaf) = x509_parser::parse_x509_certificate(&leaf_der)
        .map_err(|_| "config signing certificate is not X.509")?;
    leaf.verify_signature(Some(issuer.public_key()))
        .map_err(|_| "the config signing certificate was not issued by the registry root")?;
    if leaf.is_ca() {
        return Err("the config signing certificate is a CA certificate".to_string());
    }
    if leaf.public_key().raw == issuer.public_key().raw {
        return Err("the registry root key cannot sign configs directly".to_string());
    }
    let registry = single_uri_san(&leaf)?;
    if registry != PUBLIC_REGISTRY_ID {
        return Err(format!(
            "config signed for registry {registry}, not the public registry"
        ));
    }

    let (statement, _) = verified_dsse_statement(&bundle, leaf.public_key().raw)?;
    if statement["predicateType"].as_str() != Some(CONFIG_ENDORSEMENT_V2) {
        return Err("the statement is not a v2 config endorsement".to_string());
    }
    if statement["predicate"]["scope"].as_str() != Some(PUBLIC_REGISTRY_ID) {
        return Err("the statement's registry scope is not the signing certificate's".to_string());
    }
    let [subject] = statement["subject"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    else {
        return Err("the statement does not endorse exactly one config".to_string());
    };
    let digest: [u8; 32] = Sha256::digest(&config).into();
    if subject["digest"]["sha256"].as_str() != Some(hex::encode(digest).as_str()) {
        return Err("the carried config is not the endorsed config".to_string());
    }
    let runtime: RuntimePin = serde_json::from_value(statement["predicate"]["runtime"].clone())
        .map_err(|_| "the endorsement pins no runtime")?;
    Ok(EndorsedConfig {
        name: subject["name"].as_str().unwrap_or_default().to_string(),
        digest,
        runtime,
        bytes: config,
    })
}

fn names_project(config_name: &str, project: &str) -> bool {
    config_name
        .strip_prefix('/')
        .and_then(|rest| rest.strip_prefix(project))
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|revision| !revision.is_empty() && !revision.contains('/'))
}

#[derive(Debug, Default)]
pub(crate) struct ConfigFacts {
    pub served_models: Vec<String>,
    pub model_weights: Vec<String>,
    pub images: Vec<String>,
    pub cvm_version: String,
}

pub(crate) fn config_facts(config: &[u8]) -> Result<ConfigFacts, String> {
    let value: serde_json::Value =
        serde_json::from_slice(config).map_err(|_| "the endorsed config is not JSON")?;
    let mut facts = ConfigFacts {
        cvm_version: value["cvm-version"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        ..ConfigFacts::default()
    };
    for container in value["containers"].as_array().into_iter().flatten() {
        if let Some(image) = container["image"].as_str() {
            if !facts.images.iter().any(|known| known == image) {
                facts.images.push(image.to_string());
            }
        }
        let command: Vec<&str> = container["command"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|arg| arg.as_str())
            .collect();
        for pair in command.windows(2) {
            if pair[0] == "--served-model-name" {
                facts
                    .served_models
                    .extend(pair[1].split(',').map(|name| name.trim().to_string()));
            }
        }
    }
    for model in value["models"].as_array().into_iter().flatten() {
        if let Some(repo) = model["repo"].as_str() {
            facts.model_weights.push(repo.to_string());
        }
    }
    Ok(facts)
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct RuntimeManifest {
    version: String,
    igvm: Igvm,
}

#[derive(Debug, serde::Deserialize)]
struct Igvm {
    format_version: u32,
    snp_launch: SnpLaunch,
    tdx_launch: TdxLaunch,
}

#[derive(Debug, serde::Deserialize)]
struct SnpLaunch {
    measurement: String,
}

#[derive(Debug, serde::Deserialize)]
struct TdxLaunch {
    mrtd: String,
    rtmr0: String,
    rtmr1: String,
    rtmr2: String,
    rtmr3: String,
}

pub(crate) fn verify_runtime_manifest(
    data: &serde_json::Value,
    pin: &RuntimePin,
    cvm_version: &str,
) -> Result<(RuntimeManifest, Vec<u8>), String> {
    let carried = RuntimePin {
        repo: data["repo"].as_str().unwrap_or_default().to_string(),
        tag: data["tag"].as_str().unwrap_or_default().to_string(),
        digest: data["digest"].as_str().unwrap_or_default().to_string(),
    };
    if &carried != pin {
        return Err(
            "the runtime collateral is not the runtime the endorsed config pins".to_string(),
        );
    }
    if pin.repo != RUNTIME_REPO {
        return Err(format!(
            "the endorsed runtime repository is {}, not {RUNTIME_REPO}",
            pin.repo
        ));
    }
    let expected_cvm = format!(
        "{}@sha256:{}",
        pin.tag.strip_prefix('v').unwrap_or(&pin.tag),
        pin.digest
    );
    if cvm_version != expected_cvm {
        return Err("the config's cvm-version is not the endorsed runtime".to_string());
    }
    let manifest = B64
        .decode(data["manifest_base64"].as_str().unwrap_or_default())
        .map_err(|_| "manifest_base64 is not base64")?;
    if hex::encode(Sha256::digest(&manifest)) != pin.digest {
        return Err("the runtime manifest does not hash to the endorsed digest".to_string());
    }
    let parsed: RuntimeManifest =
        serde_json::from_slice(&manifest).map_err(|_| "the runtime manifest is malformed")?;
    if parsed.version != pin.tag {
        return Err("the runtime manifest version is not the endorsed tag".to_string());
    }
    if parsed.igvm.format_version != 1 {
        return Err(
            "the runtime manifest declares an IGVM format version other than 1".to_string(),
        );
    }
    Ok((parsed, manifest))
}

pub(crate) fn tdx_registers_match(
    tdx: &crate::tdx::TdxVerificationResult,
    manifest: &RuntimeManifest,
    config_digest: &[u8; 32],
) -> Result<(), String> {
    let launch = &manifest.igvm.tdx_launch;
    for (name, measured, expected) in [
        ("MRTD", &tdx.mr_td, &launch.mrtd),
        ("RTMR0", &tdx.rtmr0, &launch.rtmr0),
        ("RTMR1", &tdx.rtmr1, &launch.rtmr1),
        ("RTMR2", &tdx.rtmr2, &launch.rtmr2),
        ("RTMR3", &tdx.rtmr3, &launch.rtmr3),
    ] {
        if expected.len() != TDX_MEASUREMENT_HEX_LEN || !measured.eq_ignore_ascii_case(expected) {
            return Err(format!("{name} is not the endorsed runtime's"));
        }
    }
    let expected_config_id = format!("{}{}", hex::encode(config_digest), "0".repeat(32));
    if !tdx.mr_config_id.eq_ignore_ascii_case(&expected_config_id) {
        return Err("MRCONFIGID does not bind the endorsed config".to_string());
    }
    Ok(())
}

pub(crate) fn snp_registers_match(
    report: &[u8],
    snp: &crate::snp::SnpVerificationResult,
    manifest: &RuntimeManifest,
    config_digest: &[u8; 32],
) -> Result<(), String> {
    if !snp
        .measurement
        .eq_ignore_ascii_case(&manifest.igvm.snp_launch.measurement)
    {
        return Err("MEASUREMENT is not the endorsed runtime's".to_string());
    }
    if report.get(SNP_HOST_DATA) != Some(&config_digest[..]) {
        return Err("HOST_DATA does not bind the endorsed config".to_string());
    }
    Ok(())
}

/// `sigstore` 0.14 compares only the first in-toto subject, which the runtime release does not
/// publish, so the bundle is verified here. Not checked: the certificate's SCT.
pub(crate) fn verify_github_dsse(
    bundle: &serde_json::Value,
    digest_hex: &str,
    repo: &str,
    fulcio_certs: &[Vec<u8>],
    rekor_keys: &BTreeMap<String, Vec<u8>>,
) -> Result<String, String> {
    let leaf_der = bundle_leaf_der(bundle)?;
    let (_, leaf) = x509_parser::parse_x509_certificate(&leaf_der)
        .map_err(|_| "signing certificate is not X.509")?;

    let parsed: Vec<_> = fulcio_certs
        .iter()
        .filter_map(|der| {
            x509_parser::parse_x509_certificate(der)
                .ok()
                .map(|(_, c)| c)
        })
        .collect();
    let mut current = &leaf;
    let mut rooted = false;
    for _ in 0..3 {
        let Some(issuer) = parsed.iter().find(|candidate| {
            candidate.subject().as_raw() == current.issuer().as_raw()
                && current
                    .verify_signature(Some(candidate.public_key()))
                    .is_ok()
        }) else {
            break;
        };
        if issuer.subject().as_raw() == issuer.issuer().as_raw() {
            rooted = issuer.verify_signature(None).is_ok();
            break;
        }
        current = issuer;
    }
    if !rooted {
        return Err("the signing certificate does not chain to the Fulcio CA".to_string());
    }

    let [entry] = bundle
        .pointer("/verificationMaterial/tlogEntries")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or_default()
    else {
        return Err("the bundle does not carry exactly one log entry".to_string());
    };
    let (integrated_time, body) = crate::c8s::rekor_entry_signed(entry, rekor_keys)
        .ok_or("the log entry's signed entry timestamp does not verify")?;
    let validity = leaf.validity();
    if integrated_time < validity.not_before.timestamp()
        || integrated_time > validity.not_after.timestamp()
    {
        return Err("the signature was logged outside the certificate's validity".to_string());
    }

    let issuer_claim = crate::tinfoil::cert_fulcio_string(&leaf_der, FULCIO_ISSUER_V2)
        .ok()
        .flatten()
        .or_else(|| {
            crate::tinfoil::cert_fulcio_string(&leaf_der, FULCIO_ISSUER_V1)
                .ok()
                .flatten()
        });
    if issuer_claim.as_deref() != Some(crate::c8s::OIDC_ISSUER) {
        return Err("the signing certificate was not issued to GitHub Actions".to_string());
    }
    let identity = single_uri_san(&leaf)?;
    if !identity.starts_with(&format!("https://github.com/{repo}/.github/workflows/")) {
        return Err(format!(
            "the signing identity {identity} is not a {repo} workflow"
        ));
    }
    if !identity
        .rsplit_once('@')
        .is_some_and(|(_, git_ref)| is_release_ref(git_ref))
    {
        return Err(format!(
            "the signing identity {identity} is not at a tag or branch"
        ));
    }

    let (statement, payload) = verified_dsse_statement(bundle, leaf.public_key().raw)?;
    let logged: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| "the log entry body is not JSON")?;
    let envelope_sig = bundle
        .pointer("/dsseEnvelope/signatures/0/sig")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let logged_sig = logged
        .pointer("/spec/signatures/0/signature")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let logged_cert = logged
        .pointer("/spec/signatures/0/verifier")
        .and_then(|v| v.as_str())
        .and_then(|b64| B64.decode(b64).ok())
        .and_then(|pem| pem_certificate_der(&pem));
    if logged["kind"].as_str() != Some("dsse")
        || logged
            .pointer("/spec/payloadHash/value")
            .and_then(|v| v.as_str())
            != Some(hex::encode(Sha256::digest(&payload)).as_str())
        || logged_sig != envelope_sig
        || logged_cert.as_deref() != Some(leaf_der.as_slice())
    {
        return Err(
            "the log entry does not record this signature, payload and certificate".to_string(),
        );
    }
    let subject_matches = statement["subject"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|subject| subject["digest"]["sha256"].as_str() == Some(digest_hex));
    if !subject_matches {
        return Err("no signed subject has the artifact's digest".to_string());
    }
    Ok(identity)
}

const FULCIO_ISSUER_V1: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 1];
const FULCIO_ISSUER_V2: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 8];

fn pem_certificate_der(pem: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(pem).ok()?;
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    B64.decode(body.trim()).ok()
}

/// Pull-request refs are refused: a fork's pull request can run a workflow that signs.
fn is_release_ref(git_ref: &str) -> bool {
    git_ref.starts_with("refs/tags/") || git_ref.starts_with("refs/heads/")
}

pub(crate) fn container_identity(
    bundle: &serde_json::Value,
    image_digest: &str,
) -> Result<String, String> {
    let payload = bundle
        .pointer("/dsseEnvelope/payload")
        .and_then(|v| v.as_str())
        .and_then(|p| B64.decode(p).ok())
        .ok_or("the container bundle carries no DSSE payload")?;
    let statement: serde_json::Value =
        serde_json::from_slice(&payload).map_err(|_| "the container statement is not JSON")?;
    if statement["predicateType"].as_str() != Some(SLSA_PROVENANCE_V1) {
        return Err("the container statement is not SLSA v1 provenance".to_string());
    }
    if !crate::tinfoil::dsse_subject_digest_matches(&statement, image_digest) {
        return Err("the container statement does not name the image digest".to_string());
    }
    let workflow = &statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"];
    let repository = workflow["repository"].as_str().unwrap_or_default();
    let path = workflow["path"].as_str().unwrap_or_default();
    let git_ref = workflow["ref"].as_str().unwrap_or_default();
    let owned_repo = repository
        .strip_prefix(CONTAINER_SOURCE_ORG)
        .is_some_and(|name| !name.is_empty() && !name.contains('/'));
    if !owned_repo || !path.starts_with(".github/workflows/") || !is_release_ref(git_ref) {
        return Err(format!(
            "the container was not built by a {CONTAINER_SOURCE_ORG} workflow"
        ));
    }
    let identity = format!("{repository}/{path}@{git_ref}");
    if statement["predicate"]["runDetails"]["builder"]["id"].as_str() != Some(identity.as_str()) {
        return Err("the container statement's builder is not its workflow".to_string());
    }
    Ok(identity)
}

async fn container_provenance(
    client: &reqwest::Client,
    doc: &Document,
    image: &str,
) -> ContainerProvenance {
    let outcome = async {
        let parsed = crate::registry::parse_image_digest_ref(image).map_err(|e| e.to_string())?;
        let digest = parsed.digest.trim_start_matches("sha256:").to_string();
        let data = doc.collateral(
            &format!("container:sha256:{digest}"),
            CONTAINER_COLLATERAL_V1,
        )?;
        let bundle = match &data["sigstore_bundle"] {
            serde_json::Value::String(text) => {
                serde_json::from_str(text).map_err(|_| "container bundle is not JSON")?
            }
            other => other.clone(),
        };
        let identity = container_identity(&bundle, &digest)?;
        let manifest =
            crate::registry::fetch_manifest_bytes(client, &parsed, "tinfoil-container-manifest")
                .await
                .map_err(|e| format!("registry manifest unavailable: {e}"))?
                .ok_or("the registry manifest does not hash to the image digest")?;
        let bundle_json = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
        crate::c8s::verify_release_signature(&manifest, &bundle_json, &identity)
            .await
            .map_err(|e| e.to_string())?
            .map_err(|reason| format!("Sigstore verifier rejected the bundle: {reason}"))?;
        Ok::<_, String>(identity)
    }
    .await;
    match outcome {
        Ok(identity) => ContainerProvenance {
            image: image.to_string(),
            identity: Some(identity),
            error: None,
        },
        Err(error) => ContainerProvenance {
            image: image.to_string(),
            identity: None,
            error: Some(error),
        },
    }
}

struct TrustMaterial {
    fulcio_certs: Vec<Vec<u8>>,
    rekor_keys: BTreeMap<String, Vec<u8>>,
}

static TRUST_MATERIAL: Mutex<Option<Arc<TrustMaterial>>> = Mutex::new(None);

async fn trust_material() -> Result<Arc<TrustMaterial>, String> {
    use sigstore::trust::TrustRoot;
    if let Some(cached) = TRUST_MATERIAL.lock().ok().and_then(|m| m.clone()) {
        return Ok(cached);
    }
    let root = sigstore::trust::sigstore::SigstoreTrustRoot::new(None)
        .await
        .map_err(|e| format!("Sigstore trust root unavailable: {e}"))?;
    let material = Arc::new(TrustMaterial {
        fulcio_certs: root
            .fulcio_certs()
            .map_err(|e| e.to_string())?
            .iter()
            .map(|c| c.as_ref().to_vec())
            .collect(),
        rekor_keys: root
            .rekor_keys()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|(id, key)| (id, key.to_vec()))
            .collect(),
    });
    if let Ok(mut slot) = TRUST_MATERIAL.lock() {
        *slot = Some(material.clone());
    }
    Ok(material)
}

/// The host is untrusted catalog data and becomes a query parameter: only lowercase DNS labels
/// under `containers.tinfoil.dev` are accepted.
pub(crate) fn is_replica_host(host: &str) -> bool {
    host.len() <= 253
        && host.ends_with(".containers.tinfoil.dev")
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub(crate) fn catalog_hosts(catalog: &[u8], model: &str) -> Result<Vec<String>, String> {
    let value: serde_json::Value =
        serde_json::from_slice(catalog).map_err(|_| "the gateway catalog is not JSON")?;
    let hosts = value
        .get(model)
        .ok_or_else(|| format!("the gateway catalog lists no replicas for {model}"))?["hosts"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    Ok(hosts
        .iter()
        .filter_map(|h| h.as_str())
        .filter(|h| is_replica_host(h))
        .map(str::to_string)
        .collect())
}

fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

async fn fetch(
    client: &reqwest::Client,
    url: &str,
    kind: &str,
    limit: u64,
) -> Result<Vec<u8>, String> {
    let resp = crate::tinfoil::send_tinfoil_request_with_retries(
        client,
        || client.get(url),
        &format!("Tinfoil gateway request ({kind})"),
        url,
    )
    .await
    .map_err(|e| e.to_string())?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, limit)
        .await
        .map_err(|e| e.to_string())?;
    crate::evidence::record_http_response(kind, url, status.as_u16(), &headers, &body);
    if !status.is_success() {
        return Err(format!("{kind} returned HTTP {status}"));
    }
    Ok(body)
}

/// Only successes are cached; concurrent first checks of one model may each attest.
static REPLICA_CACHE: LazyLock<Mutex<HashMap<String, Arc<ReplicaEvidence>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub async fn verify_project_replica(
    model: &str,
    project: &str,
    policy: &Policy,
) -> Result<ReplicaEvidence, String> {
    let key = format!("{project}|{model}");
    if let Some(hit) = REPLICA_CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.get(&key).cloned())
    {
        return Ok((*hit).clone());
    }
    let replica = attest_project(model, project, policy).await?;
    if let Ok(mut cache) = REPLICA_CACHE.lock() {
        cache.insert(key, Arc::new(replica.clone()));
    }
    Ok(replica)
}

async fn attest_project(
    model: &str,
    project: &str,
    policy: &Policy,
) -> Result<ReplicaEvidence, String> {
    let client = http_client()?;
    let catalog_url = format!("https://{GATEWAY_HOST}/catalog");
    let catalog = fetch(
        &client,
        &catalog_url,
        "tinfoil-gateway-catalog",
        MAX_CATALOG_BYTES,
    )
    .await?;
    let hosts = catalog_hosts(&catalog, model)?;
    if hosts.is_empty() {
        return Err(format!(
            "the gateway catalog lists no valid replica host for {model}"
        ));
    }
    let mut last = String::new();
    let tried = hosts.len().min(MAX_REPLICA_ATTEMPTS);
    for host in hosts.iter().take(MAX_REPLICA_ATTEMPTS) {
        match attest_replica(&client, host, project, model, policy).await {
            Ok(replica) => return Ok(replica),
            Err(reason) => {
                log::warn!("[tinfoil-v3] replica {host} of {project} not verified: {reason}");
                last = format!("{host}: {reason}");
            }
        }
    }
    Err(format!(
        "no replica of {project} verified ({tried} tried; last {last})"
    ))
}

async fn attest_replica(
    client: &reqwest::Client,
    host: &str,
    project: &str,
    model: &str,
    policy: &Policy,
) -> Result<ReplicaEvidence, String> {
    let nonce: [u8; 32] = rand::random();
    let url = format!(
        "https://{GATEWAY_HOST}/.well-known/tinfoil-attestation?enclave={host}&nonce={}",
        hex::encode(nonce)
    );
    let body = fetch(client, &url, "tinfoil-replica-attestation", MAX_DOC_BYTES).await?;
    let doc = parse_document(&body)?;
    let expected_report_data = bind_challenge(&doc, &nonce)?;
    let (tls_key_fp, hpke_key) = endorsed_keys(&doc);

    let endorsed =
        verify_config_endorsement(doc.collateral("tinfoil-config", CONFIG_COLLATERAL_V2)?)?;
    if !names_project(&endorsed.name, project) {
        return Err(format!(
            "the endorsed config {} is not a config of the router-pinned project {project}",
            endorsed.name
        ));
    }
    let facts = config_facts(&endorsed.bytes)?;
    if !facts.served_models.iter().any(|name| name == model) {
        return Err(format!(
            "the endorsed config {} does not serve {model}",
            endorsed.name
        ));
    }
    let runtime_data = doc.collateral("runtime", RUNTIME_COLLATERAL_V1)?;
    let (manifest, manifest_bytes) =
        verify_runtime_manifest(runtime_data, &endorsed.runtime, &facts.cvm_version)?;

    let report = B64
        .decode(&doc.cpu_evidence.report_base64)
        .map_err(|_| "cpu_evidence.report_base64 is not base64")?;
    let expected_hex = hex::encode(expected_report_data);
    let (platform, launch_measurement, tcb_out_of_date, tcb_not_proven, tcb_endorsed_minimum) =
        match doc.cpu_evidence.format.as_str() {
            TDX_QUOTE_V1 => {
                let tdx = crate::tdx::verify_tdx_quote(&report, None, host, &policy.tdx)
                    .await
                    .map_err(|e| format!("TDX quote: {e}"))?;
                if !tdx.report_data.eq_ignore_ascii_case(&expected_hex) {
                    return Err("the TDX quote does not bind the challenge".to_string());
                }
                tdx_registers_match(&tdx, &manifest, &endorsed.digest)?;
                (
                    "tdx",
                    tdx.mr_td.to_ascii_lowercase(),
                    tdx.tcb_out_of_date,
                    None,
                    None,
                )
            }
            SNP_REPORT_V1 => {
                let snp = crate::snp::verify_snp_report(
                    &report,
                    None,
                    host,
                    &policy.snp,
                    None,
                    crate::tinfoil::tinfoil_platform_endorsement(&policy.snp).await,
                )
                .await
                .map_err(|e| format!("SEV-SNP report: {e}"))?;
                if !snp.report_data.eq_ignore_ascii_case(&expected_hex) {
                    return Err("the SEV-SNP report does not bind the challenge".to_string());
                }
                snp_registers_match(&report, &snp, &manifest, &endorsed.digest)?;
                (
                    "sev-snp",
                    snp.measurement.to_ascii_lowercase(),
                    snp.tcb_out_of_date,
                    snp.tcb_not_proven_reason,
                    snp.tcb_endorsed_minimum,
                )
            }
            other => return Err(format!("unsupported CPU evidence format {other:?}")),
        };

    let (runtime_provenance, runtime_provenance_error) = match trust_material().await {
        Ok(trust) => {
            let bundle = match &runtime_data["sigstore_bundle"] {
                serde_json::Value::String(text) => serde_json::from_str(text).unwrap_or_default(),
                other => other.clone(),
            };
            match verify_github_dsse(
                &bundle,
                &hex::encode(Sha256::digest(&manifest_bytes)),
                RUNTIME_REPO,
                &trust.fulcio_certs,
                &trust.rekor_keys,
            ) {
                Ok(identity) => (Some(identity), None),
                Err(error) => (None, Some(error)),
            }
        }
        Err(error) => (None, Some(error)),
    };
    let mut containers = Vec::new();
    for image in &facts.images {
        containers.push(container_provenance(client, &doc, image).await);
    }

    Ok(ReplicaEvidence {
        host: host.to_string(),
        platform: platform.to_string(),
        nonce: hex::encode(nonce),
        project: project.to_string(),
        config_name: endorsed.name,
        config_digest: hex::encode(endorsed.digest),
        served_models: facts.served_models,
        model_weights: facts.model_weights,
        container_images: facts.images,
        runtime_repo: endorsed.runtime.repo,
        runtime_tag: endorsed.runtime.tag,
        runtime_digest: endorsed.runtime.digest,
        launch_measurement,
        runtime_provenance,
        runtime_provenance_error,
        container_provenance: containers,
        tls_key_fp,
        hpke_key,
        tcb_out_of_date,
        tcb_not_proven,
        tcb_endorsed_minimum,
    })
}

/// `None` for a key that is absent, listed twice or in another format.
fn endorsed_keys(doc: &Document) -> (Option<String>, Option<String>) {
    let material: serde_json::Value = B64
        .decode(&doc.crypto_material)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let key = |id: &str, format: &str| {
        let mut found = material["items"]
            .as_array()?
            .iter()
            .filter(|item| item["id"].as_str() == Some(id));
        let item = found.next()?;
        if found.next().is_some() || item["format"].as_str() != Some(format) {
            return None;
        }
        item["data"].as_str().map(str::to_ascii_lowercase)
    };
    (key("tls", TLS_KEY_V1), key("hpke", HPKE_KEY_V1))
}

/// The router's public edge also serves certificates that are not the enclave's.
const ROUTER_LIST_ATTEMPTS: usize = 3;

/// Short, because the router can drop a replica at any time.
const ROUTER_LIST_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(60);
type RouterListCache = Mutex<HashMap<String, (std::time::Instant, Arc<Vec<u8>>)>>;
static ROUTER_LIST_CACHE: LazyLock<RouterListCache> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The list is read over the TLS key the router's quote binds, so it is the measured router's own
/// statement. `Err` says why the replica is not shown to be listed.
pub(crate) async fn router_lists_replica(
    router_key_fp: Option<&str>,
    model: &str,
    replica: &ReplicaEvidence,
) -> Result<(), String> {
    let key = router_key_fp
        .filter(|fp| fp.len() == 64)
        .ok_or("the router quote binds no TLS key")?
        .to_ascii_lowercase();
    let cached = ROUTER_LIST_CACHE.lock().ok().and_then(|cache| {
        let (read_at, list) = cache.get(&key)?;
        (read_at.elapsed() < ROUTER_LIST_MAX_AGE).then(|| Arc::clone(list))
    });
    let list = match cached {
        Some(list) => list,
        None => {
            let list = Arc::new(fetch_router_list(&key).await?);
            if let Ok(mut cache) = ROUTER_LIST_CACHE.lock() {
                cache.insert(key.clone(), (std::time::Instant::now(), Arc::clone(&list)));
            }
            list
        }
    };
    crate::evidence::record_bytes(
        "tinfoil-router-replica-list",
        "application/json",
        Some(&router_list_url()),
        &list,
        std::collections::BTreeMap::from([("tls_key_fp".to_string(), key)]),
    );
    replica_in_router_list(&list, model, replica)
}

fn router_list_url() -> String {
    format!(
        "https://{}/.well-known/tinfoil-proxy",
        crate::tinfoil::TINFOIL_ROUTER_HOST
    )
}

async fn fetch_router_list(router_key_fp: &str) -> Result<Vec<u8>, String> {
    let url = router_list_url();
    let mut last = String::new();
    for _ in 0..ROUTER_LIST_ATTEMPTS {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .tls_info(true)
            .build()
            .map_err(|e| e.to_string())?;
        let resp = match client
            .get(&url)
            .header("User-Agent", "attestation-verifier")
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                last = format!("request failed: {e}");
                continue;
            }
        };
        let served = resp
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|info| info.peer_certificate())
            .and_then(|der| crate::tls::certificate_public_key_fp(der).ok());
        if served.as_deref() != Some(router_key_fp) {
            last = "the connection was not served with the attested router key".to_string();
            continue;
        }
        if !resp.status().is_success() {
            last = format!("HTTP {}", resp.status());
            continue;
        }
        match crate::evidence::bounded_response_body(resp, MAX_CATALOG_BYTES).await {
            Ok(body) => return Ok(body),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!(
        "the router's replica list could not be read: {last}"
    ))
}

/// The router keeps listing a replica after its verification expired, but no longer sends it
/// requests, so an expired entry is no route.
fn replica_in_router_list(
    list: &[u8],
    model: &str,
    replica: &ReplicaEvidence,
) -> Result<(), String> {
    let list: serde_json::Value =
        serde_json::from_slice(list).map_err(|_| "the router's replica list is not JSON")?;
    let entry = list["models"]
        .get(model)
        .ok_or_else(|| format!("the router lists no replicas for {model}"))?;
    if entry["project"].as_str() != Some(replica.project.as_str()) {
        return Err(format!(
            "the router lists {model} under another project than {}",
            replica.project
        ));
    }
    let listed = entry["enclaves"]
        .get(&replica.host)
        .ok_or_else(|| format!("the router does not list replica {}", replica.host))?;
    for (label, field, endorsed) in [
        ("TLS", "tls_key_fp", &replica.tls_key_fp),
        ("HPKE", "hpke_key", &replica.hpke_key),
    ] {
        let endorsed = endorsed
            .as_deref()
            .ok_or_else(|| format!("the replica's quote endorses no {label} key"))?;
        if !listed[field]
            .as_str()
            .is_some_and(|key| key.eq_ignore_ascii_case(endorsed))
        {
            return Err(format!(
                "the router lists replica {} with another {label} key than its quote endorses",
                replica.host
            ));
        }
    }
    let time =
        |value: &serde_json::Value| chrono::DateTime::parse_from_rfc3339(value.as_str()?).ok();
    let verification = &entry["verification"];
    let current = time(&verification["hosts"][&replica.host]["expires_at"])
        .zip(time(&verification["observed_at"]))
        .is_some_and(|(expiry, observed)| expiry > chrono::Utc::now() && expiry > observed);
    if !current {
        return Err(format!(
            "the router reports no current verification of replica {}",
            replica.host
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TDX_DOC: &str = include_str!("../tests/fixtures/tinfoil/v3_replica_tdx_gemma4-31b.json");
    const TDX_NONCE: &str =
        include_str!("../tests/fixtures/tinfoil/v3_replica_tdx_gemma4-31b.nonce");
    const SNP_DOC: &str =
        include_str!("../tests/fixtures/tinfoil/v3_replica_snp_kimi-k3-1-pro.json");
    const SNP_NONCE: &str =
        include_str!("../tests/fixtures/tinfoil/v3_replica_snp_kimi-k3-1-pro.nonce");

    fn nonce(hex_text: &str) -> [u8; 32] {
        hex::decode(hex_text.trim()).unwrap().try_into().unwrap()
    }

    fn doc_value(text: &str) -> serde_json::Value {
        serde_json::from_str(text).unwrap()
    }

    fn doc_from(value: &serde_json::Value) -> Document {
        parse_document(&serde_json::to_vec(value).unwrap()).unwrap()
    }

    #[test]
    fn challenge_binds_the_nonce_and_endorsed_sections() {
        for (text, n) in [(TDX_DOC, TDX_NONCE), (SNP_DOC, SNP_NONCE)] {
            let doc = parse_document(text.as_bytes()).unwrap();
            let expected = bind_challenge(&doc, &nonce(n)).unwrap();
            assert_eq!(&expected[32..], &[0u8; 32]);
            let report = B64.decode(&doc.cpu_evidence.report_base64).unwrap();
            assert!(report.windows(64).any(|w| w == expected));
        }
    }

    #[test]
    fn challenge_rejects_another_nonce_and_altered_sections() {
        let doc = parse_document(TDX_DOC.as_bytes()).unwrap();
        let mut other = nonce(TDX_NONCE);
        other[0] ^= 1;
        assert!(bind_challenge(&doc, &other)
            .unwrap_err()
            .contains("different nonce"));

        let mut value = doc_value(TDX_DOC);
        let mut material: serde_json::Value = serde_json::from_slice(
            &B64.decode(value["crypto_material"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        material["items"][0]["data"] = "00".repeat(32).into();
        value["crypto_material"] = B64.encode(serde_json::to_vec(&material).unwrap()).into();
        assert!(bind_challenge(&doc_from(&value), &nonce(TDX_NONCE))
            .unwrap_err()
            .contains("crypto_material does not hash"));

        let crypto = B64
            .decode(value["crypto_material"].as_str().unwrap())
            .unwrap();
        value["cpu_evidence"]["endorsed"]["crypto_material_hash"] =
            hex::encode(Sha256::digest(&crypto)).into();
        assert!(bind_challenge(&doc_from(&value), &nonce(TDX_NONCE))
            .unwrap_err()
            .contains("not the v1 derivation"));
    }

    #[test]
    fn config_endorsement_verifies_under_the_pinned_registry_root() {
        for text in [TDX_DOC, SNP_DOC] {
            let doc = parse_document(text.as_bytes()).unwrap();
            let endorsed = verify_config_endorsement(
                doc.collateral("tinfoil-config", CONFIG_COLLATERAL_V2)
                    .unwrap(),
            )
            .unwrap();
            assert!(endorsed.name.starts_with("/tinfoil-inference/"));
            assert_eq!(endorsed.runtime.repo, RUNTIME_REPO);
        }
        let doc = parse_document(TDX_DOC.as_bytes()).unwrap();
        let endorsed = verify_config_endorsement(
            doc.collateral("tinfoil-config", CONFIG_COLLATERAL_V2)
                .unwrap(),
        )
        .unwrap();
        assert!(names_project(
            &endorsed.name,
            "tinfoil-inference/gemma4-31b"
        ));
        assert!(!names_project(&endorsed.name, "tinfoil-inference/gemma4"));
        assert!(!names_project(
            &endorsed.name,
            "tinfoil-inference/llama3-3-70b"
        ));
        let facts = config_facts(&endorsed.bytes).unwrap();
        assert_eq!(facts.served_models, vec!["gemma4-31b"]);
        assert!(facts.images.iter().all(|i| i.contains("@sha256:")));
        assert!(facts
            .model_weights
            .iter()
            .any(|w| w.starts_with("google/gemma-4-31B-it@")));
    }

    #[test]
    fn config_endorsement_rejects_tampering() {
        let config_data = |value: &serde_json::Value| -> serde_json::Value {
            value["collateral"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == "tinfoil-config")
                .unwrap()["data"]
                .clone()
        };
        let base = config_data(&doc_value(TDX_DOC));

        let mut swapped = base.clone();
        let mut config: serde_json::Value =
            serde_json::from_slice(&B64.decode(base["config_base64"].as_str().unwrap()).unwrap())
                .unwrap();
        config["containers"][0]["image"] = "ghcr.io/attacker/vllm@sha256:00".into();
        swapped["config_base64"] = B64.encode(serde_json::to_vec(&config).unwrap()).into();
        assert!(verify_config_endorsement(&swapped)
            .unwrap_err()
            .contains("not the endorsed config"));

        // The runtime's Fulcio leaf stands in as a foreign issuer.
        let mut foreign = base.clone();
        let runtime_leaf = doc_value(TDX_DOC)["collateral"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "runtime")
            .unwrap()["data"]["sigstore_bundle"]["verificationMaterial"]["certificate"]["rawBytes"]
            .clone();
        foreign["issuer_certificate_der"] = runtime_leaf;
        assert!(verify_config_endorsement(&foreign)
            .unwrap_err()
            .contains("registry root key"));

        let mut resigned = base.clone();
        let envelope = &mut resigned["sigstore_bundle"]["dsseEnvelope"];
        let mut statement: serde_json::Value =
            serde_json::from_slice(&B64.decode(envelope["payload"].as_str().unwrap()).unwrap())
                .unwrap();
        statement["subject"][0]["name"] = "/tinfoil-inference/other/v9.9.9".into();
        envelope["payload"] = B64.encode(serde_json::to_vec(&statement).unwrap()).into();
        assert!(verify_config_endorsement(&resigned)
            .unwrap_err()
            .contains("DSSE signature does not verify"));
    }

    #[test]
    fn runtime_manifest_must_be_the_endorsed_one() {
        let doc = parse_document(TDX_DOC.as_bytes()).unwrap();
        let endorsed = verify_config_endorsement(
            doc.collateral("tinfoil-config", CONFIG_COLLATERAL_V2)
                .unwrap(),
        )
        .unwrap();
        let facts = config_facts(&endorsed.bytes).unwrap();
        let data = doc.collateral("runtime", RUNTIME_COLLATERAL_V1).unwrap();
        let (manifest, _) =
            verify_runtime_manifest(data, &endorsed.runtime, &facts.cvm_version).unwrap();
        assert_eq!(manifest.igvm.tdx_launch.mrtd.len(), TDX_MEASUREMENT_HEX_LEN);

        let mut other_pin = endorsed.runtime.clone();
        other_pin.tag = "v0.0.1".to_string();
        assert!(
            verify_runtime_manifest(data, &other_pin, &facts.cvm_version)
                .unwrap_err()
                .contains("not the runtime the endorsed config pins")
        );
        assert!(
            verify_runtime_manifest(data, &endorsed.runtime, "0.0.1@sha256:00")
                .unwrap_err()
                .contains("cvm-version")
        );
        let mut tampered = data.clone();
        tampered["manifest_base64"] = B64.encode(b"{}").into();
        assert!(
            verify_runtime_manifest(&tampered, &endorsed.runtime, &facts.cvm_version)
                .unwrap_err()
                .contains("does not hash")
        );
    }

    #[test]
    fn snp_host_data_and_measurement_bind_config_and_runtime() {
        let doc = parse_document(SNP_DOC.as_bytes()).unwrap();
        let endorsed = verify_config_endorsement(
            doc.collateral("tinfoil-config", CONFIG_COLLATERAL_V2)
                .unwrap(),
        )
        .unwrap();
        let facts = config_facts(&endorsed.bytes).unwrap();
        let (manifest, _) = verify_runtime_manifest(
            doc.collateral("runtime", RUNTIME_COLLATERAL_V1).unwrap(),
            &endorsed.runtime,
            &facts.cvm_version,
        )
        .unwrap();
        let report = B64.decode(&doc.cpu_evidence.report_base64).unwrap();
        let measured = hex::encode(&report[0x90..0xC0]);
        assert_eq!(measured, manifest.igvm.snp_launch.measurement);
        assert_eq!(&report[SNP_HOST_DATA], &endorsed.digest[..]);
    }

    #[test]
    fn tdx_mrconfigid_binds_the_config() {
        let doc = parse_document(TDX_DOC.as_bytes()).unwrap();
        let endorsed = verify_config_endorsement(
            doc.collateral("tinfoil-config", CONFIG_COLLATERAL_V2)
                .unwrap(),
        )
        .unwrap();
        let quote = B64.decode(&doc.cpu_evidence.report_base64).unwrap();
        // The TD report body follows the 48-byte quote header; MRCONFIGID is at body offset 184.
        let mr_config_id = &quote[48 + 184..48 + 232];
        assert_eq!(&mr_config_id[..32], &endorsed.digest[..]);
        assert_eq!(&mr_config_id[32..], &[0u8; 16]);
    }

    fn offline_trust() -> (Vec<Vec<u8>>, BTreeMap<String, Vec<u8>>) {
        use sigstore::trust::TrustRoot;
        let root = sigstore::trust::sigstore::SigstoreTrustRoot::from_trusted_root_json_unchecked(
            include_bytes!("../tests/fixtures/ghattest/sigstore-trusted-root.json"),
        )
        .unwrap();
        (
            root.fulcio_certs()
                .unwrap()
                .iter()
                .map(|c| c.as_ref().to_vec())
                .collect(),
            root.rekor_keys()
                .unwrap()
                .into_iter()
                .map(|(id, key)| (id, key.to_vec()))
                .collect(),
        )
    }

    fn runtime_bundle_and_digest() -> (serde_json::Value, String) {
        let doc = parse_document(TDX_DOC.as_bytes()).unwrap();
        let data = doc.collateral("runtime", RUNTIME_COLLATERAL_V1).unwrap();
        (
            data["sigstore_bundle"].clone(),
            data["digest"].as_str().unwrap().to_string(),
        )
    }

    #[test]
    fn runtime_provenance_verifies_a_non_first_subject() {
        let (fulcio, rekor) = offline_trust();
        let (bundle, digest) = runtime_bundle_and_digest();
        let identity = verify_github_dsse(&bundle, &digest, RUNTIME_REPO, &fulcio, &rekor).unwrap();
        assert!(identity.starts_with("https://github.com/tinfoilsh/cvmimage/.github/workflows/"));
    }

    #[test]
    fn runtime_provenance_rejects_wrong_repo_digest_and_log_entry() {
        let (fulcio, rekor) = offline_trust();
        let (bundle, digest) = runtime_bundle_and_digest();
        assert!(
            verify_github_dsse(&bundle, &digest, "tinfoilsh/other", &fulcio, &rekor)
                .unwrap_err()
                .contains("not a tinfoilsh/other workflow")
        );
        assert!(
            verify_github_dsse(&bundle, &"0".repeat(64), RUNTIME_REPO, &fulcio, &rekor)
                .unwrap_err()
                .contains("no signed subject")
        );
        assert!(
            verify_github_dsse(&bundle, &digest, RUNTIME_REPO, &fulcio, &BTreeMap::new())
                .unwrap_err()
                .contains("signed entry timestamp")
        );
        assert!(
            verify_github_dsse(&bundle, &digest, RUNTIME_REPO, &[], &rekor)
                .unwrap_err()
                .contains("Fulcio CA")
        );
    }

    #[test]
    fn container_identity_requires_a_tinfoilsh_workflow() {
        let value = doc_value(TDX_DOC);
        let container = value["collateral"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"].as_str().unwrap().starts_with("container:"))
            .unwrap()
            .clone();
        let digest = container["id"]
            .as_str()
            .unwrap()
            .trim_start_matches("container:sha256:")
            .to_string();
        let bundle = container["data"]["sigstore_bundle"].clone();
        let identity = container_identity(&bundle, &digest).unwrap();
        assert!(identity.starts_with("https://github.com/tinfoilsh/"));
        assert!(identity.contains("/.github/workflows/"));
        assert!(container_identity(&bundle, &"0".repeat(64)).is_err());

        let mut statement: serde_json::Value = serde_json::from_slice(
            &B64.decode(bundle["dsseEnvelope"]["payload"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let workflow =
            &mut statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"];
        workflow["ref"] = "refs/pull/7/merge".into();
        let pr_identity = format!(
            "{}/{}@refs/pull/7/merge",
            workflow["repository"].as_str().unwrap(),
            workflow["path"].as_str().unwrap()
        );
        statement["predicate"]["runDetails"]["builder"]["id"] = pr_identity.into();
        let mut pr_bundle = bundle.clone();
        pr_bundle["dsseEnvelope"]["payload"] =
            B64.encode(serde_json::to_vec(&statement).unwrap()).into();
        assert!(container_identity(&pr_bundle, &digest)
            .unwrap_err()
            .contains("not built by"));
    }

    #[test]
    fn config_facts_lists_each_image_once() {
        let config = br#"{"cvm-version":"1@sha256:aa","containers":[
            {"image":"ghcr.io/tinfoilsh/a@sha256:11","command":["--served-model-name","m1"]},
            {"image":"ghcr.io/tinfoilsh/a@sha256:11","command":["--served-model-name","m2"]},
            {"image":"ghcr.io/tinfoilsh/b@sha256:22"}]}"#;
        let facts = config_facts(config).unwrap();
        assert_eq!(
            facts.images,
            vec![
                "ghcr.io/tinfoilsh/a@sha256:11",
                "ghcr.io/tinfoilsh/b@sha256:22"
            ]
        );
        assert_eq!(facts.served_models, vec!["m1", "m2"]);
    }

    #[test]
    fn replica_hosts_and_catalog_are_untrusted_input() {
        assert!(is_replica_host(
            "gemma4-31b-inf8-3.tinfoil.containers.tinfoil.dev"
        ));
        for bad in [
            "inference.tinfoil.sh",
            "evil.com/.containers.tinfoil.dev",
            "a&nonce=00.containers.tinfoil.dev",
            "UPPER.containers.tinfoil.dev",
            ".containers.tinfoil.dev",
            "x.containers.tinfoil.dev.evil.com",
        ] {
            assert!(!is_replica_host(bad), "{bad}");
        }
        let catalog = br#"{"m":{"project":"tinfoil-inference/m","hosts":["a.containers.tinfoil.dev","bad host","b.evil.com"]}}"#;
        assert_eq!(
            catalog_hosts(catalog, "m").unwrap(),
            vec!["a.containers.tinfoil.dev"]
        );
        assert!(catalog_hosts(catalog, "other").is_err());
    }

    #[test]
    fn a_replica_counts_as_listed_only_with_the_keys_its_quote_endorses() {
        for text in [TDX_DOC, SNP_DOC] {
            let (tls, hpke) = endorsed_keys(&parse_document(text.as_bytes()).unwrap());
            assert_eq!(tls.map(|k| k.len()), Some(64));
            assert_eq!(hpke.map(|k| k.len()), Some(64));
        }
        let mut twice = doc_value(TDX_DOC);
        let mut material: serde_json::Value = serde_json::from_slice(
            &B64.decode(twice["crypto_material"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let extra = material["items"][0].clone();
        material["items"].as_array_mut().unwrap().push(extra);
        twice["crypto_material"] = B64.encode(serde_json::to_vec(&material).unwrap()).into();
        assert_eq!(
            endorsed_keys(&doc_from(&twice)).0,
            None,
            "an ambiguous key is no key"
        );

        let replica = ReplicaEvidence {
            host: "m-0.containers.tinfoil.dev".into(),
            platform: "tdx".into(),
            nonce: String::new(),
            project: "tinfoil-inference/m".into(),
            config_name: String::new(),
            config_digest: String::new(),
            served_models: vec![],
            model_weights: vec![],
            container_images: vec![],
            runtime_repo: String::new(),
            runtime_tag: String::new(),
            runtime_digest: String::new(),
            launch_measurement: String::new(),
            runtime_provenance: None,
            runtime_provenance_error: None,
            container_provenance: vec![],
            tls_key_fp: Some("aa".repeat(32)),
            hpke_key: Some("bb".repeat(32)),
            tcb_out_of_date: None,
            tcb_not_proven: None,
            tcb_endorsed_minimum: None,
        };
        let listed = |project: &str, host: &str, tls: &str, hpke: &str, expires_at: &str| {
            let mut enclaves = serde_json::Map::new();
            enclaves.insert(
                host.into(),
                serde_json::json!({"tls_key_fp": tls, "hpke_key": hpke}),
            );
            let mut hosts = serde_json::Map::new();
            hosts.insert(host.into(), serde_json::json!({"expires_at": expires_at}));
            serde_json::to_vec(&serde_json::json!({"models": {"m": {
                "project": project, "enclaves": enclaves, "verification": {"observed_at": "2998-01-01T00:00:00Z", "hosts": hosts}
            }}}))
            .unwrap()
        };
        let list = |project: &str, host: &str, tls: &str, hpke: &str| {
            listed(project, host, tls, hpke, "2999-01-01T00:00:00Z")
        };
        let (tls, hpke) = ("aa".repeat(32), "bb".repeat(32));
        let (project, host) = (replica.project.as_str(), replica.host.as_str());
        let good = list(project, host, &tls, &hpke);
        assert_eq!(replica_in_router_list(&good, "m", &replica), Ok(()));
        assert!(replica_in_router_list(&good, "m-1214", &replica).is_err());
        assert!(replica_in_router_list(b"not json", "m", &replica).is_err());
        for bad in [
            list("tinfoil-inference/other", host, &tls, &hpke),
            list(project, "m-1.containers.tinfoil.dev", &tls, &hpke),
            list(project, host, &"cc".repeat(32), &hpke),
            list(project, host, &tls, &"cc".repeat(32)),
            listed(project, host, &tls, &hpke, "2026-01-01T00:00:00Z"),
            listed(project, host, &tls, &hpke, "2997-01-01T00:00:00Z"),
            listed(project, host, &tls, &hpke, ""),
        ] {
            assert!(replica_in_router_list(&bad, "m", &replica).is_err());
        }
        let keyless = ReplicaEvidence {
            hpke_key: None,
            ..replica.clone()
        };
        assert!(replica_in_router_list(&good, "m", &keyless).is_err());
    }

    #[test]
    fn provenance_gap_names_the_first_unverified_artifact() {
        let mut replica = ReplicaEvidence {
            host: "h".into(),
            platform: "tdx".into(),
            nonce: String::new(),
            project: "p".into(),
            config_name: "/p/v1".into(),
            config_digest: String::new(),
            served_models: vec!["m".into()],
            model_weights: vec![],
            container_images: vec!["img".into()],
            runtime_repo: RUNTIME_REPO.into(),
            runtime_tag: "v1".into(),
            runtime_digest: String::new(),
            launch_measurement: String::new(),
            runtime_provenance: Some("id".into()),
            runtime_provenance_error: None,
            container_provenance: vec![ContainerProvenance {
                image: "img".into(),
                identity: Some("id".into()),
                error: None,
            }],
            tls_key_fp: None,
            hpke_key: None,
            tcb_out_of_date: None,
            tcb_not_proven: None,
            tcb_endorsed_minimum: None,
        };
        assert_eq!(replica.provenance_gap(), None);
        replica.container_provenance[0].identity = None;
        replica.container_provenance[0].error = Some("rejected".into());
        assert_eq!(
            replica.provenance_gap().as_deref(),
            Some("container img: rejected")
        );
        replica.runtime_provenance = None;
        replica.runtime_provenance_error = Some("no chain".into());
        assert!(replica
            .provenance_gap()
            .unwrap()
            .starts_with("runtime manifest"));
        replica.container_provenance.clear();
        replica.runtime_provenance = Some("id".into());
        replica.runtime_provenance_error = None;
        assert!(replica
            .provenance_gap()
            .unwrap()
            .contains("no container image"));
    }
}
