//! Prem Trustbase (`https://trustbase.prem.io`): signed measurement catalog and Rego policies.
//! Rego is not executed: the TDX, SEV and NVIDIA rules are mirrored natively below, and the
//! SHA-256 of each mirrored file is pinned in `policies/prem/trustbase-policy-pins.json`.
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};
use std::collections::BTreeMap;

use crate::error::VerifyError;
use crate::nvidia::GpuAppraisal;

use super::bind::PodManifest;
use super::{PremAssuranceCheck, PremMeasurement, PremTdxReference};

pub const TRUSTBASE_BASE_URL: &str = "https://trustbase.prem.io";
const TRUSTBASE_FILE_LIMIT: u64 = 1024 * 1024;
const TRUSTBASE_ANCHOR_LIMIT: u64 = 32 * 1024 * 1024;

pub const REQUIRED_SUBJECTS: [&str; 5] = [
    "measurements.json",
    "policies.json",
    "/tdx/policy.rego",
    "/sev/policy.rego",
    "/nvidia/policy.rego",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustbasePins {
    pub trustbase_url: String,
    pub identity_repository: String,
    pub identity_workflow: String,
    pub oidc_issuer: String,
    pub mirrored_release: String,
    pub mirrored_at: String,
    pub policies: BTreeMap<String, TrustbasePolicyPin>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustbasePolicyPin {
    pub subject: String,
    pub sha256: String,
}

impl TrustbasePins {
    pub fn load() -> Result<Self, VerifyError> {
        serde_json::from_str(include_str!(
            "../../../attestation-verifier/policies/prem/trustbase-policy-pins.json"
        ))
        .map_err(|error| VerifyError::Policy {
            reason: format!("Invalid Prem Trustbase policy pins: {error}"),
        })
    }

    pub fn identity_for_tag(&self, tag: &str) -> String {
        format!(
            "https://github.com/{}/{}@refs/tags/{tag}",
            self.identity_repository, self.identity_workflow
        )
    }
}

pub fn trustbase_url_for(path: &str) -> String {
    format!("{TRUSTBASE_BASE_URL}/{}", path.trim_start_matches('/'))
}

#[derive(Debug, Clone)]
pub struct TrustbaseFile {
    pub path: String,
    pub url: String,
    pub bytes: Vec<u8>,
}

impl TrustbaseFile {
    pub fn sha256(&self) -> String {
        hex::encode(Sha256::digest(&self.bytes))
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustbaseSnapshot {
    pub files: Vec<TrustbaseFile>,
}

impl TrustbaseSnapshot {
    pub fn get(&self, path: &str) -> Option<&TrustbaseFile> {
        self.files
            .iter()
            .find(|file| same_subject_path(&file.path, path))
    }

    pub fn from_pairs(pairs: &[(&str, &[u8])]) -> Self {
        Self {
            files: pairs
                .iter()
                .map(|(path, bytes)| TrustbaseFile {
                    path: (*path).to_string(),
                    url: trustbase_url_for(path),
                    bytes: bytes.to_vec(),
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StatementSubject {
    pub name: String,
    pub sha256: String,
}

pub fn statement_subjects(bundle_json: &[u8]) -> Result<Vec<StatementSubject>, VerifyError> {
    let bundle: Value = serde_json::from_slice(bundle_json).map_err(|e| VerifyError::Decode {
        reason: format!("Trustbase provenance bundle is not JSON: {e}"),
    })?;
    let payload = bundle
        .pointer("/dsseEnvelope/payload")
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::Decode {
            reason: "Trustbase provenance bundle has no DSSE payload".into(),
        })?;
    let payload = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Trustbase DSSE payload is not base64: {e}"),
        })?;
    let statement: Value = serde_json::from_slice(&payload).map_err(|e| VerifyError::Decode {
        reason: format!("Trustbase in-toto statement is not JSON: {e}"),
    })?;
    if statement.get("_type").and_then(Value::as_str) != Some("https://in-toto.io/Statement/v1") {
        return Err(VerifyError::Decode {
            reason: "Trustbase DSSE payload is not an in-toto Statement/v1".into(),
        });
    }
    statement
        .get("subject")
        .and_then(Value::as_array)
        .ok_or_else(|| VerifyError::Decode {
            reason: "Trustbase in-toto statement has no subject array".into(),
        })?
        .iter()
        .map(|subject| {
            let name = subject
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| VerifyError::Decode {
                    reason: "Trustbase statement subject has no name".into(),
                })?
                .to_string();
            let sha256 = subject
                .pointer("/digest/sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            Ok(StatementSubject { name, sha256 })
        })
        .collect()
}

pub async fn fetch_trustbase<F>(
    pins: &TrustbasePins,
    fetch: F,
) -> Result<TrustbaseSnapshot, VerifyError>
where
    F: Fn(
        &'static str,
        String,
        u64,
    ) -> futures_util::future::BoxFuture<'static, Result<Vec<u8>, VerifyError>>,
{
    if pins.trustbase_url.trim_end_matches('/') != TRUSTBASE_BASE_URL {
        return Err(VerifyError::Policy {
            reason: format!(
                "Trustbase pins must name the canonical {TRUSTBASE_BASE_URL}; got {}",
                pins.trustbase_url
            ),
        });
    }
    let mut snapshot = TrustbaseSnapshot::default();
    let provenance_url = trustbase_url_for("provenance.sigstore.json");
    let provenance = fetch(
        "prem-trustbase-provenance",
        provenance_url.clone(),
        TRUSTBASE_FILE_LIMIT,
    )
    .await?;
    snapshot.files.push(TrustbaseFile {
        path: "provenance.sigstore.json".into(),
        url: provenance_url,
        bytes: provenance,
    });
    for subject in REQUIRED_SUBJECTS {
        let url = trustbase_url_for(subject);
        let bytes = fetch("prem-trustbase-file", url.clone(), TRUSTBASE_FILE_LIMIT).await?;
        snapshot.files.push(TrustbaseFile {
            path: subject.to_string(),
            url,
            bytes,
        });
    }
    let subjects = statement_subjects(
        &snapshot
            .get("provenance.sigstore.json")
            .expect("provenance just inserted")
            .bytes,
    )?;
    let anchor = subjects
        .first()
        .map(|subject| subject.name.as_str())
        .ok_or_else(|| VerifyError::Decode {
            reason: "Trustbase provenance statement lists no subjects".into(),
        })?;
    if snapshot.get(anchor).is_none() {
        // `sigstore` 0.14 checks only `statement.subject[0]` against the input bytes, so when
        // that is another Trustbase file it is fetched from the same host as the anchor.
        if anchor.contains("..") || anchor.contains("://") || anchor.contains('\\') {
            return Err(VerifyError::Decode {
                reason: format!(
                    "Trustbase statement anchor {anchor:?} is not a safe Trustbase path"
                ),
            });
        }
        let url = trustbase_url_for(anchor);
        let bytes = fetch("prem-trustbase-anchor", url.clone(), TRUSTBASE_ANCHOR_LIMIT).await?;
        snapshot.files.push(TrustbaseFile {
            path: anchor.to_string(),
            url,
            bytes,
        });
    }
    Ok(snapshot)
}

#[derive(Debug, Clone, Serialize)]
pub struct TrustbaseProvenance {
    pub signing_identity: String,
    pub release_tag: String,
    pub release_version: String,
    pub source_revision: String,
    pub anchor_subject: String,
    pub files: Vec<TrustbaseFileDigest>,
    /// Same boundary as `ghattest`: the crate checks transparency-log
    /// consistency, not Rekor's signature or inclusion proof.
    pub rekor_note: String,
    #[serde(skip_serializing)]
    pub measurements: Value,
    pub policy_sha256: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrustbaseFileDigest {
    pub path: String,
    pub url: String,
    pub sha256: String,
    pub subject_sha256: Option<String>,
    pub matches_subject: bool,
}

pub const REKOR_NOTE: &str = "The pinned sigstore crate checks certificate chain, SCT, \
    signing identity, DSSE signature and transparency-log consistency, but not Rekor's \
    signature or inclusion proof, so Rekor inclusion is not claimed.";

pub async fn verify_trustbase_provenance_live(
    snapshot: &TrustbaseSnapshot,
    pins: &TrustbasePins,
) -> Result<TrustbaseProvenance, VerifyError> {
    let trust_root = sigstore::trust::sigstore::SigstoreTrustRoot::new(None)
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("sigstore trust root unavailable: {e}"),
        })?;
    verify_trustbase_provenance(snapshot, pins, trust_root).await
}

/// `Err(Network)` is only a transient trust-root error; every other `Err` rejects the catalog.
pub async fn verify_trustbase_provenance(
    snapshot: &TrustbaseSnapshot,
    pins: &TrustbasePins,
    trust_root: sigstore::trust::sigstore::SigstoreTrustRoot,
) -> Result<TrustbaseProvenance, VerifyError> {
    if pins.oidc_issuer != crate::c8s::OIDC_ISSUER {
        return Err(VerifyError::Policy {
            reason: format!(
                "Trustbase pins OIDC issuer {:?} does not match GitHub Actions OIDC",
                pins.oidc_issuer
            ),
        });
    }
    let bundle = snapshot
        .get("provenance.sigstore.json")
        .ok_or_else(|| VerifyError::Decode {
            reason: "Trustbase snapshot has no provenance.sigstore.json".into(),
        })?
        .bytes
        .clone();
    let subjects = statement_subjects(&bundle)?;
    let anchor_name = subjects
        .first()
        .map(|subject| subject.name.as_str())
        .ok_or_else(|| VerifyError::Decode {
            reason: "Trustbase provenance statement lists no subjects".into(),
        })?;
    let anchor = snapshot
        .get(anchor_name)
        .cloned()
        .ok_or_else(|| VerifyError::Decode {
            reason: format!("Trustbase bundle anchor {anchor_name:?} was not fetched"),
        })?;

    // Any v1.<x>.<y> release tag, matching reticle's semver ^1.0.
    let identities = signing_certificate_uri_identities(&bundle)?;
    let prefix = format!(
        "https://github.com/{}/{}@refs/tags/",
        pins.identity_repository, pins.identity_workflow
    );
    let tag = identities
        .iter()
        .filter_map(|uri| uri.strip_prefix(&prefix))
        .find(|tag| is_v1_release_tag(tag))
        .ok_or_else(|| VerifyError::Policy {
            reason: format!(
                "Trustbase signing certificate SAN [{}] does not match {prefix}v1.<x>.<y>",
                identities.join(", ")
            ),
        })?
        .to_string();
    let identity = pins.identity_for_tag(&tag);

    let verified = crate::c8s::verify_release_signature_with_root(
        &anchor.bytes,
        &bundle,
        &identity,
        trust_root,
    )
    .await?;
    verified.map_err(|reason| VerifyError::Policy {
        reason: format!("Trustbase Sigstore bundle rejected: {reason}"),
    })?;

    let mut subject_map: BTreeMap<String, String> = BTreeMap::new();
    for subject in &subjects {
        if subject.sha256.len() != 64 || !subject.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VerifyError::Policy {
                reason: format!(
                    "Trustbase subject {:?} has malformed sha256 digest",
                    subject.name
                ),
            });
        }
        if let Some(prev) = subject_map.insert(subject.name.clone(), subject.sha256.clone()) {
            if prev != subject.sha256 {
                return Err(VerifyError::Policy {
                    reason: format!(
                        "Trustbase statement has conflicting digests for {:?}",
                        subject.name
                    ),
                });
            }
        }
    }

    let mut files = Vec::new();
    for required in REQUIRED_SUBJECTS {
        let file = snapshot.get(required).ok_or_else(|| VerifyError::Policy {
            reason: format!("Trustbase snapshot is missing required file {required}"),
        })?;
        let expected = subject_map.get(required).cloned();
        let sha256 = file.sha256();
        let matches_subject = expected.as_deref() == Some(sha256.as_str());
        files.push(TrustbaseFileDigest {
            path: required.to_string(),
            url: file.url.clone(),
            sha256: sha256.clone(),
            subject_sha256: expected.clone(),
            matches_subject,
        });
        if !matches_subject {
            return Err(VerifyError::Policy {
                reason: format!(
                    "Trustbase {required} SHA-256 {sha256} does not match its signed subject digest {}",
                    expected.unwrap_or_else(|| "<missing from statement>".into())
                ),
            });
        }
    }

    // Validate policies.json shape (reticle rejects policies-supplied data).
    let policies_index: Value = serde_json::from_slice(
        &snapshot
            .get("policies.json")
            .expect("required file verified above")
            .bytes,
    )
    .map_err(|e| VerifyError::Decode {
        reason: format!("Trustbase policies.json is not JSON: {e}"),
    })?;
    if !policies_index
        .get("data")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        return Err(VerifyError::Policy {
            reason: "Trustbase policies.json carries unsupported non-empty data list".into(),
        });
    }

    let measurements: Value = serde_json::from_slice(
        &snapshot
            .get("measurements.json")
            .expect("required file verified above")
            .bytes,
    )
    .map_err(|e| VerifyError::Decode {
        reason: format!("Trustbase measurements.json is not JSON: {e}"),
    })?;
    let release_version = measurements
        .pointer("/release/version")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if release_version.is_empty() {
        return Err(VerifyError::Policy {
            reason: "Trustbase measurements.json missing release.version".into(),
        });
    }
    let source_revision = measurements
        .pointer("/release/source_revision")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let policy_sha256 = files
        .iter()
        .filter(|file| file.path.ends_with(".rego"))
        .map(|file| (file.path.clone(), file.sha256.clone()))
        .collect();

    Ok(TrustbaseProvenance {
        signing_identity: identity,
        release_tag: tag,
        release_version,
        source_revision,
        anchor_subject: anchor_name.to_string(),
        files,
        rekor_note: REKOR_NOTE.into(),
        measurements,
        policy_sha256,
    })
}

fn same_subject_path(subject: &str, path: &str) -> bool {
    subject.trim_start_matches('/') == path.trim_start_matches('/')
}

fn is_v1_release_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let mut parts = rest.split('.');
    let mut parsed = [0u64; 3];
    for slot in &mut parsed {
        let part = parts.next().unwrap_or("");
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return false;
        }
        *slot = match part.parse() {
            Ok(value) => value,
            Err(_) => return false,
        };
    }
    parts.next().is_none() && parsed[0] == 1
}

fn signing_certificate_uri_identities(bundle_json: &[u8]) -> Result<Vec<String>, VerifyError> {
    use x509_parser::prelude::{FromDer, GeneralName};
    let bundle: Value = serde_json::from_slice(bundle_json).map_err(|e| VerifyError::Decode {
        reason: format!("Trustbase provenance bundle is not JSON: {e}"),
    })?;
    let raw = bundle
        .pointer("/verificationMaterial/certificate/rawBytes")
        .or_else(|| {
            bundle.pointer("/verificationMaterial/x509CertificateChain/certificates/0/rawBytes")
        })
        .and_then(Value::as_str)
        .ok_or_else(|| VerifyError::Decode {
            reason: "Trustbase provenance bundle carries no signing certificate".into(),
        })?;
    let der = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Trustbase signing certificate is not base64: {e}"),
        })?;
    let (_, certificate) =
        x509_parser::certificate::X509Certificate::from_der(&der).map_err(|e| {
            VerifyError::Decode {
                reason: format!("Trustbase signing certificate does not parse: {e}"),
            }
        })?;
    Ok(certificate
        .subject_alternative_name()
        .map_err(|e| VerifyError::Decode {
            reason: format!("Trustbase signing certificate SAN does not parse: {e}"),
        })?
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::URI(uri) => Some(uri.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default())
}

#[derive(Debug, Clone, Serialize)]
pub struct ReferenceMatch {
    pub tee: &'static str,
    pub release_version: String,
    pub workload_id: String,
    pub reference: String,
    pub compared: Vec<PremMeasurement>,
}

/// Mirror of `hex_string(value, length)` in the signed policies: a string of
/// exactly `length` hexadecimal characters, returned lowercase.
pub fn hex_string(value: &Value, length: usize) -> Option<String> {
    let text = value.as_str()?;
    if text.len() != length || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(text.to_ascii_lowercase())
}

fn schema_version_is_one(measurements: &Value) -> Result<(), String> {
    if measurements
        .pointer("/schema_version")
        .and_then(Value::as_u64)
        == Some(1)
    {
        Ok(())
    } else {
        Err("measurements.schema_version is not 1".into())
    }
}

fn workload<'a>(measurements: &'a Value, manifest: &PodManifest) -> Result<&'a Value, String> {
    measurements
        .pointer("/workloads")
        .and_then(|workloads| workloads.get(&manifest.workload_id))
        .filter(|value| value.is_object())
        .ok_or_else(|| format!("no signed Trustbase workload {:?}", manifest.workload_id))
}

fn release<'a>(workload: &'a Value, manifest: &PodManifest) -> Result<&'a Value, String> {
    workload
        .get("releases")
        .and_then(|releases| releases.get(&manifest.podvm_version))
        .filter(|value| value.is_object())
        .ok_or_else(|| {
            format!(
                "no signed Trustbase release {} for workload {:?}",
                manifest.podvm_version, manifest.workload_id
            )
        })
}

/// Mirror of `initdata_not_revoked`: a revoked or malformed Init-Data digest is refused.
fn initdata_not_revoked(measurements: &Value, workload: &Value) -> Result<(), String> {
    let digest = hex_string(&workload["initdata"]["sha256"], 64)
        .ok_or_else(|| "workload initdata.sha256 is not a 64-char hex digest".to_string())?;
    let revoked = measurements
        .get("revoked")
        .cloned()
        .unwrap_or(Value::Array(vec![]));
    let entries = revoked
        .as_array()
        .ok_or_else(|| "measurements.revoked is not an array".to_string())?;
    for entry in entries {
        let entry_digest = hex_string(&entry["sha256"], 64)
            .ok_or_else(|| "a revoked entry has a malformed sha256".to_string())?;
        if entry_digest == digest {
            return Err(format!(
                "workload Init-Data {digest} is revoked: {:?}",
                entry["reason"]
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkloadDefinition {
    pub models: Vec<String>,
    pub gpus: u64,
}

pub fn definition_url(measurements: &Value, manifest: &PodManifest) -> Result<String, String> {
    let workload = workload(measurements, manifest)?;
    let sha256 = hex_string(&workload["initdata"]["sha256"], 64)
        .ok_or("workload initdata.sha256 is not a 64-char hex digest")?;
    let revision = hex_string(&measurements["release"]["source_revision"], 40)
        .ok_or("release.source_revision is not a commit hash")?;
    Ok(format!(
        "https://raw.githubusercontent.com/prem-research/trustbase/{revision}/init-data/{sha256}.toml"
    ))
}

/// Callers must already have matched the signed workload entry to the hardware.
pub fn workload_definition(
    measurements: &Value,
    manifest: &PodManifest,
    bytes: &[u8],
) -> Result<WorkloadDefinition, String> {
    let initdata = &workload(measurements, manifest)?["initdata"];
    let sha384 = hex::encode(Sha384::digest(bytes));
    let signed = |field: &str, length: usize| {
        hex_string(&initdata[field], length)
            .ok_or_else(|| format!("workload initdata.{field} is not a {length}-char hex digest"))
    };
    if signed("sha256", 64)? != hex::encode(Sha256::digest(bytes))
        || signed("mr_config_id", 96)? != sha384
        || signed("host_data", 64)? != sha384[..64]
    {
        return Err("the fetched Init-Data does not match its signed digests".into());
    }
    let document = std::str::from_utf8(bytes)
        .map_err(|e| e.to_string())?
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| format!("Init-Data is not TOML: {e}"))?;
    let entry = |name: &str| {
        document
            .get("data")
            .and_then(|data| data.get(name))
            .and_then(|item| item.as_str())
            .ok_or_else(|| format!("Init-Data has no {name}"))
    };
    // Missing names leave the model unmatched but must not hide the GPU count.
    let models = entry("model-mounts.json")
        .ok()
        .and_then(|mounts| serde_json::from_str::<Vec<Value>>(mounts).ok())
        .unwrap_or_default()
        .iter()
        .map(|mount| {
            mount["modelid"]
                .as_str()
                .unwrap_or("an unnamed model")
                .to_owned()
        })
        .collect();
    Ok(WorkloadDefinition {
        models,
        gpus: policy_gpus(entry("policy.rego")?)?,
    })
}

/// The VFIO GPUs the enforced agent policy passes to the pod, as Reticle's `evaluator.rego` counts them.
pub(crate) fn policy_gpus(policy: &str) -> Result<u64, String> {
    let mut definitions = policy.split("\npolicy_data := ").skip(1);
    let (Some(data), None) = (definitions.next(), definitions.next()) else {
        return Err("agent policy does not define policy_data exactly once".into());
    };
    // Other rules may follow the JSON object, so read only the first value.
    let data = serde_json::Deserializer::from_str(data)
        .into_iter::<Value>()
        .next()
        .and_then(Result::ok)
        .ok_or("agent policy_data is not JSON")?;
    let device_path = data["devices"]["vfio"]["device_path"]
        .as_str()
        .ok_or("agent policy_data has no VFIO device path")?;
    let containers = data["containers"]
        .as_array()
        .ok_or("agent policy_data has no containers")?;
    let vfio = containers
        .iter()
        .filter_map(|container| container["devices"].as_array())
        .flatten()
        .filter(|device| device["container_path"].as_str() == Some(device_path))
        .count();
    let cdi: std::collections::BTreeSet<&str> = containers
        .iter()
        .filter_map(|container| container["OCI"]["Annotations"]["cdi.k8s.io/gpu"].as_str())
        .flat_map(|gpus| gpus.split(','))
        .map(str::trim)
        .filter(|gpu| !gpu.is_empty())
        .collect();
    if vfio != cdi.len() {
        return Err(format!(
            "agent policy passes {vfio} GPU(s) but annotates {}",
            cdi.len()
        ));
    }
    Ok(vfio as u64)
}

/// `qwen38-27b` names `Qwen/Qwen3.8-27B-FP8@<commit>`: the catalog id may leave out the
/// organisation, the trailing precision and the dot in the leading family version, nothing else.
pub fn same_model(requested: &str, weights: &str) -> bool {
    let requested = requested.to_ascii_lowercase();
    let weights = weights
        .split('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let (organisation, weights) = weights.rsplit_once('/').unwrap_or(("", &weights));
    let requested = match requested.rsplit_once('/') {
        Some((asked, name)) if asked == organisation => name,
        Some(_) => return false,
        None => &requested,
    };
    let requested: Vec<&str> = requested.split('-').collect();
    let weights: Vec<&str> = weights.split('-').collect();
    let equal = |weights: &[&str]| {
        requested.len() == weights.len()
            && requested
                .iter()
                .zip(weights)
                .enumerate()
                .all(|(i, (asked, named))| {
                    asked == named || (i == 0 && *asked == named.replace('.', ""))
                })
    };
    equal(&weights)
        || weights.split_last().is_some_and(|(last, rest)| {
            matches!(*last, "fp8" | "fp4" | "nvfp4" | "int8" | "int4") && equal(rest)
        })
}

fn compared(field: &str, observed: &str, expected: &str) -> PremMeasurement {
    PremMeasurement {
        field: field.into(),
        observed: observed.to_ascii_lowercase(),
        expected: expected.to_ascii_lowercase(),
        matches_reference: observed.eq_ignore_ascii_case(expected),
    }
}

fn first_mismatch(compared: &[PremMeasurement]) -> Result<(), String> {
    match compared.iter().find(|row| !row.matches_reference) {
        Some(row) => Err(format!(
            "{} observed {} does not match signed reference {}",
            row.field, row.observed, row.expected
        )),
        None => Ok(()),
    }
}

pub struct TdxClaims<'a> {
    pub mr_td: &'a str,
    pub rtmr: [&'a str; 4],
    pub mr_config_id: &'a str,
    pub td_attributes: [u8; 8],
    pub xfam: [u8; 8],
    pub tee_tcb_svn: [u8; 16],
    pub seam_attributes: [u8; 8],
    pub mr_signer_seam: &'a str,
    pub mr_owner: &'a str,
    pub mr_owner_config: &'a str,
}

/// Native mirror of Trustbase `tdx/policy.rego` (`allow`), with the platform
/// constants taken from `tdx-reference.json`.
pub fn tdx_allow(
    measurements: &Value,
    manifest: &PodManifest,
    claims: &TdxClaims<'_>,
    invariants: &PremTdxReference,
) -> Result<ReferenceMatch, String> {
    schema_version_is_one(measurements)?;
    let workload = workload(measurements, manifest)?;
    let release = release(workload, manifest)?;
    let reference = release
        .get("tdx")
        .filter(|value| value.is_object())
        .ok_or_else(|| {
            format!(
                "no signed TDX reference for {}/{}",
                manifest.workload_id, manifest.podvm_version
            )
        })?;
    initdata_not_revoked(measurements, workload)?;

    if claims.td_attributes[0] & 1 != 0 {
        return Err("TDATTRIBUTES debug bit is set".into());
    }
    if claims
        .tee_tcb_svn
        .iter()
        .zip(invariants.tee_tcb_svn_min)
        .any(|(actual, minimum)| *actual < minimum)
    {
        return Err(format!(
            "TEE TCB SVN {} is below the floor {:?}",
            hex::encode(claims.tee_tcb_svn),
            invariants.tee_tcb_svn_min
        ));
    }
    if claims.seam_attributes != [0u8; 8] {
        return Err("SEAMATTRIBUTES is not all zero".into());
    }
    let zeros = "0".repeat(96);
    for (name, value) in [
        ("MRSIGNERSEAM", claims.mr_signer_seam),
        ("MROWNER", claims.mr_owner),
        ("MROWNERCONFIG", claims.mr_owner_config),
    ] {
        if !value.eq_ignore_ascii_case(&zeros) {
            return Err(format!("{name} is not all zero"));
        }
    }
    for (name, actual, mask) in [
        (
            "TDATTRIBUTES",
            &claims.td_attributes,
            &invariants.tdattributes_allowed,
        ),
        ("XFAM", &claims.xfam, &invariants.xfam_allowed),
    ] {
        if actual
            .iter()
            .zip(mask.iter())
            .any(|(byte, allowed)| byte & !allowed != 0)
        {
            return Err(format!(
                "{name} {actual:?} is outside the allowed mask {mask:?}"
            ));
        }
    }

    let entries = reference
        .as_object()
        .ok_or_else(|| "TDX reference is not an object".to_string())?;
    if entries.is_empty() {
        return Err("signed TDX reference has no processor entries".into());
    }
    let mr_config_id = hex_string(&workload["initdata"]["mr_config_id"], 96)
        .ok_or_else(|| "workload initdata.mr_config_id is not a 96-char hex value".to_string())?;
    let mut last_error = String::new();
    for (processor, expected) in entries {
        let expected_mr_td = hex_string(&expected["mr_td"], 96);
        let expected_rtmr =
            ["rtmr_0", "rtmr_1", "rtmr_2"].map(|key| hex_string(&expected[key], 96));
        let (Some(expected_mr_td), [Some(rtmr_0), Some(rtmr_1), Some(rtmr_2)]) =
            (expected_mr_td, expected_rtmr)
        else {
            return Err(format!(
                "TDX reference for {processor:?} has malformed measurements"
            ));
        };
        let compared_rows = vec![
            compared("mr_td", claims.mr_td, &expected_mr_td),
            compared("rtmr_0", claims.rtmr[0], &rtmr_0),
            compared("rtmr_1", claims.rtmr[1], &rtmr_1),
            compared("rtmr_2", claims.rtmr[2], &rtmr_2),
            compared("mr_config_id", claims.mr_config_id, &mr_config_id),
        ];
        match first_mismatch(&compared_rows) {
            Ok(()) => {
                return Ok(ReferenceMatch {
                    tee: "tdx",
                    release_version: manifest.podvm_version.clone(),
                    workload_id: manifest.workload_id.clone(),
                    reference: processor.clone(),
                    compared: compared_rows,
                })
            }
            Err(error) => last_error = format!("{processor}: {error}"),
        }
    }
    Err(format!(
        "TDX measurements match no signed {}/{} reference ({last_error})",
        manifest.workload_id, manifest.podvm_version
    ))
}

pub struct SevClaims<'a> {
    pub vmpl: u32,
    pub policy_debug_allowed: bool,
    pub policy_migrate_ma_allowed: bool,
    pub host_data: &'a [u8; 32],
    pub measurement: &'a [u8; 48],
}

/// Native mirror of Trustbase `sev/policy.rego` (`allow`).
pub fn sev_allow(
    measurements: &Value,
    manifest: &PodManifest,
    claims: &SevClaims<'_>,
) -> Result<ReferenceMatch, String> {
    schema_version_is_one(measurements)?;
    let workload = workload(measurements, manifest)?;
    let release = release(workload, manifest)?;
    let reference = release
        .get("snp")
        .filter(|value| value.is_object())
        .ok_or_else(|| {
            format!(
                "no signed SNP reference for {}/{}",
                manifest.workload_id, manifest.podvm_version
            )
        })?;
    initdata_not_revoked(measurements, workload)?;
    if claims.vmpl != 1 {
        return Err(format!("VMPL {} is not 1", claims.vmpl));
    }
    if claims.policy_debug_allowed {
        return Err("guest policy allows debug".into());
    }
    if claims.policy_migrate_ma_allowed {
        return Err("guest policy allows migration agents".into());
    }
    let expected_host_data = hex_string(&workload["initdata"]["host_data"], 64)
        .ok_or_else(|| "workload initdata.host_data is not a 64-char hex value".to_string())?;
    let host_data = compared(
        "host_data",
        &hex::encode(claims.host_data),
        &expected_host_data,
    );
    first_mismatch(std::slice::from_ref(&host_data))?;

    let entries = reference
        .as_object()
        .ok_or("SNP reference is not an object")?;
    if entries.is_empty() {
        return Err("signed SNP reference has no vCPU entries".into());
    }
    let observed = hex::encode(claims.measurement);
    let mut last_error = String::new();
    for (model, expected) in entries {
        let Some(expected) = hex_string(expected, 96) else {
            return Err(format!(
                "SNP reference for {model:?} is not a 96-char hex value"
            ));
        };
        let row = compared("measurement", &observed, &expected);
        if row.matches_reference {
            return Ok(ReferenceMatch {
                tee: "sev",
                release_version: manifest.podvm_version.clone(),
                workload_id: manifest.workload_id.clone(),
                reference: model.clone(),
                compared: vec![host_data, row],
            });
        }
        last_error = format!("{model}: expected {expected}");
    }
    Err(format!(
        "SNP launch measurement {observed} matches no signed {}/{} reference ({last_error})",
        manifest.workload_id, manifest.podvm_version
    ))
}

pub struct NvidiaClaims<'a> {
    pub claims_version: Option<&'a str>,
    pub overall_result: bool,
    pub submod_set_consistent: bool,
    pub gpus: &'a [GpuAppraisal],
}

/// Native mirror of Trustbase `nvidia/policy.rego` (`allow`). The per-GPU NRAS claims it lists
/// are already enforced by the shared `nvidia::eat` appraisal.
pub fn nvidia_allow(
    measurements: &Value,
    manifest: &PodManifest,
    claims: &NvidiaClaims<'_>,
) -> Result<ReferenceMatch, String> {
    schema_version_is_one(measurements)?;
    let workload = workload(measurements, manifest)?;
    let _release = release(workload, manifest)?;
    initdata_not_revoked(measurements, workload)?;
    if claims.claims_version != Some("3.0") {
        return Err(format!(
            "overall x-nvidia-ver is {:?}, not \"3.0\"",
            claims.claims_version
        ));
    }
    if !claims.overall_result {
        return Err("x-nvidia-overall-att-result is not true".into());
    }
    if !claims.submod_set_consistent {
        return Err("detached GPU claim set differs from the signed overall submods".into());
    }
    if claims.gpus.is_empty() {
        return Err("no GPU claims".into());
    }
    let mut ueids = std::collections::BTreeSet::new();
    for gpu in claims.gpus {
        if !gpu.jwt_valid || !gpu.nonce_matches {
            return Err(format!("{}: token or nonce not verified", gpu.module));
        }
        if !gpu.measres_success {
            return Err(format!("{}: measres is not success", gpu.module));
        }
        if !gpu.failures.is_empty() || !gpu.gaps.is_empty() {
            return Err(format!(
                "{}: {}",
                gpu.module,
                gpu.failures
                    .iter()
                    .chain(&gpu.gaps)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        let ueid = gpu
            .ueid
            .as_deref()
            .map(str::trim)
            .filter(|ueid| !ueid.is_empty())
            .ok_or_else(|| format!("{}: UEID is blank", gpu.module))?;
        if !ueids.insert(ueid.to_string()) {
            return Err(format!("{} duplicates another GPU UEID", gpu.module));
        }
    }
    Ok(ReferenceMatch {
        tee: "nvidia",
        release_version: manifest.podvm_version.clone(),
        workload_id: manifest.workload_id.clone(),
        reference: format!("{} NVIDIA GPUs", claims.gpus.len()),
        compared: vec![],
    })
}

/// A pin mismatch is `incomplete` (not failed, not pass) with both hashes recorded.
pub fn policy_currency_checks(
    provenance: Option<&TrustbaseProvenance>,
    observed: &BTreeMap<String, String>,
    pins: &TrustbasePins,
) -> Vec<PremAssuranceCheck> {
    let mut checks = Vec::new();
    for (name, pin) in &pins.policies {
        let url = trustbase_url_for(&pin.subject);
        let observed_hash = observed
            .get(&pin.subject)
            .or_else(|| observed.get(pin.subject.trim_start_matches('/')))
            .cloned();
        let authenticated = provenance.is_some_and(|provenance| {
            provenance
                .files
                .iter()
                .any(|file| same_subject_path(&file.path, &pin.subject) && file.matches_subject)
        });
        let (status, reason) = match (&observed_hash, authenticated) {
            (Some(hash), true) if hash.eq_ignore_ascii_case(&pin.sha256) => (
                "verified",
                format!("{url}: signed policy matches pinned SHA-256 {hash}"),
            ),
            (Some(hash), true) => (
                "incomplete",
                format!(
                    "{url}: signed policy drift; pinned SHA-256 {}, observed SHA-256 {hash}; native mirror of pinned policy remains in force",
                    pin.sha256
                ),
            ),
            (Some(hash), false) => (
                "incomplete",
                format!(
                    "{url}: fetched SHA-256 {hash} is not bound to a verified Trustbase bundle; pinned SHA-256 {}",
                    pin.sha256
                ),
            ),
            (None, _) => (
                "incomplete",
                format!("{url}: policy unavailable this run; pinned SHA-256 {}", pin.sha256),
            ),
        };
        checks.push(PremAssuranceCheck {
            check: format!("upstream_policy_currency_{name}"),
            status: status.into(),
            reason,
            evidence_urls: vec![url],
            pinned_sha256: Some(pin.sha256.clone()),
            observed_sha256: observed_hash,
        });
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_tags_follow_reticle_semver_caret_one() {
        for tag in ["v1.0.0", "v1.1.11", "v1.99.1234"] {
            assert!(is_v1_release_tag(tag), "{tag}");
        }
        for tag in [
            "v2.0.0",
            "v0.9.0",
            "v1.1",
            "v1.1.11-rc1",
            "v1.x.1",
            "main",
            "1.1.11",
            "v01.1.1",
            "v1.01.1",
        ] {
            assert!(!is_v1_release_tag(tag), "{tag}");
        }
    }

    #[test]
    fn subject_paths_match_with_or_without_the_leading_slash() {
        assert!(same_subject_path("/tdx/policy.rego", "tdx/policy.rego"));
        assert!(same_subject_path("measurements.json", "/measurements.json"));
        assert!(!same_subject_path("/sev/policy.rego", "/tdx/policy.rego"));
    }
}
