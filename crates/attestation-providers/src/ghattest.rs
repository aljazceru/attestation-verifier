//! GitHub build-attestation provenance for digest-pinned compose images.
//!
//! Known gap: the pinned `sigstore` crate does not check the Merkle inclusion proof or the
//! signed entry timestamp, so Rekor inclusion is not claimed.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use futures_util::StreamExt;

use crate::error::VerifyError;
use crate::policy::{ImageProvenancePolicy, ImageProvenanceRule};

const PROVENANCE_RESOLVE_TIMEOUT: Duration = Duration::from_secs(25);

/// `NotVerified` is permanent and cached. `Lookup` is transient and never cached.
#[derive(Debug, Clone)]
pub enum AttestationError {
    NotVerified { reason: String },
    Lookup { reason: String },
}

impl std::fmt::Display for AttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotVerified { reason } => write!(f, "no verified attestation: {reason}"),
            Self::Lookup { reason } => write!(f, "attestation lookup failed: {reason}"),
        }
    }
}

impl std::error::Error for AttestationError {}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AttestationProvenance {
    pub source_repository: String,
    pub source_commit: String,
    pub workflow: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_environment: Option<String>,
    pub commit_certified: bool,
}

#[allow(async_fn_in_trait)]
pub trait AttestationLookup {
    async fn fetch_attestations(
        &self,
        github_repository: &str,
        digest: &str,
    ) -> Result<Vec<serde_json::Value>, AttestationError>;

    /// `None` when the served bytes do not hash to the image's digest.
    async fn fetch_manifest(
        &self,
        image: &crate::registry::ImageDigestRef,
    ) -> Result<Option<Vec<u8>>, AttestationError>;

    async fn verify_bundle(
        &self,
        bundle: &serde_json::Value,
        manifest: &[u8],
        identity: &str,
    ) -> Result<(), AttestationError>;
}

pub struct GithubAttestationApi {
    client: reqwest::Client,
}

impl GithubAttestationApi {
    pub fn new() -> Result<Self, VerifyError> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            // Token-bearing API fetches never redirect.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| VerifyError::Network {
                reason: e.to_string(),
            })?;
        Ok(Self { client })
    }
}

impl AttestationLookup for GithubAttestationApi {
    async fn fetch_attestations(
        &self,
        github_repository: &str,
        digest: &str,
    ) -> Result<Vec<serde_json::Value>, AttestationError> {
        let url = format!(
            "https://api.github.com/repos/{github_repository}/attestations/sha256:{digest}"
        );
        let token = crate::tinfoil::ambient_github_token();
        let json =
            crate::tinfoil::fetch_github_json_cached(&self.client, &url, token.as_deref(), None)
                .await
                .map_err(|e| AttestationError::Lookup {
                    reason: e.to_string(),
                })?;
        Ok(json
            .get("attestations")
            .and_then(|a| a.as_array())
            .map(|atts| {
                atts.iter()
                    .filter_map(|att| att.get("bundle").cloned())
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn fetch_manifest(
        &self,
        image: &crate::registry::ImageDigestRef,
    ) -> Result<Option<Vec<u8>>, AttestationError> {
        crate::registry::fetch_manifest_bytes(&self.client, image, "source-provenance-manifest")
            .await
            .map_err(|e| AttestationError::Lookup {
                reason: e.to_string(),
            })
    }

    async fn verify_bundle(
        &self,
        bundle: &serde_json::Value,
        manifest: &[u8],
        identity: &str,
    ) -> Result<(), AttestationError> {
        let sigstore_json =
            serde_json::to_vec(bundle).map_err(|e| AttestationError::NotVerified {
                reason: format!("attestation bundle re-encode failed: {e}"),
            })?;
        let verified = crate::c8s::verify_release_signature(manifest, &sigstore_json, identity)
            .await
            .map_err(|e| match e {
                VerifyError::Decode { reason } => AttestationError::NotVerified { reason },
                other => AttestationError::Lookup {
                    reason: other.to_string(),
                },
            })?;
        verified.map_err(|reason| AttestationError::NotVerified {
            reason: format!("Sigstore verifier rejected the bundle: {reason}"),
        })
    }
}

/// Keyed by repository, workflow, signer workflow, git ref and digest: two rules that share a
/// signing repository but pin differently must never reuse each other's result.
type AttestationProvenanceCache =
    Mutex<HashMap<String, Arc<Result<AttestationProvenance, AttestationError>>>>;
static ATTESTATION_PROVENANCE_CACHE: LazyLock<AttestationProvenanceCache> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

async fn verify_github_attestation(
    parsed: &crate::registry::ImageDigestRef,
    rule: &ImageProvenanceRule,
    lookup: &impl AttestationLookup,
) -> Result<AttestationProvenance, AttestationError> {
    let cache_key = format!(
        "{}|{}|{}|{}@{}",
        rule.github_repository,
        rule.workflow,
        rule.signer_workflow.as_deref().unwrap_or(""),
        rule.git_ref,
        parsed.digest
    );
    if let Some(cached) = ATTESTATION_PROVENANCE_CACHE
        .lock()
        .ok()
        .and_then(|cache| cache.get(&cache_key).cloned())
    {
        return (*cached).clone();
    }

    let outcome = verify_with_lookup(parsed, rule, lookup).await;
    if !matches!(outcome, Err(AttestationError::Lookup { .. })) {
        if let Ok(mut cache) = ATTESTATION_PROVENANCE_CACHE.lock() {
            if cache.len() >= 128 {
                cache.clear();
            }
            cache.insert(cache_key, Arc::new(outcome.clone()));
        }
    }
    outcome
}

async fn verify_with_lookup(
    parsed: &crate::registry::ImageDigestRef,
    rule: &ImageProvenanceRule,
    lookup: &impl AttestationLookup,
) -> Result<AttestationProvenance, AttestationError> {
    let image_ref = format!("{}@{}", parsed.repository, parsed.digest);
    let digest = parsed.digest.trim_start_matches("sha256:");
    let bundles = lookup
        .fetch_attestations(&rule.github_repository, digest)
        .await?;
    if bundles.is_empty() {
        return Err(AttestationError::NotVerified {
            reason: format!("no attestation with a usable DSSE statement for {image_ref}"),
        });
    }
    // `sigstore` 0.14 cannot verify against a precomputed digest, so the manifest bytes the
    // digest addresses are fetched and hashed through the verifier.
    let manifest = lookup.fetch_manifest(parsed).await?;
    let mut rejection: Option<String> = None;
    for bundle in &bundles {
        let Some(statement) = dsse_statement(bundle) else {
            continue;
        };
        if !crate::tinfoil::dsse_subject_digest_matches(&statement, digest) {
            rejection = Some("statement subject does not match the image digest".to_string());
            continue;
        }
        let Some(manifest) = manifest.as_deref() else {
            rejection = Some("registry manifest bytes do not match the image digest".to_string());
            continue;
        };
        let path = statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"]
            ["path"]
            .as_str()
            .unwrap_or_default();
        let Some(identity) = rule.identity_for_statement(path) else {
            rejection = Some(format!(
                "statement workflow {path} is not covered by {}",
                rule.workflow
            ));
            continue;
        };
        if let Err(verified) = lookup.verify_bundle(bundle, manifest, &identity).await {
            match verified {
                // A digest can carry several attestations: one rejection does not end the search.
                AttestationError::NotVerified { reason } => {
                    rejection = Some(reason);
                    continue;
                }
                lookup_err => return Err(lookup_err),
            }
        }
        match provenance_from_statement(&statement, rule, &identity) {
            Ok(provenance) => match with_certificate_claims(provenance, bundle) {
                Ok(provenance) => return Ok(provenance),
                Err(reason) => rejection = Some(reason),
            },
            Err(AttestationError::NotVerified { reason }) => rejection = Some(reason),
            Err(lookup_err) => return Err(lookup_err),
        }
    }
    Err(AttestationError::NotVerified {
        reason: rejection.unwrap_or_else(|| {
            format!("no attestation with a usable DSSE statement for {image_ref}")
        }),
    })
}

pub(crate) async fn verify_file_attestation(
    artifact: &[u8],
    rule: &ImageProvenanceRule,
    lookup: &impl AttestationLookup,
) -> Result<AttestationProvenance, AttestationError> {
    use sha2::Digest;

    struct KnownBytes<'a, L>(&'a L, &'a [u8]);
    impl<L: AttestationLookup> AttestationLookup for KnownBytes<'_, L> {
        async fn fetch_attestations(
            &self,
            github_repository: &str,
            digest: &str,
        ) -> Result<Vec<serde_json::Value>, AttestationError> {
            self.0.fetch_attestations(github_repository, digest).await
        }
        async fn fetch_manifest(
            &self,
            _image: &crate::registry::ImageDigestRef,
        ) -> Result<Option<Vec<u8>>, AttestationError> {
            Ok(Some(self.1.to_vec()))
        }
        async fn verify_bundle(
            &self,
            bundle: &serde_json::Value,
            manifest: &[u8],
            identity: &str,
        ) -> Result<(), AttestationError> {
            self.0.verify_bundle(bundle, manifest, identity).await
        }
    }

    let parsed = crate::registry::ImageDigestRef {
        registry: "github.com".to_string(),
        repository: rule.image_repository.clone(),
        digest: format!("sha256:{}", hex::encode(sha2::Sha256::digest(artifact))),
    };
    verify_with_lookup(&parsed, rule, &KnownBytes(lookup, artifact)).await
}

fn dsse_statement(bundle: &serde_json::Value) -> Option<serde_json::Value> {
    let payload = bundle.pointer("/dsseEnvelope/payload")?.as_str()?;
    let bytes = B64.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Fulcio's "Runner Environment" and "Source Repository Digest" claims.
const FULCIO_RUNNER_ENVIRONMENT: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 11];
const FULCIO_SOURCE_DIGEST: &[u64] = &[1, 3, 6, 1, 4, 1, 57264, 1, 13];

/// The workflow writes the statement; GitHub's identity service fills in the certificate. Where both
/// name the source commit they must agree.
fn with_certificate_claims(
    mut provenance: AttestationProvenance,
    bundle: &serde_json::Value,
) -> Result<AttestationProvenance, String> {
    match crate::tinfoil::bundle_fulcio_string(bundle, FULCIO_SOURCE_DIGEST) {
        Some(commit) if commit != provenance.source_commit => {
            return Err(format!(
                "statement source commit {} is not the certificate's {commit}",
                provenance.source_commit
            ))
        }
        certified => provenance.commit_certified = certified.is_some(),
    }
    provenance.runner_environment =
        crate::tinfoil::bundle_fulcio_string(bundle, FULCIO_RUNNER_ENVIRONMENT);
    Ok(provenance)
}

/// The statement's bundle must already have verified under `identity`.
fn provenance_from_statement(
    statement: &serde_json::Value,
    rule: &ImageProvenanceRule,
    identity: &str,
) -> Result<AttestationProvenance, AttestationError> {
    let not_verified = |reason: String| AttestationError::NotVerified { reason };
    if statement["predicateType"].as_str() != Some("https://slsa.dev/provenance/v1") {
        return Err(not_verified(format!(
            "unsupported predicateType {:?}",
            statement["predicateType"]
        )));
    }
    let workflow = &statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"];
    let repository = workflow["repository"].as_str().unwrap_or_default();
    if repository != format!("https://github.com/{}", rule.github_repository) {
        return Err(not_verified(format!(
            "statement repository {repository} is not {}",
            rule.github_repository
        )));
    }
    let path = workflow["path"].as_str().unwrap_or_default();
    let git_ref = workflow["ref"].as_str().unwrap_or_default();
    let builder = statement["predicate"]["runDetails"]["builder"]["id"]
        .as_str()
        .unwrap_or_default();
    if git_ref != rule.git_ref {
        return Err(not_verified(format!(
            "statement ref {git_ref} is not the pinned {}",
            rule.git_ref
        )));
    }
    if rule.identity_for_statement(path).as_deref() != Some(identity) {
        return Err(not_verified(format!(
            "statement workflow {path} is not covered by {}",
            rule.workflow
        )));
    }
    if builder != identity {
        return Err(not_verified(format!(
            "builder {builder} is not the pinned identity {identity}"
        )));
    }
    let commit = statement["predicate"]["buildDefinition"]["resolvedDependencies"]
        .as_array()
        .and_then(|deps| {
            deps.iter().find_map(|dep| {
                let uri = dep["uri"].as_str()?;
                if uri == format!("git+{repository}@{git_ref}") {
                    dep["digest"]["gitCommit"].as_str()
                } else {
                    None
                }
            })
        })
        .filter(|commit| commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| not_verified("statement names no source commit".to_string()))?;
    Ok(AttestationProvenance {
        source_repository: rule.github_repository.clone(),
        source_commit: commit.to_string(),
        workflow: builder.to_string(),
        runner_environment: None,
        commit_certified: false,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceBasis {
    Signed,
    ReviewedDigest,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ComposeImageProvenance {
    pub image: String,
    pub basis: Option<ProvenanceBasis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ComposeImagesProvenance {
    pub images: Vec<ComposeImageProvenance>,
    pub signed: Vec<String>,
    pub reviewed_digest: Vec<String>,
    pub uncovered: Vec<String>,
    pub all_covered: bool,
}

impl ComposeImagesProvenance {
    pub(crate) fn from_images(images: Vec<ComposeImageProvenance>) -> Self {
        let mut report = Self {
            signed: Vec::new(),
            reviewed_digest: Vec::new(),
            uncovered: Vec::new(),
            all_covered: true,
            images,
        };
        for entry in &report.images {
            match entry.basis {
                Some(ProvenanceBasis::Signed) => report.signed.push(entry.image.clone()),
                Some(ProvenanceBasis::ReviewedDigest) => {
                    report.reviewed_digest.push(entry.image.clone())
                }
                None => {
                    report.uncovered.push(entry.image.clone());
                    report.all_covered = false;
                }
            }
        }
        report
    }
}

pub async fn resolve_compose_image_provenance(
    compose_images: &[String],
    policy: &ImageProvenancePolicy,
) -> ComposeImagesProvenance {
    let api = GithubAttestationApi::new().ok();
    resolve_compose_image_provenance_with(
        compose_images,
        policy,
        api.as_ref(),
        PROVENANCE_RESOLVE_TIMEOUT,
    )
    .await
}

pub(crate) async fn resolve_compose_image_provenance_with(
    compose_images: &[String],
    policy: &ImageProvenancePolicy,
    lookup: Option<&impl AttestationLookup>,
    bound: Duration,
) -> ComposeImagesProvenance {
    let mut seen = HashMap::new();
    let mut unique: Vec<String> = Vec::new();
    for raw_image in compose_images {
        let image = crate::registry::clean_image_ref(raw_image);
        let key = crate::registry::parse_image_digest_ref(&image)
            .map(|parsed| format!("{}@{}", parsed.repository, parsed.digest))
            .unwrap_or_else(|_| image.clone());
        if seen.insert(key, ()).is_none() {
            unique.push(image);
        }
    }

    let mut pending = Box::pin(
        futures_util::stream::iter(unique.iter().enumerate().map(
            move |(index, image)| async move { (index, resolve_one(image, policy, lookup).await) },
        ))
        .buffer_unordered(4),
    );
    let mut resolved: Vec<Option<ComposeImageProvenance>> =
        std::iter::repeat_with(|| None).take(unique.len()).collect();
    let timed_out = tokio::time::timeout(bound, async {
        while let Some((index, entry)) = pending.next().await {
            resolved[index] = Some(entry);
        }
    })
    .await
    .is_err();
    let images = resolved
        .into_iter()
        .zip(unique.iter())
        .map(|(entry, image)| {
            entry.unwrap_or_else(|| ComposeImageProvenance {
                image: image.clone(),
                basis: None,
                repository: None,
                commit: None,
                workflow: None,
                note: None,
                reason: Some(if timed_out {
                    "provenance lookup timed out".to_string()
                } else {
                    "provenance lookup was interrupted".to_string()
                }),
            })
        })
        .collect();
    ComposeImagesProvenance::from_images(images)
}

async fn resolve_one(
    image: &str,
    policy: &ImageProvenancePolicy,
    lookup: Option<&impl AttestationLookup>,
) -> ComposeImageProvenance {
    let mut entry = ComposeImageProvenance {
        image: image.to_string(),
        basis: None,
        repository: None,
        commit: None,
        workflow: None,
        note: None,
        reason: None,
    };
    let parsed = match crate::registry::parse_image_digest_ref(image) {
        Ok(parsed) => parsed,
        Err(e) => {
            entry.reason = Some(format!("image is not pinned by sha256 digest: {e}"));
            return entry;
        }
    };
    let digest = parsed.digest.trim_start_matches("sha256:");

    // The reviewed-digest allowlist applies only to images no rule covers, so it can never mask
    // a failing attestation.
    if let Some(rule) = policy.attestation_rule_for(&parsed.repository) {
        entry.reason = match lookup {
            Some(lookup) => match verify_github_attestation(&parsed, rule, lookup).await {
                Ok(provenance) => {
                    entry.basis = Some(ProvenanceBasis::Signed);
                    entry.repository = Some(provenance.source_repository);
                    entry.commit = Some(provenance.source_commit);
                    entry.workflow = Some(provenance.workflow);
                    return entry;
                }
                Err(error) => Some(error.to_string()),
            },
            None => Some("GitHub attestation API client unavailable".to_string()),
        };
        return entry;
    }

    if let Some(reviewed) = policy.reviewed_digest_for(&parsed.repository, digest) {
        entry.basis = Some(ProvenanceBasis::ReviewedDigest);
        entry.note = Some(format!(
            "reviewed by {} (entry added {})",
            reviewed.reviewed_by, reviewed.added_on
        ));
        return entry;
    }

    entry.reason = Some(format!(
        "image {} is not covered by an attestation rule or a reviewed digest",
        parsed.repository
    ));
    entry
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// GitHub's answer for `nearaidev/compose-manager@sha256:ae4332fd…`, captured 2026-11-26.
    const NEARAI_ATTESTATIONS: &str =
        include_str!("../tests/fixtures/ghattest/nearai-compose-manager-attestations.json");

    const LIVE_DIGEST: &str = "ae4332fdb0bfccf6410bc153a58d0b72a596a989cbb98fd5b6461fe32e079814";
    const CERTBOT_IMAGE: &str =
        "certbot/dns-cloudflare@sha256:742dbd2e61c8709b930712c38958386c3cb3928e09eeb1f1e490600c127e2edb";

    fn live_bundle() -> serde_json::Value {
        let json: serde_json::Value =
            serde_json::from_str(NEARAI_ATTESTATIONS).expect("fixture parses");
        json["attestations"][0]["bundle"].clone()
    }

    fn statement() -> serde_json::Value {
        dsse_statement(&live_bundle()).expect("fixture bundle has a DSSE statement")
    }

    fn identity_for(rule: &ImageProvenanceRule) -> String {
        format!(
            "https://github.com/{}/{}@{}",
            rule.github_repository, rule.workflow, rule.git_ref
        )
    }

    #[test]
    fn recorded_statement_subjects_the_image_digest_and_workflow() {
        let statement = statement();
        assert!(crate::tinfoil::dsse_subject_digest_matches(
            &statement,
            LIVE_DIGEST
        ));
        assert_eq!(
            statement["predicateType"].as_str(),
            Some("https://slsa.dev/provenance/v1")
        );
        assert_eq!(
            statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"]["path"]
                .as_str(),
            Some(".github/workflows/build.yml")
        );
        let policy = ImageProvenancePolicy::default();
        let rule = policy
            .attestation_rule_for("nearaidev/compose-manager")
            .unwrap();
        let provenance = provenance_from_statement(&statement, rule, &identity_for(rule)).unwrap();
        assert_eq!(provenance.source_repository, "nearai/compose-manager");
        assert_eq!(
            provenance.source_commit,
            "77abaec8bd6822462714855e1a39c33bf0ff542d"
        );
        assert_eq!(
            provenance.workflow,
            "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master"
        );
    }

    #[test]
    fn wrong_workflow_identity_is_not_verified() {
        let policy = ImageProvenancePolicy::default();
        let rule = policy
            .attestation_rule_for("nearaidev/compose-manager")
            .unwrap();

        let mut other_workflow = statement();
        other_workflow["predicate"]["runDetails"]["builder"]["id"] = serde_json::json!(
            "https://github.com/nearai/compose-manager/.github/workflows/other.yml@refs/heads/master"
        );
        assert!(matches!(
            provenance_from_statement(&other_workflow, rule, &identity_for(rule)),
            Err(AttestationError::NotVerified { .. })
        ));

        let mut wrong_ref = statement();
        wrong_ref["predicate"]["buildDefinition"]["externalParameters"]["workflow"]["ref"] =
            serde_json::json!("refs/heads/dev");
        assert!(matches!(
            provenance_from_statement(&wrong_ref, rule, &identity_for(rule)),
            Err(AttestationError::NotVerified { .. })
        ));
    }

    fn bundle_with_statement(statement: &serde_json::Value) -> serde_json::Value {
        let mut bundle = live_bundle();
        bundle["dsseEnvelope"]["payload"] =
            serde_json::json!(B64.encode(serde_json::to_vec(statement).unwrap()));
        bundle
    }

    struct StubLookup {
        fetch_calls: Cell<usize>,
        bundles: Vec<serde_json::Value>,
        resubject: bool,
        manifest: Option<Vec<u8>>,
        verify: bool,
        reject_first_bundle: bool,
        verify_calls: Cell<usize>,
        fail_fetch: bool,
        hang: bool,
        verify_identity: Option<&'static str>,
    }

    impl StubLookup {
        fn signed() -> Self {
            Self {
                fetch_calls: Cell::new(0),
                bundles: vec![live_bundle()],
                resubject: true,
                manifest: Some(b"manifest".to_vec()),
                verify: true,
                reject_first_bundle: false,
                verify_calls: Cell::new(0),
                fail_fetch: false,
                hang: false,
                verify_identity: None,
            }
        }
    }

    impl AttestationLookup for StubLookup {
        async fn fetch_attestations(
            &self,
            _github_repository: &str,
            digest: &str,
        ) -> Result<Vec<serde_json::Value>, AttestationError> {
            self.fetch_calls.set(self.fetch_calls.get() + 1);
            if self.hang {
                std::future::pending::<()>().await;
            }
            if self.fail_fetch {
                return Err(AttestationError::Lookup {
                    reason: "stub lookup failure".to_string(),
                });
            }
            if !self.resubject {
                return Ok(self.bundles.clone());
            }
            Ok(self
                .bundles
                .iter()
                .filter_map(|bundle| {
                    let mut bundle = bundle.clone();
                    let payload = bundle.pointer("/dsseEnvelope/payload")?.as_str()?;
                    let mut statement: serde_json::Value =
                        serde_json::from_slice(&B64.decode(payload).ok()?).ok()?;
                    for subject in statement["subject"].as_array_mut()? {
                        subject["digest"]["sha256"] = serde_json::json!(digest);
                    }
                    bundle["dsseEnvelope"]["payload"] =
                        serde_json::json!(B64.encode(serde_json::to_vec(&statement).ok()?));
                    Some(bundle)
                })
                .collect())
        }

        async fn fetch_manifest(
            &self,
            _image: &crate::registry::ImageDigestRef,
        ) -> Result<Option<Vec<u8>>, AttestationError> {
            Ok(self.manifest.clone())
        }

        async fn verify_bundle(
            &self,
            _bundle: &serde_json::Value,
            _manifest: &[u8],
            _identity: &str,
        ) -> Result<(), AttestationError> {
            let call = self.verify_calls.get();
            self.verify_calls.set(call + 1);
            if !self.verify || (self.reject_first_bundle && call == 0) {
                return Err(AttestationError::NotVerified {
                    reason: "stub: bundle signature does not verify".to_string(),
                });
            }
            if let Some(needle) = self.verify_identity {
                if !_identity.contains(needle) {
                    return Err(AttestationError::NotVerified {
                        reason: format!("stub: identity {_identity} is not pinned"),
                    });
                }
            }
            Ok(())
        }
    }

    /// Distinct digests keep the process-global result cache disjoint between tests.
    fn synthetic_digest(seed: u8) -> String {
        format!("{seed:02x}{}", "cd".repeat(31))
    }

    async fn resolve(
        images: &[String],
        policy: &ImageProvenancePolicy,
        lookup: &impl AttestationLookup,
    ) -> ComposeImagesProvenance {
        resolve_compose_image_provenance_with(
            images,
            policy,
            Some(lookup),
            PROVENANCE_RESOLVE_TIMEOUT,
        )
        .await
    }

    fn nearai_rule() -> ImageProvenanceRule {
        ImageProvenancePolicy::default()
            .attestation_rule_for("nearaidev/compose-manager")
            .expect("compose-manager is attested")
            .clone()
    }

    #[tokio::test]
    async fn verified_attestation_is_cached_once_per_digest() {
        let digest = synthetic_digest(0x11);
        let parsed = crate::registry::parse_image_digest_ref(&format!(
            "nearaidev/compose-manager@sha256:{digest}"
        ))
        .unwrap();
        let lookup = StubLookup::signed();
        let rule = nearai_rule();
        for _ in 0..2 {
            let provenance = verify_github_attestation(&parsed, &rule, &lookup)
                .await
                .expect("verified attestation produces provenance");
            assert_eq!(provenance.source_repository, "nearai/compose-manager");
            assert_eq!(
                provenance.source_commit,
                "77abaec8bd6822462714855e1a39c33bf0ff542d"
            );
        }
        assert_eq!(
            lookup.fetch_calls.get(),
            1,
            "second answer comes from the cache"
        );
    }

    #[tokio::test]
    async fn compose_provenance_reports_signed_reviewed_and_uncovered() {
        let digest = synthetic_digest(0x22);
        let images = vec![
            format!("nearaidev/compose-manager@sha256:{digest}"),
            CERTBOT_IMAGE.to_string(),
            format!("unrelated/image@sha256:{}", synthetic_digest(0x33)),
        ];
        let lookup = StubLookup::signed();
        let mut policy = ImageProvenancePolicy::default();
        policy
            .reviewed_digests
            .push(crate::policy::ReviewedImageDigest {
                image: "certbot/dns-cloudflare".to_string(),
                digest: CERTBOT_IMAGE
                    .split_once("@sha256:")
                    .map(|(_, d)| d)
                    .unwrap()
                    .to_string(),
                reviewed_by: "test".to_string(),
                added_on: "2026-11-26".to_string(),
            });
        let report = resolve(&images, &policy, &lookup).await;

        assert_eq!(report.signed, vec![images[0].clone()]);
        assert_eq!(report.reviewed_digest, vec![CERTBOT_IMAGE.to_string()]);
        assert_eq!(report.uncovered, vec![images[2].clone()]);
        assert!(!report.all_covered);
        assert_eq!(report.images[0].basis, Some(ProvenanceBasis::Signed));
        assert_eq!(
            report.images[0].commit.as_deref(),
            Some("77abaec8bd6822462714855e1a39c33bf0ff542d")
        );
        assert_eq!(
            report.images[1].basis,
            Some(ProvenanceBasis::ReviewedDigest)
        );
        assert!(
            report.images[2]
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("unrelated/image")),
            "the uncovered image is named"
        );
    }

    #[tokio::test]
    async fn allowlisted_image_at_another_digest_is_uncovered() {
        let image = format!("certbot/dns-cloudflare@sha256:{}", synthetic_digest(0x44));
        let lookup = StubLookup::signed();
        let policy = ImageProvenancePolicy::default();
        let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
        assert_eq!(report.uncovered, vec![image]);
        assert_eq!(report.images[0].basis, None);
    }

    #[tokio::test]
    async fn failing_attestation_overrides_the_allowlist() {
        let digest = synthetic_digest(0x66);
        let mut policy = ImageProvenancePolicy::default();
        policy
            .reviewed_digests
            .push(crate::policy::ReviewedImageDigest {
                image: "nearaidev/compose-manager".to_string(),
                digest: format!("sha256:{digest}"),
                reviewed_by: "test".to_string(),
                added_on: "2026-11-26".to_string(),
            });
        let image = format!("nearaidev/compose-manager@sha256:{digest}");
        let lookup = StubLookup {
            fail_fetch: true,
            ..StubLookup::signed()
        };
        let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
        assert_eq!(report.uncovered, vec![image]);
        assert!(report.reviewed_digest.is_empty());
        assert_eq!(report.images[0].basis, None);
        assert!(report.images[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("stub lookup failure")));
    }

    #[tokio::test]
    async fn subject_digest_mismatch_is_uncovered() {
        let digest = synthetic_digest(0x77);
        let image = format!("nearaidev/compose-manager@sha256:{digest}");
        let lookup = StubLookup {
            resubject: false,
            ..StubLookup::signed()
        };
        let policy = ImageProvenancePolicy::default();
        let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
        assert_eq!(report.uncovered, vec![image]);
        assert!(report.images[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("subject")));
    }

    #[tokio::test]
    async fn manifest_mismatch_is_uncovered() {
        let digest = synthetic_digest(0x88);
        let image = format!("nearaidev/compose-manager@sha256:{digest}");
        let lookup = StubLookup {
            manifest: None,
            ..StubLookup::signed()
        };
        let policy = ImageProvenancePolicy::default();
        let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
        assert_eq!(report.uncovered, vec![image]);
        assert!(report.images[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("manifest")));
    }

    #[tokio::test]
    async fn bundle_that_does_not_verify_is_uncovered() {
        let digest = synthetic_digest(0x99);
        let image = format!("nearaidev/compose-manager@sha256:{digest}");
        let lookup = StubLookup {
            verify: false,
            ..StubLookup::signed()
        };
        let policy = ImageProvenancePolicy::default();
        let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
        assert_eq!(report.uncovered, vec![image]);
        assert!(report.images[0]
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("does not verify")));
    }

    #[tokio::test]
    async fn rejected_first_bundle_does_not_hide_a_verified_second() {
        let digest = synthetic_digest(0x98);
        let image = format!("nearaidev/compose-manager@sha256:{digest}");
        let lookup = StubLookup {
            bundles: vec![live_bundle(), live_bundle()],
            reject_first_bundle: true,
            ..StubLookup::signed()
        };
        let policy = ImageProvenancePolicy::default();
        let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
        assert_eq!(report.signed, vec![image]);
        assert_eq!(lookup.verify_calls.get(), 2);
    }

    #[tokio::test]
    async fn empty_attestation_list_is_uncovered() {
        let digest = synthetic_digest(0xAA);
        let image = format!("nearaidev/compose-manager@sha256:{digest}");
        let lookup = StubLookup {
            bundles: Vec::new(),
            ..StubLookup::signed()
        };
        let policy = ImageProvenancePolicy::default();
        let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
        assert_eq!(report.uncovered, vec![image]);
        assert_eq!(report.images[0].basis, None);
    }

    #[tokio::test]
    async fn image_not_digest_pinned_is_uncovered() {
        for image in [
            "nearaidev/compose-manager:latest".to_string(),
            "certbot/dns-cloudflare".to_string(),
        ] {
            let lookup = StubLookup::signed();
            let policy = ImageProvenancePolicy::default();
            let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
            assert_eq!(report.uncovered, vec![image.clone()]);
            assert!(
                report.images[0]
                    .reason
                    .as_deref()
                    .is_some_and(|r| r.contains("not pinned by sha256 digest")),
                "{image} must name the missing digest pin"
            );
        }
    }

    #[tokio::test]
    async fn non_slsa_bundle_falls_through_to_valid_provenance() {
        let digest = synthetic_digest(0xBB);
        let image = format!("nearaidev/compose-manager@sha256:{digest}");
        let mut sbom_statement = statement();
        sbom_statement["predicateType"] = serde_json::json!("https://spdx.dev/Document");
        let lookup = StubLookup {
            bundles: vec![bundle_with_statement(&sbom_statement), live_bundle()],
            ..StubLookup::signed()
        };
        let policy = ImageProvenancePolicy::default();
        let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
        assert_eq!(report.signed, vec![image]);
        assert!(report.all_covered);
    }

    #[tokio::test]
    async fn hanging_lookup_times_out_uncovered() {
        let images = vec![
            format!(
                "nearaidev/compose-manager@sha256:{}",
                synthetic_digest(0xCC)
            ),
            CERTBOT_IMAGE.to_string(),
        ];
        let lookup = StubLookup {
            hang: true,
            ..StubLookup::signed()
        };
        let policy = ImageProvenancePolicy::default();
        let report =
            resolve_compose_image_provenance_with(&images, &policy, Some(&lookup), Duration::ZERO)
                .await;
        assert_eq!(report.images.len(), 2);
        assert_eq!(report.uncovered.len(), 2);
        assert!(!report.all_covered);
        let ruled = report
            .images
            .iter()
            .find(|entry| entry.image.starts_with("nearaidev/compose-manager"))
            .expect("the ruled image is reported");
        assert!(ruled
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("timed out")));
    }

    #[tokio::test]
    async fn lookup_failure_is_uncovered_not_cached() {
        let digest = synthetic_digest(0x55);
        let image = format!("nearaidev/compose-manager@sha256:{digest}");
        let lookup = StubLookup {
            fail_fetch: true,
            ..StubLookup::signed()
        };
        let policy = ImageProvenancePolicy::default();
        for _ in 0..2 {
            let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
            assert_eq!(report.uncovered, vec![image.clone()]);
            assert!(report.images[0]
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("stub lookup failure")));
        }
        assert_eq!(
            lookup.fetch_calls.get(),
            2,
            "transient failures are not cached"
        );
    }

    fn statement_for(rule: &ImageProvenanceRule) -> serde_json::Value {
        let path = rule.workflow.replace('*', "vllm-v0.34.0-pd-router-r2");
        let mut statement = statement();
        let workflow =
            &mut statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"];
        workflow["repository"] =
            serde_json::json!(format!("https://github.com/{}", rule.github_repository));
        workflow["path"] = serde_json::json!(path);
        workflow["ref"] = serde_json::json!(rule.git_ref);
        let signer = rule.signer_workflow.as_deref().unwrap_or(&path);
        statement["predicate"]["runDetails"]["builder"]["id"] = serde_json::json!(format!(
            "https://github.com/{}/{signer}@{}",
            rule.github_repository, rule.git_ref
        ));
        statement["predicate"]["buildDefinition"]["resolvedDependencies"][0]["uri"] =
            serde_json::json!(format!(
                "git+https://github.com/{}@{}",
                rule.github_repository, rule.git_ref
            ));
        statement
    }

    const COMPOSE_FILE_EXCERPT: &str =
        include_str!("../tests/fixtures/near/compose-prod-pack-small-models-excerpt.yaml");

    #[tokio::test]
    async fn compose_file_images_split_signed_and_uncovered() {
        use sha2::Digest;
        let expected_sha = hex::encode(sha2::Sha256::digest(COMPOSE_FILE_EXCERPT.as_bytes()));
        let (images, unpinned) = crate::venice::verify_compose_file_bytes(
            COMPOSE_FILE_EXCERPT.as_bytes(),
            &expected_sha,
        )
        .expect("the recorded compose file verifies");
        assert_eq!(unpinned, vec!["privacy-filter".to_string()]);

        let policy = ImageProvenancePolicy::default();
        let bundles = policy
            .attestation_rules
            .iter()
            .map(|rule| bundle_with_statement(&statement_for(rule)))
            .collect();
        let lookup = StubLookup {
            bundles,
            ..StubLookup::signed()
        };
        let report = resolve(&images, &policy, &lookup).await;

        assert_eq!(
            report.signed,
            vec![
                "nearaidev/vllm-proxy-rs@sha256:ed8537214f2c5cc5e3fba237c480162af9c298ee60a9b3cbdb68ba2c346d7bb4",
                "docker.io/nearaidev/vllm@sha256:1ed179af333e0bb2c5724858c7e68a6e268e0edd02ddb67f6105157287cd5c9a",
                "docker.io/nearaidev/sglang@sha256:2321e3c217f0757fe285187d28553183f051b8d1ceccb0deb6a7459c43ed3a45",
                "docker.io/nearaidev/sglang@sha256:0ca61f6ab34faafa41c220ff5eb64c7026b3ada16a87147a0d75680f91a14b50",
                "docker.io/nearaidev/sglang@sha256:da8d4e4b5ec667499b58a21e56050aae9bcfc4df9669b3ac27e2e20af033d681",
                "ghcr.io/astral-sh/uv@sha256:4f5d923c9dcea037f57bda425dd209f3ec643da2f0b74227f68d09dab0b3bb36",
                "docker.io/nearaidev/vllm@sha256:cc0066b599ab2d2c75a4b06ed7df4711cb181d110d5448dde894e17661e4c405",
                "docker.io/nearaidev/vllm@sha256:2d0f065eff326629b3e8938e36b1b31b1541b8b9b9c0f2ae85da68c12be20f05",
            ]
        );
        assert_eq!(
            report.uncovered,
            vec![
                "nvcr.io/nvidia/k8s/dcgm-exporter@sha256:ed594cf53fe6942e84b07b0740cdcbb249fa4b39cb21feeebf93881ae51f0b5e",
                "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc",
                "nginx@sha256:9e596d26590907ed433eb53c83c4016038025d4e004b15922786ba85c8957264",
                "curlimages/curl@sha256:d94d07ba9e7d6de898b6d96c1a072f6f8266c687af78a74f380087a0addf5d17",
            ]
        );
        assert!(!report.all_covered);
        assert!(report
            .images
            .iter()
            .filter(|entry| entry.basis.is_none())
            .all(|entry| entry.reason.is_some()));
    }

    #[tokio::test]
    async fn wildcard_publish_rule_matches_the_recorded_workflow() {
        let digest = synthetic_digest(0xDD);
        let image = format!("nearaidev/vllm@sha256:{digest}");
        let policy = ImageProvenancePolicy::default();
        let rule = policy
            .attestation_rule_for("nearaidev/vllm")
            .expect("one anchored vllm rule");
        assert!(rule
            .identity_for_statement(".github/workflows/publish-vllm-v0.34.0-pd-router-r2.yaml")
            .is_some());
        assert!(rule
            .identity_for_statement(".github/workflows/build.yml")
            .is_none());
        assert!(rule
            .identity_for_statement(".github/workflows/publish-a.yaml@refs/heads/x.yaml")
            .is_none());

        let lookup = StubLookup {
            bundles: vec![bundle_with_statement(&statement_for(rule))],
            verify_identity: Some("publish-vllm-v0.34.0-pd-router-r2"),
            ..StubLookup::signed()
        };
        let report = resolve(std::slice::from_ref(&image), &policy, &lookup).await;
        assert_eq!(report.signed, vec![image]);
        assert!(report.all_covered);
        assert!(report.images[0]
            .workflow
            .as_deref()
            .is_some_and(|w| w.contains("pd-router")));
    }

    /// GitHub's attestation for astral-sh/uv `python3.11-bookworm-slim`, captured 2026-11-26.
    #[test]
    fn recorded_uv_bundle_matches_the_rule_caller_and_signer() {
        let json: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/ghattest/astral-sh-uv-attestation.json"
        ))
        .unwrap();
        let bundle = &json["attestations"][0]["bundle"];
        let statement = dsse_statement(bundle).expect("fixture bundle has a DSSE statement");
        assert!(crate::tinfoil::dsse_subject_digest_matches(
            &statement,
            "4f5d923c9dcea037f57bda425dd209f3ec643da2f0b74227f68d09dab0b3bb36"
        ));
        let policy = ImageProvenancePolicy::default();
        let rule = policy.attestation_rule_for("astral-sh/uv").unwrap();

        let caller = statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"]
            ["path"]
            .as_str()
            .unwrap();
        assert_eq!(caller, ".github/workflows/release.yml");
        let builder = statement["predicate"]["runDetails"]["builder"]["id"]
            .as_str()
            .unwrap();
        let certificate = B64
            .decode(
                bundle
                    .pointer("/verificationMaterial/certificate/rawBytes")
                    .and_then(|raw| raw.as_str())
                    .unwrap(),
            )
            .unwrap();
        assert!(certificate
            .windows(builder.len())
            .any(|window| window == builder.as_bytes()));

        let identity = rule
            .identity_for_statement(caller)
            .expect("the caller satisfies the rule");
        assert_eq!(identity, builder);
        assert!(rule
            .identity_for_statement(".github/workflows/build-docker.yml")
            .is_none());
        let provenance = provenance_from_statement(&statement, rule, &identity).unwrap();
        assert_eq!(provenance.workflow, builder);
        assert_eq!(
            provenance.source_commit,
            "ea4560831e503c6ce34d18739476a71ac6e9a9de"
        );
    }

    #[tokio::test]
    #[ignore = "live network: GitHub API, registry, Sigstore TUF trust root"]
    async fn live_uv_attestation_verifies() {
        let api = GithubAttestationApi::new().unwrap();
        let parsed = crate::registry::parse_image_digest_ref(
            "ghcr.io/astral-sh/uv@sha256:4f5d923c9dcea037f57bda425dd209f3ec643da2f0b74227f68d09dab0b3bb36",
        )
        .unwrap();
        let policy = ImageProvenancePolicy::default();
        let rule = policy.attestation_rule_for("astral-sh/uv").unwrap();
        let provenance = verify_github_attestation(&parsed, rule, &api)
            .await
            .expect("live uv attestation verifies");
        assert_eq!(provenance.source_repository, "astral-sh/uv");
        assert_eq!(
            provenance.source_commit,
            "ea4560831e503c6ce34d18739476a71ac6e9a9de"
        );
    }

    struct MapleBundle;
    impl AttestationLookup for MapleBundle {
        async fn fetch_attestations(
            &self,
            _repository: &str,
            _digest: &str,
        ) -> Result<Vec<serde_json::Value>, AttestationError> {
            Ok(vec![serde_json::from_str(include_str!(
                "../tests/fixtures/maple/eif-build-attestation-901a1650.json"
            ))
            .unwrap()])
        }
        async fn fetch_manifest(
            &self,
            _image: &crate::registry::ImageDigestRef,
        ) -> Result<Option<Vec<u8>>, AttestationError> {
            unreachable!("a release file needs no registry")
        }
        async fn verify_bundle(
            &self,
            bundle: &serde_json::Value,
            manifest: &[u8],
            identity: &str,
        ) -> Result<(), AttestationError> {
            verify_offline(bundle, manifest, identity)
                .await
                .map_err(|reason| AttestationError::NotVerified { reason })
        }
    }

    #[tokio::test]
    async fn maple_running_pcrs_match_the_signed_release_build() {
        let pcrs = [(0, "422ed1b43837fc3acc0ce40dfb44378d1c90722b875e49b09b82de416d1dda4818305a19056e7829704b428520355bdf"), (1, "bc67af8ae9cb82a9d9e39f939e39294d7a3f03a4bc8d3b5a5ea3efa47e9ee23f35fa5a1d4f865bda8b5e0f64d1828ceb"), (2, "fb7fe92039521b877fb7570aae9cc6d481c7fcae1ff466c76219568f015b5e584045c57c6bbaf1a9eceebded41888ef6")].map(|(i, v)| (i, v.to_string()));
        let mut document = crate::maple::MapleNitroResult {
            source_url: String::new(),
            module_id: String::new(),
            digest: "SHA384".to_string(),
            timestamp: 0,
            pcrs: pcrs.into_iter().collect(),
            cert_chain_verified: true,
            signature_verified: true,
            nonce_verified: true,
            has_public_key: false,
            public_key_hex: None,
            user_data_hex: None,
            public_key_usable: false,
        };
        let build = crate::maple::verify_build(&document, &MapleBundle)
            .await
            .unwrap();
        assert_eq!(
            build.source_commit,
            "901a16509b3092d287f790c13c8a9aa1f2525f1d"
        );
        assert_eq!(build.runner_environment.as_deref(), Some("self-hosted"));

        document.pcrs.insert(2, "00".repeat(48));
        assert!(crate::maple::verify_build(&document, &MapleBundle)
            .await
            .is_err());
        document.pcrs.remove(&2);
        assert!(crate::maple::verify_build(&document, &MapleBundle)
            .await
            .is_err());
    }

    const COMPOSE_MANAGER_MANIFEST: &[u8] =
        include_bytes!("../tests/fixtures/ghattest/nearai-compose-manager-manifest.json");
    const COMPOSE_MANAGER_IDENTITY: &str =
        "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master";

    /// Uses the trusted root shipped in the pinned `sigstore` crate; no TUF fetch.
    async fn verify_offline(
        bundle: &serde_json::Value,
        manifest: &[u8],
        identity: &str,
    ) -> Result<(), String> {
        let trust_root =
            sigstore::trust::sigstore::SigstoreTrustRoot::from_trusted_root_json_unchecked(
                include_bytes!("../tests/fixtures/ghattest/sigstore-trusted-root.json"),
            )
            .unwrap();
        crate::c8s::verify_release_signature_with_root(
            manifest,
            &serde_json::to_vec(bundle).unwrap(),
            identity,
            trust_root,
        )
        .await
        .expect("bundle parses and the trust root loads")
    }

    fn uv_bundle() -> serde_json::Value {
        let json: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/ghattest/astral-sh-uv-attestation.json"
        ))
        .unwrap();
        json["attestations"][0]["bundle"].clone()
    }

    /// The recorded bundle was logged in Rekor with an empty envelope `keyid`, which GitHub does not serve back.
    #[tokio::test]
    async fn recorded_compose_manager_bundle_verifies_for_its_manifest_and_identity() {
        use sha2::Digest;
        assert_eq!(
            hex::encode(sha2::Sha256::digest(COMPOSE_MANAGER_MANIFEST)),
            LIVE_DIGEST
        );
        let bundle = live_bundle();
        assert_eq!(
            verify_offline(&bundle, COMPOSE_MANAGER_MANIFEST, COMPOSE_MANAGER_IDENTITY).await,
            Ok(())
        );

        let mut other_manifest = COMPOSE_MANAGER_MANIFEST.to_vec();
        other_manifest[20] ^= 1;
        assert!(
            verify_offline(&bundle, &other_manifest, COMPOSE_MANAGER_IDENTITY)
                .await
                .is_err(),
            "the bundle must not verify for another manifest"
        );
        assert!(
            verify_offline(
                &bundle,
                COMPOSE_MANAGER_MANIFEST,
                "https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/dev",
            )
            .await
            .is_err(),
            "the bundle must not verify under another ref's identity"
        );
    }

    #[tokio::test]
    async fn tampered_compose_manager_bundle_is_rejected() {
        let entry = "/verificationMaterial/tlogEntries/0";
        let uv = uv_bundle();
        let flip_base64 = |value: &mut serde_json::Value, index: usize| {
            let mut bytes = B64.decode(value.as_str().unwrap()).unwrap();
            let index = index.min(bytes.len() - 1);
            bytes[index] ^= 1;
            *value = B64.encode(bytes).into();
        };
        let bump = |value: &mut serde_json::Value| {
            let n: i64 = value.as_str().unwrap().parse().unwrap();
            *value = (n + 1).to_string().into();
        };
        type Tamper<'a> = Box<dyn Fn(&mut serde_json::Value) + 'a>;
        let cases: Vec<(&str, Tamper)> = vec![
            (
                "statement byte changed",
                Box::new(|b| flip_base64(&mut b["dsseEnvelope"]["payload"], 200)),
            ),
            (
                "signature changed",
                Box::new(|b| flip_base64(&mut b["dsseEnvelope"]["signatures"][0]["sig"], 40)),
            ),
            (
                "another workflow's certificate",
                Box::new(|b| {
                    b["verificationMaterial"]["certificate"] =
                        uv["verificationMaterial"]["certificate"].clone()
                }),
            ),
            (
                "another log entry",
                Box::new(|b| *b.pointer_mut(entry).unwrap() = uv.pointer(entry).unwrap().clone()),
            ),
            (
                // One second later is still inside the certificate's
                // validity; only Rekor's signature tells the two apart.
                "integrated time not the one Rekor signed",
                Box::new(|b| bump(&mut b.pointer_mut(entry).unwrap()["integratedTime"])),
            ),
            (
                "log index not the one Rekor signed",
                Box::new(|b| bump(&mut b.pointer_mut(entry).unwrap()["logIndex"])),
            ),
            (
                "signed entry timestamp changed",
                Box::new(|b| {
                    flip_base64(
                        &mut b.pointer_mut(entry).unwrap()["inclusionPromise"]
                            ["signedEntryTimestamp"],
                        40,
                    )
                }),
            ),
            (
                "signed entry timestamp removed",
                Box::new(|b| {
                    b.pointer_mut(entry)
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove("inclusionPromise");
                }),
            ),
            (
                "entry body not the one Rekor signed",
                Box::new(|b| {
                    let body = &mut b.pointer_mut(entry).unwrap()["canonicalizedBody"];
                    let text = String::from_utf8(B64.decode(body.as_str().unwrap()).unwrap())
                        .unwrap()
                        .replace(r#""kind":"dsse","#, r#""kind":"dsse", "#);
                    *body = B64.encode(text).into();
                }),
            ),
        ];
        for (name, tamper) in cases {
            let mut bundle = live_bundle();
            tamper(&mut bundle);
            assert_ne!(bundle, live_bundle(), "{name}: the case changes the bundle");
            assert!(
                verify_offline(&bundle, COMPOSE_MANAGER_MANIFEST, COMPOSE_MANAGER_IDENTITY)
                    .await
                    .is_err(),
                "{name}: must be rejected"
            );
        }
    }
}
