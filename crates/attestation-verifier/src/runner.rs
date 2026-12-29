//! Runner: runs the provider verification checks and derives their gates.

use std::collections::{HashMap, HashSet};
use std::future::Future;

use futures_util::stream::{self, StreamExt, TryStreamExt};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chutes::{
    chutes_expected_report_data, ChutesE2eInstancesResponse, ChutesQuoteBoundEvidence,
    ChutesWorkload,
};
use crate::error::{RejectedEvidence, VerifyError};
use crate::evidence::{decode_captured_json, record_http_error_response};
use crate::policy::Policy;

const PROVIDER_HTTP_TIMEOUT_SECS: u64 = 30;
/// Evidence bodies take 10-23 s to generate and run up to ~3 MiB, so the
/// evidence GET gets its own timeout.
const CHUTES_EVIDENCE_TIMEOUT_SECS: u64 = 75;
const CHUTES_EVIDENCE_MAX_BYTES: u64 = 16 * 1024 * 1024;
const CHUTES_EVIDENCE_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(500);
const CHUTES_EVIDENCE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const PRIVATEMODE_MANIFEST_URL: &str =
    "https://cdn.confidential.cloud/privatemode/v2/manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckTarget {
    pub provider: String,
    pub id: String,
    pub label: String,
    #[serde(rename = "type")]
    pub check_type: String,
    pub url: String,
    pub host: Option<String>,
    pub model: Option<String>,
    #[serde(default)]
    pub metadata: std::collections::HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecordedTarget {
    pub provider: String,
    pub id: String,
    pub label: String,
    #[serde(rename = "type")]
    pub check_type: String,
    pub url: String,
    pub host: Option<String>,
    pub model: Option<String>,
    pub metadata: std::collections::BTreeMap<String, String>,
}

impl From<&CheckTarget> for RecordedTarget {
    fn from(target: &CheckTarget) -> Self {
        let metadata = target
            .metadata
            .iter()
            .filter(|(key, _)| !is_sensitive_metadata_key(key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Self {
            provider: target.provider.clone(),
            id: target.id.clone(),
            label: target.label.clone(),
            check_type: target.check_type.clone(),
            url: crate::evidence::sanitize_url(&target.url),
            host: target.host.clone(),
            model: target.model.clone(),
            metadata,
        }
    }
}

fn is_sensitive_metadata_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    normalized.contains("api_key")
        || normalized.contains("token")
        || normalized.contains("secret")
        || normalized.contains("password")
        || normalized.contains("authorization")
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateState {
    Verified,
    Failed,
    Outdated,
    #[default]
    NotProven,
    NotApplicable,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct VerificationGate {
    pub state: GateState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct VerificationGates {
    pub hardware: VerificationGate,
    pub tcb: VerificationGate,
    pub freshness: VerificationGate,
    pub channel: VerificationGate,
    pub workload: VerificationGate,
    pub source_provenance: VerificationGate,
    pub route: VerificationGate,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkloadReference {
    pub basis: String,
    pub digest: String,
    pub components: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoutePartyEvidence {
    pub organization: String,
    pub confidence: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteEvidence {
    pub route_binding: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_binding_basis: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router: Option<RoutePartyEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_operator: Option<RoutePartyEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tee_platform: Option<RoutePartyEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_host: Option<RoutePartyEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_model: Option<String>,
}

impl Default for RouteEvidence {
    fn default() -> Self {
        Self {
            route_binding: "not-verified".to_string(),
            route_binding_basis: None,
            router: None,
            workload_operator: None,
            tee_platform: None,
            cloud_host: None,
            deployment_id: None,
            instance_id: None,
            upstream_model: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceMetadata {
    pub verifier_version: String,
    pub policy_hash: String,
    pub target_hash: String,
    pub parsed_evidence_digest: String,
    pub artifact_set_digest: String,
}

impl Default for EvidenceMetadata {
    fn default() -> Self {
        Self {
            verifier_version: env!("CARGO_PKG_VERSION").to_string(),
            policy_hash: String::new(),
            target_hash: String::new(),
            parsed_evidence_digest: String::new(),
            artifact_set_digest: String::new(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CheckResult {
    pub provider: String,
    pub id: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub status: String,
    pub ts: String,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_attempts: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tdx: Option<crate::tdx::TdxVerificationResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snp: Option<crate::snp::SnpVerificationResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvidia: Option<crate::nvidia::NvidiaVerificationResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_hash_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_hash_vs_tcb: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dstack_report_data_bound: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dstack_host_data_bound: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_manager_quote_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_manager_report_data_bound: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_manager_same_td: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub images_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_matches: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_endpoint: Option<crate::tls::TlsEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_quote_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_tls_bound: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_deploy_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_data_binds_signer: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_key_unproven: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_data_binds_nonce: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_images: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_images_provenance: Option<crate::ghattest::ComposeImagesProvenance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_files: Option<crate::venice::ComposeFilesReplay>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sigstore_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sigstore_bundle_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sigstore_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sigstore_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_tdx: Option<crate::tdx::TdxVerificationResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_snp: Option<crate::snp::SnpVerificationResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_tls_matches: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_sigstore_repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_sigstore_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_sigstore_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_sigstore_bundle_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_sigstore_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_sigstore_error_is_transient: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_release_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_images_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_domain_matches: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_binds_hpke: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_binds_attestation: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_chain_trusted: Option<bool>,
    /// Kept separate from `tls_matches`, whose consumers (trust tier, channel gate) do not
    /// describe the PPQ router capture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_tls_live: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_config_images: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_config_images: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_images: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_pinned_measurements: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_workloads: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privatemode_sdk: Option<crate::privatemode_sdk::PrivatemodeSdkEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maple: Option<crate::maple::MapleEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c8s_pins: Option<crate::c8s::C8sReleasePins>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prem: Option<crate::prem::PremCheckDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub served_models: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtmr0: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mrtd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_image_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_algo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e2ee_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e2ee_key_algo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tinfoil_direct_enclave: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegated_admission: Option<crate::tinfoil::RouterAdmission>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quotes_gateway: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_reference: Option<WorkloadReference>,
    pub route: RouteEvidence,
    pub gates: VerificationGates,
    pub evidence_meta: EvidenceMetadata,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_artifacts: Vec<crate::evidence::EvidenceArtifact>,
}

#[derive(Debug, Serialize)]
pub struct RunResults {
    pub schema_version: u32,
    pub started_at: String,
    pub last_run: String,
    pub verifier_version: String,
    pub verifier_build: VerifierBuildMetadata,
    pub policy_hash: String,
    pub target_set_hash: String,
    pub policy: Policy,
    pub targets: Vec<RecordedTarget>,
    #[serde(default)]
    pub source_registry: serde_json::Value,
    pub summary: RunSummary,
    pub checks: Vec<CheckResult>,
    #[serde(default)]
    pub provider_attempts: Vec<ProviderAttempt>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifierBuildMetadata {
    pub git_commit: String,
    pub source_hash: String,
    pub cargo_lock_hash: String,
    pub binary_hash: String,
}

#[derive(Debug, Serialize)]
pub struct RunSummary {
    pub total: usize,
    pub verified: usize,
    pub partial: usize,
    pub failed: usize,
    pub unreachable: usize,
}

impl RunResults {
    pub fn from_checks(checks: Vec<CheckResult>) -> Self {
        Self::from_checks_with_policy(checks, &Policy::default())
    }

    pub fn from_checks_with_policy(checks: Vec<CheckResult>, policy: &Policy) -> Self {
        let now = chrono::Utc::now().to_rfc3339();
        Self::from_checks_with_context(checks, policy, &[], &now)
    }

    pub fn from_checks_with_context(
        checks: Vec<CheckResult>,
        policy: &Policy,
        targets: &[CheckTarget],
        started_at: &str,
    ) -> Self {
        let mut summary = RunSummary {
            total: checks.len(),
            verified: 0,
            partial: 0,
            failed: 0,
            unreachable: 0,
        };
        for check in &checks {
            match check.status.as_str() {
                "verified" => summary.verified += 1,
                "partial" => summary.partial += 1,
                "failed" => summary.failed += 1,
                "unreachable" => summary.unreachable += 1,
                _ => {}
            }
        }

        RunResults {
            schema_version: 2,
            started_at: started_at.to_string(),
            last_run: chrono::Utc::now().to_rfc3339(),
            verifier_version: env!("CARGO_PKG_VERSION").to_string(),
            verifier_build: VerifierBuildMetadata {
                git_commit: env!("VERIFIER_GIT_COMMIT").to_string(),
                source_hash: env!("VERIFIER_SOURCE_HASH").to_string(),
                cargo_lock_hash: env!("VERIFIER_CARGO_LOCK_HASH").to_string(),
                binary_hash: current_executable_hash(),
            },
            policy_hash: stable_json_hash(policy),
            target_set_hash: target_set_hash(&checks),
            policy: policy.clone(),
            targets: targets.iter().map(RecordedTarget::from).collect(),
            source_registry: serde_json::Value::Null,
            summary,
            checks,
            provider_attempts: Vec::new(),
        }
    }

    pub fn set_targets(&mut self, targets: &[CheckTarget]) {
        self.targets = targets.iter().map(RecordedTarget::from).collect();
        self.targets
            .sort_by(|left, right| (&left.provider, &left.id).cmp(&(&right.provider, &right.id)));
        self.target_set_hash = stable_json_hash(&self.targets);
    }

    pub fn finish(&mut self, checks: Vec<CheckResult>, attempts: Vec<ProviderAttempt>) {
        self.summary = RunSummary {
            total: checks.len(),
            verified: 0,
            partial: 0,
            failed: 0,
            unreachable: 0,
        };
        for check in &checks {
            match check.status.as_str() {
                "verified" => self.summary.verified += 1,
                "partial" => self.summary.partial += 1,
                "failed" => self.summary.failed += 1,
                "unreachable" => self.summary.unreachable += 1,
                _ => {}
            }
        }
        self.checks = checks;
        self.provider_attempts = attempts;
        self.last_run = chrono::Utc::now().to_rfc3339();
    }
}

fn current_executable_hash() -> String {
    static HASH: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        use std::io::Read;
        let digest = (|| -> std::io::Result<String> {
            let mut file = std::fs::File::open(std::env::current_exe()?)?;
            let mut hash = Sha256::new();
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
            }
            Ok(hex::encode(hash.finalize()))
        })();
        digest.unwrap_or_default()
    });
    HASH.clone()
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProviderDiscovery {
    pub status: String,
    #[serde(default)]
    pub expected_target_ids: Vec<String>,
    #[serde(default)]
    pub exclusions: Vec<ProviderAttemptExclusion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderAttemptExclusion {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderAttempt {
    pub provider: String,
    pub status: String,
    pub discovery_status: String,
    pub started_at: String,
    pub completed_at: String,
    pub discovered_target_ids: Vec<String>,
    pub expected_target_ids: Vec<String>,
    pub attempted_target_ids: Vec<String>,
    pub completed_target_ids: Vec<String>,
    pub exclusions: Vec<ProviderAttemptExclusion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub enum RunProgress<'event> {
    AttemptUpdated(&'event mut ProviderAttempt),
    CheckCompleted {
        attempt: &'event mut ProviderAttempt,
        check: &'event CheckResult,
    },
}

pub type ProgressSink<'a> =
    dyn for<'event> Fn(RunProgress<'event>) -> anyhow::Result<()> + Send + Sync + 'a;
pub type ProviderDiscoveryMap = HashMap<String, ProviderDiscovery>;

pub async fn run_all_with_progress(
    targets: &[CheckTarget],
    policy: &Policy,
    discovery: &ProviderDiscoveryMap,
    sink: &ProgressSink<'_>,
) -> anyhow::Result<(Vec<CheckResult>, Vec<ProviderAttempt>)> {
    run_all_grouped_with_opts(
        targets,
        policy,
        Some(discovery),
        Some(sink),
        |target, policy| async move { run_check(&target, &policy).await },
    )
    .await
}

#[cfg(test)]
async fn run_all_grouped_with<Runner, Fut>(
    targets: &[CheckTarget],
    policy: &Policy,
    runner: Runner,
) -> Vec<CheckResult>
where
    Runner: Fn(CheckTarget, Policy) -> Fut + Clone,
    Fut: Future<Output = CheckResult>,
{
    run_all_grouped_with_opts(targets, policy, None, None, runner)
        .await
        .expect("an in-memory check runner cannot fail persistence")
        .0
}

async fn run_all_grouped_with_opts<Runner, Fut>(
    targets: &[CheckTarget],
    policy: &Policy,
    discovery: Option<&ProviderDiscoveryMap>,
    sink: Option<&ProgressSink<'_>>,
    runner: Runner,
) -> anyhow::Result<(Vec<CheckResult>, Vec<ProviderAttempt>)>
where
    Runner: Fn(CheckTarget, Policy) -> Fut + Clone,
    Fut: Future<Output = CheckResult>,
{
    let groups = group_targets_by_provider(targets);
    let group_providers: HashSet<&str> = groups
        .iter()
        .filter_map(|group| group.first().map(|(_, target)| target.provider.as_str()))
        .collect();
    let mut zero_target_attempts = Vec::new();
    if let Some(discovery) = discovery {
        for (provider, disc) in discovery {
            if group_providers.contains(provider.as_str()) {
                continue;
            }
            let now = chrono::Utc::now().to_rfc3339();
            let mut attempt = ProviderAttempt {
                provider: provider.clone(),
                status: match disc.status.as_str() {
                    "failed" => "failed",
                    "partial" => "partial",
                    _ => "complete",
                }
                .to_string(),
                discovery_status: disc.status.clone(),
                started_at: now.clone(),
                completed_at: now,
                discovered_target_ids: Vec::new(),
                expected_target_ids: disc.expected_target_ids.clone(),
                attempted_target_ids: Vec::new(),
                completed_target_ids: Vec::new(),
                exclusions: disc.exclusions.clone(),
                error: disc.error.clone(),
            };
            if let Some(sink) = sink {
                sink(RunProgress::AttemptUpdated(&mut attempt))?;
            }
            zero_target_attempts.push(attempt);
        }
    }
    drop(group_providers);
    let group_runs = groups.into_iter().map(|group| {
        let policy = policy.clone();
        let runner = runner.clone();
        let provider = group
            .first()
            .expect("provider groups are nonempty")
            .1
            .provider
            .clone();
        let disc = discovery.and_then(|map| map.get(&provider));
        async move {
            let concurrency = provider_group_concurrency(&group);
            let discovered: Vec<String> =
                group.iter().map(|(_, target)| target.id.clone()).collect();
            let mut initial = ProviderAttempt {
                provider,
                status: "running".to_string(),
                discovery_status: disc
                    .map(|value| value.status.clone())
                    .unwrap_or_else(|| "complete".to_string()),
                started_at: chrono::Utc::now().to_rfc3339(),
                completed_at: String::new(),
                expected_target_ids: disc
                    .map(|value| value.expected_target_ids.clone())
                    .unwrap_or_else(|| discovered.clone()),
                discovered_target_ids: discovered,
                attempted_target_ids: Vec::with_capacity(group.len()),
                completed_target_ids: Vec::with_capacity(group.len()),
                exclusions: disc
                    .map(|value| value.exclusions.clone())
                    .unwrap_or_default(),
                error: disc.and_then(|value| value.error.clone()),
            };
            if let Some(sink) = sink {
                sink(RunProgress::AttemptUpdated(&mut initial))?;
            }
            let progress = std::sync::Mutex::new(initial);
            let progress_ref = &progress;
            let results = crate::ppq::scope_router_tls_captures(
                stream::iter(group)
                    .map(|(index, target)| {
                        let policy = policy.clone();
                        let runner = runner.clone();
                        async move {
                            {
                                let mut attempt = progress_ref.lock().map_err(|_| {
                                    anyhow::anyhow!("provider progress mutex poisoned")
                                })?;
                                attempt.attempted_target_ids.push(target.id.clone());
                                if let Some(sink) = sink {
                                    sink(RunProgress::AttemptUpdated(&mut attempt))?;
                                }
                            }
                            let mut result = runner(target, policy).await;
                            log_check_result(&result);
                            {
                                let mut attempt = progress_ref.lock().map_err(|_| {
                                    anyhow::anyhow!("provider progress mutex poisoned")
                                })?;
                                attempt.completed_target_ids.push(result.id.clone());
                                if let Some(sink) = sink {
                                    sink(RunProgress::CheckCompleted {
                                        attempt: &mut attempt,
                                        check: &result,
                                    })?;
                                }
                            }
                            if sink.is_some() {
                                for artifact in &mut result.evidence_artifacts {
                                    artifact.content = Vec::new();
                                }
                            }
                            Ok::<_, anyhow::Error>((index, result))
                        }
                    })
                    .buffer_unordered(concurrency)
                    .try_collect::<Vec<_>>(),
            )
            .await?;
            let mut attempt = progress
                .into_inner()
                .map_err(|_| anyhow::anyhow!("provider progress mutex poisoned"))?;
            attempt.status = match attempt.discovery_status.as_str() {
                "failed" | "partial" => "partial",
                _ => "complete",
            }
            .to_string();
            attempt.completed_at = chrono::Utc::now().to_rfc3339();
            if let Some(sink) = sink {
                sink(RunProgress::AttemptUpdated(&mut attempt))?;
            }
            Ok::<_, anyhow::Error>((results, attempt))
        }
    });
    let outcomes = stream::iter(group_runs)
        .buffer_unordered(2)
        .try_collect::<Vec<_>>()
        .await?;
    let mut indexed_results = Vec::with_capacity(targets.len());
    let mut attempts = Vec::with_capacity(outcomes.len() + zero_target_attempts.len());
    for (results, attempt) in outcomes {
        indexed_results.extend(results);
        attempts.push(attempt);
    }
    attempts.extend(zero_target_attempts);
    indexed_results.sort_by_key(|(index, _)| *index);
    Ok((
        indexed_results
            .into_iter()
            .map(|(_, result)| result)
            .collect(),
        attempts,
    ))
}

fn group_targets_by_provider(targets: &[CheckTarget]) -> Vec<Vec<(usize, CheckTarget)>> {
    let mut provider_positions: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<(String, Vec<(usize, CheckTarget)>)> = Vec::new();

    for (index, target) in targets.iter().cloned().enumerate() {
        if let Some(position) = provider_positions.get(&target.provider).copied() {
            groups[position].1.push((index, target));
            continue;
        }

        let position = groups.len();
        provider_positions.insert(target.provider.clone(), position);
        groups.push((target.provider.clone(), vec![(index, target)]));
    }

    groups.into_iter().map(|(_, targets)| targets).collect()
}

fn provider_group_concurrency(group: &[(usize, CheckTarget)]) -> usize {
    let Some((_, first)) = group.first() else {
        return 1;
    };

    match first.provider.as_str() {
        "chutes" => std::env::var("CHUTES_VERIFY_CONCURRENCY")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .map(|value| value.clamp(1, 6))
            .unwrap_or(2),
        "privatemode" => 1,
        _ => 1,
    }
}

fn log_check_result(result: &CheckResult) {
    let icon = match result.status.as_str() {
        "verified" => "✓",
        "partial" => "◐",
        "failed" => "✗",
        _ => "⚠",
    };
    let extra = result.error.as_deref().unwrap_or("");
    log::info!(
        "{} {}/{}: {}{}",
        icon,
        result.provider,
        result.label,
        result.status,
        if extra.is_empty() {
            String::new()
        } else {
            format!(" — {}", extra)
        }
    );
}

pub async fn fetch_model_catalog(provider: &str) -> Result<HashSet<String>, VerifyError> {
    fetch_model_catalog_detailed(provider)
        .await
        .map(|(ids, _)| ids)
}

pub async fn fetch_model_catalog_detailed(
    provider: &str,
) -> Result<(HashSet<String>, Vec<ProviderAttemptExclusion>), VerifyError> {
    let url = match provider {
        "venice" => "https://api.venice.ai/api/v1/models",
        "redpill" => "https://api.redpill.ai/v1/models",
        "near" => "https://cloud-api.near.ai/v1/models",
        "tinfoil" => "https://inference.tinfoil.sh/v1/models",
        "nanogpt" => "https://nano-gpt.com/api/v1/models",
        "ppq" => "https://api.ppq.ai/v1/models",
        _ => {
            return Err(VerifyError::Decode {
                reason: "Unknown catalog provider".to_string(),
            })
        }
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(PROVIDER_HTTP_TIMEOUT_SECS))
        // No redirects: a redirected catalog must never be attributed to the provider.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })?;
    let resp = client
        .get(url)
        .header("User-Agent", "attestation-verifier")
        .send()
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("{} catalog request failed: {}", provider, e),
        })?;

    if !resp.status().is_success() {
        return Err(VerifyError::Network {
            reason: format!("{} catalog returned HTTP {}", provider, resp.status()),
        });
    }

    let body_bytes = crate::evidence::bounded_response_body(resp, 16 * 1024 * 1024)
        .await
        .map_err(|e| VerifyError::Decode {
            reason: format!("{} catalog body read failed: {}", provider, e),
        })?;
    let body: serde_json::Value =
        serde_json::from_slice(&body_bytes).map_err(|e| VerifyError::Decode {
            reason: format!("{} catalog JSON decode failed: {}", provider, e),
        })?;
    let rows = extract_model_values(&body).ok_or_else(|| VerifyError::Decode {
        reason: format!("{provider} catalog has no model array"),
    })?;
    if rows.len() > 5000 {
        return Err(VerifyError::Decode {
            reason: format!("{provider} catalog exceeds 5000 entries"),
        });
    }
    Ok(extract_model_ids_detailed(provider, &body))
}

fn extract_model_ids_detailed(
    provider: &str,
    body: &serde_json::Value,
) -> (HashSet<String>, Vec<ProviderAttemptExclusion>) {
    let mut ids = HashSet::new();
    let mut exclusions = Vec::new();
    for model in extract_model_values(body).unwrap_or_default() {
        let Some(id) = extract_model_id(model)
            .filter(|id| !id.trim().is_empty() && id.len() <= 512 && id.trim() == id)
        else {
            exclusions.push(ProviderAttemptExclusion {
                target: None,
                model: None,
                reason: "catalog entry carries no stable model id".to_string(),
            });
            continue;
        };
        if is_confidential_catalog_model(provider, &id, model) {
            ids.insert(id);
        } else {
            exclusions.push(ProviderAttemptExclusion {
                target: None,
                model: Some(id),
                reason: "catalog model is not in the provider's confidential/TEE class".to_string(),
            });
        }
    }
    (ids, exclusions)
}

#[cfg(test)]
fn extract_model_ids_for_provider(provider: &str, body: &serde_json::Value) -> HashSet<String> {
    extract_model_ids_detailed(provider, body).0
}

fn is_confidential_catalog_model(provider: &str, model: &str, payload: &serde_json::Value) -> bool {
    match provider {
        "venice" => {
            if let Some(capabilities) = payload
                .get("model_spec")
                .and_then(|spec| spec.get("capabilities"))
            {
                let supports_tdx = capabilities
                    .get("supportsTeeAttestation")
                    .and_then(|v| v.as_bool());
                let supports_e2ee = capabilities.get("supportsE2EE").and_then(|v| v.as_bool());

                if let (Some(true), Some(true)) = (supports_tdx, supports_e2ee) {
                    return true;
                }

                if supports_tdx.is_some() || supports_e2ee.is_some() {
                    return false;
                }
            }

            model.to_ascii_lowercase().contains("e2ee")
                || model.to_ascii_lowercase().starts_with("e2ee-")
        }
        "tinfoil" => true,
        "redpill" => {
            let owned_by = payload
                .get("owned_by")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let id = model.to_ascii_lowercase();
            let is_phala = owned_by.contains("phala") || id.starts_with("phala/");
            is_phala
                || ["is_tee", "gpu_tee", "tee"]
                    .iter()
                    .any(|flag| payload.get(flag).and_then(|value| value.as_bool()) == Some(true))
        }
        "near" => {
            let owned_by = payload
                .get("owned_by")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            // Models from other owners are proxied without TEE attestation.
            if !matches!(owned_by.as_str(), "nearai" | "attested 3p") {
                return false;
            }

            let modalities = payload
                .get("architecture")
                .and_then(|arch| arch.get("outputModalities"))
                .and_then(|value| value.as_array())
                .map(|modalities| {
                    modalities
                        .iter()
                        .filter_map(|value| value.as_str())
                        .collect::<HashSet<_>>()
                })
                .unwrap_or_default();

            if modalities.is_empty() {
                return true;
            }

            !modalities
                .iter()
                .any(|modality| matches!(*modality, "audio" | "image" | "video"))
        }
        "nanogpt" => model.starts_with("TEE/") || model.starts_with("tee/"),
        "ppq" => model.starts_with("private/"),
        _ => true,
    }
}

fn extract_model_values(body: &serde_json::Value) -> Option<&[serde_json::Value]> {
    body.get("data")
        .or_else(|| body.get("models"))
        .unwrap_or(body)
        .as_array()
        .map(Vec::as_slice)
}

fn extract_model_id(model: &serde_json::Value) -> Option<String> {
    model
        .as_str()
        .map(ToString::to_string)
        .or_else(|| {
            model
                .get("modelName")
                .and_then(|name| name.as_str())
                .map(ToString::to_string)
        })
        .or_else(|| {
            model
                .get("id")
                .and_then(|id| id.as_str())
                .map(ToString::to_string)
        })
        .or_else(|| {
            model
                .get("name")
                .and_then(|name| name.as_str())
                .map(ToString::to_string)
        })
        .or_else(|| {
            model
                .get("model")
                .and_then(|name| name.as_str())
                .map(ToString::to_string)
        })
}

fn check_deadline_secs() -> std::time::Duration {
    const DEFAULT_SECS: u64 = 300;
    const MIN_SECS: u64 = 1;
    let secs = std::env::var("ATTESTATION_CHECK_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SECS);
    std::time::Duration::from_secs(secs.max(MIN_SECS))
}

async fn run_check(target: &CheckTarget, policy: &Policy) -> CheckResult {
    let start = std::time::Instant::now();
    let ts = chrono::Utc::now().to_rfc3339();

    let check_deadline = check_deadline_secs();
    let dispatched = crate::evidence::capture_artifacts(async {
        match target.check_type.as_str() {
            "tinfoil" => run_tinfoil_check(target, policy).await,
            "venice" => run_venice_check(target, policy).await,
            "redpill" => run_redpill_check(target, policy).await,
            "near" => run_near_check(target, policy).await,
            "chutes" => run_chutes_check(target, policy).await,
            "privatemode" => run_privatemode_check(target).await,
            "maple" => run_maple_check(target).await,
            "nanogpt" => run_nanogpt_check(target, policy).await,
            "ppq" => run_ppq_check(target, policy).await,
            "confidentialai" => run_confidentialai_check(target, policy).await,
            "prem" => run_prem_check(target, policy).await,
            _ => run_health_check(target).await,
        }
    });
    let (mut result, mut evidence_artifacts) =
        match tokio::time::timeout(check_deadline, dispatched).await {
            Ok(pair) => pair,
            Err(_) => (
                CheckOutput {
                    error: Some(format!(
                        "check exceeded {}s deadline",
                        check_deadline.as_secs()
                    )),
                    ..CheckOutput::ok("unreachable")
                },
                Vec::new(),
            ),
        };
    apply_tcb_out_of_date(&mut result);
    result.workload_reference = derive_workload_reference_with_policy(target, &result, policy);

    if let Some(error) = result.error.as_deref() {
        evidence_artifacts.push(crate::evidence::EvidenceArtifact::from_text(
            "verification-error",
            "text/plain; charset=utf-8",
            result
                .source_url
                .clone()
                .or_else(|| Some(target.url.clone())),
            error,
            std::collections::BTreeMap::from([
                ("provider".to_string(), target.provider.clone()),
                ("check_id".to_string(), target.id.clone()),
                ("status".to_string(), result.status.clone()),
            ]),
        ));
    }

    let gates = derive_verification_gates_with_policy(target, &result, policy);
    let mut route = result
        .route
        .clone()
        .unwrap_or_else(|| derive_route_evidence(target, &result));
    if is_delegated_model_check(target, &result) {
        // No signed receipt ties a request to a server: the route gate says
        // what was shown instead.
        route.route_binding = "not-verified".to_string();
    }
    let artifact_set_digest = stable_json_hash(
        &evidence_artifacts
            .iter()
            .map(|artifact| artifact.sha256.as_str())
            .collect::<Vec<_>>(),
    );
    let evidence_meta = EvidenceMetadata {
        verifier_version: env!("CARGO_PKG_VERSION").to_string(),
        policy_hash: stable_json_hash(policy),
        target_hash: target_identity_hash(target),
        parsed_evidence_digest: stable_json_hash(&result),
        artifact_set_digest,
    };

    let trust_tier = classify_trust_tier(
        &target.check_type,
        tier_tls_matches(
            target,
            result.tls_matches,
            result.tinfoil_direct_enclave == Some(true),
        ),
        result
            .signing_public_key
            .as_deref()
            .or(result.e2ee_public_key.as_deref()),
        &gates,
        &result.status,
    );

    CheckResult {
        provider: target.provider.clone(),
        id: target.id.clone(),
        label: target.label.clone(),
        model: target.model.clone(),
        status: result.status,
        ts,
        latency_ms: start.elapsed().as_millis() as u64,
        evidence_attempts: result.evidence_attempts,
        error: result.error,
        tdx: result.tdx,
        snp: result.snp,
        nvidia: result.nvidia,
        compose_hash_valid: result.compose_hash_valid,
        compose_hash_vs_tcb: result.compose_hash_vs_tcb,
        dstack_report_data_bound: result.dstack_report_data_bound,
        dstack_host_data_bound: result.dstack_host_data_bound,
        compose_manager_quote_verified: result.compose_manager_quote_verified,
        compose_manager_report_data_bound: result.compose_manager_report_data_bound,
        compose_manager_same_td: result.compose_manager_same_td,
        images_verified: result.images_verified,
        tls_fingerprint: result.tls_fingerprint,
        tls_matches: result.tls_matches,
        tls_endpoint: result.tls_endpoint,
        gateway_quote_verified: result.gateway_quote_verified,
        gateway_tls_bound: result.gateway_tls_bound,
        version: result.version,
        last_deploy_tag: result.last_deploy_tag,
        app_name: result.app_name,
        app_id: result.app_id,
        report_data_binds_signer: result.report_data_binds_signer,
        channel_key_unproven: result.channel_key_unproven,
        report_data_binds_nonce: result.report_data_binds_nonce,
        compose_images: result.compose_images,
        compose_images_provenance: result.compose_images_provenance,
        compose_files: result.compose_files,
        rtmr0: result.rtmr0,
        mrtd: result.mrtd,
        os_image_hash: result.os_image_hash,
        sigstore_match: result.sigstore_match,
        sigstore_bundle_verified: result.sigstore_bundle_verified,
        sigstore_tag: result.sigstore_tag,
        release_digest: result.release_digest,
        sigstore_repo: result.sigstore_repo,
        backend_host: result.backend_host,
        backend_tdx: result.backend_tdx,
        backend_snp: result.backend_snp,
        backend_tls_matches: result.backend_tls_matches,
        backend_sigstore_repo: result.backend_sigstore_repo,
        backend_sigstore_tag: result.backend_sigstore_tag,
        backend_sigstore_match: result.backend_sigstore_match,
        backend_sigstore_bundle_verified: result.backend_sigstore_bundle_verified,
        backend_sigstore_error: result.backend_sigstore_error,
        backend_sigstore_error_is_transient: result.backend_sigstore_error_is_transient,
        backend_release_digest: result.backend_release_digest,
        backend_images_verified: result.backend_images_verified,
        certificate_domain_matches: result.certificate_domain_matches,
        certificate_binds_hpke: result.certificate_binds_hpke,
        certificate_binds_attestation: result.certificate_binds_attestation,
        cert_chain_trusted: result.cert_chain_trusted,
        router_tls_live: result.router_tls_live,
        router_config_images: result.router_config_images,
        backend_config_images: result.backend_config_images,
        config_images: result.config_images,
        manifest_pinned_measurements: result.manifest_pinned_measurements,
        manifest_workloads: result.manifest_workloads,
        privatemode_sdk: result.privatemode_sdk,
        maple: result.maple,
        c8s_pins: result.c8s_pins,
        prem: result.prem,
        served_models: result.served_models,
        source_url: result.source_url,
        signing_public_key: result.signing_public_key,
        signing_algo: result.signing_algo,
        e2ee_public_key: result.e2ee_public_key,
        e2ee_key_algo: result.e2ee_key_algo,
        tinfoil_direct_enclave: result.tinfoil_direct_enclave,
        delegated_admission: result.delegated_admission,
        quotes_gateway: result.quotes_gateway,
        trust_tier,
        workload_reference: result.workload_reference,
        route,
        gates,
        evidence_meta,
        evidence_artifacts,
    }
}

fn stable_json_hash<T: Serialize>(value: &T) -> String {
    let encoded = serde_json::to_vec(value).unwrap_or_default();
    hex::encode(Sha256::digest(encoded))
}

fn target_identity_hash(target: &CheckTarget) -> String {
    stable_json_hash(&RecordedTarget::from(target))
}

fn target_set_hash(checks: &[CheckResult]) -> String {
    let mut target_hashes = checks
        .iter()
        .map(|check| check.evidence_meta.target_hash.as_str())
        .collect::<Vec<_>>();
    target_hashes.sort_unstable();
    stable_json_hash(&target_hashes)
}

fn gate(state: GateState, detail: impl Into<String>) -> VerificationGate {
    VerificationGate {
        state,
        detail: Some(detail.into()),
    }
}

const SNP_TSME_OFF_NOTE: &str = "Host-wide memory encryption (AMD TSME) is off on this \
    machine. That is an optional host setting: this VM's memory is still encrypted with its \
    own SEV-SNP key, which the signed report proves, and neither AMD nor the provider \
    requires TSME.";

fn snp_tsme_off(result: &CheckOutput) -> bool {
    [result.snp.as_ref(), result.backend_snp.as_ref()]
        .into_iter()
        .flatten()
        .any(|snp| !snp.platform_tsme)
}

fn appraised_quote_present(result: &CheckOutput) -> bool {
    (result.tdx.is_some() || result.snp.is_some()) && policy_rejection_reason(result).is_none()
}

fn policy_rejection_reason(result: &CheckOutput) -> Option<&str> {
    result
        .tdx
        .as_ref()
        .and_then(|tdx| tdx.policy_rejection.as_deref())
        .or_else(|| {
            result
                .snp
                .as_ref()
                .and_then(|snp| snp.policy_rejection.as_deref())
        })
}

fn quote_policy_rejection<'a>(
    tdx: Option<&'a crate::tdx::TdxVerificationResult>,
    snp: Option<&'a crate::snp::SnpVerificationResult>,
) -> Option<&'a str> {
    tdx.and_then(|tdx| tdx.policy_rejection.as_deref())
        .or_else(|| snp.and_then(|snp| snp.policy_rejection.as_deref()))
}

fn tcb_out_of_date_reason(result: &CheckOutput) -> Option<String> {
    let own = result
        .tdx
        .as_ref()
        .and_then(|tdx| tdx.tcb_out_of_date.clone())
        .or_else(|| {
            result
                .snp
                .as_ref()
                .and_then(|snp| snp.tcb_out_of_date.clone())
        });
    own.or_else(|| {
        result
            .backend_tdx
            .as_ref()
            .and_then(|tdx| tdx.tcb_out_of_date.as_deref())
            .or_else(|| {
                result
                    .backend_snp
                    .as_ref()
                    .and_then(|snp| snp.tcb_out_of_date.as_deref())
            })
            .map(|reason| format!("Upstream enclave: {reason}"))
    })
    .or_else(|| {
        let replica = admission_replica(result)?;
        let reason = replica.tcb_out_of_date.as_deref()?;
        Some(format!("Model server {}: {reason}", replica.host))
    })
}

fn apply_tcb_out_of_date(result: &mut CheckOutput) {
    let Some(reason) = tcb_out_of_date_reason(result) else {
        return;
    };
    let gap = format!("Platform TCB is out of date: {reason}");
    match result.status.as_str() {
        "verified" => {
            result.status = "partial".to_string();
            result.error = Some(format!("Evidence incomplete: {gap}"));
        }
        "partial" => {
            result.error = Some(match result.error.take() {
                Some(existing) => format!("{existing}; {gap}"),
                None => format!("Evidence incomplete: {gap}"),
            });
        }
        _ => {}
    }
}

fn is_delegated_model_check(target: &CheckTarget, result: &CheckOutput) -> bool {
    target.check_type == "ppq"
        || (target.check_type == "tinfoil"
            && target.model.is_some()
            && result.tinfoil_direct_enclave != Some(true))
}

/// PPQ serves its own copy of the router attestation, so it needs a live handshake that
/// proves the served quote's key. Tinfoil's router is measured by this run itself.
fn router_quote_live_proven(target: &CheckTarget, result: &CheckOutput) -> bool {
    target.check_type != "ppq" || result.router_tls_live == Some(true)
}

/// Only a "clean" env guard earns credit: `INIT_CONFIG_URL` and `DEBUG` in the signed
/// deployment config override the router's compiled admission map.
fn router_admission_credited(
    policy: &Policy,
    admission: Option<&crate::tinfoil::RouterAdmission>,
    router_images_verified: Option<bool>,
    policy_rejection: Option<&str>,
    router_quote_is_live: bool,
) -> bool {
    router_quote_is_live
        && policy_rejection.is_none()
        && policy.credit_router_admission
        && router_images_verified == Some(true)
        && admission
            .is_some_and(|a| a.verified && a.deployment_env_guard.as_deref() == Some("clean"))
}

fn router_admission_denial_reason(
    admission: Option<&crate::tinfoil::RouterAdmission>,
) -> Option<String> {
    let admission = admission?;
    if let Some(reason) = admission.failure_reason.as_deref() {
        return Some(format!("Router admission was not credited: {reason}"));
    }
    match admission.deployment_env_guard.as_deref() {
        Some(guard) if guard != "clean" => Some(format!(
            "Router admission was not credited: deployment env guard outcome `{guard}`"
        )),
        _ => None,
    }
}

fn delegated_admission_detail(result: &CheckOutput) -> String {
    if let Some(replica) = admission_replica(result) {
        return format!(
            "Verified on a directly attested replica: the attested router pins this model \
             to Tinfoil config registry project `{}`. Tinfoil's gateway relayed, for replica \
             host {}, a {} attestation that answers a nonce from this run and endorses a \
             config of that project. Its launch measurement matches cvmimage runtime {} \
             pinned by config {}; the quote binds that config's hash, the config is signed by \
             Tinfoil's config registry and serves this model. The router chooses which \
             replica serves a request.",
            replica.project,
            replica.host,
            replica.platform,
            replica.runtime_tag,
            replica.config_name,
        );
    }
    let repo = result
        .delegated_admission
        .as_ref()
        .and_then(|a| a.model_repo.as_deref())
        .unwrap_or("the model's pinned repository");
    format!(
        "Verified via attested router admission: the attested router only admits \
         enclaves matching a signed release of `{repo}`. The backend's measurement \
         was not observed directly."
    )
}

fn admission_replica(result: &CheckOutput) -> Option<&crate::tinfoil_v3::ReplicaEvidence> {
    result.delegated_admission.as_ref()?.replica.as_ref()
}

fn attested_replica_route<'a>(
    target: &CheckTarget,
    result: &'a CheckOutput,
    admission_credited: bool,
) -> Option<&'a crate::tinfoil_v3::ReplicaEvidence> {
    let admission = result.delegated_admission.as_ref()?;
    let probe_ok = target.check_type == "ppq"
        || result
            .route
            .as_ref()
            .is_some_and(|route| route.route_binding == "verified");
    (admission_credited
        && admission.replica_listed == Some(true)
        && result.report_data_binds_signer == Some(true)
        && result.e2ee_public_key.is_some()
        && probe_ok)
        .then_some(admission.replica.as_ref())
        .flatten()
}

fn replica_route_detail(
    target: &CheckTarget,
    replica: &crate::tinfoil_v3::ReplicaEvidence,
) -> String {
    let scope = if target.check_type == "ppq" {
        " This covers PPQ's private-mode client, which encrypts the request before PPQ \
         relays it; it does not cover requests sent to PPQ unencrypted."
    } else {
        ""
    };
    format!(
        "Clients can encrypt requests to a key held by the attested router. That router's own list \
         of model servers, read over its attested TLS key, includes the attested replica {} \
         with the same keys its hardware quote endorses. Which listed server answers a given \
         request is not shown.{scope}",
        replica.host,
    )
}

fn replica_tcb_gap(admission: Option<&crate::tinfoil::RouterAdmission>) -> Option<String> {
    let replica = admission?.replica.as_ref()?;
    let reason = replica.tcb_not_proven.as_deref()?;
    Some(format!("Model server {}: {reason}", replica.host))
}

fn replica_listing_gap(admission: Option<&crate::tinfoil::RouterAdmission>) -> Option<&str> {
    let admission = admission?;
    if admission.replica.is_none() {
        return Some("no model server was attested in this run");
    }
    if admission.replica_listed == Some(true) {
        return None;
    }
    Some(
        admission
            .replica_listing_gap
            .as_deref()
            .unwrap_or("the router's replica list was not checked"),
    )
}

fn admission_provenance_gap(admission: Option<&crate::tinfoil::RouterAdmission>) -> Option<String> {
    admission?.replica.as_ref()?.provenance_gap()
}

fn replica_provenance_detail(replica: &crate::tinfoil_v3::ReplicaEvidence) -> String {
    format!(
        "The replica's runtime manifest ({}) and its {} container image(s) carry verified \
         GitHub Actions build provenance from tinfoilsh workflows. The config that pins them \
         ({}) is signed by Tinfoil's config registry, not by a CI build.",
        replica.runtime_tag,
        replica.container_provenance.len(),
        replica.config_name,
    )
}

#[cfg(test)]
fn derive_workload_reference(
    target: &CheckTarget,
    result: &CheckOutput,
) -> Option<WorkloadReference> {
    derive_workload_reference_with_policy(target, result, &Policy::default())
}

fn derive_workload_reference_with_policy(
    target: &CheckTarget,
    result: &CheckOutput,
    policy: &Policy,
) -> Option<WorkloadReference> {
    if policy_rejection_reason(result).is_some() {
        return None;
    }
    let mut components = std::collections::BTreeMap::new();
    let mut put = |key: &str, value: Option<&str>| {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            components.insert(key.to_string(), value.to_string());
        }
    };
    if is_delegated_model_check(target, result) {
        if !router_admission_credited(
            policy,
            result.delegated_admission.as_ref(),
            result.images_verified,
            policy_rejection_reason(result),
            router_quote_live_proven(target, result),
        ) {
            return None;
        }
        let admission = result.delegated_admission.as_ref()?;
        put("router_tag", result.sigstore_tag.as_deref());
        put("router_digest", result.release_digest.as_deref());
        put("router_source_commit", admission.router_commit.as_deref());
        put("model_repo", admission.model_repo.as_deref());
        put("model_project", admission.model_project.as_deref());
        // Hashed before the model repository's newest release tag/digest are added: a new
        // release of that repository is not a workload change this run observed.
        let basis = if admission.replica.is_some() {
            "router-pinned-replica"
        } else {
            "router-admission"
        };
        let digest = stable_json_hash(&(basis, &components));
        if let Some(replica) = admission.replica.as_ref() {
            for (key, value) in [
                ("replica_host", replica.host.as_str()),
                ("replica_config", replica.config_name.as_str()),
                ("replica_config_digest", replica.config_digest.as_str()),
                ("replica_runtime_tag", replica.runtime_tag.as_str()),
                (
                    "replica_launch_measurement",
                    replica.launch_measurement.as_str(),
                ),
            ] {
                if !value.is_empty() {
                    components.insert(key.to_string(), value.to_string());
                }
            }
        }
        for (key, value) in [
            (
                "model_repo_newest_signed_release_tag",
                admission.release_tag.as_deref(),
            ),
            (
                "model_repo_newest_signed_release_digest",
                admission.release_digest.as_deref(),
            ),
        ] {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                components.insert(key.to_string(), value.to_string());
            }
        }
        return Some(WorkloadReference {
            basis: basis.to_string(),
            digest,
            components,
        });
    }
    let mut digest_before_pins = None;
    let basis = if let Some(evidence) = result
        .privatemode_sdk
        .as_ref()
        .filter(|evidence| evidence.workload_verified())
    {
        put(
            "snp_measurement",
            result.snp.as_ref().map(|snp| snp.measurement.as_str()),
        );
        let manifest = result
            .manifest_pinned_measurements
            .as_ref()
            .map(|items| items.join(","));
        put("manifest_pinned_measurements", manifest.as_deref());
        // Hashed before the release pin is added, so the digest does not depend on whether
        // GitHub answered this run.
        digest_before_pins = Some(stable_json_hash(&("provider-published", &components)));
        for (key, value) in [
            (
                "manifest_release_tag",
                evidence.manifest_release_tag.as_deref(),
            ),
            (
                "manifest_release_sha256",
                evidence.manifest_release_sha256.as_deref(),
            ),
        ] {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                components.insert(key.to_string(), value.to_string());
            }
        }
        "provider-published"
    } else if let Some((evidence, build)) = result
        .maple
        .as_ref()
        .filter(|evidence| evidence.pcr0_pinned && evidence.document.authenticated())
        .and_then(|evidence| Some((evidence, evidence.build.as_ref()?)))
    {
        for (index, key) in ["nitro_pcr0", "nitro_pcr1", "nitro_pcr2"]
            .into_iter()
            .enumerate()
        {
            put(key, evidence.document.pcrs.get(&index).map(String::as_str));
        }
        digest_before_pins = Some(stable_json_hash(&("signed-release", &components)));
        components.insert("source_commit".to_string(), build.source_commit.clone());
        components.insert("build_workflow".to_string(), build.workflow.clone());
        "signed-release"
    } else if result.sigstore_match == Some(true) {
        put("sigstore_repo", result.sigstore_repo.as_deref());
        put("sigstore_tag", result.sigstore_tag.as_deref());
        put("release_digest", result.release_digest.as_deref());
        put(
            "snp_measurement",
            result.snp.as_ref().map(|snp| snp.measurement.as_str()),
        );
        put(
            "tdx_rtmr1",
            result.tdx.as_ref().map(|tdx| tdx.rtmr1.as_str()),
        );
        put(
            "tdx_rtmr2",
            result.tdx.as_ref().map(|tdx| tdx.rtmr2.as_str()),
        );
        "signed-release"
    } else if result.compose_hash_vs_tcb == Some(true) {
        let tdx = result.tdx.as_ref()?;
        put("tdx_mr_td", Some(tdx.mr_td.as_str()));
        put("tdx_rtmr1", Some(tdx.rtmr1.as_str()));
        put("tdx_rtmr2", Some(tdx.rtmr2.as_str()));
        put("tdx_mr_config_id", Some(tdx.mr_config_id.as_str()));
        "provider-published"
    } else {
        return None;
    };
    if components.is_empty() {
        return None;
    }
    Some(WorkloadReference {
        basis: basis.to_string(),
        digest: digest_before_pins.unwrap_or_else(|| stable_json_hash(&(basis, &components))),
        components,
    })
}

const DIRECT_ATTESTED_ENDPOINT_BASIS: &str = "direct-attested-endpoint";

fn self_route_verified(target: &CheckTarget, result: &CheckOutput) -> bool {
    let declared = target
        .metadata
        .get("route_self")
        .is_some_and(|value| value == "true");
    let direct_enclave = result.tinfoil_direct_enclave == Some(true)
        && result.route.as_ref().is_some_and(|route| {
            route.route_binding == "verified"
                && route.route_binding_basis.as_deref() == Some(DIRECT_ATTESTED_ENDPOINT_BASIS)
        });
    (declared || direct_enclave)
        && (result.tls_matches == Some(true)
            || (target.check_type == "maple"
                && result
                    .maple
                    .as_ref()
                    .is_some_and(|evidence| evidence.session_verified())))
}

fn dstack_compose_provenance_verified(
    compose_files: Option<&crate::venice::ComposeFilesReplay>,
    compose_images_provenance: Option<&crate::ghattest::ComposeImagesProvenance>,
    compose_images: Option<&Vec<String>>,
    compose_bound: bool,
    log_bound: bool,
) -> bool {
    let Some(replay) = compose_files else {
        return false;
    };
    replay.complete
        && !replay.files.is_empty()
        && replay.files.iter().all(|file| file.verified)
        && compose_images.is_some_and(|images| !images.is_empty())
        && compose_images_provenance.is_some_and(|p| p.all_covered)
        && compose_bound
        && log_bound
}

#[cfg(test)]
fn derive_verification_gates(target: &CheckTarget, result: &CheckOutput) -> VerificationGates {
    derive_verification_gates_with_policy(target, result, &Policy::default())
}

fn derive_verification_gates_with_policy(
    target: &CheckTarget,
    result: &CheckOutput,
    policy: &Policy,
) -> VerificationGates {
    let gateway_channel = target
        .metadata
        .get("channel")
        .is_some_and(|channel| channel == "gateway");
    let external_gateway_channel = target
        .metadata
        .get("channel")
        .is_some_and(|channel| channel == "external-gateway");
    let self_route = self_route_verified(target, result);
    let hardware_verified = if target.check_type == "privatemode" {
        result
            .privatemode_sdk
            .as_ref()
            .is_some_and(|e| e.hardware_verified())
    } else if target.check_type == "prem" {
        result.prem.as_ref().is_some_and(|d| d.hardware_satisfied())
    } else if target.check_type == "maple" {
        // Hardware is never scored from a key being present on the public GET document.
        result.maple.as_ref().is_some_and(|evidence| {
            evidence.document.cert_chain_verified
                && evidence.document.signature_verified
                && evidence.document.nonce_verified
        })
    } else {
        result.tdx.is_some() || result.snp.is_some()
    };
    let hardware = if hardware_verified && result.quotes_gateway == Some(true) {
        gate(
            GateState::Verified,
            "Vendor-rooted hardware evidence was verified. By the report's own description it is a \
             gateway's: the quote does not cover the machine that runs the model.",
        )
    } else if hardware_verified {
        gate(
            GateState::Verified,
            "Vendor-rooted hardware evidence was verified.",
        )
    } else if matches!(
        result.hardware_evaluation,
        Some(HardwareEvaluation::NotEvaluated)
    ) {
        gate(
            GateState::NotProven,
            "Hardware appraisal was not evaluated.",
        )
    } else if result.status == "unreachable" {
        gate(
            GateState::NotProven,
            "No current hardware evidence was available.",
        )
    } else if target.check_type == "prem" && result.status == "partial" {
        gate(
            GateState::NotProven,
            "Prem CPU/NVIDIA appraisal is incomplete.",
        )
    } else {
        gate(
            GateState::Failed,
            "Required hardware evidence was not verified.",
        )
    };

    // Privatemode appraises TCB through its own manifest-bound MinimumTCB, so the SNP
    // not-proven gap does not apply to it.
    let snp_tcb_not_proven = if result.privatemode_sdk.is_some() {
        None
    } else {
        result
            .snp
            .as_ref()
            .and_then(|snp| snp.tcb_not_proven_reason.clone())
            .or_else(|| replica_tcb_gap(result.delegated_admission.as_ref()))
    };
    let tcb = if target.check_type == "maple" {
        // PCR0 pinning against Maple's signed PCR history fails closed: evidence with an
        // unpinned PCR0 is a failure, not an unproven gate.
        match result.maple.as_ref() {
            Some(evidence) if evidence.pcr0_pinned => gate(
                GateState::Verified,
                "The enclave's PCR0 is pinned by Maple's signed production PCR history.",
            ),
            Some(evidence) => gate(
                GateState::Failed,
                format!(
                    "Maple PCR0 is not pinned by the signed production PCR history: {}",
                    evidence
                        .pcr0_pin_reason
                        .as_deref()
                        .unwrap_or("no reason recorded")
                ),
            ),
            None if result.status == "unreachable" => gate(
                GateState::NotProven,
                "TCB policy could not be evaluated.",
            ),
            None => gate(
                GateState::NotProven,
                "Nitro signature and certificate validation do not establish a configured TCB reference policy.",
            ),
        }
    } else if let Some(reason) = policy_rejection_reason(result) {
        gate(
            GateState::Failed,
            format!("The authenticated quote was rejected by the configured policy: {reason}"),
        )
    } else if let Some(reason) = tcb_out_of_date_reason(result) {
        gate(GateState::Outdated, reason)
    } else if let Some(reason) = snp_tcb_not_proven {
        gate(GateState::NotProven, reason)
    } else if hardware_verified {
        let passed = match result
            .snp
            .as_ref()
            .filter(|_| result.privatemode_sdk.is_none())
            .and_then(|snp| snp.tcb_endorsed_minimum.as_deref())
        {
            Some(basis) => {
                format!("The quote passed the configured TCB policy. Basis: {basis}.")
            }
            None => "The quote passed the configured TCB policy.".to_string(),
        };
        let passed = match admission_replica(result)
            .and_then(|replica| Some((&replica.host, replica.tcb_endorsed_minimum.as_deref()?)))
        {
            Some((host, basis)) => format!("{passed} Model server {host} passed on: {basis}."),
            None => passed,
        };
        let detail = if snp_tsme_off(result) {
            format!("{passed} {SNP_TSME_OFF_NOTE}")
        } else {
            passed
        };
        gate(GateState::Verified, detail)
    } else if matches!(
        result.hardware_evaluation,
        Some(HardwareEvaluation::NotEvaluated)
    ) {
        gate(GateState::NotProven, "TCB policy was not evaluated.")
    } else if result.status == "unreachable" {
        gate(GateState::NotProven, "TCB policy could not be evaluated.")
    } else if target.check_type == "prem" && result.status == "partial" {
        gate(
            GateState::NotProven,
            "Prem CPU/NVIDIA appraisal is incomplete.",
        )
    } else {
        gate(
            GateState::Failed,
            "TCB policy did not produce verified evidence.",
        )
    };

    let freshness = match result.report_data_binds_nonce {
        Some(true) => gate(
            GateState::Verified,
            "The quote binds the verifier-owned challenge.",
        ),
        Some(false) => gate(
            GateState::Failed,
            "The quote does not bind the verifier-owned challenge.",
        ),
        None if target.check_type == "tinfoil" && result.tls_matches == Some(true) => gate(
            GateState::Verified,
            "A live TLS handshake proves possession of the quote-bound private key.",
        ),
        None if target.check_type == "ppq" && result.router_tls_live == Some(true) => gate(
            GateState::Verified,
            "A live TLS handshake proves possession of the quote-bound private key.",
        ),
        None if gateway_channel => gate(
            GateState::NotApplicable,
            "This gateway target does not claim a quote-bound client channel.",
        ),
        None => gate(
            GateState::NotProven,
            "No verifier-owned challenge binding was exposed.",
        ),
    };

    let unproven_channel_key = result
        .channel_key_unproven
        .as_deref()
        .filter(|_| result.report_data_binds_signer == Some(true));
    let channel = if let Some(reason) = unproven_channel_key {
        gate(GateState::NotProven, reason)
    } else if result.tls_matches == Some(true)
        || (result.report_data_binds_signer == Some(true)
            && (result.signing_public_key.is_some() || result.e2ee_public_key.is_some()))
        || (target.check_type == "maple"
            && result
                .maple
                .as_ref()
                .is_some_and(|evidence| evidence.session_verified()))
        || (target.check_type == "privatemode"
            && result
                .privatemode_sdk
                .as_ref()
                .is_some_and(|e| e.channel_binding_observed))
    {
        gate(
            GateState::Verified,
            if target.check_type == "chutes" {
                "The quote covers the encryption key and names the workload that asked for it. \
                 That name comes from a Chutes component the hardware measurements do not cover."
            } else {
                "The application channel key is bound to attested evidence."
            },
        )
    } else if gateway_channel {
        gate(
            GateState::NotApplicable,
            "Gateway TLS termination is expected for this target.",
        )
    } else if external_gateway_channel {
        gate(
            GateState::NotApplicable,
            "Gateway TLS terminates outside the attested backend; no enclave-bound client channel is claimed.",
        )
    } else if result.tls_matches == Some(false) || result.report_data_binds_signer == Some(false) {
        gate(
            GateState::Failed,
            "The expected channel key binding failed.",
        )
    } else if result
        .prem
        .as_ref()
        .and_then(|d| d.check("channel_binding"))
        .is_some_and(|check| check.status == "not_exposed")
    {
        gate(
            GateState::NotProven,
            "Prem's evidence covers no encryption key. Its SDK (2.2.0) encrypts to a key from \
             conf-engine.prem.io that it does not compare with this evidence.",
        )
    } else {
        gate(
            GateState::NotProven,
            "No attested application channel binding was verified.",
        )
    };

    let delegated_model_check = is_delegated_model_check(target, result);
    let admission_credited = delegated_model_check
        && router_admission_credited(
            policy,
            result.delegated_admission.as_ref(),
            result.images_verified,
            policy_rejection_reason(result),
            router_quote_live_proven(target, result),
        );
    // Only a Sigstore-verified release by the configured signer counts as verified. A
    // quote-bound compose hash or provider-served manifest only proves the deployment equals
    // what the provider publishes, so it stays not proven.
    let workload_verified =
        (!delegated_model_check && result.sigstore_match == Some(true)) || admission_credited;
    let provider_reference_bound = !delegated_model_check
        && (result.compose_hash_vs_tcb == Some(true)
            || result
                .privatemode_sdk
                .as_ref()
                .is_some_and(|e| e.workload_verified()));
    let workload_failed = result.quoted_workload_mismatch
        || result.compose_hash_vs_tcb == Some(false)
        || (result.compose_hash_vs_tcb != Some(true) && result.compose_hash_valid == Some(false))
        || result.sigstore_match == Some(false);
    let maple_build = result
        .maple
        .as_ref()
        .filter(|evidence| {
            target.check_type == "maple"
                && evidence.pcr0_pinned
                && evidence.document.authenticated()
        })
        .and_then(|evidence| evidence.build.as_ref());
    let workload = if target.check_type == "confidentialai" {
        match result.c8s_pins.as_ref() {
            Some(pins) if pins.node_image_pinned() && pins.live_allowlist_matches_release != Some(false) => gate(
                GateState::Verified,
                format!(
                    "The node image measurements (MRTD/RTMR1/RTMR2) match the Cosign-verified {} release bundle.{}",
                    pins.release_tag,
                    if pins.live_allowlist_method
                        == Some(crate::c8s::LiveAllowlistMethod::ReleaseBundleChecks)
                        && pins.live_allowlist_matches_release == Some(true)
                    {
                        " The live allowlist names that bundle, every image it allows is named by it, and its components are the C8s component set it pins."
                    } else {
                        ""
                    }
                ),
            ),
            Some(pins) if pins.release_search_inconclusive() => gate(
                GateState::NotProven,
                "The signed release that matches the node image could not be determined in this run (the release list or a release asset was unreachable).",
            ),
            Some(pins) if pins.node_image_mismatch() && pins.names_node_image() => gate(
                GateState::Failed,
                format!(
                    "The deployment does not match the Cosign-verified {} release bundle.",
                    pins.release_tag
                ),
            ),
            Some(pins) if pins.node_image_mismatch() => gate(
                GateState::Failed,
                format!(
                    "No Cosign-verified release among the {} production releases examined names the node image (newest: {}).",
                    pins.release_candidates.len(),
                    pins.release_tag
                ),
            ),
            Some(pins) if pins.live_allowlist_mismatch() => gate(
                GateState::Failed,
                if pins.bundle_names_allowlist {
                    format!(
                        "The live allowlist is not the signed {} release's allowlist.json.",
                        pins.release_tag
                    )
                } else {
                    format!(
                        "The live allowlist names the signed {} release bundle but does not match it.",
                        pins.release_tag
                    )
                },
            ),
            Some(pins) if pins.sigstore_verified == Some(false) => gate(
                GateState::Failed,
                "The release bundle did not verify against its Sigstore bundle with the release identity.",
            ),
            Some(_) => gate(
                GateState::NotProven,
                "The release bundle pin could not be evaluated (release assets or Sigstore trust root unreachable).",
            ),
            None => gate(
                GateState::NotProven,
                "No expected workload measurement was verified.",
            ),
        }
    } else if target.check_type == "prem" {
        // MRSEAM and RTMR3 stay unpinned.
        let row = |name| result.prem.as_ref().and_then(|d| d.check(name));
        match row("workload_measurements") {
            _ if row("gpu_count_commitment").is_some_and(|gpus| gpus.status == "failed") => gate(
                GateState::Failed,
                "The attested GPU count does not match the one the workload commits to.",
            ),
            Some(check) if check.status == "verified" => {
                match (row("workload_model"), row("gpu_count_commitment")) {
                    (Some(model), Some(gpus)) if model.status == "verified" => gate(
                        if gpus.status == "verified" {
                            GateState::Verified
                        } else {
                            GateState::NotProven
                        },
                        if gpus.status == "verified" {
                            format!("{}. {}", check.reason, model.reason)
                        } else {
                            gpus.reason.clone()
                        },
                    ),
                    (Some(model), _) if model.status != "verified" => {
                        gate(GateState::NotProven, model.reason.clone())
                    }
                    _ => gate(
                        GateState::NotProven,
                        "The signed workload was not matched to the requested model and GPU count.",
                    ),
                }
            }
            Some(check) if check.status == "failed" => {
                gate(GateState::Failed, check.reason.clone())
            }
            Some(check) => gate(GateState::NotProven, check.reason.clone()),
            None => gate(
                GateState::NotProven,
                "No signed Trustbase workload measurement reference was verified.",
            ),
        }
    } else if workload_verified {
        if admission_credited {
            gate(GateState::Verified, delegated_admission_detail(result))
        } else {
            gate(
                GateState::Verified,
                "The measured workload matches a signed release from the configured signer.",
            )
        }
    } else if workload_failed {
        gate(
            GateState::Failed,
            "Measured workload evidence did not match the expectation.",
        )
    } else if let Some(build) = maple_build {
        gate(GateState::Verified, maple_build_detail(build))
    } else if target.check_type == "maple"
        && result
            .maple
            .as_ref()
            .is_some_and(|evidence| evidence.pcr0_pinned)
    {
        gate(
            GateState::NotProven,
            "PCR0 matches an entry in Maple's self-signed release history; not independently tied to source.",
        )
    } else if provider_reference_bound && result.privatemode_sdk.is_some() {
        gate(
            GateState::NotProven,
            "The launch measurement matches the manifest the provider publishes, but no signed or monitor-held reference vouches for that manifest.",
        )
    } else if provider_reference_bound {
        let basis = if result.snp.is_some() && result.tdx.is_none() {
            "HOST_DATA-pinned mr-config"
        } else {
            "MRCONFIGID"
        };
        gate(
            GateState::NotProven,
            format!(
                "The disclosed compose is bound to the quote ({basis}), but the reference is provider-published: no signed or monitor-held reference vouches for the compose or the guest image (MRTD, RTMR1-2)."
            ),
        )
    } else {
        gate(
            GateState::NotProven,
            "No expected workload measurement was verified.",
        )
    };

    let source_verified = (result.sigstore_bundle_verified == Some(true)
        && result.sigstore_match == Some(true)
        && result.images_verified == Some(true)
        && !delegated_model_check)
        || (admission_credited
            && admission_provenance_gap(result.delegated_admission.as_ref()).is_none());
    let source_failed =
        result.sigstore_bundle_verified == Some(false) || result.sigstore_match == Some(false);
    let source_provenance = if let Some(build) = maple_build {
        gate(GateState::Verified, maple_build_detail(build))
    } else if let Some(replay) = result.compose_files.as_ref() {
        let (signed, reviewed, uncovered) = result
            .compose_images_provenance
            .as_ref()
            .map(|p| (p.signed.len(), p.reviewed_digest.len(), p.uncovered.clone()))
            .unwrap_or((0, 0, Vec::new()));
        let images_word = if signed == 1 { "image" } else { "images" };
        let split =
            format!("{signed} {images_word} by signed provenance, {reviewed} by reviewed digest");
        let unverified_files: Vec<&str> = replay
            .files
            .iter()
            .filter(|file| !file.verified)
            .map(|file| file.file.as_str())
            .collect();
        let compose_bound = result.compose_hash_vs_tcb == Some(true);
        let log_bound = result.compose_hash_valid == Some(true)
            && result.compose_manager_quote_verified == Some(true)
            && result.compose_manager_report_data_bound == Some(true)
            && result.compose_manager_same_td == Some(true);
        let verified = dstack_compose_provenance_verified(
            result.compose_files.as_ref(),
            result.compose_images_provenance.as_ref(),
            result.compose_images.as_ref(),
            compose_bound,
            log_bound,
        );
        if verified {
            gate(
                GateState::Verified,
                format!("{split}; every active image is covered and every required compose-file version matched its recorded sha256."),
            )
        } else {
            let mut detail = format!("{split}.");
            if !uncovered.is_empty() {
                const MAX_NAMED: usize = 6;
                let named = uncovered
                    .iter()
                    .take(MAX_NAMED)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                detail.push_str(&format!(" Uncovered images: {named}"));
                if uncovered.len() > MAX_NAMED {
                    detail.push_str(&format!(" and {} more", uncovered.len() - MAX_NAMED));
                }
                detail.push('.');
            }
            if let Some(reason) = replay.incomplete_reason.as_deref() {
                detail.push_str(&format!(" {reason}."));
            }
            if !unverified_files.is_empty() {
                detail.push_str(&format!(
                    " Active compose files not verified: {}.",
                    unverified_files.join(", ")
                ));
            }
            if !compose_bound {
                detail.push_str(" The compose is not bound to the quote.");
            }
            if !log_bound {
                detail.push_str(
                    " The compose-manager actions log is not bound to a verified quote on the same TD.",
                );
            }
            gate(GateState::NotProven, detail)
        }
    } else if target.check_type == "confidentialai" {
        match result.c8s_pins.as_ref() {
            Some(pins) if pins.node_image_pinned() && pins.live_allowlist_matches_release != Some(false) => gate(
                GateState::Verified,
                format!(
                    "Cosign-verified {} release bundle (release-bundle.yml workflow identity) matches the measured node image.",
                    pins.release_tag
                ),
            ),
            Some(pins) if pins.release_search_inconclusive() => gate(
                GateState::NotProven,
                "The signed release behind the node image could not be determined in this run.",
            ),
            Some(pins) if pins.node_image_mismatch() || pins.live_allowlist_mismatch() => gate(
                GateState::Failed,
                if pins.names_node_image() {
                    format!(
                        "The deployment does not match the Cosign-verified {} release bundle.",
                        pins.release_tag
                    )
                } else {
                    format!(
                        "No Cosign-verified release among the {} production releases examined names the node image (newest: {}).",
                        pins.release_candidates.len(),
                        pins.release_tag
                    )
                },
            ),
            Some(pins) if pins.sigstore_verified == Some(false) => gate(
                GateState::Failed,
                "The release bundle did not verify against its Sigstore bundle with the release identity.",
            ),
            _ => gate(
                GateState::NotProven,
                "Registry existence alone is not source provenance.",
            ),
        }
    } else if source_verified {
        if let Some(replica) = admission_replica(result).filter(|_| admission_credited) {
            gate(GateState::Verified, replica_provenance_detail(replica))
        } else if admission_credited {
            gate(GateState::Verified, delegated_admission_detail(result))
        } else {
            gate(
                GateState::Verified,
                "Signed source/release provenance matched the measured workload.",
            )
        }
    } else if source_failed {
        gate(
            GateState::Failed,
            "Signed source/release provenance did not match.",
        )
    } else if let Some(gap) = admission_credited
        .then(|| admission_provenance_gap(result.delegated_admission.as_ref()))
        .flatten()
    {
        gate(
            GateState::NotProven,
            format!("This check verified the replica's workload but not build provenance: {gap}."),
        )
    } else {
        gate(
            GateState::NotProven,
            "Registry existence alone is not source provenance.",
        )
    };

    let direct_tinfoil_route = target.check_type == "tinfoil"
        && !gateway_channel
        && if target.model.is_some() {
            result
                .route
                .as_ref()
                .is_some_and(|route| route.route_binding == "verified")
        } else {
            result.tls_matches == Some(true)
        };
    let route = if target.check_type == "confidentialai" {
        let bound_by = |pins: &crate::c8s::C8sReleasePins| {
            match pins.route_token_key_binding {
            Some(crate::c8s::OperatorKeyBinding::TrustAuthority) => "the operator key the deployment's attested Trust Authority was launched to trust (its launch file names the key; the node's RTMR3 replays from the chain that key signs)",
            _ => "the operator key the attested node was launched to trust (bound in RTMR3)",
        }
        };
        match result.c8s_pins.as_ref() {
            Some(pins) if pins.route_pinned() && pins.route_token_verified == Some(false) => gate(
                GateState::Failed,
                format!(
                    "The routes token signed by {} authorizes other bytes than the published routes manifest.",
                    bound_by(pins)
                ),
            ),
            Some(pins) if pins.route_pinned() && pins.route_token_verified == Some(true) => gate(
                GateState::Verified,
                format!(
                    "The attested route digest equals the published routes manifest, which routes the pinned host to the pinned workload. The manifest was signed by {} (key SHA-256 {}); this does not identify who the operator is.",
                    bound_by(pins),
                    pins.route_token_operator_key_sha256.as_deref().unwrap_or("<unknown>")
                ),
            ),
            Some(pins) if pins.route_pinned() => gate(
                GateState::Verified,
                "The attested route digest equals the published routes manifest, which routes the pinned host to the pinned workload. The operator signature on that manifest (the routes token) was not verified in this run.",
            ),
            Some(pins) if pins.route_failed() => gate(
                GateState::Failed,
                "The attested route digest or the published routes manifest does not match the pin.",
            ),
            Some(_) => gate(
                GateState::NotProven,
                "The routes manifest pin could not be evaluated (routes endpoint unreachable).",
            ),
            None => gate(
                GateState::NotProven,
                "No request-bound storefront-to-backend route receipt was verified.",
            ),
        }
    } else if self_route {
        gate(
            GateState::Verified,
            "Direct attested endpoint, no storefront hop: the live channel key is bound to the quote.",
        )
    } else if let Some(replica) = attested_replica_route(target, result, admission_credited) {
        gate(GateState::Verified, replica_route_detail(target, replica))
    } else if let Some(gap) = replica_listing_gap(result.delegated_admission.as_ref()) {
        gate(
            GateState::NotProven,
            format!("The route to an attested model server was not shown: {gap}."),
        )
    } else if is_delegated_model_check(target, result) {
        gate(
            GateState::NotProven,
            "No route from the attested router to an attested model server was verified.",
        )
    } else if direct_tinfoil_route
        || result
            .route
            .as_ref()
            .is_some_and(|route| route.route_binding == "verified")
    {
        gate(
            GateState::Verified,
            "A request-bound route receipt was verified.",
        )
    } else if gateway_channel {
        gate(
            GateState::NotApplicable,
            "This target is the gateway workload, not a storefront-to-model route.",
        )
    } else {
        gate(
            GateState::NotProven,
            "No request-bound storefront-to-backend route receipt was verified.",
        )
    };

    VerificationGates {
        hardware,
        tcb,
        freshness,
        channel,
        workload,
        source_provenance,
        route,
    }
}

fn route_party(organization: &str, confidence: &str, evidence: &str) -> RoutePartyEvidence {
    RoutePartyEvidence {
        organization: organization.to_string(),
        confidence: confidence.to_string(),
        evidence: evidence.to_string(),
    }
}

fn derive_route_evidence(target: &CheckTarget, result: &CheckOutput) -> RouteEvidence {
    let mut route = RouteEvidence {
        route_binding: "not-verified".to_string(),
        route_binding_basis: None,
        router: None,
        workload_operator: None,
        tee_platform: None,
        cloud_host: None,
        deployment_id: result.app_id.clone(),
        instance_id: None,
        upstream_model: None,
    };

    let self_route = self_route_verified(target, result);

    match target.provider.as_str() {
        "tinfoil" => {
            let confidence = if appraised_quote_present(result) {
                "verified"
            } else {
                "declared"
            };
            route.router = Some(route_party(
                "tinfoil",
                confidence,
                "Tinfoil router enclave endpoint (inference.tinfoil.sh).",
            ));
            route.workload_operator = Some(route_party(
                "tinfoil",
                confidence,
                "Backend enclave verification is delegated to the router chain.",
            ));
            route.tee_platform = Some(route_party(
                "tinfoil",
                confidence,
                "Tinfoil target and deployment evidence.",
            ));
            if self_route
                || (result.tls_matches == Some(true)
                    && target
                        .metadata
                        .get("channel")
                        .is_none_or(|channel| channel != "gateway"))
            {
                route.route_binding = "verified".to_string();
                if self_route {
                    route.route_binding_basis = Some("direct-attested-endpoint".to_string());
                }
            }
        }
        "chutes" => {
            let confidence = if appraised_quote_present(result) || result.nvidia.is_some() {
                "corroborated"
            } else {
                "declared"
            };
            route.workload_operator = Some(route_party(
                "chutes",
                confidence,
                "Direct Chutes target and deployment evidence.",
            ));
            route.tee_platform = Some(route_party(
                "chutes",
                confidence,
                "Chutes TEE target and evidence format.",
            ));
        }
        "ppq" => {
            route.upstream_model = result
                .delegated_admission
                .as_ref()
                .and_then(|admission| admission.router_model.clone());
            let router_corroborated = result.sigstore_bundle_verified == Some(true)
                && result.sigstore_match == Some(true);
            let backend_corroborated = result
                .backend_host
                .as_deref()
                .is_some_and(|host| host.contains("tinfoil"))
                && (result.backend_tdx.is_some() || result.backend_snp.is_some());
            route.router = Some(route_party(
                "tinfoil",
                if router_corroborated {
                    "corroborated"
                } else {
                    "declared"
                },
                "PPQ private-mode evidence identifies the Tinfoil model router.",
            ));
            route.workload_operator = Some(route_party(
                "tinfoil",
                if backend_corroborated {
                    "corroborated"
                } else {
                    "declared"
                },
                if backend_corroborated {
                    "The configured Tinfoil backend enclave independently attested; the request route is not bound."
                } else {
                    "PPQ private models run on Tinfoil backends; backend enclave attestation is delegated to the verified router chain."
                },
            ));
        }
        "privatemode" => {
            let platform_confidence = if result
                .privatemode_sdk
                .as_ref()
                .is_some_and(|e| e.hardware_verified())
            {
                "verified"
            } else {
                "declared"
            };
            route.workload_operator = Some(route_party(
                "edgeless-systems",
                "declared",
                "Privatemode architecture.",
            ));
            route.tee_platform = Some(route_party(
                "contrast",
                platform_confidence,
                "Privatemode architecture and active Contrast manifest evidence.",
            ));
            route.cloud_host = Some(route_party(
                "scaleway",
                "declared",
                "Privatemode architecture documentation.",
            ));
        }
        "maple" => {
            route.workload_operator =
                Some(route_party("maple", "declared", "Maple service endpoint."));
            route.cloud_host = Some(route_party(
                "aws",
                "declared",
                "AWS Nitro attestation format.",
            ));
            if self_route {
                route.route_binding = "verified".to_string();
                route.route_binding_basis = Some("direct-attested-endpoint".to_string());
            }
        }
        "prem" => {
            let details = result.prem.as_ref();
            let cpu_verified = details.is_some_and(|d| d.cpu_verified);
            let gpu_verified = details.is_some_and(|d| d.gpu_verified);
            let platform_label = match details.map(|d| d.cpu_module.as_str()) {
                Some("tdx") => "intel-tdx",
                Some("sev") => "amd-sev-snp",
                Some("azure") => "azure-vtpm",
                _ => "prem-enclave",
            };
            route.tee_platform = Some(route_party(
                platform_label,
                if cpu_verified { "verified" } else { "declared" },
                if cpu_verified {
                    "The CPU attestation evidence verified against vendor collateral and binds the verifier nonce."
                } else {
                    "The Prem gateway advertises this CPU module; the evidence is unverified."
                },
            ));
            // No claim in the evidence names the workload operator, and hardware authenticity
            // is not operator identity, so Prem stays "declared".
            route.workload_operator = Some(route_party(
                "prem",
                "declared",
                "Prem confidential-inference workload behind gateway.prem.io; the model route \
                 itself is not bound to evidence.",
            ));
            if gpu_verified {
                route.cloud_host = Some(route_party(
                    "nvidia-cc-gpu",
                    "corroborated",
                    "NVIDIA-signed EAT tokens verified against NVIDIA's JWKS for every \
                     advertised GPU.",
                ));
            }
            route.upstream_model = target.model.clone();
        }
        _ => {}
    }

    if result.app_id.as_deref() == Some(PHALA_DSTACK_APP_ID) {
        // The quote does not bind the provider-returned app_id, so it never rises above
        // "declared".
        route.tee_platform = Some(route_party(
            "phala-dstack",
            "declared",
            "The provider returned a known dstack application identity label; it is not quote-bound.",
        ));
    }

    route
}

#[derive(Debug, Clone, Copy, Serialize)]
enum HardwareEvaluation {
    NotEvaluated,
    Rejected,
}

#[derive(Debug, Serialize)]
struct CheckOutput {
    hardware_evaluation: Option<HardwareEvaluation>,
    status: String,
    error: Option<String>,
    tdx: Option<crate::tdx::TdxVerificationResult>,
    snp: Option<crate::snp::SnpVerificationResult>,
    nvidia: Option<crate::nvidia::NvidiaVerificationResult>,
    compose_hash_valid: Option<bool>,
    compose_hash_vs_tcb: Option<bool>,
    dstack_report_data_bound: Option<bool>,
    dstack_host_data_bound: Option<bool>,
    compose_manager_quote_verified: Option<bool>,
    compose_manager_report_data_bound: Option<bool>,
    compose_manager_same_td: Option<bool>,
    images_verified: Option<bool>,
    tls_fingerprint: Option<String>,
    tls_matches: Option<bool>,
    tls_endpoint: Option<crate::tls::TlsEndpoint>,
    gateway_quote_verified: Option<bool>,
    gateway_tls_bound: Option<bool>,
    version: Option<String>,
    last_deploy_tag: Option<String>,
    app_name: Option<String>,
    app_id: Option<String>,
    report_data_binds_signer: Option<bool>,
    channel_key_unproven: Option<String>,
    quoted_workload_mismatch: bool,
    report_data_binds_nonce: Option<bool>,
    compose_images: Option<Vec<String>>,
    compose_images_provenance: Option<crate::ghattest::ComposeImagesProvenance>,
    compose_files: Option<crate::venice::ComposeFilesReplay>,
    rtmr0: Option<String>,
    mrtd: Option<String>,
    os_image_hash: Option<String>,
    sigstore_match: Option<bool>,
    sigstore_bundle_verified: Option<bool>,
    sigstore_tag: Option<String>,
    release_digest: Option<String>,
    sigstore_repo: Option<String>,
    backend_host: Option<String>,
    backend_tdx: Option<crate::tdx::TdxVerificationResult>,
    backend_snp: Option<crate::snp::SnpVerificationResult>,
    backend_tls_matches: Option<bool>,
    backend_sigstore_repo: Option<String>,
    backend_sigstore_tag: Option<String>,
    backend_sigstore_match: Option<bool>,
    backend_sigstore_bundle_verified: Option<bool>,
    backend_sigstore_error: Option<String>,
    backend_sigstore_error_is_transient: Option<bool>,
    backend_release_digest: Option<String>,
    backend_images_verified: Option<bool>,
    certificate_domain_matches: Option<bool>,
    certificate_binds_hpke: Option<bool>,
    certificate_binds_attestation: Option<bool>,
    cert_chain_trusted: Option<bool>,
    router_tls_live: Option<bool>,
    router_config_images: Option<Vec<String>>,
    backend_config_images: Option<Vec<String>>,
    config_images: Option<Vec<String>>,
    manifest_pinned_measurements: Option<Vec<String>>,
    manifest_workloads: Option<Vec<String>>,
    privatemode_sdk: Option<crate::privatemode_sdk::PrivatemodeSdkEvidence>,
    prem: Option<crate::prem::PremCheckDetails>,
    maple: Option<crate::maple::MapleEvidence>,
    c8s_pins: Option<crate::c8s::C8sReleasePins>,
    served_models: Option<Vec<String>>,
    source_url: Option<String>,
    evidence_attempts: Option<u32>,
    signing_public_key: Option<String>,
    signing_algo: Option<String>,
    e2ee_public_key: Option<String>,
    e2ee_key_algo: Option<String>,
    tinfoil_direct_enclave: Option<bool>,

    delegated_admission: Option<crate::tinfoil::RouterAdmission>,
    quotes_gateway: Option<bool>,
    route: Option<RouteEvidence>,
    workload_reference: Option<WorkloadReference>,
}

impl CheckOutput {
    fn ok(status: &str) -> Self {
        Self {
            hardware_evaluation: None,
            status: status.to_string(),
            error: None,
            tdx: None,
            snp: None,
            nvidia: None,
            compose_hash_valid: None,
            compose_hash_vs_tcb: None,
            dstack_report_data_bound: None,
            dstack_host_data_bound: None,
            compose_manager_quote_verified: None,
            compose_manager_report_data_bound: None,
            compose_manager_same_td: None,
            images_verified: None,
            tls_fingerprint: None,
            tls_matches: None,
            tls_endpoint: None,
            gateway_quote_verified: None,
            gateway_tls_bound: None,
            version: None,
            last_deploy_tag: None,
            app_name: None,
            app_id: None,
            report_data_binds_signer: None,
            quoted_workload_mismatch: false,
            channel_key_unproven: None,
            report_data_binds_nonce: None,
            compose_images: None,
            compose_images_provenance: None,
            compose_files: None,
            rtmr0: None,
            mrtd: None,
            os_image_hash: None,
            sigstore_match: None,
            sigstore_bundle_verified: None,
            sigstore_tag: None,
            release_digest: None,
            sigstore_repo: None,
            backend_host: None,
            backend_tdx: None,
            backend_snp: None,
            backend_tls_matches: None,
            backend_sigstore_repo: None,
            backend_sigstore_tag: None,
            backend_sigstore_match: None,
            backend_sigstore_bundle_verified: None,
            backend_sigstore_error: None,
            backend_sigstore_error_is_transient: None,
            backend_release_digest: None,
            backend_images_verified: None,
            certificate_domain_matches: None,
            certificate_binds_hpke: None,
            certificate_binds_attestation: None,
            router_tls_live: None,
            cert_chain_trusted: None,
            router_config_images: None,
            backend_config_images: None,
            config_images: None,
            manifest_pinned_measurements: None,
            manifest_workloads: None,
            privatemode_sdk: None,
            prem: None,
            maple: None,
            c8s_pins: None,
            served_models: None,
            source_url: None,
            evidence_attempts: None,
            signing_public_key: None,
            signing_algo: None,
            e2ee_public_key: None,
            e2ee_key_algo: None,
            tinfoil_direct_enclave: None,
            delegated_admission: None,
            quotes_gateway: None,
            route: None,
            workload_reference: None,
        }
    }

    fn err(e: VerifyError) -> Self {
        let status = if e.is_transient() {
            "unreachable"
        } else {
            "failed"
        };
        // An untagged, non-transient error scores the hardware gate as failed. Only a caller
        // that knows appraisal was never reached may set NotEvaluated.
        let hardware_evaluation = match &e {
            VerifyError::HardwareAppraisal { .. }
            | VerifyError::TdxQuote { .. }
            | VerifyError::SnpReport { .. }
            | VerifyError::Policy { .. }
            | VerifyError::PolicyRejected { .. } => Some(HardwareEvaluation::Rejected),
            _ => None,
        };
        Self {
            hardware_evaluation,
            status: status.to_string(),
            error: Some(e.to_string()),
            ..Self::ok("failed")
        }
        .with_rejected_evidence(&e)
    }

    fn with_rejected_evidence(mut self, error: &VerifyError) -> Self {
        match error.rejected_evidence() {
            Some(RejectedEvidence::Tdx(tdx)) => self.tdx = Some(tdx.clone()),
            Some(RejectedEvidence::Snp(snp)) => self.snp = Some(snp.clone()),
            None => {}
        }
        self
    }

    fn routed_err(e: VerifyError) -> Self {
        let appraised = matches!(&e, VerifyError::HardwareAppraisal { .. });
        let incomplete = matches!(&e, VerifyError::EvidenceIncomplete { .. });
        let mut output = Self::err(e);
        if incomplete {
            output.status = "partial".to_string();
        }
        if !appraised {
            output.hardware_evaluation = Some(HardwareEvaluation::NotEvaluated);
        }
        output
    }

    fn health(status: &str) -> Self {
        Self::ok(status)
    }

    fn with_evidence_attempts(mut self, attempts: u32) -> Self {
        self.evidence_attempts = Some(attempts);
        self
    }
}

async fn run_tinfoil_check(target: &CheckTarget, policy: &Policy) -> CheckOutput {
    let repo = target.metadata.get("repo").map(|s| s.as_str());
    if let Some(model) = target.model.as_deref() {
        return run_tinfoil_route_check(target, model, repo, policy).await;
    }

    let host = target.host.as_deref().unwrap_or(&target.url);
    let source_url = if host.contains("://") {
        format!(
            "{}/.well-known/tinfoil-attestation",
            host.trim_end_matches('/')
        )
    } else {
        format!(
            "https://{}/.well-known/tinfoil-attestation",
            host.trim_end_matches('/')
        )
    };
    match crate::tinfoil::verify(host, true, policy, repo).await {
        Ok(result) => {
            let requires_tls_binding = target
                .metadata
                .get("channel")
                .is_none_or(|channel| channel != "gateway");
            let (status, error) = tinfoil_status(&result, repo, requires_tls_binding);
            CheckOutput {
                status,
                error,
                source_url: Some(source_url),
                tdx: result.tdx,
                snp: result.snp,
                tls_fingerprint: result.tls_fingerprint,
                tls_matches: result.tls_matches_attested_key,
                tls_endpoint: result.tls_endpoint,
                version: result.version,
                sigstore_match: result.sigstore_match,
                sigstore_bundle_verified: result.sigstore_bundle_verified,
                sigstore_tag: result.sigstore_tag,
                release_digest: result.release_digest,
                sigstore_repo: repo.map(str::to_string),
                config_images: result.config_images,
                images_verified: result.images_verified,
                ..CheckOutput::ok("verified")
            }
        }
        Err(e) => CheckOutput::err(e),
    }
}

/// Reviewed mapping of direct-enclave model id to release repo. A catalog-supplied repo
/// becomes the expected Sigstore signer, so it is trusted only when it matches an entry.
const TINFOIL_DIRECT_ENCLAVE_PROVENANCE_POLICY: &[(&str, &str)] =
    &[("pii-filter", "tinfoilsh/confidential-pii-cpu")];

fn reviewed_direct_enclave_repo<'a>(
    model: &str,
    catalog_repo: Option<&'a str>,
) -> (Option<&'a str>, Option<String>) {
    let Some(repo) = catalog_repo else {
        return (None, None);
    };
    let reviewed = TINFOIL_DIRECT_ENCLAVE_PROVENANCE_POLICY
        .iter()
        .any(|(policy_model, policy_repo)| *policy_model == model && *policy_repo == repo);
    if reviewed {
        (Some(repo), None)
    } else {
        (
            None,
            Some(format!(
                "catalog repo {repo} not in the reviewed provenance policy"
            )),
        )
    }
}

async fn run_tinfoil_route_check(
    target: &CheckTarget,
    model: &str,
    repo: Option<&str>,
    policy: &Policy,
) -> CheckOutput {
    let api_key = target.metadata.get("api_key").map(String::as_str);
    match crate::tinfoil::tinfoil_probe_plan(model).await {
        crate::tinfoil::TinfoilProbePlan::DirectEnclave {
            host,
            repo: catalog_repo,
        } => {
            // A catalog entry without a repo gets no release policy: substituting the
            // router's repo would test the enclave against the wrong signed release.
            let (repo, no_policy_reason) =
                reviewed_direct_enclave_repo(model, catalog_repo.as_deref());
            run_tinfoil_direct_enclave_check(
                model,
                &host,
                repo,
                no_policy_reason.as_deref(),
                api_key,
                policy,
            )
            .await
        }
        crate::tinfoil::TinfoilProbePlan::Router { endpoint } => {
            run_tinfoil_router_model_check(model, repo, api_key, policy, &endpoint).await
        }
    }
}

async fn run_tinfoil_router_model_check(
    model: &str,
    repo: Option<&str>,
    api_key: Option<&str>,
    policy: &Policy,
    probe_endpoint: &str,
) -> CheckOutput {
    let source_url = format!(
        "https://{}/.well-known/tinfoil-attestation",
        crate::tinfoil::TINFOIL_ROUTER_HOST
    );
    match crate::tinfoil::verify_model_route(model, api_key, policy, repo, probe_endpoint).await {
        Ok(result) => {
            let (status, error) = tinfoil_route_status_with_admission(
                &result,
                repo,
                router_admission_credited(
                    policy,
                    result.admission.as_ref(),
                    result.router.images_verified,
                    quote_policy_rejection(result.router.tdx.as_ref(), result.router.snp.as_ref()),
                    // Tinfoil's router is the one this run measured itself.
                    true,
                ),
            );
            let route = tinfoil_route_evidence(&result);
            CheckOutput {
                status: status.clone(),
                error,
                source_url: Some(source_url),
                tdx: result.router.tdx,
                snp: result.router.snp,
                tls_fingerprint: result.router.tls_fingerprint,
                tls_matches: result.router.tls_matches_attested_key,
                tls_endpoint: result.router.tls_endpoint,
                version: result.router.version,
                sigstore_match: result.router.sigstore_match,
                sigstore_bundle_verified: result.router.sigstore_bundle_verified,
                sigstore_tag: result.router.sigstore_tag,
                release_digest: result.router.release_digest,
                sigstore_repo: repo.map(str::to_string),
                config_images: result.router.config_images,
                images_verified: result.router.images_verified,
                backend_host: result.enclave_host.clone(),
                e2ee_public_key: result.hpke_public_key.clone(),
                e2ee_key_algo: result.hpke_public_key.as_ref().map(|_| "hpke".to_string()),
                report_data_binds_signer: result.hpke_binds_report,
                route: Some(route),
                tinfoil_direct_enclave: Some(false),
                delegated_admission: result.admission,
                ..CheckOutput::ok(&status)
            }
        }
        Err(e) => CheckOutput::err(e),
    }
}

async fn run_tinfoil_direct_enclave_check(
    model: &str,
    host: &str,
    repo: Option<&str>,
    no_policy_reason: Option<&str>,
    api_key: Option<&str>,
    policy: &Policy,
) -> CheckOutput {
    let source_url = format!("https://{host}/.well-known/tinfoil-attestation");
    match crate::tinfoil::verify_direct_enclave_model(model, host, api_key, policy, repo).await {
        Ok(result) => tinfoil_direct_enclave_output(result, repo, no_policy_reason, source_url),
        Err(e) => CheckOutput::err(e),
    }
}

fn tinfoil_direct_enclave_output(
    result: crate::tinfoil::TinfoilDirectEnclaveResult,
    repo: Option<&str>,
    no_policy_reason: Option<&str>,
    source_url: String,
) -> CheckOutput {
    let route = tinfoil_direct_enclave_route_evidence(&result);
    let (status, error) = tinfoil_direct_enclave_status(&result, repo, no_policy_reason);
    let tls_fingerprint = result
        .probe_tls_fingerprint
        .clone()
        .or_else(|| result.enclave.tls_fingerprint.clone());
    let tls_matches = result
        .probe_tls_matches_report
        .or_else(|| tinfoil_direct_enclave_free_tls_bound(&result).then_some(true));

    CheckOutput {
        status: status.clone(),
        error,
        source_url: Some(source_url),
        tdx: result.enclave.tdx,
        snp: result.enclave.snp,
        tls_fingerprint,
        tls_matches,
        tls_endpoint: result.enclave.tls_endpoint,
        version: result.enclave.version,
        sigstore_match: result.enclave.sigstore_match,
        sigstore_bundle_verified: result.enclave.sigstore_bundle_verified,
        sigstore_tag: result.enclave.sigstore_tag,
        release_digest: result.enclave.release_digest,
        sigstore_repo: repo.map(str::to_string),
        config_images: result.enclave.config_images,
        images_verified: result.enclave.images_verified,
        backend_host: Some(result.host.clone()),
        route: Some(route),
        tinfoil_direct_enclave: Some(true),
        ..CheckOutput::ok(&status)
    }
}

/// Any probe attempt makes the probe's own connection the evidence, so the free capture
/// counts only when none ran.
fn tinfoil_direct_enclave_free_tls_bound(
    result: &crate::tinfoil::TinfoilDirectEnclaveResult,
) -> bool {
    result.inference_served.is_none()
        && result.inference_error.is_none()
        && result.probe_tls_matches_report.is_none()
        && result.enclave.tls_matches_attested_key == Some(true)
}

fn tinfoil_direct_enclave_route_evidence(
    result: &crate::tinfoil::TinfoilDirectEnclaveResult,
) -> RouteEvidence {
    let enclave_verified = result.enclave.tdx.is_some() || result.enclave.snp.is_some();
    // A hardware report plus plain HTTPS does not prove the attested enclave served the
    // request; only a probe connection whose TLS key matches the quote-bound key does.
    let probe_bound = enclave_verified
        && result.inference_served == Some(true)
        && result.probe_tls_matches_report == Some(true);
    // With no probe, a dedicated enclave host has no storefront hop: the quote-bound key of its
    // attestation connection is the route, recorded with its own basis (not request-bound).
    let self_bound =
        !probe_bound && enclave_verified && tinfoil_direct_enclave_free_tls_bound(result);
    let route_binding = if probe_bound || self_bound {
        "verified"
    } else {
        "not-verified"
    };
    RouteEvidence {
        route_binding: route_binding.to_string(),
        route_binding_basis: self_bound.then(|| DIRECT_ATTESTED_ENDPOINT_BASIS.to_string()),
        router: None,
        workload_operator: Some(route_party(
            "tinfoil",
            if enclave_verified {
                "verified"
            } else {
                "declared"
            },
            &format!(
                "{} is served directly by its own attested enclave; the serving \
                 enclave attestation was verified at {}.",
                result.model, result.host
            ),
        )),
        tee_platform: Some(route_party(
            "tinfoil",
            if enclave_verified {
                "verified"
            } else {
                "declared"
            },
            &format!(
                "Dedicated enclave host {} attestation verified directly.",
                result.host
            ),
        )),
        cloud_host: None,
        deployment_id: Some(result.host.clone()),
        instance_id: None,
        upstream_model: Some(result.model.clone()),
    }
}

fn tinfoil_direct_enclave_failure_reasons(
    result: &crate::tinfoil::TinfoilDirectEnclaveResult,
    repo: Option<&str>,
    no_policy_reason: Option<&str>,
) -> Vec<VerificationFailure> {
    // The edge may serve a rotating certificate pool, so a TLS mismatch on the root-path
    // capture is incomplete, not a failure.
    let mut failures = tinfoil_failure_reasons(&result.enclave, repo, false, no_policy_reason);
    if result.enclave.tls_matches_attested_key == Some(false) {
        failures.push(VerificationFailure::incomplete(
            "TLS did not terminate at the enclave-bound certificate this run",
        ));
    }

    // A mismatch on the probe connection is critical: the request was provably not served
    // by the quote-attested key.
    match result.probe_tls_matches_report {
        Some(true) => {}
        Some(false) => failures.push(VerificationFailure::critical(
            "Inference probe connection's TLS key does not match the enclave quote's report_data",
        )),
        None => failures.push(VerificationFailure::incomplete(format!(
            "Inference probe TLS binding not established: {}",
            result
                .probe_tls_note
                .as_deref()
                .unwrap_or("the probe connection did not expose its peer certificate")
        ))),
    }

    if result.inference_served.is_none() {
        if let Some(error) = result.inference_error.as_deref() {
            failures.push(VerificationFailure::incomplete(format!(
                "Inference route probe failed: {}",
                error
            )));
        } else if let Some(reason) = result.inference_probe_skipped_reason.as_deref() {
            failures.push(VerificationFailure::incomplete(reason.to_string()));
        } else {
            failures.push(VerificationFailure::incomplete(
                "Inference route probe skipped (TINFOIL_API_KEY not configured)",
            ));
        }
    }

    failures
}

fn tinfoil_direct_enclave_status(
    result: &crate::tinfoil::TinfoilDirectEnclaveResult,
    repo: Option<&str>,
    no_policy_reason: Option<&str>,
) -> (String, Option<String>) {
    // Critical failures are checked first so an unobservable probe cannot downgrade them
    // to unreachable.
    let failures = tinfoil_direct_enclave_failure_reasons(result, repo, no_policy_reason);
    if failures
        .iter()
        .any(|failure| failure.disposition == FailureDisposition::Critical)
    {
        return status_from_failures(failures);
    }
    let probe_unobserved = match result.inference_served {
        Some(false) => true,
        None => result.inference_error.is_some(),
        Some(true) => false,
    };
    if probe_unobserved {
        let detail = inference_probe_unobserved_detail(
            result.inference_status,
            result.inference_error.as_deref(),
        );
        return (
            "unreachable".to_string(),
            Some(format!(
                "Inference route probe for {} could not be observed: {}",
                result.model, detail
            )),
        );
    }
    status_from_failures(failures)
}

fn tinfoil_route_evidence(result: &crate::tinfoil::TinfoilModelRouteResult) -> RouteEvidence {
    let router_verified = result.router.tdx.is_some() || result.router.snp.is_some();
    let enclave_disclosed = result.enclave_host.is_some();
    RouteEvidence {
        route_binding_basis: None,
        route_binding: if result.inference_served == Some(true)
            && enclave_disclosed
            && result.hpke_binds_report == Some(true)
        {
            "verified".to_string()
        } else {
            "not-verified".to_string()
        },
        router: Some(route_party(
            "tinfoil",
            if router_verified {
                "verified"
            } else {
                "declared"
            },
            "Tinfoil router enclave attestation verified at inference.tinfoil.sh.",
        )),
        workload_operator: Some(route_party(
            "tinfoil",
            "declared",
            "Backend enclave host disclosed per-request via the tinfoil-enclave header; \
             per Tinfoil's documented architecture the router attests backend enclaves \
             (chained attestation) — not independently verified by this monitor.",
        )),
        tee_platform: Some(route_party(
            "tinfoil",
            if router_verified {
                "verified"
            } else {
                "declared"
            },
            "Router quote verified; backend hop predicates disclosed via tinfoil-pt headers.",
        )),
        cloud_host: None,
        deployment_id: result.enclave_host.clone(),
        instance_id: None,
        upstream_model: Some(result.model.clone()),
    }
}

#[cfg(test)]
fn tinfoil_route_status(
    result: &crate::tinfoil::TinfoilModelRouteResult,
    repo: Option<&str>,
) -> (String, Option<String>) {
    tinfoil_route_status_with_admission(result, repo, false)
}

fn tinfoil_route_status_with_admission(
    result: &crate::tinfoil::TinfoilModelRouteResult,
    repo: Option<&str>,
    admission_credited: bool,
) -> (String, Option<String>) {
    // Critical failures are checked first so an unobservable probe cannot downgrade them
    // to unreachable.
    let failures = tinfoil_route_failure_reasons_with_admission(result, repo, admission_credited);
    if failures
        .iter()
        .any(|failure| failure.disposition == FailureDisposition::Critical)
    {
        return status_from_failures(failures);
    }
    let probe_unobserved = match result.inference_served {
        Some(false) => true,
        None => result.inference_error.is_some(),
        Some(true) => false,
    };
    if probe_unobserved {
        let detail = inference_probe_unobserved_detail(
            result.inference_status,
            result.inference_error.as_deref(),
        );
        return (
            "unreachable".to_string(),
            Some(format!(
                "Inference route probe for {} could not be observed: {}",
                result.model, detail
            )),
        );
    }
    status_from_failures(failures)
}

fn inference_probe_unobserved_detail(status: Option<u16>, error: Option<&str>) -> String {
    match status {
        Some(status) => {
            let hint = match status {
                401 | 403 => " (check TINFOIL_API_KEY)",
                _ => "",
            };
            format!("HTTP {status}{hint}")
        }
        None => error.unwrap_or("probe failed").to_string(),
    }
}

#[cfg(test)]
fn tinfoil_route_failure_reasons(
    result: &crate::tinfoil::TinfoilModelRouteResult,
    repo: Option<&str>,
) -> Vec<VerificationFailure> {
    tinfoil_route_failure_reasons_with_admission(result, repo, false)
}

fn tinfoil_route_failure_reasons_with_admission(
    result: &crate::tinfoil::TinfoilModelRouteResult,
    repo: Option<&str>,
    admission_credited: bool,
) -> Vec<VerificationFailure> {
    // TLS termination inside the enclave is not required: the edge serves a rotating
    // certificate pool, often a CA-issued frontend certificate, so the quote-bound EHBP key
    // is the channel proof.
    let mut failures = tinfoil_failure_reasons(&result.router, repo, false, None);

    if result.router.tls_matches_attested_key == Some(false) {
        failures.push(VerificationFailure::incomplete(
            "TLS did not terminate at the enclave-bound certificate this run; \
             payload confidentiality relies on the quote-bound EHBP key",
        ));
    }

    match result.hpke_binds_report {
        Some(true) => {}
        Some(false) => failures.push(VerificationFailure::critical(
            "EHBP HPKE key does not match the router quote's report_data",
        )),
        None => {
            if let Some(error) = result.hpke_fetch_error.as_deref() {
                failures.push(VerificationFailure::incomplete(format!(
                    "EHBP HPKE key config fetch failed: {}",
                    error
                )));
            } else {
                failures.push(VerificationFailure::incomplete(
                    "EHBP HPKE key config was not published by the router, or uses an unsupported key configuration",
                ));
            }
        }
    }

    match result.inference_served {
        Some(true) => {
            if result.enclave_host.is_none() {
                failures.push(VerificationFailure::incomplete(
                    "Router did not disclose the serving enclave (tinfoil-enclave)",
                ));
            }
            if result.predicates.is_empty() {
                failures.push(VerificationFailure::incomplete(
                    "Router did not disclose chain attestation predicates (tinfoil-pt)",
                ));
            }
        }
        // A non-2xx probe is reported as unreachable by the status function.
        Some(false) => {}
        None => {
            if let Some(error) = result.inference_error.as_deref() {
                failures.push(VerificationFailure::incomplete(format!(
                    "Inference route probe failed: {}",
                    error
                )));
            } else if let Some(reason) = result.inference_probe_skipped_reason.as_deref() {
                failures.push(VerificationFailure::incomplete(reason.to_string()));
            } else {
                failures.push(VerificationFailure::incomplete(
                    "Inference route probe skipped (TINFOIL_API_KEY not configured)",
                ));
            }
        }
    }
    if !admission_credited {
        failures.push(VerificationFailure::incomplete(
            "Backend model enclave attestation is delegated to the verified router chain",
        ));
        if let Some(reason) = router_admission_denial_reason(result.admission.as_ref()) {
            failures.push(VerificationFailure::incomplete(reason));
        }
    }
    if let Some(gap) = admission_credited
        .then(|| admission_provenance_gap(result.admission.as_ref()))
        .flatten()
    {
        failures.push(VerificationFailure::incomplete(format!(
            "Source provenance not verified for the attested replica: {gap}"
        )));
    }
    let gap = replica_listing_gap(result.admission.as_ref()).or_else(|| {
        result
            .admission
            .is_none()
            .then_some("router admission was not checked")
    });
    if let Some(gap) = gap {
        failures.push(VerificationFailure::incomplete(format!(
            "Route to an attested model server not shown: {gap}"
        )));
    }
    if let Some(gap) = replica_tcb_gap(result.admission.as_ref()) {
        failures.push(VerificationFailure::incomplete(gap));
    }

    failures
}

async fn run_venice_check(target: &CheckTarget, policy: &Policy) -> CheckOutput {
    let Some(model) = target.model.as_deref() else {
        return CheckOutput::err(VerifyError::Policy {
            reason: "venice model check has no catalog-derived model".into(),
        });
    };
    match crate::venice::verify_venice(model, &target.url, policy).await {
        Ok(r) => CheckOutput::from_dstack(r),
        Err(e) => CheckOutput::routed_err(e),
    }
}

async fn run_redpill_check(target: &CheckTarget, policy: &Policy) -> CheckOutput {
    let Some(model) = target.model.as_deref() else {
        return CheckOutput::err(VerifyError::Policy {
            reason: "redpill model check has no catalog-derived model".into(),
        });
    };
    match crate::venice::verify_redpill(model, policy).await {
        Ok(r) => CheckOutput::from_dstack(r),
        Err(e) => CheckOutput::routed_err(e),
    }
}

async fn run_near_check(target: &CheckTarget, policy: &Policy) -> CheckOutput {
    let Some(model) = target.model.as_deref() else {
        return CheckOutput::err(VerifyError::Policy {
            reason: "near model check has no catalog-derived model".into(),
        });
    };
    let api_key = target.metadata.get("api_key").map(String::as_str);
    match crate::venice::verify_near(model, api_key, policy).await {
        Ok(verification) => near_check_output(verification),
        Err(e) => CheckOutput::routed_err(e),
    }
}

fn near_candidate_severity(outcome: &crate::venice::NearCandidateOutcome) -> u32 {
    match &outcome.result {
        Err(_) => 3,
        Ok(result) => {
            let failures = if result.chutes_format {
                redpill_chutes_failure_reasons(result)
            } else {
                dstack_failure_reasons(result)
            };
            let (status, _) = status_from_failures(failures);
            match status.as_str() {
                "failed" => 2,
                "partial" => 1,
                _ => 0,
            }
        }
    }
}

fn near_candidate_label(outcome: &crate::venice::NearCandidateOutcome) -> String {
    match &outcome.instance_id {
        Some(instance) => format!(
            "NEAR model attestation candidate {} (instance {})",
            outcome.index, instance
        ),
        None => format!("NEAR model attestation candidate {}", outcome.index),
    }
}

fn near_check_output(verification: crate::venice::NearModelVerification) -> CheckOutput {
    let crate::venice::NearModelVerification {
        mut candidates,
        gateway,
    } = verification;

    // Ties keep report order (first wins).
    let channel_gap = |outcome: &crate::venice::NearCandidateOutcome| {
        outcome.result.as_ref().is_ok_and(|result| {
            result.report_data_binds_signer != Some(true) || result.channel_key_unproven.is_some()
        })
    };
    let worst_index = candidates
        .iter()
        .enumerate()
        .max_by(|(left_i, left), (right_i, right)| {
            near_candidate_severity(left)
                .cmp(&near_candidate_severity(right))
                .then(channel_gap(left).cmp(&channel_gap(right)))
                .then(right_i.cmp(left_i))
        })
        .map(|(index, _)| index)
        .expect("near report normalization produced at least one candidate");
    let worst = candidates.swap_remove(worst_index);
    let label = near_candidate_label(&worst);

    let mut output = match worst.result {
        Err(e) => {
            let error_text = e.to_string();
            let mut output = CheckOutput::routed_err(e);
            output.error = Some(format!("{label}: {error_text}"));
            output
        }
        Ok(result) => {
            let mut output = CheckOutput::from_dstack(result);
            if output.status == "failed" {
                output.error = output.error.map(|error| format!("{label}: {error}"));
            }
            output
        }
    };

    if let Some(gateway) = gateway.as_ref() {
        near_apply_gateway_semantics(&mut output, gateway);
    }
    output
}

/// A rejected gateway quote or a binding/fingerprint mismatch fails the check: the reporting
/// connection is not proven to be the attested gateway. Missing evidence is only incomplete.
fn near_apply_gateway_semantics(
    output: &mut CheckOutput,
    gateway: &crate::venice::NearGatewayVerification,
) {
    output.gateway_quote_verified = gateway.quote_verified;
    output.gateway_tls_bound = gateway.tls_bound;

    if gateway.quote_verified == Some(false) || gateway.tls_bound == Some(false) {
        let reason =
            gateway
                .rejection_reason
                .as_deref()
                .unwrap_or(if gateway.tls_bound == Some(false) {
                    "the TLS certificate of the connection that returned the report \
                 is not the one the gateway attestation binds (tls_cert_fingerprint)"
                } else {
                    "the gateway attestation did not verify"
                });
        let detail = format!("NEAR gateway verification failed: {reason}");
        output.status = "failed".to_string();
        output.error = Some(match output.error.take() {
            Some(existing) => format!("{detail}; {existing}"),
            None => detail,
        });
        return;
    }

    if let Some(reason) = gateway.not_evaluated_reason.as_deref() {
        match output.status.as_str() {
            "verified" => {
                output.status = "partial".to_string();
                output.error = Some(format!("Evidence incomplete: {reason}"));
            }
            "partial" => {
                output.error = Some(match output.error.take() {
                    Some(existing) => format!("{existing}; {reason}"),
                    None => format!("Evidence incomplete: {reason}"),
                });
            }
            _ => {}
        }
    }
}

impl CheckOutput {
    fn from_dstack(r: crate::venice::DstackVerificationResult) -> Self {
        let is_chutes = r.chutes_format;
        let route = route_from_dstack(&r);
        // Only the Chutes verifier sets `chutes_format`; a provider-supplied tee_provider
        // label cannot bypass the dstack gates.
        let failures = if is_chutes {
            redpill_chutes_failure_reasons(&r)
        } else {
            dstack_failure_reasons(&r)
        };
        let (status, error) = status_from_failures(failures);

        Self {
            status: status.clone(),
            error,
            tdx: r.tdx,
            snp: r.snp,
            nvidia: r.nvidia,
            compose_hash_valid: if is_chutes {
                None
            } else {
                r.compose_hash_valid
            },
            compose_hash_vs_tcb: r.compose_hash_vs_tcb,
            dstack_report_data_bound: r.dstack_report_data_bound,
            dstack_host_data_bound: r.dstack_host_data_bound,
            compose_manager_quote_verified: r.compose_manager_quote_verified,
            compose_manager_report_data_bound: r.compose_manager_report_data_bound,
            compose_manager_same_td: r.compose_manager_same_td,
            images_verified: r.images_verified,
            tls_fingerprint: r.tls_fingerprint,
            tls_matches: r.tls_matches_attested_key,
            tls_endpoint: r.tls_endpoint,
            last_deploy_tag: r.last_deploy_tag,
            app_name: r.app_name,
            app_id: r.app_id,
            report_data_binds_signer: r.report_data_binds_signer,
            channel_key_unproven: r.channel_key_unproven,
            report_data_binds_nonce: r.report_data_binds_nonce,
            compose_images: r.compose_images,
            rtmr0: r.rtmr0,
            compose_images_provenance: r.compose_images_provenance,
            compose_files: r.compose_files,
            mrtd: r.mrtd,
            os_image_hash: r.os_image_hash,
            sigstore_match: None,
            sigstore_bundle_verified: None,
            sigstore_tag: None,
            sigstore_repo: None,
            config_images: None,
            backend_snp: r
                .tinfoil_router
                .as_ref()
                .and_then(|router| router.snp.clone()),
            backend_tdx: r
                .tinfoil_router
                .as_ref()
                .and_then(|router| router.tdx.clone()),
            backend_sigstore_tag: r
                .tinfoil_router
                .as_ref()
                .and_then(|router| router.tag.clone()),
            source_url: Some(r.source_url),
            signing_public_key: r.signing_public_key,
            signing_algo: r.signing_algo,
            e2ee_public_key: r.e2ee_public_key,
            e2ee_key_algo: r.e2ee_key_algo,
            route: Some(route),
            quotes_gateway: r.quotes_gateway.then_some(true),
            ..Self::ok(&status)
        }
    }
}

fn route_from_dstack(r: &crate::venice::DstackVerificationResult) -> RouteEvidence {
    let is_chutes = r.chutes_format;
    let router = r.upstream_router.as_ref().map(|organization| {
        let confidence = if r.upstream_router_identity_verified == Some(true) {
            "corroborated"
        } else {
            "declared"
        };
        let evidence = if let Some(domain) = r.upstream_tls_domain.as_deref() {
            format!(
                "An independently verified ACI keyset binds the live TLS identity for {domain}; the inference route is not request-bound."
            )
        } else {
            "The returned attestation envelope identifies this upstream router; the inference route is not request-bound."
                .to_string()
        };
        route_party(organization, confidence, &evidence)
    });
    let tee_platform = if is_chutes {
        Some(route_party(
            "chutes",
            "corroborated",
            "The returned evidence uses the Chutes attestation envelope.",
        ))
    } else if r.app_id.as_deref() == Some(PHALA_DSTACK_APP_ID) {
        Some(route_party(
            "phala-dstack",
            "declared",
            "The provider returned a known dstack application identity label; it is not quote-bound.",
        ))
    } else if !r.tee_provider.is_empty() {
        Some(route_party(
            &r.tee_provider,
            "inferred",
            "The operator label was returned with the attestation evidence.",
        ))
    } else {
        None
    };

    RouteEvidence {
        route_binding: "not-verified".to_string(),
        route_binding_basis: None,
        router,
        workload_operator: is_chutes.then(|| {
            route_party(
                "chutes",
                "corroborated",
                "The backend returned Chutes-format hardware and GPU evidence.",
            )
        }),
        tee_platform,
        cloud_host: None,
        deployment_id: if is_chutes {
            None
        } else {
            // app_id is an unbound provider label, so it is never used as the deployment id.
            r.upstream_workload_id.clone()
        },
        instance_id: if is_chutes { r.app_id.clone() } else { None },
        upstream_model: (!r.upstream_model.is_empty()).then(|| r.upstream_model.clone()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureDisposition {
    Critical,
    Incomplete,
}

#[derive(Debug, Clone)]
struct VerificationFailure {
    disposition: FailureDisposition,
    message: String,
}

impl VerificationFailure {
    fn critical(message: impl Into<String>) -> Self {
        Self {
            disposition: FailureDisposition::Critical,
            message: message.into(),
        }
    }

    fn incomplete(message: impl Into<String>) -> Self {
        Self {
            disposition: FailureDisposition::Incomplete,
            message: message.into(),
        }
    }

    #[cfg(test)]
    fn contains(&self, pattern: &str) -> bool {
        self.message.contains(pattern)
    }
}

fn status_from_failures(failures: Vec<VerificationFailure>) -> (String, Option<String>) {
    if failures.is_empty() {
        ("verified".to_string(), None)
    } else if failures
        .iter()
        .all(|failure| failure.disposition == FailureDisposition::Incomplete)
    {
        (
            "partial".to_string(),
            Some(format!(
                "Evidence incomplete: {}",
                failures
                    .iter()
                    .map(|failure| failure.message.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
        )
    } else {
        (
            "failed".to_string(),
            Some(format!(
                "Trust decision failed: {}",
                failures
                    .iter()
                    .map(|failure| failure.message.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
        )
    }
}

fn require_true(failures: &mut Vec<VerificationFailure>, value: Option<bool>, label: &str) {
    match value {
        Some(true) => {}
        Some(false) => failures.push(VerificationFailure::critical(format!("{} is false", label))),
        None => failures.push(VerificationFailure::critical(format!(
            "{} was not verified",
            label
        ))),
    }
}

fn require_incomplete(failures: &mut Vec<VerificationFailure>, value: Option<bool>, label: &str) {
    match value {
        Some(true) => {}
        Some(false) => failures.push(VerificationFailure::incomplete(format!(
            "{} is false",
            label
        ))),
        None => failures.push(VerificationFailure::incomplete(format!(
            "{} was not verified",
            label
        ))),
    }
}

fn require_signed_provenance(
    failures: &mut Vec<VerificationFailure>,
    value: Option<bool>,
    label: &str,
) {
    match value {
        Some(true) => {}
        Some(false) => failures.push(VerificationFailure::critical(format!("{} is false", label))),
        None => failures.push(VerificationFailure::incomplete(format!(
            "{} was not verified",
            label
        ))),
    }
}

fn require_pinned_images(
    failures: &mut Vec<VerificationFailure>,
    images_verified: Option<bool>,
    compose_images: Option<&Vec<String>>,
) {
    match images_verified {
        Some(true) => {}
        Some(false) => failures.push(VerificationFailure::incomplete(
            "Pinned image registry lookup or digest pinning failed",
        )),
        None if compose_images.is_some_and(|images| !images.is_empty()) => failures.push(
            VerificationFailure::incomplete("Container images are not all digest-pinned"),
        ),
        None => failures.push(VerificationFailure::incomplete(
            "Pinned image registry lookup was not verified",
        )),
    }
}

fn tinfoil_failure_reasons(
    result: &crate::tinfoil::TinfoilVerificationResult,
    repo: Option<&str>,
    requires_tls_binding: bool,
    no_policy_reason: Option<&str>,
) -> Vec<VerificationFailure> {
    let mut failures = Vec::new();

    if result.tdx.is_none() && result.snp.is_none() {
        failures.push(VerificationFailure::critical(
            "No verified TDX or SEV-SNP quote",
        ));
    }

    if let Some(reason) = result
        .snp
        .as_ref()
        .and_then(|snp| snp.tcb_not_proven_reason.as_deref())
    {
        failures.push(VerificationFailure::incomplete(reason));
    }

    if requires_tls_binding {
        require_true(
            &mut failures,
            result.tls_matches_attested_key,
            "TLS certificate binding to attested report_data",
        );
    }

    if repo.is_some() {
        if result.sigstore_error_is_transient {
            failures.push(VerificationFailure::incomplete(format!(
                "Sigstore evidence unavailable: {}",
                result
                    .sigstore_error
                    .as_deref()
                    .unwrap_or("provenance transport failed")
            )));
        }
        if result.sigstore_error.is_some() && !result.sigstore_error_is_transient {
            failures.push(VerificationFailure::critical(format!(
                "Sigstore verification error: {}",
                result.sigstore_error.as_deref().unwrap_or_default()
            )));
        }
        require_signed_provenance(
            &mut failures,
            result.sigstore_bundle_verified,
            "Sigstore provenance bundle",
        );
        require_signed_provenance(
            &mut failures,
            result.sigstore_match,
            "Sigstore expected measurement match",
        );
        require_incomplete(
            &mut failures,
            result.images_verified,
            "Pinned image digest verification",
        );
    } else {
        failures.push(VerificationFailure::incomplete(no_policy_reason.unwrap_or(
            "No Sigstore provenance policy configured for Tinfoil target",
        )));
    }

    failures
}

fn tinfoil_status(
    result: &crate::tinfoil::TinfoilVerificationResult,
    repo: Option<&str>,
    requires_tls_binding: bool,
) -> (String, Option<String>) {
    status_from_failures(tinfoil_failure_reasons(
        result,
        repo,
        requires_tls_binding,
        None,
    ))
}

fn dstack_failure_reasons(r: &crate::venice::DstackVerificationResult) -> Vec<VerificationFailure> {
    let mut failures = Vec::new();

    if r.tdx.is_none() && r.snp.is_none() {
        failures.push(VerificationFailure::critical("TDX quote was not verified"));
    }
    if r.snp.is_some() {
        require_true(
            &mut failures,
            r.dstack_report_data_bound,
            "dstack SNP stack report_data binding",
        );
        require_true(
            &mut failures,
            r.dstack_host_data_bound,
            "dstack SNP HOST_DATA (mr-config) binding",
        );
    }
    if r.compose_hash_vs_tcb == Some(true) {
        // The TCB-bound compose hash is bound into the quote via RTMRs. The legacy actions
        // hash is self-reported and its serialization changes independently, so a stale one
        // is not a failure here.
    } else if r.compose_hash_valid == Some(false) {
        failures.push(VerificationFailure::critical(
            "Compose manager actions hash is false",
        ));
    }
    require_signed_provenance(
        &mut failures,
        r.compose_hash_vs_tcb,
        "TCB compose hash consistency",
    );
    require_pinned_images(&mut failures, r.images_verified, r.compose_images.as_ref());
    if r.gpu_evidence_present.is_some() {
        require_incomplete(
            &mut failures,
            r.nvidia.as_ref().map(|_| true),
            "NVIDIA GPU evidence verification",
        );
    }
    failures.push(VerificationFailure::incomplete(
        "No signed workload provenance was verified",
    ));
    if !dstack_compose_provenance_verified(
        r.compose_files.as_ref(),
        r.compose_images_provenance.as_ref(),
        r.compose_images.as_ref(),
        r.compose_hash_vs_tcb == Some(true),
        r.compose_hash_valid == Some(true)
            && r.compose_manager_quote_verified == Some(true)
            && r.compose_manager_report_data_bound == Some(true)
            && r.compose_manager_same_td == Some(true),
    ) {
        failures.push(VerificationFailure::incomplete(
            "No signed source provenance was verified",
        ));
    }
    failures.push(VerificationFailure::incomplete(
        "No request-bound storefront-to-backend route receipt was verified",
    ));

    // TLS binding is deliberately not checked for dstack gateway providers: a shared gateway
    // terminates TLS with one certificate, which cannot match per-model enclave report_data.

    if r.upstream_workload_id.is_some() {
        require_signed_provenance(
            &mut failures,
            r.report_data_binds_signer,
            "Selected ACI channel signer binding",
        );
    } else {
        // An undecidable binding (no key type, no address) is a gap; only a
        // proven mismatch fails.
        require_signed_provenance(
            &mut failures,
            r.report_data_binds_signer,
            "Report-data signer binding",
        );
    }
    require_true(
        &mut failures,
        r.report_data_binds_nonce,
        "Report-data nonce binding",
    );

    for reason in &r.extra_incomplete_reasons {
        failures.push(VerificationFailure::incomplete(reason.clone()));
    }

    if let Some(router) = &r.tinfoil_router {
        match (&router.snp, &router.tdx, &router.error) {
            (Some(_), _, _) | (_, Some(_), _) => failures.push(VerificationFailure::incomplete(
                "Backend model enclave attestation is delegated to the verified router chain",
            )),
            (None, None, Some(error)) if router.error_is_transient => {
                failures.push(VerificationFailure::incomplete(format!(
                    "Tinfoil-backed model evidence was not appraised: {}",
                    error
                )))
            }
            (None, None, Some(error)) => failures.push(VerificationFailure::critical(format!(
                "Relayed Tinfoil router attestation was rejected: {}",
                error
            ))),
            (None, None, None) => failures.push(VerificationFailure::incomplete(
                "Tinfoil-backed model evidence was not appraised",
            )),
        }
        if let Some(reason) = router
            .snp
            .as_ref()
            .and_then(|snp| snp.tcb_not_proven_reason.as_deref())
        {
            failures.push(VerificationFailure::incomplete(reason));
        }
    }

    failures
}

/// Redpill returns no signed or digest-pinned workload manifest for Chutes-resold models,
/// so otherwise-valid checks stay partial.
fn redpill_chutes_failure_reasons(
    r: &crate::venice::DstackVerificationResult,
) -> Vec<VerificationFailure> {
    let mut failures = Vec::new();

    if r.tdx.is_none() {
        failures.push(VerificationFailure::critical("TDX quote was not verified"));
    }
    require_true(
        &mut failures,
        r.report_data_binds_signer,
        "E2E public key binding in report_data",
    );
    require_true(
        &mut failures,
        r.report_data_binds_nonce,
        "Verifier nonce binding in report_data",
    );
    require_true(
        &mut failures,
        r.gpu_evidence_present,
        "NVIDIA GPU evidence present",
    );
    if r.gpu_evidence_present == Some(true) {
        require_true(
            &mut failures,
            r.nvidia.as_ref().map(|_| true),
            "NVIDIA GPU evidence verification",
        );
    }
    if let Some(reason) = r
        .channel_key_unproven
        .as_ref()
        .filter(|_| r.report_data_binds_signer == Some(true))
    {
        failures.push(VerificationFailure::incomplete(reason.clone()));
    }
    require_pinned_images(&mut failures, r.images_verified, r.compose_images.as_ref());
    failures.push(VerificationFailure::incomplete(
        "No quote-bound signed workload/source provenance was verified",
    ));
    failures.push(VerificationFailure::incomplete(
        "No request-bound storefront-to-Chutes route receipt was verified",
    ));

    failures
}

#[derive(Debug, Deserialize)]
struct ChutesListResponse {
    items: Vec<ChutesListItem>,
}

#[derive(Debug, Deserialize)]
struct ChutesListItem {
    chute_id: String,
    name: String,
    #[serde(default)]
    tee: bool,
    image: Option<ChutesImage>,
    revision: Option<String>,
    chutes_version: Option<String>,
    allow_external_egress: Option<bool>,
    lock_modules: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ChutesImage {
    image_id: Option<String>,
    name: Option<String>,
    tag: Option<String>,
    status: Option<String>,
    patch_version: Option<String>,
    chutes_version: Option<String>,
    digest: Option<String>,
    user: Option<ChutesImageUser>,
}

#[derive(Debug, Deserialize)]
struct ChutesImageUser {
    username: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChutesEvidenceResponse {
    evidence: Vec<ChutesEvidenceItem>,
    #[serde(default)]
    failed_instance_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ChutesEvidenceItem {
    quote: String,
    #[serde(default)]
    gpu_evidence: Vec<serde_json::Value>,
    instance_id: String,
    certificate: Option<String>,
    #[serde(flatten)]
    bound: ChutesQuoteBoundEvidence,
}

fn chutes_evidence_nonce() -> String {
    let mut nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut nonce);
    hex::encode(nonce)
}

fn chutes_image_ref(chute: &ChutesListItem) -> Option<String> {
    let image = chute.image.as_ref()?;
    let username = image.user.as_ref()?.username.as_deref()?.trim();
    let name = image.name.as_deref()?.trim();
    let tag = image.tag.as_deref()?.trim();
    if username.is_empty() || name.is_empty() || tag.is_empty() {
        return None;
    }

    let tag = match image
        .patch_version
        .as_deref()
        .map(str::trim)
        .filter(|patch| !patch.is_empty() && *patch != "initial")
    {
        Some(patch) => format!("{tag}-{patch}"),
        None => tag.to_string(),
    };

    Some(format!("registry.chutes.ai/{username}/{name}:{tag}").to_ascii_lowercase())
}

fn chutes_image_digest_ref(chute: &ChutesListItem) -> Option<String> {
    let image = chute.image.as_ref()?;
    let digest = image.digest.as_deref()?.trim();
    if !digest.starts_with("sha256:") {
        return None;
    }

    let image_ref = chutes_image_ref(chute)?;
    let repository = image_ref
        .split_once(':')
        .map(|(repository, _)| repository)?;
    Some(format!("{repository}@{digest}"))
}

async fn verify_chutes_image_provenance(
    client: &reqwest::Client,
    chute: &ChutesListItem,
) -> (Option<Vec<String>>, Option<bool>) {
    let display_ref = chutes_image_ref(chute);
    let digest_ref = chutes_image_digest_ref(chute);
    let config_images = digest_ref.clone().or(display_ref).map(|image| vec![image]);

    let images_verified = match digest_ref {
        Some(image) => crate::registry::verify_image_digest(client, &image).await,
        None => None,
    };

    (config_images, images_verified)
}

pub(crate) async fn verify_chutes_gpu_evidence(
    gpu_evidence: &[serde_json::Value],
    expected_report_data: &str,
    backend_id: &str,
) -> Option<crate::nvidia::NvidiaVerificationResult> {
    if gpu_evidence.is_empty() {
        return None;
    }

    let payload = serde_json::json!({ "evidence_list": gpu_evidence }).to_string();
    match crate::nvidia::verify_nvidia(&payload, expected_report_data, backend_id).await {
        Ok(result) => Some(result),
        Err(e) => {
            log::warn!(
                "[chutes] NVIDIA verification failed for {}: {}",
                backend_id,
                e
            );
            None
        }
    }
}

struct ChutesBoundWorkloadCheck<'a> {
    bound: &'a ChutesWorkload,
    chute_id: &'a str,
    instance_config_id: Option<&'a str>,
    declared_image_digest: Option<&'a str>,
}

fn chutes_workload_mismatch(
    bound: &ChutesWorkload,
    chute_id: &str,
    listed_config_id: Option<&str>,
) -> Option<String> {
    if bound.chute_id != chute_id {
        return Some(format!(
            "The quote was taken for chute {}, not this chute ({chute_id})",
            bound.chute_id
        ));
    }
    listed_config_id
        .filter(|listed| bound.config_id != *listed)
        .map(|listed| {
            format!(
                "The quote was taken for launch config {}, not the one listed for this instance ({listed})",
                bound.config_id
            )
        })
}

fn chutes_failure_reasons(
    binds: bool,
    has_gpu_evidence: bool,
    nvidia_verified: bool,
    images_verified: Option<bool>,
    config_images: Option<&Vec<String>>,
    workload: Option<ChutesBoundWorkloadCheck<'_>>,
) -> Vec<VerificationFailure> {
    let mut failures = Vec::new();
    require_true(
        &mut failures,
        Some(binds),
        "Report-data nonce and E2E public-key binding",
    );
    require_true(
        &mut failures,
        Some(has_gpu_evidence),
        "NVIDIA GPU evidence present",
    );
    if has_gpu_evidence {
        require_true(
            &mut failures,
            Some(nvidia_verified),
            "NVIDIA GPU evidence verification",
        );
    }
    require_pinned_images(&mut failures, images_verified, config_images);
    match workload {
        Some(check)
            if chutes_workload_mismatch(check.bound, check.chute_id, check.instance_config_id)
                .is_some() =>
        {
            failures.extend(
                chutes_workload_mismatch(check.bound, check.chute_id, check.instance_config_id)
                    .map(VerificationFailure::critical),
            )
        }
        Some(check) => match check.declared_image_digest {
            Some(declared) if declared.eq_ignore_ascii_case(&check.bound.image_digest) => {
                failures.push(VerificationFailure::incomplete(
                    "The quote binds the chute's declared image digest; this check does not verify that image's build provenance",
                ))
            }
            Some(declared) => failures.push(VerificationFailure::incomplete(format!(
                "The quote-bound image digest {} is not the chute's declared image digest {declared}",
                check.bound.image_digest
            ))),
            None => failures.push(VerificationFailure::incomplete(format!(
                "The quote binds image digest {}; the chute list gave no declared image digest to compare it with",
                check.bound.image_digest
            ))),
        },
        None => failures.push(VerificationFailure::incomplete(
            "The provider-declared image digest is not cryptographically bound to the workload quote",
        )),
    }
    failures
}

struct ChutesEvidenceFetch {
    evidence: ChutesEvidenceResponse,
    nonce: String,
    url: String,
    attempts: u32,
}

enum ChutesEvidenceFetchError {
    Transport { reason: String, retryable: bool },
    Http(reqwest::StatusCode),
    Rejected(String),
    Decode(String),
}

async fn chutes_evidence_attempt(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    timeout: std::time::Duration,
    max_bytes: u64,
) -> Result<Vec<u8>, ChutesEvidenceFetchError> {
    let resp = client
        .get(url)
        .bearer_auth(api_key)
        .header("User-Agent", "attestation-verifier")
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| ChutesEvidenceFetchError::Transport {
            reason: format!("Chutes evidence fetch failed: {e}"),
            retryable: e.is_connect(),
        })?;
    if !resp.status().is_success() {
        let status = record_http_error_response(resp, url, "provider-http-error-response").await;
        return Err(ChutesEvidenceFetchError::Http(status));
    }

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = crate::evidence::bounded_response_body(resp, max_bytes)
        .await
        .map_err(|e| match e {
            VerifyError::Network { reason } => ChutesEvidenceFetchError::Transport {
                reason: format!("Chutes evidence body read failed: {reason}"),
                retryable: false,
            },
            VerifyError::Decode { reason } => ChutesEvidenceFetchError::Rejected(reason),
            other => ChutesEvidenceFetchError::Transport {
                reason: format!("Chutes evidence body read failed: {other}"),
                retryable: false,
            },
        })?;
    crate::evidence::record_http_response(
        "provider-attestation-response",
        url,
        status,
        &headers,
        &body,
    );
    Ok(body)
}

async fn fetch_chutes_evidence(
    client: &reqwest::Client,
    base_url: &str,
    chute_id: &str,
    api_key: &str,
    timeout: std::time::Duration,
    max_bytes: u64,
    retry_backoff: std::time::Duration,
) -> Result<ChutesEvidenceFetch, (u32, String, ChutesEvidenceFetchError)> {
    fetch_chutes_evidence_with(
        base_url,
        chute_id,
        retry_backoff,
        |url: String| async move {
            chutes_evidence_attempt(client, &url, api_key, timeout, max_bytes).await
        },
    )
    .await
}

async fn fetch_chutes_evidence_with<F, Fut>(
    base_url: &str,
    chute_id: &str,
    retry_backoff: std::time::Duration,
    mut attempt: F,
) -> Result<ChutesEvidenceFetch, (u32, String, ChutesEvidenceFetchError)>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, ChutesEvidenceFetchError>>,
{
    let mut attempts = 0u32;
    let mut retried = false;
    loop {
        // A fresh nonce every attempt: report_data must bind the nonce that produced the
        // returned evidence.
        let nonce = chutes_evidence_nonce();
        let url = format!("{base_url}/chutes/{chute_id}/evidence?nonce={nonce}");
        attempts += 1;
        match attempt(url.clone()).await {
            Ok(body) => {
                let evidence: ChutesEvidenceResponse = match serde_json::from_slice(&body) {
                    Ok(evidence) => evidence,
                    Err(e) => {
                        return Err((
                            attempts,
                            url,
                            ChutesEvidenceFetchError::Decode(e.to_string()),
                        ));
                    }
                };
                return Ok(ChutesEvidenceFetch {
                    evidence,
                    nonce,
                    url,
                    attempts,
                });
            }
            Err(ChutesEvidenceFetchError::Transport {
                retryable: true, ..
            }) if !retried => {
                retried = true;
                tokio::time::sleep(retry_backoff).await;
            }
            Err(e) => return Err((attempts, url, e)),
        }
    }
}

fn parse_optional_bool_metadata(
    metadata: &std::collections::HashMap<String, String>,
    key: &str,
) -> Option<bool> {
    metadata
        .get(key)
        .and_then(|value| value.parse::<bool>().ok())
}

fn chutes_image_from_metadata(
    metadata: &std::collections::HashMap<String, String>,
) -> Option<ChutesImage> {
    let name = metadata.get("image_name").cloned();
    let tag = metadata.get("image_tag").cloned();
    if name.is_none() || tag.is_none() {
        return None;
    }

    Some(ChutesImage {
        image_id: metadata.get("image_id").cloned(),
        name,
        tag,
        status: metadata.get("image_status").cloned(),
        patch_version: metadata.get("image_patch_version").cloned(),
        chutes_version: metadata.get("image_chutes_version").cloned(),
        digest: metadata.get("image_digest").cloned(),
        user: Some(ChutesImageUser {
            username: metadata
                .get("image_user")
                .cloned()
                .or_else(|| Some("chutes".to_string())),
        }),
    })
}

async fn run_chutes_check(target: &CheckTarget, policy: &Policy) -> CheckOutput {
    let api_key = target.metadata.get("api_key").cloned().unwrap_or_default();
    if api_key.is_empty() {
        return CheckOutput {
            status: "failed".into(),
            error: Some("No CHUTES_API_KEY configured".into()),
            source_url: Some(target.url.clone()),
            ..CheckOutput::ok("failed")
        };
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(PROVIDER_HTTP_TIMEOUT_SECS))
        // Never follow redirects on a credential-bearing request.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default();

    let chute = if let Some(chute_id) = target.metadata.get("chute_id") {
        ChutesListItem {
            chute_id: chute_id.clone(),
            name: target
                .metadata
                .get("chute_name")
                .cloned()
                .or_else(|| target.model.clone())
                .unwrap_or_else(|| target.label.clone()),
            tee: true,
            image: chutes_image_from_metadata(&target.metadata),
            revision: target.metadata.get("revision").cloned(),
            chutes_version: target.metadata.get("chutes_version").cloned(),
            allow_external_egress: parse_optional_bool_metadata(
                &target.metadata,
                "allow_external_egress",
            ),
            lock_modules: parse_optional_bool_metadata(&target.metadata, "lock_modules"),
        }
    } else {
        let list: ChutesListResponse = match client
            .get(&target.url)
            .bearer_auth(&api_key)
            .header("User-Agent", "attestation-verifier")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                match decode_captured_json(resp, &target.url, "provider-catalog-response").await {
                    Ok(body) => body,
                    Err(e) => {
                        return CheckOutput {
                            status: "failed".into(),
                            error: Some(format!("Chutes list returned invalid JSON: {}", e)),
                            source_url: Some(target.url.clone()),
                            ..CheckOutput::ok("failed")
                        }
                    }
                }
            }
            Ok(resp) => {
                let status =
                    record_http_error_response(resp, &target.url, "provider-http-error-response")
                        .await;
                return CheckOutput {
                    status: "unreachable".into(),
                    error: Some(format!("Chutes list returned HTTP {}", status)),
                    source_url: Some(target.url.clone()),
                    ..CheckOutput::ok("unreachable")
                };
            }
            Err(e) => {
                return CheckOutput {
                    status: "unreachable".into(),
                    error: Some(format!("Chutes list fetch failed: {}", e)),
                    source_url: Some(target.url.clone()),
                    ..CheckOutput::ok("unreachable")
                }
            }
        };

        let mut items = list.items;
        let selected_index = items
            .iter()
            .position(|item| item.tee)
            .or_else(|| items.iter().position(|item| item.name.contains("TEE")));
        let Some(index) = selected_index else {
            return CheckOutput {
                status: "failed".into(),
                error: Some("Chutes list did not include a TEE-enabled chute".into()),
                source_url: Some(target.url.clone()),
                ..CheckOutput::ok("failed")
            };
        };
        items.remove(index)
    };

    let e2e_url = format!("https://api.chutes.ai/e2e/instances/{}", chute.chute_id);
    let e2e: ChutesE2eInstancesResponse = match client
        .get(&e2e_url)
        .bearer_auth(&api_key)
        .header("User-Agent", "attestation-verifier")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            match decode_captured_json(resp, &e2e_url, "provider-route-response").await {
                Ok(body) => body,
                Err(e) => {
                    return CheckOutput {
                        status: "failed".into(),
                        error: Some(format!("Chutes E2E instances returned invalid JSON: {}", e)),
                        source_url: Some(e2e_url),
                        ..CheckOutput::ok("failed")
                    }
                }
            }
        }
        Ok(resp) => {
            let status =
                record_http_error_response(resp, &e2e_url, "provider-http-error-response").await;
            let error = if status.as_u16() == 404 {
                "Chutes has no running instance for this chute (E2E instances returned HTTP 404)"
                    .to_string()
            } else {
                format!("Chutes E2E instances returned HTTP {}", status)
            };
            return CheckOutput {
                status: "unreachable".into(),
                error: Some(error),
                source_url: Some(e2e_url),
                ..CheckOutput::ok("unreachable")
            };
        }
        Err(e) => {
            return CheckOutput {
                status: "unreachable".into(),
                error: Some(format!("Chutes E2E instances fetch failed: {}", e)),
                source_url: Some(e2e_url),
                ..CheckOutput::ok("unreachable")
            }
        }
    };

    // One record per instance id: the key and the launch config must come from
    // the same one.
    let listed_instances: HashMap<&str, _> = e2e
        .instances
        .iter()
        .map(|instance| (instance.instance_id.as_str(), instance))
        .collect();
    let pubkeys: HashMap<&str, &str> = listed_instances
        .iter()
        .map(|(id, instance)| (*id, instance.e2e_pubkey.as_str()))
        .collect();
    if pubkeys.is_empty() {
        return CheckOutput {
            status: "failed".into(),
            error: Some("Chutes E2E endpoint returned no instances".into()),
            source_url: Some(e2e_url),
            ..CheckOutput::ok("failed")
        };
    }

    // `connect_timeout` is client-wide, so the short evidence connect timeout gets its own
    // client and leaves the list and instances calls on their total timeout.
    let evidence_client = reqwest::Client::builder()
        .connect_timeout(CHUTES_EVIDENCE_CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default();
    let fetch = match fetch_chutes_evidence(
        &evidence_client,
        "https://api.chutes.ai",
        &chute.chute_id,
        &api_key,
        std::time::Duration::from_secs(CHUTES_EVIDENCE_TIMEOUT_SECS),
        CHUTES_EVIDENCE_MAX_BYTES,
        CHUTES_EVIDENCE_RETRY_BACKOFF,
    )
    .await
    {
        Ok(fetch) => fetch,
        Err((attempts, url, ChutesEvidenceFetchError::Transport { reason, .. })) => {
            return CheckOutput {
                status: "unreachable".into(),
                error: Some(reason),
                source_url: Some(url),
                evidence_attempts: Some(attempts),
                ..CheckOutput::ok("unreachable")
            }
        }
        Err((attempts, url, ChutesEvidenceFetchError::Http(status))) => {
            return CheckOutput {
                status: "unreachable".into(),
                error: Some(format!("Chutes evidence returned HTTP {}", status)),
                source_url: Some(url),
                evidence_attempts: Some(attempts),
                ..CheckOutput::ok("unreachable")
            }
        }
        Err((attempts, url, ChutesEvidenceFetchError::Decode(reason))) => {
            return CheckOutput {
                status: "failed".into(),
                error: Some(format!("Chutes evidence returned invalid JSON: {}", reason)),
                source_url: Some(url),
                evidence_attempts: Some(attempts),
                ..CheckOutput::ok("failed")
            }
        }
        Err((attempts, url, ChutesEvidenceFetchError::Rejected(reason))) => {
            return CheckOutput {
                status: "failed".into(),
                error: Some(format!("Chutes evidence body rejected: {}", reason)),
                source_url: Some(url),
                evidence_attempts: Some(attempts),
                ..CheckOutput::ok("failed")
            }
        }
    };
    let ChutesEvidenceFetch {
        evidence,
        nonce,
        url: evidence_url,
        attempts: evidence_attempts,
    } = fetch;

    let Some(item) = evidence
        .evidence
        .iter()
        .find(|item| pubkeys.contains_key(item.instance_id.as_str()))
    else {
        return CheckOutput {
            status: "failed".into(),
            error: Some("Chutes evidence did not match any E2E instance public key".into()),
            source_url: Some(evidence_url),
            manifest_workloads: Some(evidence.failed_instance_ids),
            evidence_attempts: Some(evidence_attempts),
            ..CheckOutput::ok("failed")
        };
    };

    let e2e_pubkey = pubkeys
        .get(item.instance_id.as_str())
        .copied()
        .unwrap_or_default();
    let quote_bytes = match crate::tdx::decode_quote(&item.quote) {
        Ok(bytes) => bytes,
        Err(e) => {
            return CheckOutput::err(e).with_evidence_attempts(evidence_attempts);
        }
    };
    let tdx = match crate::tdx::verify_tdx_quote(&quote_bytes, None, "chutes", &policy.tdx).await {
        Ok(tdx) => tdx,
        Err(e) => {
            return CheckOutput::err(e).with_evidence_attempts(evidence_attempts);
        }
    };
    let binds = item.bound.binds(&tdx, &nonce, e2e_pubkey);
    let channel_key_unproven = binds
        .then(|| item.bound.channel_key_unproven(&tdx, &policy.chutes))
        .flatten();
    // On an image that does not name its caller, whoever asked for the quote
    // chose the workload it appears to cover.
    let bound_workload = item
        .bound
        .workload
        .as_ref()
        .filter(|_| binds && channel_key_unproven.is_none());
    let listed_config_id = listed_instances
        .get(item.instance_id.as_str())
        .and_then(|instance| instance.config_id.as_deref());
    let quoted_workload_mismatch = bound_workload.is_some_and(|bound| {
        chutes_workload_mismatch(bound, &chute.chute_id, listed_config_id).is_some()
    });
    let has_gpu_evidence = !item.gpu_evidence.is_empty();
    let expected_report_data = chutes_expected_report_data(&nonce, e2e_pubkey);
    let nvidia = verify_chutes_gpu_evidence(
        &item.gpu_evidence,
        &expected_report_data,
        &format!("chutes-{}", item.instance_id),
    )
    .await;
    let (config_images, images_verified) = verify_chutes_image_provenance(&client, &chute).await;
    let mut failures = chutes_failure_reasons(
        binds,
        has_gpu_evidence,
        nvidia.is_some(),
        images_verified,
        config_images.as_ref(),
        bound_workload.map(|bound| ChutesBoundWorkloadCheck {
            bound,
            chute_id: &chute.chute_id,
            instance_config_id: listed_config_id,
            declared_image_digest: chute
                .image
                .as_ref()
                .and_then(|image| image.digest.as_deref()),
        }),
    );
    if let Some(reason) = channel_key_unproven.as_ref().filter(|_| binds) {
        failures.push(VerificationFailure::incomplete(reason.clone()));
    }
    let (status, error) = status_from_failures(failures);
    let vm_version = policy
        .chutes
        .workload_vm_image(&tdx)
        .map_or("not-reviewed", |image| image.version.as_str());
    let mut manifest_workloads = vec![
        format!("chute:{}", chute.name),
        format!("sek8s-vm-image:{vm_version}"),
        format!("instance:{}", item.instance_id),
        format!(
            "quote-binding:{}",
            match (&item.bound.nvswitch_evidence_raw, &item.bound.workload) {
                (None, _) => "nonce-e2e-key",
                (Some(_), None) => "nonce-e2e-key-evidence",
                (Some(_), Some(_)) => "nonce-e2e-key-evidence-workload",
            }
        ),
    ];
    if let Some(bound) = bound_workload {
        manifest_workloads.push(format!("quote-bound-image-digest:{}", bound.image_digest));
        manifest_workloads.push(format!("quote-bound-config-id:{}", bound.config_id));
    }

    CheckOutput {
        status: status.clone(),
        error,
        source_url: Some(evidence_url),
        evidence_attempts: Some(evidence_attempts),
        tdx: Some(tdx),
        nvidia,
        images_verified,
        report_data_binds_signer: Some(binds),
        channel_key_unproven,
        quoted_workload_mismatch,
        report_data_binds_nonce: Some(binds),
        e2ee_public_key: (!e2e_pubkey.is_empty()).then(|| e2e_pubkey.to_string()),
        e2ee_key_algo: (!e2e_pubkey.is_empty()).then(|| "ML-KEM-768".to_string()),
        config_images,
        manifest_workloads: Some(
            manifest_workloads
                .into_iter()
                .chain([
                    format!("certificate-present:{}", item.certificate.is_some()),
                    format!("gpu-evidence-count:{}", item.gpu_evidence.len()),
                    format!(
                        "revision:{}",
                        chute.revision.as_deref().unwrap_or("not-shown")
                    ),
                    format!(
                        "lock-modules:{}",
                        chute
                            .lock_modules
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "not-shown".to_string())
                    ),
                    format!(
                        "external-egress:{}",
                        chute
                            .allow_external_egress
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "not-shown".to_string())
                    ),
                    format!(
                        "chutes-version:{}",
                        chute.chutes_version.as_deref().unwrap_or("not-shown")
                    ),
                    format!(
                        "image-id:{}",
                        chute
                            .image
                            .as_ref()
                            .and_then(|image| image.image_id.as_deref())
                            .unwrap_or("not-shown")
                    ),
                    format!(
                        "image-status:{}",
                        chute
                            .image
                            .as_ref()
                            .and_then(|image| image.status.as_deref())
                            .unwrap_or("not-shown")
                    ),
                    format!(
                        "image-chutes-version:{}",
                        chute
                            .image
                            .as_ref()
                            .and_then(|image| image.chutes_version.as_deref())
                            .unwrap_or("not-shown")
                    ),
                ])
                .collect(),
        ),
        ..CheckOutput::ok(&status)
    }
}

async fn run_ppq_check(target: &CheckTarget, policy: &Policy) -> CheckOutput {
    match crate::ppq::verify_model(target.model.as_deref(), policy).await {
        Ok(result) => {
            let (status, error) = ppq_status_with_admission(
                &result,
                router_admission_credited(
                    policy,
                    result.admission.as_ref(),
                    result.images_verified,
                    quote_policy_rejection(None, result.snp.as_ref()),
                    result.router_tls_live == Some(true),
                ),
            );
            let channel_bound = result.certificate_binds_hpke == Some(true)
                && result.certificate_binds_attestation == Some(true);
            CheckOutput {
                status: status.clone(),
                error,
                snp: result.snp,
                tdx: None,
                sigstore_match: result.sigstore_match,
                sigstore_bundle_verified: result.sigstore_bundle_verified,
                sigstore_tag: result.sigstore_tag,
                release_digest: Some(result.digest),
                sigstore_repo: Some("tinfoilsh/confidential-model-router".to_string()),
                certificate_domain_matches: result.cert_domain_matches,
                certificate_binds_hpke: result.certificate_binds_hpke,
                certificate_binds_attestation: result.certificate_binds_attestation,
                cert_chain_trusted: result.cert_chain_trusted,
                router_tls_live: result.router_tls_live,
                router_config_images: result.router_config_images,
                config_images: result.config_images,
                images_verified: result.images_verified,
                source_url: Some(result.source_url),
                e2ee_public_key: result.hpke_public_key,
                e2ee_key_algo: Some("hpke".to_string()),
                report_data_binds_signer: Some(channel_bound),
                delegated_admission: result.admission,
                ..CheckOutput::ok(&status)
            }
        }
        Err(e) => CheckOutput::err(e),
    }
}

#[cfg(test)]
fn ppq_status(result: &crate::ppq::PpqVerificationResult) -> (String, Option<String>) {
    ppq_status_with_admission(result, false)
}

fn ppq_status_with_admission(
    result: &crate::ppq::PpqVerificationResult,
    admission_credited: bool,
) -> (String, Option<String>) {
    let failures = ppq_failure_reasons_with_admission(result, admission_credited);
    status_from_failures(failures)
}

#[cfg(test)]
fn ppq_failure_reasons(result: &crate::ppq::PpqVerificationResult) -> Vec<VerificationFailure> {
    ppq_failure_reasons_with_admission(result, false)
}

fn ppq_failure_reasons_with_admission(
    result: &crate::ppq::PpqVerificationResult,
    admission_credited: bool,
) -> Vec<VerificationFailure> {
    let mut failures = Vec::new();

    if result.snp.is_none() {
        failures.push(VerificationFailure::critical(
            "PPQ router SNP quote was not verified",
        ));
    }

    if let Some(reason) = result
        .snp
        .as_ref()
        .and_then(|snp| snp.tcb_not_proven_reason.as_deref())
    {
        failures.push(VerificationFailure::incomplete(reason));
    }
    if let Some(gap) = replica_tcb_gap(result.admission.as_ref()) {
        failures.push(VerificationFailure::incomplete(gap));
    }
    require_signed_provenance(
        &mut failures,
        result.sigstore_bundle_verified,
        "Sigstore provenance bundle",
    );
    require_signed_provenance(
        &mut failures,
        result.sigstore_match,
        "Sigstore expected measurement match",
    );
    require_incomplete(
        &mut failures,
        result.images_verified,
        "Pinned image digest verification",
    );
    if result.hpke_public_key.is_none() {
        failures.push(VerificationFailure::critical(
            "HPKE public key was not attested",
        ));
    }
    require_true(
        &mut failures,
        result.certificate_binds_hpke,
        "PPQ enclave certificate HPKE key binding",
    );
    require_true(
        &mut failures,
        result.certificate_binds_attestation,
        "PPQ enclave certificate attestation document hash binding",
    );
    require_true(
        &mut failures,
        result.cert_domain_matches,
        "PPQ enclave certificate domain match",
    );
    if !admission_credited {
        failures.push(VerificationFailure::incomplete(
            "Backend model enclave attestation is delegated to the verified router chain",
        ));
        if result.router_tls_live != Some(true) {
            failures.push(VerificationFailure::incomplete(
                "Router admission was not credited: no live handshake proved the served router quote's key",
            ));
        } else if let Some(reason) = router_admission_denial_reason(result.admission.as_ref()) {
            failures.push(VerificationFailure::incomplete(reason));
        }
    }
    if let Some(gap) = admission_credited
        .then(|| admission_provenance_gap(result.admission.as_ref()))
        .flatten()
    {
        failures.push(VerificationFailure::incomplete(format!(
            "Source provenance not verified for the attested replica: {gap}"
        )));
    }
    if result.router_key_mismatch {
        // PPQ's copy of the router attestation can lag a redeploy, so a stale bundle is
        // incomplete, not critical.
        failures.push(VerificationFailure::incomplete(
            "PPQ-served router attestation does not match the live router key",
        ));
    } else if result.cert_chain_trusted != Some(true) {
        failures.push(VerificationFailure::incomplete(
            "PPQ certificate domain metadata is not authenticated by a trusted certificate chain",
        ));
    }
    let replica_listed = result.admission.as_ref().is_some_and(|admission| {
        admission.replica.is_some() && admission.replica_listed == Some(true)
    });
    if !(admission_credited && replica_listed) {
        failures.push(VerificationFailure::incomplete(
            match replica_listing_gap(result.admission.as_ref()) {
                Some(gap) => format!("Route to an attested model server not shown: {gap}"),
                None => "No route from the PPQ router to an attested model server was verified"
                    .to_string(),
            },
        ));
    }
    failures
}

fn maple_failure_reasons(evidence: &crate::maple::MapleEvidence) -> Vec<VerificationFailure> {
    let result = &evidence.document;
    let mut failures = Vec::new();

    if !result.cert_chain_verified {
        failures.push(VerificationFailure::critical(
            "Maple Nitro cert chain verification failed",
        ));
    }
    if !result.signature_verified {
        failures.push(VerificationFailure::critical(
            "Maple Nitro COSE signature verification failed",
        ));
    }
    if !result.nonce_verified {
        failures.push(VerificationFailure::critical("Maple Nitro nonce mismatch"));
    }
    // The public GET document is keyless since Maple retired Transport V1, so a missing
    // public_key is not a failure. The channel key comes from the /v2/session handshake.
    if !evidence.pcr0_pinned {
        failures.push(VerificationFailure::critical(format!(
            "Maple PCR0 is not pinned by the signed production PCR history: {}",
            evidence
                .pcr0_pin_reason
                .as_deref()
                .unwrap_or("no reason recorded"),
        )));
    }
    match evidence.session.as_ref() {
        Some(session) => {
            if !session.attestation.authenticated() {
                failures.push(VerificationFailure::critical(
                    "Maple Transport V2 session document signature or certificate chain is invalid",
                ));
            }
            if !session.attestation.nonce_verified {
                failures.push(VerificationFailure::critical(
                    "Maple Transport V2 session document did not bind the handshake challenge",
                ));
            }
            if !session.user_data_binds_client_key {
                failures.push(VerificationFailure::critical(
                    "Maple Transport V2 session user_data does not bind the client public key",
                ));
            }
            if !session.attestation.public_key_usable {
                failures.push(VerificationFailure::critical(
                    "Maple Transport V2 session did not return a usable 32-byte X25519 public key",
                ));
            }
            if session.session_id_match == Some(false) {
                failures.push(VerificationFailure::critical(
                    "Maple Transport V2 derived session id did not match the enclave response",
                ));
            }
        }
        None => {
            failures.push(VerificationFailure::critical(
                "Maple Transport V2 session handshake did not complete",
            ));
        }
    }
    if let Some(session) = evidence.session.as_ref() {
        match crate::maple::same_build(&session.attestation, result) {
            Some(true) => {}
            Some(false) => failures.push(VerificationFailure::critical(
                "Maple Transport V2 session was attested by a different enclave build than the public document",
            )),
            None => failures.push(VerificationFailure::incomplete(
                "Maple's documents do not both show authenticated PCR0-2 values, so the session was not tied to the pinned build",
            )),
        }
    }
    if evidence.build.is_none() {
        failures.push(VerificationFailure::incomplete(format!(
            "Maple build provenance was not verified: {}",
            evidence
                .build_gap
                .as_deref()
                .unwrap_or("no reason recorded"),
        )));
    }

    failures
}

fn maple_build_detail(build: &crate::ghattest::AttestationProvenance) -> String {
    let runner = match build.runner_environment.as_deref() {
        Some("github-hosted") => "",
        Some(_) => {
            " The build ran on a machine not hosted by GitHub, so it also rests on that machine."
        }
        None => " The record does not say what kind of machine ran the build.",
    };
    format!(
        "The running enclave's PCR0-2 are the ones in a build record that GitHub's signing \
         identity for {} issued for source commit {}.{runner} The source includes a prebuilt \
         program (continuum-proxy) whose own source is not shown.",
        build.workflow, build.source_commit
    )
}

async fn run_maple_check(_target: &CheckTarget) -> CheckOutput {
    let nonce = uuid::Uuid::new_v4().to_string();

    let document = match crate::maple::verify(&nonce).await {
        Ok(result) => result,
        Err(e) => return CheckOutput::err(e),
    };

    let history = crate::maple::fetch_pcr_prod_history()
        .await
        .map_err(|e| format!("signed production PCR history unavailable: {e}"));
    let pinned = history.and_then(|history| {
        let pcr0 = document
            .pcrs
            .get(&0)
            .ok_or("attestation document did not include PCR0")?;
        crate::maple::verify_pcr0_against_history(&history, pcr0)
    });
    let (pcr0_pinned, pcr0_pin_reason) = match pinned {
        Ok(()) => (true, None),
        Err(reason) => (false, Some(reason)),
    };

    let session = match crate::maple::verify_v2_session().await {
        Ok(session) => Some(session),
        Err(e) => {
            log::warn!("Maple Transport V2 session handshake failed: {e}");
            None
        }
    };
    let build = match crate::ghattest::GithubAttestationApi::new() {
        Ok(api) => crate::maple::verify_build(&document, &api).await,
        Err(e) => Err(e.to_string()),
    };
    let (build, build_gap) = match build {
        Ok(build) => (Some(build), None),
        Err(reason) => (None, Some(reason)),
    };

    let evidence = crate::maple::MapleEvidence {
        document,
        pcr0_pinned,
        pcr0_pin_reason,
        session,
        build,
        build_gap,
    };
    let (status, error) = status_from_failures(maple_failure_reasons(&evidence));

    CheckOutput {
        status: status.clone(),
        error,
        source_url: Some(evidence.document.source_url.clone()),
        maple: Some(evidence.clone()),
        e2ee_public_key: evidence
            .session_verified()
            .then(|| {
                evidence
                    .session
                    .as_ref()
                    .and_then(|s| s.attestation.public_key_hex.clone())
            })
            .flatten(),
        e2ee_key_algo: evidence.session_verified().then(|| "x25519".to_string()),
        report_data_binds_signer: evidence.session_binding(),
        report_data_binds_nonce: Some(evidence.document.nonce_verified),
        ..CheckOutput::ok(&status)
    }
}

async fn run_confidentialai_check(target: &CheckTarget, policy: &Policy) -> CheckOutput {
    let url = target.url.trim_end_matches('/');
    let origin = url
        .strip_suffix(crate::c8s::ATTEST_LB_PATH)
        .or_else(|| url.strip_suffix("/attestation"))
        .unwrap_or(url);

    let result = match crate::c8s::verify_front_door(origin, &policy.tdx).await {
        Ok(r) => r,
        Err(e) => return CheckOutput::err(e),
    };
    let receipt = &result.receipt;
    let mut pins =
        crate::c8s::verify_release_pins(origin, receipt, &policy.confidentialai, &policy.tdx).await;
    let failures = confidentialai_failures(&receipt.errors, &mut pins);
    let (status, error) = status_from_failures(failures);

    CheckOutput {
        status: status.clone(),
        error,
        source_url: Some(result.source_url.clone()),
        tdx: receipt.tdx.clone(),
        version: result.generation.clone(),
        tls_fingerprint: result.observed_tls_leaf_sha256.clone(),
        tls_matches: Some(result.tls_leaf_bound),
        report_data_binds_nonce: Some(receipt.nonce_echo && receipt.transcript_binds_report_data),
        report_data_binds_signer: Some(
            receipt.identity_proof_verified
                && receipt.cert_fingerprints_match
                && receipt.leaf_signed_by_ca,
        ),
        signing_public_key: receipt.leaf_spki_sha256.clone(),
        signing_algo: Some("ecdsa-sha384".to_string()),
        c8s_pins: Some(pins),
        ..CheckOutput::ok(&status)
    }
}

fn confidentialai_failures(
    receipt_errors: &[String],
    pins: &mut crate::c8s::C8sReleasePins,
) -> Vec<VerificationFailure> {
    let mut failures: Vec<VerificationFailure> = receipt_errors
        .iter()
        .map(|error| VerificationFailure::critical(format!("front-door: {error}")))
        .collect();
    let tag = pins.release_tag.clone();
    if pins.release_search_inconclusive() {
        failures.push(VerificationFailure::incomplete(format!(
            "c8s release search incomplete: {}",
            pins.release_search_error
                .as_deref()
                .unwrap_or("the release list was not examined")
        )));
    }
    if pins.node_image_pinned() && pins.live_allowlist_matches_release != Some(false) {
        // Scored by the workload gate.
    } else if pins.release_search_inconclusive() {
        // Already reported above as an incomplete result.
    } else if pins.sigstore_verified == Some(false) {
        // Checked before the mismatch terms: an unverified release proves nothing either way.
        failures.push(VerificationFailure::critical(format!(
            "c8s {tag} release-bundle.json did not verify against its Sigstore bundle with the release-bundle.yml identity at that tag"
        )));
    } else if pins.node_image_mismatch() {
        if pins.names_node_image() {
            if !pins.bundle_identity_matches() {
                failures.push(VerificationFailure::critical(format!(
                    "c8s Cosign-verified release bundle names release {:?} schema {:?}, not its tag {tag} / one of {:?}",
                    pins.bundle_release_name,
                    pins.bundle_schema,
                    crate::c8s::RELEASE_BUNDLE_SCHEMAS
                )));
            }
        } else {
            let differ = [
                ("MRTD", pins.mrtd_match),
                ("RTMR1", pins.rtmr1_match),
                ("RTMR2", pins.rtmr2_match),
            ]
            .into_iter()
            .filter(|(_, matched)| *matched == Some(false))
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
            .join(", ");
            let differ = if differ.is_empty() {
                "none of its measurements is named".to_string()
            } else {
                format!("differing: {differ}")
            };
            failures.push(VerificationFailure::critical(format!(
                "no Cosign-verified release among the {} production releases examined names the node image (newest {tag}; {differ}): production runs a release that is not signed, not published, or older than the newest {}",
                pins.release_candidates.len(),
                crate::c8s::RELEASE_LOOKBACK
            )));
        }
    } else if pins.live_allowlist_mismatch() {
        // The node image is pinned; the live-allowlist failure is reported separately.
    } else {
        failures.push(VerificationFailure::incomplete(format!(
            "c8s release pins unavailable: {}",
            pins.sigstore_error
                .as_deref()
                .unwrap_or("release bundle not evaluated")
        )));
    }
    if let Some(false) = pins.release_allowlist_sha256_match {
        failures.push(VerificationFailure::critical(format!(
            "c8s {tag} allowlist.json does not digest to the allowlist.sha256 named in its release bundle"
        )));
    }
    if pins.route_pinned() {
        // Scored by the route gate.
    } else if pins.route_failed() {
        failures.push(VerificationFailure::critical(format!(
            "c8s attested route digest or published routes manifest does not match the pin (route_digest_match={:?}, route_manifest_pinned={:?})",
            pins.route_digest_match, pins.route_manifest_pinned
        )));
    } else {
        failures.push(VerificationFailure::incomplete(format!(
            "c8s routes manifest unavailable: {}",
            pins.route_error
                .as_deref()
                .unwrap_or("routes manifest not evaluated")
        )));
    }
    failures.extend(confidentialai_live_allowlist_failures(pins));
    failures.extend(confidentialai_stamp_failures(pins));
    failures.extend(confidentialai_routes_token_failure(pins));
    if let Some(failure) = confidentialai_gpu_failure(pins) {
        failures.push(failure);
    }
    failures
}

fn confidentialai_routes_token_failure(
    pins: &crate::c8s::C8sReleasePins,
) -> Option<VerificationFailure> {
    match pins.route_token_verified {
        Some(true) => None,
        Some(false) => Some(VerificationFailure::critical(format!(
            "the routes token signed by the bound operator key (SPKI sha256 {}) authorizes other bytes than the published routes manifest",
            pins.route_token_operator_key_sha256.as_deref().unwrap_or("<unknown>")
        ))),
        None => Some(VerificationFailure::incomplete(format!(
            "the operator signature (routes token) on the attested route manifest is not verified: {}",
            pins.route_token_error
                .as_deref()
                .unwrap_or("the routes token was not evaluated")
        ))),
    }
}

fn confidentialai_live_allowlist_failures(
    pins: &crate::c8s::C8sReleasePins,
) -> Vec<VerificationFailure> {
    let tag = &pins.release_tag;
    if pins.live_allowlist_mismatch() {
        if !pins.bundle_names_allowlist {
            return vec![VerificationFailure::critical(format!(
                "the live allowlist (sha256 {}) names the Cosign-verified {tag} release bundle but does not match it: {}",
                pins.live_allowlist_sha256.as_deref().unwrap_or("<unknown>"),
                join_differences(&pins.live_allowlist_differences)
            ))];
        }
        return vec![VerificationFailure::critical(format!(
            "production serves a live allowlist (sha256 {}) that is not the signed {tag} release's allowlist.json (sha256 {}); no examined signed release naming this node image ships it",
            pins.live_allowlist_sha256.as_deref().unwrap_or("<unknown>"),
            pins.release_allowlist_sha256.as_deref().unwrap_or("<unknown>")
        ))];
    }
    if let Some(error) = pins.live_allowlist_error.as_deref() {
        return vec![VerificationFailure::incomplete(format!(
            "this run could not read the live allowlist: {error}"
        ))];
    }
    if pins.release_search_inconclusive() {
        return Vec::new();
    }
    if pins.live_allowlist_matches_release.is_none() {
        return vec![VerificationFailure::incomplete(
            match pins.live_allowlist_compare_error.as_deref() {
                Some(reason) => format!(
                    "this verifier did not compare the live allowlist with the signed {tag} release: {reason}"
                ),
                None => format!(
                    "this verifier did not compare the live allowlist with the signed {tag} release"
                ),
            },
        )];
    }
    Vec::new()
}

fn join_differences(differences: &[String]) -> String {
    match differences {
        [] => "the comparison recorded no detail".to_string(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn confidentialai_stamp_failures(pins: &crate::c8s::C8sReleasePins) -> Vec<VerificationFailure> {
    if pins.allowlist_stamp_match == Some(true) {
        return Vec::new();
    }
    if pins.allowlist_stamp_match == Some(false) {
        return vec![VerificationFailure::incomplete(format!(
            "the live allowlist (sha256 {}) no longer digests to the matched-workload stamp on the mesh leaf (digest {}): the allowlist changed since leaf issuance",
            pins.live_allowlist_sha256.as_deref().unwrap_or("<unknown>"),
            pins.allowlist_stamp_digest.as_deref().unwrap_or("<unknown>")
        ))];
    }
    let reason = pins
        .allowlist_stamp_error
        .as_deref()
        .map(str::to_string)
        .unwrap_or_else(|| {
            if pins.live_allowlist_error.is_some() {
                "the mesh-leaf workload stamp could not be compared: the live allowlist was not fetched".to_string()
            } else {
                "the workload stamp (matched-workload allowlist digest) on the mesh-leaf certificate is not verified".to_string()
            }
        });
    vec![VerificationFailure::incomplete(reason)]
}

fn confidentialai_gpu_failure(
    pins: &mut crate::c8s::C8sReleasePins,
) -> Option<VerificationFailure> {
    if pins.node_image_pinned() {
        pins.notes.push(
            "GPU: measured-boot gate in pinned node image; no GPU report is served".to_string(),
        );
        None
    } else {
        Some(VerificationFailure::incomplete(
            "NVIDIA GPU attestation is a measured-boot gate in the node image; no GPU evidence is served to verify",
        ))
    }
}

async fn run_prem_check(target: &CheckTarget, policy: &Policy) -> CheckOutput {
    let base = target.url.trim_end_matches('/');
    let api_key = target.metadata.get("api_key").map(String::as_str);
    match crate::prem::verify(base, target.model.as_deref(), api_key, policy).await {
        Ok(result) => {
            let failures = prem_failure_reasons(&result);
            let (status, error) = if failures
                .iter()
                .any(|failure| failure.disposition == FailureDisposition::Critical)
            {
                (
                    "failed".to_string(),
                    Some(format!(
                        "Trust decision failed: {}",
                        failures
                            .iter()
                            .map(|failure| failure.message.as_str())
                            .collect::<Vec<_>>()
                            .join("; ")
                    )),
                )
            } else if !result.transient_errors.is_empty() {
                (
                    "unreachable".to_string(),
                    Some(format!(
                        "Evidence incomplete: {}",
                        failures
                            .iter()
                            .map(|failure| failure.message.as_str())
                            .collect::<Vec<_>>()
                            .join("; ")
                    )),
                )
            } else {
                status_from_failures(failures)
            };
            let cpu_evidence = result.snp.is_some() || result.tdx.is_some();
            let gpu_evidence = result.details.nvidia.is_some();
            let binds_nonce = if cpu_evidence && gpu_evidence {
                Some(result.details.cpu_nonce_match && result.details.gpu_nonce_match)
            } else {
                None
            };
            CheckOutput {
                status: status.clone(),
                error,
                source_url: Some(result.details.source_url.clone()),
                snp: result.snp,
                tdx: result.tdx,
                report_data_binds_nonce: binds_nonce,
                prem: Some(result.details),
                ..CheckOutput::ok(&status)
            }
        }
        Err(e) => CheckOutput::err(e),
    }
}

fn prem_failure_reasons(result: &crate::prem::PremVerification) -> Vec<VerificationFailure> {
    let mut failures = Vec::new();
    let details = &result.details;

    for error in &result.verification_errors {
        failures.push(VerificationFailure::critical(error.clone()));
    }
    for error in &result.transient_errors {
        failures.push(VerificationFailure::incomplete(error.clone()));
    }

    // No report came back: nothing below may restate that incomplete stage error as a TEE failure.
    let attestation_unavailable = result
        .transient_errors
        .iter()
        .any(|error| error.starts_with("attestation:"));
    if !details.cpu_verified {
        let cpu_transient_only = attestation_unavailable
            || (result
                .transient_errors
                .iter()
                .any(|error| error.starts_with("cpu:"))
                && !result
                    .verification_errors
                    .iter()
                    .any(|error| error.starts_with("cpu:")));
        if !cpu_transient_only {
            match details.cpu_module.as_str() {
                "sev" | "tdx" => failures.push(VerificationFailure::critical(
                    "Prem CPU evidence was not verified (SNP/TDX quote, manifest-bound nonce, TCB policy or signed Trustbase measurements)",
                )),
                other => failures.push(VerificationFailure::critical(format!(
                    "Prem returned a CPU report with no independent appraisal ({other})"
                ))),
            }
        }
    }

    if let Some(reason) = result
        .snp
        .as_ref()
        .and_then(|snp| snp.tcb_not_proven_reason.as_deref())
    {
        failures.push(VerificationFailure::incomplete(reason));
    }
    if !details.gpu_verified && !attestation_unavailable {
        if details.gpu_advertised || details.nvidia.is_some() {
            let gpu_stage_error = result
                .transient_errors
                .iter()
                .chain(result.verification_errors.iter())
                .any(|error| error.starts_with("gpu:"));
            if let Some(nvidia) = &details.nvidia {
                for failure in &nvidia.failures {
                    failures.push(VerificationFailure::critical(format!(
                        "NVIDIA overall: {failure}"
                    )));
                }
                for gap in &nvidia.gaps {
                    failures.push(VerificationFailure::incomplete(format!(
                        "NVIDIA overall: {gap}"
                    )));
                }
                let mut recorded = !nvidia.failures.is_empty() || !nvidia.gaps.is_empty();
                for gpu in &nvidia.gpus {
                    for failure in &gpu.failures {
                        recorded = true;
                        failures.push(VerificationFailure::critical(format!(
                            "NVIDIA {}: {failure}",
                            gpu.module
                        )));
                    }
                    for gap in &gpu.gaps {
                        recorded = true;
                        failures.push(VerificationFailure::incomplete(format!(
                            "NVIDIA {}: {gap}",
                            gpu.module
                        )));
                    }
                }
                if !recorded {
                    failures.push(VerificationFailure::critical(
                        "Prem NVIDIA GPU appraisal did not produce a passing decision",
                    ));
                }
            } else if !gpu_stage_error {
                failures.push(VerificationFailure::critical(
                    "Prem NVIDIA GPU evidence was not verified",
                ));
            }
        } else {
            failures.push(VerificationFailure::incomplete(
                "Prem required GPU evidence was not returned (gpu: Absent); absence cannot waive appraisal",
            ));
        }
    }

    for check in &details.checks {
        if check.status == "failed" {
            failures.push(VerificationFailure::critical(format!(
                "Prem {}: {}",
                check.check, check.reason
            )));
        } else if check.status != "verified" {
            failures.push(VerificationFailure::incomplete(format!(
                "Prem {}: {} ({})",
                check.check, check.reason, check.status
            )));
        }
    }

    failures
}

async fn run_health_check(target: &CheckTarget) -> CheckOutput {
    let source_url = target.url.clone();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(PROVIDER_HTTP_TIMEOUT_SECS))
        // Never follow redirects on a credential-bearing request.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default();

    let mut request = client.get(&target.url);
    if let Some(api_key) = target.metadata.get("api_key").filter(|key| !key.is_empty()) {
        request = request.bearer_auth(api_key);
    }

    match request.send().await {
        Ok(resp) => {
            let http_status = resp.status();
            let headers = resp.headers().clone();
            let body = crate::evidence::bounded_response_body(resp, 256 * 1024)
                .await
                .unwrap_or_default();
            crate::evidence::record_http_response(
                "provider-health-response",
                &source_url,
                http_status.as_u16(),
                &headers,
                &body,
            );
            let status = if http_status.is_success() {
                "failed"
            } else {
                "unreachable"
            };
            let error = if http_status.is_success() {
                Some(
                    "Liveness check succeeded, but no public attestation evidence was verified"
                        .to_string(),
                )
            } else {
                Some(format!("Health endpoint returned HTTP {http_status}"))
            };
            CheckOutput {
                source_url: Some(source_url),
                status: status.into(),
                error,
                ..CheckOutput::health(status)
            }
        }
        Err(e) => CheckOutput {
            source_url: Some(source_url),
            error: Some(e.to_string()),
            ..CheckOutput::health("unreachable")
        },
    }
}

async fn run_privatemode_check(target: &CheckTarget) -> CheckOutput {
    let source_url = PRIVATEMODE_MANIFEST_URL.to_string();
    let api_key = target
        .metadata
        .get("api_key")
        .cloned()
        .filter(|key| !key.trim().is_empty())
        .or_else(|| {
            std::env::var("PRIVATEMODE_API_KEY")
                .ok()
                .filter(|key| !key.trim().is_empty())
        });
    let Some(api_key) = api_key else {
        return CheckOutput {
            status: "failed".into(),
            error: Some("No PRIVATEMODE_API_KEY configured".into()),
            source_url: Some(source_url),
            ..CheckOutput::ok("failed")
        };
    };
    let transport = match crate::privatemode_sdk::ReqwestTransport::new() {
        Ok(transport) => transport,
        Err(e) => {
            return CheckOutput {
                status: "unreachable".into(),
                error: Some(format!("HTTP client init failed: {e}")),
                source_url: Some(source_url),
                ..CheckOutput::ok("unreachable")
            }
        }
    };
    let result = match crate::privatemode_sdk::verify(&transport, &api_key, true).await {
        Ok(result) => result,
        Err(e) => {
            let status = match e {
                VerifyError::Network { .. } | VerifyError::Collateral { .. } => "unreachable",
                _ => "failed",
            };
            return CheckOutput {
                status: status.into(),
                error: Some(format!("Privatemode SDK attestation failed: {e}")),
                source_url: Some(source_url),
                ..CheckOutput::ok(status)
            }
            .with_rejected_evidence(&e);
        }
    };
    // A checked deployment does not imply that it serves the requested model.
    let requested_model = target.model.as_deref().map(str::trim);
    let mut result = result;
    if let Some(model) = requested_model.filter(|m| !m.is_empty()) {
        match &result.served_models {
            Some(models) if models.iter().any(|s| s == model) => {}
            Some(models) => {
                result.models_error = Some(format!(
                    "requested model '{model}' is not in the freshly fetched /v1/models list ({} served)",
                    models.len()
                ));
            }
            None => {
                if result.models_error.is_none() {
                    result.models_error = Some(
                        "/v1/models returned no model ids; membership of the requested model is unverified"
                            .to_string(),
                    );
                }
            }
        }
    }
    let (status, error) = privatemode_sdk_status(&result);
    let evidence = result.evidence;
    CheckOutput {
        status: status.clone(),
        error,
        snp: result.snp,
        report_data_binds_nonce: Some(evidence.report_data_binds_nonce),
        manifest_pinned_measurements: if result.manifest_pinned_measurements.is_empty() {
            None
        } else {
            Some(result.manifest_pinned_measurements)
        },
        manifest_workloads: if result.manifest_workloads.is_empty() {
            None
        } else {
            Some(result.manifest_workloads)
        },
        served_models: result.served_models,
        version: result.version,
        privatemode_sdk: Some(evidence),
        source_url: Some(source_url),
        ..CheckOutput::ok(&status)
    }
}

fn privatemode_sdk_status(
    result: &crate::privatemode_sdk::PrivatemodeVerification,
) -> (String, Option<String>) {
    let evidence = &result.evidence;
    let mut failures = Vec::new();
    if !evidence.channel_binding_observed {
        failures.push(VerificationFailure::incomplete(
            match &result.secret_error {
                Some(e) => format!("Mesh-CA channel-establishment binding was not verified: {e}"),
                None => "Mesh-CA channel-establishment binding was not verified".to_string(),
            },
        ));
    } else {
        failures.push(VerificationFailure::incomplete(
            "Channel establishment is quote-bound; the sealed payload path was not exercised end-to-end",
        ));
    }
    if let Some(mismatch) = &result.manifest_mismatch {
        failures.push(VerificationFailure::incomplete(mismatch.clone()));
    }
    if result.models_error.is_some() {
        failures.push(VerificationFailure::incomplete(
            "Served-model discovery through /v1/models failed",
        ));
    }
    if result.manifest_release_unmatched {
        failures.push(VerificationFailure::incomplete(
            "live manifest is not any published privatemode-public release",
        ));
    }
    failures.push(VerificationFailure::incomplete(
        "No signed workload/source provenance was verified",
    ));
    failures.push(VerificationFailure::incomplete(
        "No request-bound storefront-to-workload route receipt was verified",
    ));
    status_from_failures(failures)
}

async fn run_nanogpt_check(target: &CheckTarget, _policy: &Policy) -> CheckOutput {
    let api_key = target.metadata.get("api_key").cloned().unwrap_or_default();
    if api_key.is_empty() {
        return CheckOutput {
            status: "failed".into(),
            error: Some("No NANOGPT_API_KEY configured".into()),
            ..CheckOutput::ok("failed")
        };
    }

    let Some(model) = target.model.as_deref() else {
        return CheckOutput::err(VerifyError::Policy {
            reason: "nanogpt model check has no catalog-derived model".into(),
        });
    };
    let chutes_api_key = target
        .metadata
        .get("chutes_api_key")
        .map(String::as_str)
        .filter(|key| !key.is_empty());
    match crate::nanogpt::verify(model, &api_key, chutes_api_key, _policy).await {
        Ok(crate::nanogpt::NanogptResult::Tinfoil(r)) => {
            let r = *r;
            let failures = nanogpt_tinfoil_failure_reasons(&r);
            let (status, error) = status_from_failures(failures);
            let route = RouteEvidence {
                route_binding: "not-verified".to_string(),
                route_binding_basis: None,
                router: None,
                workload_operator: Some(route_party(
                    "tinfoil",
                    "inferred",
                    "The upstream evidence matches the Tinfoil attestation format; the request route is not bound.",
                )),
                tee_platform: Some(route_party(
                    "tinfoil",
                    "inferred",
                    "The upstream evidence matches the Tinfoil attestation format.",
                )),
                cloud_host: None,
                deployment_id: None,
                instance_id: None,
                upstream_model: Some(model.to_string()),
            };
            CheckOutput {
                status: status.clone(),
                error,
                tdx: r.tdx,
                snp: r.snp,
                tls_fingerprint: r.tls_fingerprint,
                tls_matches: r.tls_matches_attested_key,
                tls_endpoint: r.tls_endpoint,
                source_url: Some(r.source_url),
                route: Some(route),
                ..CheckOutput::ok(&status)
            }
        }
        Ok(crate::nanogpt::NanogptResult::Dstack(r)) => {
            let r = *r;
            let failures = nanogpt_dstack_failure_reasons(&r);
            let (status, error) = status_from_failures(failures);
            let route = route_from_dstack(&r);
            let compose_hash_valid = nanogpt_compose_hash_valid(&r);
            CheckOutput {
                status: status.clone(),
                error,
                tdx: r.tdx,
                nvidia: r.nvidia,
                compose_hash_valid,
                compose_hash_vs_tcb: r.compose_hash_vs_tcb,
                compose_manager_quote_verified: r.compose_manager_quote_verified,
                compose_manager_report_data_bound: r.compose_manager_report_data_bound,
                compose_manager_same_td: r.compose_manager_same_td,
                images_verified: r.images_verified,
                tls_fingerprint: r.tls_fingerprint,
                tls_endpoint: r.tls_endpoint,
                tls_matches: r.tls_matches_attested_key,
                last_deploy_tag: r.last_deploy_tag,
                app_name: r.app_name,
                app_id: r.app_id,
                report_data_binds_signer: r.report_data_binds_signer,
                report_data_binds_nonce: r.report_data_binds_nonce,
                compose_images: r.compose_images,
                rtmr0: r.rtmr0,
                mrtd: r.mrtd,
                os_image_hash: r.os_image_hash,
                source_url: Some(r.source_url),
                route: Some(route),
                quotes_gateway: r.quotes_gateway.then_some(true),
                ..CheckOutput::ok(&status)
            }
        }
        Ok(crate::nanogpt::NanogptResult::ChutesEvidence(r)) => {
            let r = *r;
            let failures = nanogpt_chutes_evidence_failure_reasons(&r);
            let (status, error) = status_from_failures(failures);
            let route = RouteEvidence {
                route_binding: "not-verified".to_string(),
                route_binding_basis: None,
                router: None,
                workload_operator: Some(route_party(
                    "chutes",
                    "inferred",
                    "NanoGPT relayed the Chutes evidence envelope; the backend operator is not request-bound.",
                )),
                tee_platform: Some(route_party(
                    "chutes",
                    "inferred",
                    "The relayed evidence uses the Chutes TDX attestation envelope; the platform is not request-bound.",
                )),
                cloud_host: None,
                deployment_id: None,
                instance_id: Some(r.instance_id.clone()),
                upstream_model: Some(model.to_string()),
            };
            let upstream_e2e_key_found = r.e2ee_key_algo.is_some();
            // NanoGPT fronts the request, so the upstream Chutes E2E key is not a client
            // channel and no enclave-bound channel key is claimed.
            CheckOutput {
                status: status.clone(),
                error,
                tdx: r.tdx,
                nvidia: r.nvidia,
                report_data_binds_signer: None,
                report_data_binds_nonce: r.report_data_binds_nonce,
                e2ee_public_key: None,
                e2ee_key_algo: None,
                source_url: Some(r.source_url),
                manifest_workloads: Some(vec![
                    format!("chute:{}", r.chute_name.as_deref().unwrap_or("unresolved")),
                    format!("instance:{}", r.instance_id),
                    format!("evidence-items:{}", r.evidence_count),
                    format!("items-searched-for-e2e-key:{}", r.processed_count),
                    format!("gpu-evidence-count:{}", r.gpu_evidence_count),
                    format!("upstream-chutes-e2e-key-found:{}", upstream_e2e_key_found),
                ]),
                route: Some(route),
                ..CheckOutput::ok(&status)
            }
        }
        Err(e) => CheckOutput::routed_err(e),
    }
}

fn nanogpt_has_compose_evidence(r: &crate::venice::DstackVerificationResult) -> bool {
    r.compose_hash_valid.is_some()
        || r.compose_hash_vs_tcb.is_some()
        || r.images_verified.is_some()
        || r.compose_images
            .as_ref()
            .is_some_and(|images| !images.is_empty())
        || r.last_deploy_tag.is_some()
        || r.last_deploy_commit.is_some()
}

fn nanogpt_compose_hash_valid(r: &crate::venice::DstackVerificationResult) -> Option<bool> {
    r.compose_hash_valid
}

fn nanogpt_tinfoil_failure_reasons(
    r: &crate::nanogpt::NanogptTinfoilResult,
) -> Vec<VerificationFailure> {
    let mut failures = Vec::new();

    if r.tdx.is_none() && r.snp.is_none() {
        failures.push(VerificationFailure::critical(
            "No verified TDX or SEV-SNP quote",
        ));
    }

    if let Some(reason) = r
        .snp
        .as_ref()
        .and_then(|snp| snp.tcb_not_proven_reason.as_deref())
    {
        failures.push(VerificationFailure::incomplete(reason));
    }

    // TLS binding is deliberately not checked: NanoGPT is a gateway, so the certificate is
    // NanoGPT's, not the enclave's.

    failures.push(VerificationFailure::incomplete(
        "No NanoGPT workload/image provenance evidence was verified",
    ));
    failures.push(VerificationFailure::incomplete(
        "No verifier challenge, channel binding, or request-bound upstream route receipt was verified",
    ));

    failures
}

fn nanogpt_dstack_failure_reasons(
    r: &crate::venice::DstackVerificationResult,
) -> Vec<VerificationFailure> {
    let mut failures = Vec::new();

    if r.tdx.is_none() {
        failures.push(VerificationFailure::critical("TDX quote was not verified"));
    }

    let has_compose_evidence = nanogpt_has_compose_evidence(r);
    if has_compose_evidence {
        // A verified TCB-bound compose hash outranks a stale legacy actions hash.
        if r.compose_hash_vs_tcb != Some(true) && r.compose_hash_valid == Some(false) {
            failures.push(VerificationFailure::critical(
                "Compose manager actions hash is false",
            ));
        }
        require_signed_provenance(
            &mut failures,
            r.compose_hash_vs_tcb,
            "TCB compose hash consistency",
        );
        require_pinned_images(&mut failures, r.images_verified, r.compose_images.as_ref());
    } else {
        failures.push(VerificationFailure::incomplete(
            "No NanoGPT workload/image provenance evidence was verified",
        ));
    }

    if r.gpu_evidence_present.is_some() {
        require_incomplete(
            &mut failures,
            r.nvidia.as_ref().map(|_| true),
            "NVIDIA GPU evidence verification",
        );
    }

    require_true(
        &mut failures,
        r.report_data_binds_nonce,
        "Report-data nonce binding",
    );

    failures.push(VerificationFailure::incomplete(
        "No attested client channel or request-bound upstream route receipt was verified",
    ));

    failures
}

fn nanogpt_chutes_evidence_failure_reasons(
    r: &crate::nanogpt::NanogptChutesEvidenceResult,
) -> Vec<VerificationFailure> {
    let mut failures = Vec::new();

    if r.tdx.is_none() {
        failures.push(VerificationFailure::critical("TDX quote was not verified"));
    }

    match r.report_data_binds_nonce {
        Some(false) => failures.push(VerificationFailure::critical(
            "Report-data nonce and E2E public-key binding is false",
        )),
        // The own-nonce branch below reports the unproven freshness.
        None if r.own_nonce_binding.is_some() => {}
        None => failures.push(VerificationFailure::incomplete(
            "Verifier nonce binding not proven: NanoGPT's relayed Chutes evidence omits E2E public keys and no matching Chutes E2E instance key was available",
        )),
        Some(true) => {}
    }

    if r.own_nonce_binding.is_some() {
        if r.own_nonce_binding == Some(false) {
            failures.push(VerificationFailure::critical(
                "Relayed Chutes instance report-data binding of the provider nonce and E2E public key is false",
            ));
        }
        failures.push(VerificationFailure::incomplete(
            "Freshness not proven: NanoGPT returned RedPill-relayed Chutes instance evidence bound to the provider's own nonce, not the verifier's (documented NanoGPT behaviour)",
        ));
    }

    match (&r.gpu_appraisal, r.gpu_evidence_count > 0) {
        (crate::nanogpt::NanogptGpuAppraisal::Rejected(reason), _) => {
            failures.push(VerificationFailure::critical(format!(
                "NVIDIA GPU evidence verification failed: {reason}"
            )))
        }
        (crate::nanogpt::NanogptGpuAppraisal::Unavailable(reason), _) => {
            failures.push(VerificationFailure::incomplete(format!(
                "NVIDIA GPU evidence verification was unavailable: {reason}"
            )))
        }
        (crate::nanogpt::NanogptGpuAppraisal::Verified, _) => {}
        (crate::nanogpt::NanogptGpuAppraisal::NotAttempted, true) => {
            failures.push(VerificationFailure::incomplete(
                "NVIDIA GPU evidence was not appraised because no upstream E2E key was available to derive the expected nonce",
            ))
        }
        (crate::nanogpt::NanogptGpuAppraisal::NotAttempted, false) => {}
    }

    failures.push(VerificationFailure::incomplete(
        "No NanoGPT workload/image provenance evidence was verified",
    ));
    failures.push(VerificationFailure::incomplete(
        "No attested client channel or request-bound upstream route receipt was verified",
    ));

    failures
}

/// Tinfoil router-served model checks terminate TLS at the router, never at the model
/// enclave, so their TLS binding does not count toward hw-verified-tls. A direct-enclave
/// check serves the request on a quote-bound connection, so its binding counts.
fn tier_tls_matches(
    target: &CheckTarget,
    tls_matches: Option<bool>,
    direct_enclave: bool,
) -> Option<bool> {
    if target.check_type == "tinfoil" && target.model.is_some() && !direct_enclave {
        None
    } else {
        tls_matches
    }
}

fn classify_trust_tier(
    check_type: &str,
    tls_matches: Option<bool>,
    channel_key: Option<&str>,
    gates: &VerificationGates,
    status: &str,
) -> Option<String> {
    if status != "verified" && status != "partial" {
        return Some("none".to_string());
    }

    let has_tee = matches!(&gates.hardware.state, GateState::Verified);
    let has_bound_channel = matches!(&gates.channel.state, GateState::Verified);

    if tls_matches == Some(true) && has_tee && has_bound_channel {
        return Some("hw-verified-tls".to_string());
    }

    // Privatemode is excluded: its channel evidence is an observed handshake signature,
    // not an independently proven sealed channel.
    if check_type != "privatemode" && channel_key.is_some() && has_tee && has_bound_channel {
        return Some("app-e2ee".to_string());
    }

    if has_tee {
        return Some("tee-only".to_string());
    }

    Some("none".to_string())
}

/// Known Phala/dstack app_id shared by Venice, Redpill, and NEAR AI.
const PHALA_DSTACK_APP_ID: &str = "2c0a0c96cb6dbd659bf1446e2f3fce58172ff91b";

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn dstack_without_verified_quote() -> crate::venice::DstackVerificationResult {
        crate::venice::DstackVerificationResult {
            provider_slug: "venice".to_string(),
            chutes_format: false,
            model: "model".to_string(),
            upstream_model: String::new(),
            tee_hardware: String::new(),
            tee_provider: String::new(),
            tdx: None,
            nvidia: None,
            snp: None,
            dstack_report_data_bound: None,
            dstack_host_data_bound: None,
            compose_hash_valid: Some(true),
            compose_hash_vs_tcb: Some(true),
            compose_manager_quote_verified: None,
            compose_manager_report_data_bound: None,
            compose_manager_same_td: None,
            images_verified: Some(true),
            last_deploy_tag: None,
            last_deploy_commit: None,
            app_name: None,
            app_id: None,
            tls_fingerprint: None,
            tls_matches_attested_key: None,
            tls_endpoint: None,
            report_data_binds_signer: None,
            channel_key_unproven: None,
            report_data_binds_nonce: None,
            compose_images: None,
            compose_images_provenance: None,
            compose_files: None,
            gpu_evidence_present: None,
            rtmr0: None,
            mrtd: None,
            os_image_hash: None,
            signing_public_key: None,
            signing_algo: None,
            e2ee_public_key: None,
            e2ee_key_algo: None,
            upstream_router: None,
            upstream_router_identity_verified: None,
            upstream_tls_domain: None,
            upstream_workload_id: None,
            tinfoil_router: None,
            extra_incomplete_reasons: Vec::new(),
            quotes_gateway: false,
            source_url: "https://example.invalid/attestation".to_string(),
        }
    }

    fn verified_router_snp() -> crate::snp::SnpVerificationResult {
        crate::snp::SnpVerificationResult {
            chip_id: "ab".repeat(32),
            report_data: "cd".repeat(64),
            measurement: "ef".repeat(48),
            family_id: String::new(),
            image_id: String::new(),
            generation: "Genoa".to_string(),
            current_tcb: "bl=10 tee=0 snp=27 ucode=88".to_string(),
            reported_tcb: "bl=10 tee=0 snp=27 ucode=88".to_string(),
            policy_bits: 0,
            platform_smt: false,
            platform_tsme: true,
            platform_endorsement_policy: None,
            platform_endorsement_tag: None,
            tcb_endorsed_minimum: None,
            debug_allowed: false,
            vcek_fingerprint: "00".repeat(32),
            tcb_not_proven_reason: None,
            tcb_out_of_date: None,
            policy_rejection: None,
            amd_baseline: None,
        }
    }

    fn verified_tdx_result() -> crate::tdx::TdxVerificationResult {
        crate::tdx::TdxVerificationResult {
            tee_tcb_svn: "03010200000000000000000000000000".to_string(),
            mr_seam: "00".repeat(48),
            mr_signer_seam: "00".repeat(48),
            td_attributes: "0000001000000000".to_string(),
            xfam: "e702060000000000".to_string(),
            mr_td: "11".repeat(48),
            mr_config_id: "00".repeat(48),
            report_data: format!("{}{}", "aa".repeat(32), "bb".repeat(32)),
            rtmr0: "22".repeat(48),
            rtmr1: "33".repeat(48),
            rtmr2: "44".repeat(48),
            rtmr3: "00".repeat(48),
            tcb_level: "status=UpToDate, advisories=[]".to_string(),
            ..Default::default()
        }
    }

    fn verified_nvidia_result() -> crate::nvidia::NvidiaVerificationResult {
        crate::nvidia::NvidiaVerificationResult {
            jwt_valid: true,
            issuer_valid: true,
            nonce_matches: true,
            overall_result: "true".to_string(),
            eat_nonce: "aa".repeat(32),
        }
    }

    fn dstack_with_verified_tdx() -> crate::venice::DstackVerificationResult {
        crate::venice::DstackVerificationResult {
            provider_slug: "venice".to_string(),
            chutes_format: false,
            model: "model".to_string(),
            upstream_model: String::new(),
            tee_hardware: "tdx".to_string(),
            tee_provider: "dstack".to_string(),
            tdx: Some(verified_tdx_result()),
            nvidia: None,
            snp: None,
            dstack_report_data_bound: None,
            dstack_host_data_bound: None,
            compose_hash_valid: Some(true),
            compose_hash_vs_tcb: Some(true),
            compose_manager_quote_verified: None,
            compose_manager_report_data_bound: None,
            compose_manager_same_td: None,
            images_verified: Some(true),
            last_deploy_tag: None,
            last_deploy_commit: None,
            app_name: None,
            app_id: None,
            tls_fingerprint: Some("aa".repeat(32)),
            tls_matches_attested_key: Some(true),
            tls_endpoint: None,
            report_data_binds_signer: Some(true),
            channel_key_unproven: None,
            report_data_binds_nonce: Some(true),
            compose_images: Some(vec![
                "example.com/app@sha256:".to_string() + &"11".repeat(32),
            ]),
            compose_images_provenance: None,
            compose_files: None,
            gpu_evidence_present: None,
            rtmr0: None,
            mrtd: None,
            os_image_hash: None,
            signing_public_key: None,
            signing_algo: None,
            e2ee_public_key: None,
            e2ee_key_algo: None,
            upstream_router: None,
            upstream_router_identity_verified: None,
            upstream_tls_domain: None,
            upstream_workload_id: None,
            tinfoil_router: None,
            extra_incomplete_reasons: Vec::new(),
            quotes_gateway: false,
            source_url: "https://example.invalid/attestation".to_string(),
        }
    }

    fn tinfoil_with_verified_tdx() -> crate::tinfoil::TinfoilVerificationResult {
        crate::tinfoil::TinfoilVerificationResult {
            enclave_host: "example.invalid".to_string(),
            format: "https://tinfoil.sh/predicate/tdx-guest/v2".to_string(),
            tdx: Some(verified_tdx_result()),
            snp: None,
            tls_fingerprint: Some("aa".repeat(32)),
            tls_matches_attested_key: Some(true),
            tls_endpoint: None,
            version: None,
            sigstore_match: Some(true),
            sigstore_bundle_verified: Some(true),
            sigstore_tag: Some("v1.0.0".to_string()),
            sigstore_error: None,
            sigstore_error_is_transient: false,
            sigstore_workflow_sha: None,
            release_digest: Some("11".repeat(32)),
            config_images: Some(vec![
                "example.com/app@sha256:".to_string() + &"11".repeat(32),
            ]),
            images_verified: Some(true),
            deployment_config: None,
        }
    }

    #[test]
    fn routing_nanogpt_present_false_legacy_hash_is_not_absent_evidence() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "nanogpt".into();
        result.compose_hash_valid = Some(false);
        result.compose_hash_vs_tcb = None;
        result.images_verified = None;
        result.compose_images = None;
        result.last_deploy_tag = None;
        result.last_deploy_commit = None;
        let (status, error) = status_from_failures(nanogpt_dstack_failure_reasons(&result));
        assert_eq!(status, "failed");
        assert_eq!(nanogpt_compose_hash_valid(&result), Some(false));
        assert!(error
            .unwrap()
            .contains("Compose manager actions hash is false"));
    }

    fn nanogpt_chutes_evidence_result(
        binds: Option<bool>,
        gpu: crate::nanogpt::NanogptGpuAppraisal,
    ) -> crate::nanogpt::NanogptChutesEvidenceResult {
        let nvidia = if matches!(gpu, crate::nanogpt::NanogptGpuAppraisal::Verified) {
            Some(crate::nvidia::NvidiaVerificationResult {
                jwt_valid: true,
                issuer_valid: true,
                nonce_matches: true,
                overall_result: "true".into(),
                eat_nonce: "00".repeat(32),
            })
        } else {
            None
        };
        crate::nanogpt::NanogptChutesEvidenceResult {
            model: "TEE/glm-5.1".into(),
            chute_name: Some("zai-org/GLM-5.1-TEE".into()),
            chute_id: Some("chute-glm51".into()),
            instance_id: "5b610c42-3c57-4c1e-bc27-93bc8e6b554e".into(),
            evidence_count: 12,
            processed_count: 12,
            gpu_evidence_count: 8,
            tdx: Some(crate::tdx::TdxVerificationResult::default()),
            nvidia,
            gpu_appraisal: gpu,
            report_data_binds_nonce: binds,
            own_nonce_binding: None,
            e2ee_public_key: binds.map(|_| "e2e-key".into()),
            e2ee_key_algo: binds.map(|_| "ML-KEM-768".into()),
            source_url: "https://api.nano-gpt.com/v1/tee/attestation".into(),
        }
    }

    #[test]
    fn nanogpt_chutes_evidence_without_e2e_key_is_partial_not_failed() {
        use crate::nanogpt::NanogptGpuAppraisal;
        let result = nanogpt_chutes_evidence_result(None, NanogptGpuAppraisal::NotAttempted);
        let (status, error) =
            status_from_failures(nanogpt_chutes_evidence_failure_reasons(&result));

        assert_eq!(status, "partial");
        let error = error.unwrap();
        assert!(error.contains("Verifier nonce binding not proven"));
        assert!(error.contains("omits E2E public keys"));
        assert!(error.contains(
            "NVIDIA GPU evidence was not appraised because no upstream E2E key was available"
        ));
        assert!(error.contains("No NanoGPT workload/image provenance evidence was verified"));
        assert!(error.contains(
            "No attested client channel or request-bound upstream route receipt was verified"
        ));
    }

    #[test]
    fn nanogpt_chutes_evidence_false_binding_is_failed() {
        use crate::nanogpt::NanogptGpuAppraisal;
        let result = nanogpt_chutes_evidence_result(Some(false), NanogptGpuAppraisal::Verified);
        let (status, error) =
            status_from_failures(nanogpt_chutes_evidence_failure_reasons(&result));

        assert_eq!(status, "failed");
        assert!(error
            .unwrap()
            .contains("Report-data nonce and E2E public-key binding is false"));
    }

    #[test]
    fn nanogpt_chutes_evidence_is_never_verified() {
        use crate::nanogpt::NanogptGpuAppraisal;
        let result = nanogpt_chutes_evidence_result(Some(true), NanogptGpuAppraisal::Verified);
        let (status, error) =
            status_from_failures(nanogpt_chutes_evidence_failure_reasons(&result));

        assert_eq!(status, "partial");
        assert!(error
            .unwrap()
            .contains("No NanoGPT workload/image provenance evidence was verified"));

        let mut result = nanogpt_chutes_evidence_result(Some(true), NanogptGpuAppraisal::Verified);
        result.tdx = None;
        let (status, error) =
            status_from_failures(nanogpt_chutes_evidence_failure_reasons(&result));
        assert_eq!(status, "failed");
        assert!(error.unwrap().contains("TDX quote was not verified"));
    }

    #[test]
    fn nanogpt_chutes_evidence_gpu_rejection_is_failed_not_incomplete() {
        use crate::nanogpt::NanogptGpuAppraisal;
        let result = nanogpt_chutes_evidence_result(
            Some(true),
            NanogptGpuAppraisal::Rejected(
                "NVIDIA NRAS verification failed: NVIDIA overall attestation result: false".into(),
            ),
        );
        let (status, error) =
            status_from_failures(nanogpt_chutes_evidence_failure_reasons(&result));

        assert_eq!(status, "failed");
        let error = error.unwrap();
        assert!(error.contains("NVIDIA GPU evidence verification failed: "));
        assert!(error.contains("NVIDIA overall attestation result: false"));

        let result = nanogpt_chutes_evidence_result(
            Some(true),
            NanogptGpuAppraisal::Unavailable("Network error: NRAS unreachable".into()),
        );
        let (status, error) =
            status_from_failures(nanogpt_chutes_evidence_failure_reasons(&result));
        assert_eq!(status, "partial");
        assert!(error
            .unwrap()
            .contains("NVIDIA GPU evidence verification was unavailable"));
    }

    #[test]
    fn nanogpt_chutes_evidence_does_not_claim_an_upstream_e2ee_channel() {
        use crate::nanogpt::NanogptGpuAppraisal;
        let mut r = nanogpt_chutes_evidence_result(Some(true), NanogptGpuAppraisal::Verified);
        let status = "partial";
        let mut target = test_target("nanogpt", "nanogpt-tee-model");
        target.check_type = "nanogpt".into();
        target.model = Some("TEE/glm-5.1".into());
        target
            .metadata
            .insert("channel".into(), "external-gateway".into());
        let output = CheckOutput {
            status: status.to_string(),
            error: Some("No NanoGPT workload/image provenance evidence was verified".into()),
            tdx: r.tdx.take(),
            nvidia: r.nvidia.take(),
            report_data_binds_signer: None,
            report_data_binds_nonce: r.report_data_binds_nonce,
            e2ee_public_key: None,
            e2ee_key_algo: None,
            source_url: Some(r.source_url.clone()),
            manifest_workloads: Some(vec![
                format!("chute:{}", r.chute_name.as_deref().unwrap_or("unresolved")),
                format!(
                    "upstream-chutes-e2e-key-found:{}",
                    r.e2ee_key_algo.is_some()
                ),
            ]),
            ..CheckOutput::ok(status)
        };

        assert_eq!(output.report_data_binds_nonce, Some(true));
        assert!(output.report_data_binds_signer.is_none());
        assert!(output.e2ee_public_key.is_none());
        assert!(output.e2ee_key_algo.is_none());
        assert!(output
            .manifest_workloads
            .as_deref()
            .unwrap()
            .contains(&"upstream-chutes-e2e-key-found:true".to_string()));

        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.freshness.state, GateState::Verified));
        assert!(!matches!(gates.channel.state, GateState::Verified));
        assert!(matches!(gates.channel.state, GateState::NotApplicable));
        assert_eq!(
            classify_trust_tier(
                "nanogpt",
                tier_tls_matches(&target, output.tls_matches, false),
                output
                    .signing_public_key
                    .as_deref()
                    .or(output.e2ee_public_key.as_deref()),
                &gates,
                &output.status,
            )
            .as_deref(),
            Some("tee-only")
        );
    }

    #[test]
    fn nanogpt_unknown_shape_is_incomplete_not_a_trust_failure() {
        let mut target = test_target("nanogpt", "unknown-shape");
        target.check_type = "nanogpt".into();
        target.model = Some("TEE/future-model".into());
        target
            .metadata
            .insert("channel".into(), "external-gateway".into());
        let output = CheckOutput::routed_err(crate::nanogpt::unknown_shape_error(
            "TEE/future-model",
            &serde_json::json!({"some": "future", "shape": 1}),
        ));
        let gates = derive_verification_gates(&target, &output);

        assert_eq!(output.status, "partial");
        assert!(output
            .error
            .as_deref()
            .unwrap()
            .contains("Unknown NanoGPT response shape"));
        assert!(matches!(gates.hardware.state, GateState::NotProven));
        assert!(matches!(gates.tcb.state, GateState::NotProven));
    }

    #[test]
    fn nanogpt_relayed_provider_nonce_chutes_evidence_is_partial_with_unproven_freshness() {
        use crate::nanogpt::NanogptGpuAppraisal;
        let mut result = nanogpt_chutes_evidence_result(None, NanogptGpuAppraisal::NotAttempted);
        result.own_nonce_binding = Some(true);
        let failures = nanogpt_chutes_evidence_failure_reasons(&result);
        assert!(failures.iter().any(|failure| {
            failure.contains("Freshness not proven")
                && failure.disposition == FailureDisposition::Incomplete
        }));
        assert!(!failures
            .iter()
            .any(|failure| failure.disposition == FailureDisposition::Critical));
        let (status, _) = status_from_failures(failures);
        assert_eq!(status, "partial");

        let mut target = test_target("nanogpt", "nanogpt-own-nonce-relay");
        target.check_type = "nanogpt".into();
        target.model = Some("TEE/deepseek-v3.2".into());
        target
            .metadata
            .insert("channel".into(), "external-gateway".into());
        let output = CheckOutput {
            status: status.clone(),
            error: None,
            tdx: result.tdx.take(),
            nvidia: result.nvidia.take(),
            report_data_binds_nonce: result.report_data_binds_nonce,
            e2ee_public_key: None,
            e2ee_key_algo: None,
            source_url: Some(result.source_url.clone()),
            ..CheckOutput::ok(&status)
        };
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));
        assert!(matches!(gates.freshness.state, GateState::NotProven));
        assert!(matches!(gates.channel.state, GateState::NotApplicable));
    }

    #[test]
    fn nanogpt_relayed_provider_nonce_false_binding_is_critical() {
        use crate::nanogpt::NanogptGpuAppraisal;
        let mut result = nanogpt_chutes_evidence_result(None, NanogptGpuAppraisal::NotAttempted);
        result.own_nonce_binding = Some(false);
        let failures = nanogpt_chutes_evidence_failure_reasons(&result);
        assert!(failures.iter().any(|failure| {
            failure.contains("provider nonce")
                && failure.disposition == FailureDisposition::Critical
        }));
        let (status, _) = status_from_failures(failures);
        assert_eq!(status, "failed");
    }

    #[test]
    fn near_tinfoil_backed_check_is_partial_with_delegated_backend() {
        let base = dstack_with_verified_tdx();
        let dstack = crate::venice::DstackVerificationResult {
            compose_hash_valid: None,
            compose_hash_vs_tcb: None,
            compose_manager_quote_verified: None,
            compose_manager_report_data_bound: None,
            compose_manager_same_td: None,
            images_verified: None,
            tls_fingerprint: None,
            tls_matches_attested_key: None,
            tls_endpoint: None,
            compose_images: None,
            compose_images_provenance: None,
            compose_files: None,
            signing_public_key: None,
            tinfoil_router: Some(crate::venice::UpstreamTinfoilRouter {
                snp: Some(verified_router_snp()),
                tdx: None,
                error: None,
                error_is_transient: false,
                tag: Some("v0.0.171".to_string()),
                measurement: Some("f5bcc220a94d5c34c5c80db9593dcc88".to_string()),
            }),
            ..base
        };
        let output = CheckOutput::from_dstack(dstack);
        assert_eq!(output.status, "partial", "{:?}", output.error);
        let error = output.error.as_deref().unwrap();
        assert!(
            error.contains("delegated to the verified router chain"),
            "{error}"
        );
        assert!(output.backend_snp.is_some());
        assert_eq!(output.backend_sigstore_tag.as_deref(), Some("v0.0.171"));
        let mut target = test_target("near", "near-glm-5-3");
        target.check_type = "near".into();
        target.model = Some("z-ai/glm-5.3".into());
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));
        assert!(matches!(gates.freshness.state, GateState::Verified));
        for gate in [
            &gates.channel,
            &gates.workload,
            &gates.source_provenance,
            &gates.route,
        ] {
            assert!(matches!(gate.state, GateState::NotProven), "{gate:?}");
        }
    }

    #[test]
    fn near_tinfoil_router_tcb_gap_is_incomplete_not_failed() {
        let base = dstack_with_verified_tdx();
        let mut router_snp = verified_router_snp();
        router_snp.generation = "Turin".to_string();
        router_snp.tcb_not_proven_reason = Some(
            "AMD publishes no minimum TCB for Turin bootloader/TEE/SNP/FMC \
             (AMD-SB-3034 values withdrawn 2026-09-24); TCB not proven"
                .to_string(),
        );
        let dstack = crate::venice::DstackVerificationResult {
            tinfoil_router: Some(crate::venice::UpstreamTinfoilRouter {
                snp: Some(router_snp),
                tdx: None,
                error: None,
                error_is_transient: false,
                tag: Some("v0.0.171".to_string()),
                measurement: Some("f5bcc220a94d5c34c5c80db9593dcc88".to_string()),
            }),
            ..base
        };
        let output = CheckOutput::from_dstack(dstack);
        assert_eq!(output.status, "partial", "{:?}", output.error);
        let error = output.error.as_deref().unwrap();
        assert!(
            error.contains("AMD publishes no minimum TCB for Turin bootloader/TEE/SNP/FMC"),
            "{error}"
        );
    }

    #[test]
    fn turin_tcb_credited_on_endorsed_minimum_names_the_basis_on_the_gate() {
        let mut snp = verified_router_snp();
        snp.generation = "Turin".to_string();
        snp.tcb_endorsed_minimum = Some(
            "Tinfoil-endorsed minimum (provider-endorsed, not AMD-published) of signed \
             platform policy \"amd-turin-prod\" (platform-v0.1.15): fmc>=1 bl>=1 tee>=1 \
             snp>=4 ucode>=82"
                .to_string(),
        );
        let result = crate::nanogpt::NanogptTinfoilResult {
            model: "kimi-k3.1-pro".to_string(),
            format: "https://tinfoil.sh/predicate/sev-snp-guest/v2".to_string(),
            tdx: None,
            snp: Some(snp.clone()),
            tls_fingerprint: None,
            tls_matches_attested_key: None,
            tls_endpoint: None,
            source_url: "https://example.invalid/attestation".to_string(),
        };
        assert!(nanogpt_tinfoil_failure_reasons(&result)
            .iter()
            .all(|failure| !failure.message.contains("TCB")));

        let mut target = test_target("nanogpt", "turin-endorsed-tcb");
        target.check_type = "nanogpt".into();
        let output = CheckOutput {
            snp: Some(snp),
            ..CheckOutput::ok("partial")
        };
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.tcb.state, GateState::Verified));
        let detail = gates.tcb.detail.expect("the gate names its basis");
        assert!(detail.contains("Tinfoil-endorsed minimum"), "{detail}");
        assert!(detail.contains("not AMD-published"), "{detail}");

        let amd = CheckOutput {
            snp: Some(verified_router_snp()),
            ..CheckOutput::ok("verified")
        };
        let gates = derive_verification_gates(&target, &amd);
        assert!(matches!(gates.tcb.state, GateState::Verified));
        assert!(!gates.tcb.detail.unwrap_or_default().contains("Tinfoil"));
    }

    #[test]
    fn turin_tcb_gap_is_not_proven_and_keeps_the_check_partial() {
        let mut snp = verified_router_snp();
        snp.generation = "Turin".to_string();
        snp.current_tcb = "fmc=1 bl=3 tee=2 snp=5 ucode=97".to_string();
        snp.reported_tcb = "fmc=1 bl=3 tee=2 snp=5 ucode=97".to_string();
        snp.tcb_not_proven_reason = Some(
            "AMD publishes no minimum TCB for Turin bootloader/TEE/SNP/FMC \
             (AMD-SB-3034 values withdrawn 2026-09-24); TCB not proven"
                .to_string(),
        );

        let result = crate::nanogpt::NanogptTinfoilResult {
            model: "deepseek-v4.1-flash".to_string(),
            format: "https://tinfoil.sh/predicate/sev-snp-guest/v2".to_string(),
            tdx: None,
            snp: Some(snp.clone()),
            tls_fingerprint: None,
            tls_matches_attested_key: None,
            tls_endpoint: None,
            source_url: "https://example.invalid/attestation".to_string(),
        };
        let failures = nanogpt_tinfoil_failure_reasons(&result);
        assert!(failures
            .iter()
            .all(|failure| failure.disposition == FailureDisposition::Incomplete));
        let (status, error) = status_from_failures(failures);
        assert_eq!(status, "partial");
        let error = error.expect("the incomplete reason is surfaced");
        assert!(
            error.contains("AMD publishes no minimum TCB for Turin bootloader/TEE/SNP/FMC"),
            "{error}"
        );

        let output = CheckOutput {
            snp: Some(snp),
            ..CheckOutput::ok("partial")
        };
        let mut target = test_target("nanogpt", "turin-tcb");
        target.check_type = "nanogpt".into();
        target.model = Some("deepseek-v4.1-flash".into());
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::NotProven));
        assert!(gates.tcb.detail.as_deref().is_some_and(|detail| detail
            .contains("AMD publishes no minimum TCB for Turin bootloader/TEE/SNP/FMC")));
    }

    #[test]
    fn prem_snp_tcb_gap_is_incomplete_and_not_proven() {
        let mut snp = verified_router_snp();
        snp.generation = "Turin".to_string();
        snp.tcb_not_proven_reason = Some(
            "AMD publishes no minimum TCB for Turin bootloader/TEE/SNP/FMC \
             (AMD-SB-3034 values withdrawn 2026-09-24); TCB not proven"
                .to_string(),
        );
        let mut details = crate::prem::empty_details(
            None,
            "https://gateway.prem.io/attestation/attest?model=m&nonce=00".to_string(),
        );
        details.cpu_module = "sev".to_string();
        details.gpu_module = "nvidia".to_string();
        details.cpu_verified = true;
        details.gpu_advertised = true;
        details.gpu_verified = true;
        details.cpu_nonce_match = true;
        details.gpu_nonce_match = true;
        let result = crate::prem::PremVerification {
            snp: Some(snp.clone()),
            tdx: None,
            details,
            transient_errors: vec![],
            verification_errors: vec![],
        };
        let failures = prem_failure_reasons(&result);
        assert!(failures
            .iter()
            .all(|failure| failure.disposition == FailureDisposition::Incomplete));
        let (status, error) = status_from_failures(failures);
        assert_eq!(status, "partial");
        let error = error.expect("the incomplete reason is surfaced");
        assert!(
            error.contains("AMD publishes no minimum TCB for Turin bootloader/TEE/SNP/FMC"),
            "{error}"
        );

        let output = CheckOutput {
            snp: Some(snp.clone()),
            prem: Some(result.details),
            ..CheckOutput::ok("partial")
        };
        let mut target = test_target("prem", "prem-turin-tcb");
        target.check_type = "prem".into();
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::NotProven));
        assert!(gates.tcb.detail.as_deref().is_some_and(|detail| detail
            .contains("AMD publishes no minimum TCB for Turin bootloader/TEE/SNP/FMC")));

        let output = CheckOutput {
            snp: Some(snp),
            privatemode_sdk: Some(verified_privatemode_evidence()),
            ..CheckOutput::ok("verified")
        };
        let gates = derive_verification_gates(&privatemode_target(), &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));
    }

    #[test]
    fn prem_unified_status_gates_and_tier_classify_502_azr_match_and_mismatch() {
        let mut target = test_target("prem", "prem-unified");
        target.check_type = "prem".into();

        let mut details_502 = crate::prem::empty_details(
            Some("deepgram/general-nova-3"),
            "https://gateway.prem.io/attestation/attest?model=deepgram%2Fgeneral-nova-3&nonce=00"
                .into(),
        );
        details_502.checks.push(crate::prem::PremAssuranceCheck {
            check: "trustbase_provenance".into(),
            status: "unproven".into(),
            reason: "not fetched".into(),
            evidence_urls: vec![],
            pinned_sha256: None,
            observed_sha256: None,
        });
        let res_502 = crate::prem::PremVerification {
            snp: None,
            tdx: None,
            details: details_502,
            transient_errors: vec!["attestation: prem-attestation HTTP 502 Bad Gateway".into()],
            verification_errors: vec![],
        };
        let failures_502 = prem_failure_reasons(&res_502);
        assert!(
            failures_502
                .iter()
                .all(|f| f.disposition == FailureDisposition::Incomplete),
            "502 must never become a critical crypto failure: {failures_502:?}"
        );
        let out_502 = CheckOutput {
            status: "unreachable".into(),
            prem: Some(res_502.details),
            ..CheckOutput::ok("unreachable")
        };
        let gates_502 = derive_verification_gates(&target, &out_502);
        assert!(matches!(gates_502.hardware.state, GateState::NotProven));
        assert_eq!(
            classify_trust_tier("prem", None, None, &gates_502, "unreachable").as_deref(),
            Some("none")
        );

        let mut details_azr = crate::prem::empty_details(
            Some("deepseek-v4.1-flash-1017"),
            "https://gateway.prem.io/attestation/attest?model=deepseek&nonce=00".into(),
        );
        details_azr.cpu_module = "azure".into();
        let res_azr = crate::prem::PremVerification {
            snp: None,
            tdx: None,
            details: details_azr,
            transient_errors: vec![],
            verification_errors: vec!["cpu: Azr unsupported".into()],
        };
        let failures_azr = prem_failure_reasons(&res_azr);
        assert!(failures_azr
            .iter()
            .any(|f| f.disposition == FailureDisposition::Critical));
        assert_eq!(status_from_failures(failures_azr).0, "failed");

        let mut details_ok = crate::prem::empty_details(
            Some("deepseek-v4.1-flash-1017"),
            "https://gateway.prem.io/attestation/attest?model=deepseek&nonce=00".into(),
        );
        details_ok.cpu_module = "tdx".into();
        details_ok.gpu_module = "nvidia".into();
        details_ok.cpu_verified = true;
        details_ok.gpu_advertised = true;
        details_ok.gpu_verified = true;
        details_ok.cpu_nonce_match = true;
        details_ok.gpu_nonce_match = true;
        details_ok.checks.push(crate::prem::PremAssuranceCheck {
            check: "workload_measurements".into(),
            status: "verified".into(),
            reason: "matched Trustbase release v1.1.11".into(),
            evidence_urls: vec![],
            pinned_sha256: None,
            observed_sha256: None,
        });
        let mut model = details_ok.checks[0].clone();
        model.check = "workload_model".into();
        let mut gpus = model.clone();
        gpus.check = "gpu_count_commitment".into();
        details_ok.checks.extend([model, gpus]);
        details_ok.checks.push(crate::prem::PremAssuranceCheck {
            check: "channel_binding".into(),
            status: "not_exposed".into(),
            reason: "no attested TLS/key commitment".into(),
            evidence_urls: vec![],
            pinned_sha256: None,
            observed_sha256: None,
        });
        let res_ok = crate::prem::PremVerification {
            snp: None,
            tdx: Some(crate::tdx::TdxVerificationResult::default()),
            details: details_ok,
            transient_errors: vec![],
            verification_errors: vec![],
        };
        let failures_ok = prem_failure_reasons(&res_ok);
        assert_eq!(status_from_failures(failures_ok).0, "partial");
        let out_ok = CheckOutput {
            status: "partial".into(),
            tdx: res_ok.tdx,
            report_data_binds_nonce: Some(true),
            prem: Some(res_ok.details),
            ..CheckOutput::ok("partial")
        };
        let gates_ok = derive_verification_gates(&target, &out_ok);
        assert!(matches!(gates_ok.hardware.state, GateState::Verified));
        assert!(matches!(gates_ok.freshness.state, GateState::Verified));
        assert!(matches!(gates_ok.workload.state, GateState::Verified));
        assert!(matches!(gates_ok.channel.state, GateState::NotProven));
        assert_eq!(
            classify_trust_tier("prem", None, None, &gates_ok, "partial").as_deref(),
            Some("tee-only")
        );

        let mut details_bad = out_ok.prem.clone().unwrap();
        let mut other_model = details_bad.clone();
        other_model.checks[1].status = "unproven".into();
        let mut no_model = details_bad.clone();
        no_model.checks.remove(1);
        let mut unproven_gpus = details_bad.clone();
        unproven_gpus.checks[2].status = "unproven".into();
        let mut no_gpus = details_bad.clone();
        no_gpus.checks.remove(2);
        let mut other_gpus = details_bad.clone();
        other_gpus.checks[2].status = "failed".into();
        let mut other_gpus_only = other_gpus.clone();
        other_gpus_only.checks.remove(0);
        for details in [other_gpus, other_gpus_only] {
            let out = CheckOutput {
                tdx: out_ok.tdx.clone(),
                prem: Some(details),
                ..CheckOutput::ok("failed")
            };
            let gates = derive_verification_gates(&target, &out);
            assert!(matches!(gates.workload.state, GateState::Failed));
        }
        for details in [other_model, no_model, unproven_gpus, no_gpus] {
            let out = CheckOutput {
                tdx: out_ok.tdx.clone(),
                prem: Some(details),
                ..CheckOutput::ok("partial")
            };
            let gates = derive_verification_gates(&target, &out);
            assert!(matches!(gates.workload.state, GateState::NotProven));
        }

        details_bad.checks[0].status = "failed".into();
        details_bad.checks[0].reason = "mr_td observed 00 != expected 11".into();
        let res_bad = crate::prem::PremVerification {
            snp: None,
            tdx: out_ok.tdx,
            details: details_bad,
            transient_errors: vec![],
            verification_errors: vec!["cpu: Trustbase TDX policy mismatch".into()],
        };
        let failures_bad = prem_failure_reasons(&res_bad);
        assert_eq!(status_from_failures(failures_bad).0, "failed");
        let out_bad = CheckOutput {
            status: "failed".into(),
            tdx: res_bad.tdx,
            prem: Some(res_bad.details),
            ..CheckOutput::ok("failed")
        };
        let gates_bad = derive_verification_gates(&target, &out_bad);
        assert!(matches!(gates_bad.workload.state, GateState::Failed));
        assert_eq!(
            classify_trust_tier("prem", None, None, &gates_bad, "failed").as_deref(),
            Some("none")
        );
    }

    #[test]
    fn verified_genoa_tcb_keeps_the_verified_gate() {
        let output = CheckOutput {
            snp: Some(verified_router_snp()),
            ..CheckOutput::ok("verified")
        };
        let mut target = test_target("tinfoil", "genoa-tcb");
        target.check_type = "tinfoil".into();
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));

        let mut result = tinfoil_with_verified_tdx();
        result.format = "https://tinfoil.sh/predicate/sev-snp-guest/v2".to_string();
        result.tdx = None;
        result.snp = Some(verified_router_snp());
        let failures = tinfoil_failure_reasons(&result, Some("owner/repo"), false, None);
        assert!(failures
            .iter()
            .all(|failure| !failure.message.contains("AMD publishes no minimum TCB")));

        result.snp.as_mut().unwrap().tcb_not_proven_reason =
            Some("AMD publishes no minimum TCB for Turin bootloader/TEE/SNP/FMC".to_string());
        let failures = tinfoil_failure_reasons(&result, Some("owner/repo"), false, None);
        let tcb_gap = failures
            .iter()
            .find(|failure| failure.message.contains("AMD publishes no minimum TCB"))
            .expect("the Turin TCB gap is an incomplete reason");
        assert_eq!(tcb_gap.disposition, FailureDisposition::Incomplete);
    }

    #[test]
    fn near_tinfoil_router_rejection_fails_and_unavailability_stays_partial() {
        let base = || crate::venice::DstackVerificationResult {
            compose_hash_valid: None,
            compose_hash_vs_tcb: None,
            compose_manager_quote_verified: None,
            compose_manager_report_data_bound: None,
            compose_manager_same_td: None,
            images_verified: None,
            tls_fingerprint: None,
            tls_matches_attested_key: None,
            tls_endpoint: None,
            compose_images: None,
            compose_images_provenance: None,
            compose_files: None,
            signing_public_key: None,
            tinfoil_router: Some(crate::venice::UpstreamTinfoilRouter {
                snp: None,
                tdx: None,
                error: None,
                error_is_transient: false,
                tag: None,
                measurement: None,
            }),
            ..dstack_with_verified_tdx()
        };

        let mut rejected = base();
        rejected.tinfoil_router.as_mut().unwrap().error =
            Some("SNP signature verification failed".to_string());
        let output = CheckOutput::from_dstack(rejected);
        assert_eq!(output.status, "failed", "{:?}", output.error);
        assert!(output
            .error
            .as_deref()
            .unwrap()
            .contains("Relayed Tinfoil router attestation was rejected"));

        let mut unavailable = base();
        unavailable.tinfoil_router.as_mut().unwrap().error =
            Some("AMD KDS returned HTTP 503".to_string());
        unavailable
            .tinfoil_router
            .as_mut()
            .unwrap()
            .error_is_transient = true;
        let output = CheckOutput::from_dstack(unavailable);
        assert_eq!(output.status, "partial", "{:?}", output.error);
        assert!(output
            .error
            .as_deref()
            .unwrap()
            .contains("was not appraised"));
    }

    #[test]
    fn near_tinfoil_gateway_capture_does_not_fail_the_channel_gate() {
        let capture = crate::tls::TlsLeafCapture {
            leaf_der: include_bytes!("../../attestation-providers/tests/fixtures/tls/a.cert.der")
                .to_vec(),
            endpoint: crate::tls::TlsEndpoint {
                host: "cloud-api.near.ai".to_string(),
                port: 443,
                sni: "cloud-api.near.ai".to_string(),
                route_scope: "public-api".to_string(),
            },
            captured_at: "2026-11-09T00:00:00Z".to_string(),
        };
        let report_data = format!("{}{}", "11".repeat(32), "22".repeat(32));
        let fp = crate::tls::certificate_public_key_fp(&capture.leaf_der).unwrap();
        assert_ne!(fp, report_data[..64], "capture must not match report_data");

        let (fingerprint, matches, endpoint, note) =
            crate::venice::legacy_tls_binding(&report_data, Some(&capture), true);
        assert_eq!(matches, None, "no TLS-binding verdict is claimed");
        assert_eq!(fingerprint.as_deref(), Some(fp.as_str()));
        assert!(endpoint.is_some());
        let note = note.expect("the N/A layout records why no verdict exists");
        assert!(note.contains("NEAR Tinfoil-backed gateway quote"), "{note}");

        let near_gateway_result = || crate::venice::DstackVerificationResult {
            provider_slug: "near".to_string(),
            tls_fingerprint: fingerprint.clone(),
            tls_matches_attested_key: matches,
            tls_endpoint: endpoint.clone(),
            signing_public_key: None,
            upstream_router: Some("tinfoil".to_string()),
            tinfoil_router: Some(crate::venice::UpstreamTinfoilRouter {
                snp: Some(verified_router_snp()),
                tdx: None,
                error: None,
                error_is_transient: false,
                tag: Some("v0.0.171".to_string()),
                measurement: Some("f5bcc220a94d5c34c5c80db9593dcc88".to_string()),
            }),
            extra_incomplete_reasons: vec![note.clone()],
            ..dstack_with_verified_tdx()
        };
        let output = CheckOutput::from_dstack(near_gateway_result());
        assert_eq!(output.status, "partial", "{:?}", output.error);
        assert!(output.tls_matches.is_none());
        assert!(output
            .error
            .as_deref()
            .unwrap()
            .contains("NEAR Tinfoil-backed gateway quote"));
        let mut target = test_target("near", "near-glm-5-3");
        target.check_type = "near".into();
        target.model = Some("z-ai/glm-5.3".into());
        let gates = derive_verification_gates(&target, &output);
        assert!(
            matches!(gates.channel.state, GateState::NotProven),
            "{:?}",
            gates.channel
        );

        let (_, mismatch, _, _) =
            crate::venice::legacy_tls_binding(&report_data, Some(&capture), false);
        assert_eq!(mismatch, Some(false));
        let mut tls_key_layout = near_gateway_result();
        tls_key_layout.tls_matches_attested_key = mismatch;
        let output = CheckOutput::from_dstack(tls_key_layout);
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.channel.state, GateState::Failed));
    }

    #[test]
    fn near_key_equals_attested_signer_drives_the_channel_gate() {
        let keys: serde_json::Value = serde_json::from_str(include_str!(
            "../../attestation-providers/tests/fixtures/near/near-signer-keys.json"
        ))
        .unwrap();
        let live_key = keys["ed25519"]["signing_public_key"]
            .as_str()
            .unwrap()
            .to_string();
        let live_address = keys["ed25519"]["signing_address"]
            .as_str()
            .unwrap()
            .to_string();
        let substituted = "11".repeat(32);
        assert_eq!(
            crate::venice::signing_key_matches_address(
                Some("ed25519"),
                Some(&live_key),
                Some(&live_address)
            ),
            Some(true)
        );
        assert_eq!(
            crate::venice::signing_key_matches_address(
                Some("ed25519"),
                Some(&substituted),
                Some(&live_address)
            ),
            Some(false)
        );

        let mut target = test_target("near", "near-glm-5-3");
        target.check_type = "near".into();
        target.model = Some("z-ai/glm-5.3".into());

        let near_result = |key: &str, binds: Option<bool>| {
            let mut dstack = dstack_with_verified_tdx();
            dstack.provider_slug = "near".to_string();
            dstack.tls_fingerprint = None;
            dstack.tls_matches_attested_key = None;
            dstack.signing_public_key = Some(key.to_string());
            dstack.signing_algo = Some("ed25519".to_string());
            dstack.report_data_binds_signer = binds;
            dstack
        };

        let output = CheckOutput::from_dstack(near_result(&substituted, Some(false)));
        let gates = derive_verification_gates(&target, &output);
        assert!(
            matches!(gates.channel.state, GateState::Failed),
            "{:?}",
            gates.channel
        );

        let output = CheckOutput::from_dstack(near_result(&live_key, Some(true)));
        let gates = derive_verification_gates(&target, &output);
        assert!(
            matches!(gates.channel.state, GateState::Verified),
            "{:?}",
            gates.channel
        );

        let output = CheckOutput::from_dstack(near_result(&live_key, None));
        let gates = derive_verification_gates(&target, &output);
        assert!(
            matches!(gates.channel.state, GateState::NotProven),
            "{:?}",
            gates.channel
        );
    }

    fn near_candidate_outcome(
        index: usize,
        result: Result<crate::venice::DstackVerificationResult, VerifyError>,
    ) -> crate::venice::NearCandidateOutcome {
        crate::venice::NearCandidateOutcome {
            index,
            instance_id: (index > 0).then(|| format!("inst-{index}")),
            result,
        }
    }

    fn near_candidate_dstack() -> crate::venice::DstackVerificationResult {
        crate::venice::DstackVerificationResult {
            provider_slug: "near".to_string(),
            tls_fingerprint: Some("aa".repeat(32)),
            tls_matches_attested_key: None,
            tls_endpoint: None,
            signing_public_key: Some("bb".repeat(32)),
            signing_algo: Some("ed25519".to_string()),
            ..dstack_with_verified_tdx()
        }
    }

    #[test]
    fn near_check_output_reflects_the_worst_candidate() {
        let verification = crate::venice::NearModelVerification {
            candidates: vec![
                near_candidate_outcome(0, Ok(near_candidate_dstack())),
                near_candidate_outcome(1, Ok(near_candidate_dstack())),
            ],
            gateway: None,
        };
        let output = near_check_output(verification);
        assert_eq!(output.status, "partial", "{:?}", output.error);
        assert!(
            !output.error.as_deref().unwrap().contains("candidate"),
            "{:?}",
            output.error
        );
        assert!(output.tls_matches.is_none());
        assert!(output.gateway_quote_verified.is_none());
        assert!(output.gateway_tls_bound.is_none());

        for unproven in 0..2 {
            let candidate = |index: usize| {
                let mut result = near_candidate_dstack();
                result.report_data_binds_signer = Some(true);
                if index == unproven {
                    result.channel_key_unproven = Some("older VM".to_string());
                }
                near_candidate_outcome(index, Ok(result))
            };
            let output = near_check_output(crate::venice::NearModelVerification {
                candidates: vec![candidate(0), candidate(1)],
                gateway: None,
            });
            assert!(output.channel_key_unproven.is_some());
        }

        let verification = crate::venice::NearModelVerification {
            candidates: vec![
                near_candidate_outcome(0, Ok(near_candidate_dstack())),
                near_candidate_outcome(
                    1,
                    Err(VerifyError::Network {
                        reason: "HTTP 503".to_string(),
                    }),
                ),
            ],
            gateway: None,
        };
        let output = near_check_output(verification);
        assert_eq!(output.status, "unreachable", "{:?}", output.error);
        let error = output.error.as_deref().unwrap();
        assert!(error.contains("candidate 1 (instance inst-1)"), "{error}");
        assert!(error.contains("HTTP 503"), "{error}");

        let mut failed = near_candidate_dstack();
        failed.report_data_binds_signer = Some(false);
        let verification = crate::venice::NearModelVerification {
            candidates: vec![
                near_candidate_outcome(0, Ok(near_candidate_dstack())),
                near_candidate_outcome(1, Ok(failed)),
            ],
            gateway: None,
        };
        let output = near_check_output(verification);
        assert_eq!(output.status, "failed", "{:?}", output.error);
        let error = output.error.as_deref().unwrap();
        assert!(error.contains("candidate 1 (instance inst-1)"), "{error}");
        assert!(error.contains("Report-data signer binding"), "{error}");
        assert!(output.tdx.is_some());
        assert_eq!(output.report_data_binds_signer, Some(false));

        let verification = crate::venice::NearModelVerification {
            candidates: vec![
                near_candidate_outcome(
                    0,
                    Err(VerifyError::Decode {
                        reason: "Quote too short".to_string(),
                    }),
                ),
                near_candidate_outcome(1, Ok(near_candidate_dstack())),
            ],
            gateway: None,
        };
        let output = near_check_output(verification);
        assert_eq!(output.status, "failed", "{:?}", output.error);
        assert!(
            output.error.as_deref().unwrap().contains("candidate 0"),
            "{:?}",
            output.error
        );
    }

    #[test]
    fn near_gateway_verification_failures_and_gaps() {
        let verification = |gateway: crate::venice::NearGatewayVerification| {
            crate::venice::NearModelVerification {
                candidates: vec![near_candidate_outcome(0, Ok(near_candidate_dstack()))],
                gateway: Some(gateway),
            }
        };

        let output = near_check_output(verification(crate::venice::NearGatewayVerification {
            quote_verified: Some(false),
            rejection_reason: Some("the gateway TDX quote failed appraisal: rejected".to_string()),
            ..Default::default()
        }));
        assert_eq!(output.status, "failed", "{:?}", output.error);
        let error = output.error.as_deref().unwrap();
        assert!(
            error.contains("NEAR gateway verification failed"),
            "{error}"
        );
        assert!(
            error.contains("gateway TDX quote failed appraisal"),
            "{error}"
        );
        assert_eq!(output.gateway_quote_verified, Some(false));
        assert_eq!(output.gateway_tls_bound, None);
        assert!(output.tls_matches.is_none());

        let output = near_check_output(verification(crate::venice::NearGatewayVerification {
            quote_verified: Some(true),
            tls_bound: Some(false),
            ..Default::default()
        }));
        assert_eq!(output.status, "failed", "{:?}", output.error);
        assert!(output.gateway_tls_bound == Some(false));
        assert!(
            output
                .error
                .as_deref()
                .unwrap()
                .contains("not the one the gateway attestation binds"),
            "{:?}",
            output.error
        );

        let output = near_check_output(verification(crate::venice::NearGatewayVerification {
            tls_bound: Some(false),
            ..Default::default()
        }));
        assert_eq!(output.status, "failed", "{:?}", output.error);
        assert!(output.gateway_quote_verified.is_none());

        let output = near_check_output(verification(crate::venice::NearGatewayVerification {
            quote_verified: Some(true),
            tls_bound: None,
            not_evaluated_reason: Some(
                "the NEAR gateway TLS binding was not evaluated: no TLS leaf \
                     was captured on the connection that returned the report"
                    .to_string(),
            ),
            ..Default::default()
        }));
        assert_eq!(output.status, "partial", "{:?}", output.error);
        assert!(
            output
                .error
                .as_deref()
                .unwrap()
                .contains("no TLS leaf was captured"),
            "{:?}",
            output.error
        );
        assert_eq!(output.gateway_tls_bound, None);

        let mut target = test_target("near", "near-glm-5-3-flash");
        target.check_type = "near".into();
        target.model = Some("z-ai/glm-5.3-flash".into());
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.channel.state, GateState::Verified));
        let tier = classify_trust_tier(
            "near",
            tier_tls_matches(
                &target,
                output.tls_matches,
                output.tinfoil_direct_enclave == Some(true),
            ),
            output
                .signing_public_key
                .as_deref()
                .or(output.e2ee_public_key.as_deref()),
            &gates,
            &output.status,
        );
        assert_eq!(tier.as_deref(), Some("app-e2ee"));

        let output = near_check_output(verification(crate::venice::NearGatewayVerification {
            quote_verified: Some(false),
            rejection_reason: Some("rejected".to_string()),
            ..Default::default()
        }));
        let tier = classify_trust_tier(
            "near",
            None,
            Some("bb".repeat(32).as_str()),
            &derive_verification_gates(&target, &output),
            &output.status,
        );
        assert_eq!(tier.as_deref(), Some("none"));
    }

    #[test]
    fn redpill_catalog_keeps_every_model_flagged_as_tee() {
        let kept =
            |id: &str, row: serde_json::Value| is_confidential_catalog_model("redpill", id, &row);
        assert!(kept(
            "deepseek/deepseek-v4.1-flash-1214",
            serde_json::json!({ "is_tee": true })
        ));
        assert!(kept(
            "qwen/qwen3.8-27b",
            serde_json::json!({ "gpu_tee": true })
        ));
        assert!(kept("phala/glm-5.3-uncensored", serde_json::json!({})));
        assert!(!kept(
            "openai/some-model",
            serde_json::json!({ "is_tee": false })
        ));
        assert!(!kept(
            "openai/some-model",
            serde_json::json!({ "is_tee": "true" })
        ));
    }

    #[test]
    fn a_gateway_quote_is_not_presented_as_the_model_machines() {
        let target = test_target("redpill", "redpill-m");
        let hardware = |quotes_gateway: bool| {
            let mut dstack = dstack_with_verified_tdx();
            dstack.quotes_gateway = quotes_gateway;
            let gates = derive_verification_gates(&target, &CheckOutput::from_dstack(dstack));
            assert!(matches!(gates.hardware.state, GateState::Verified));
            gates.hardware.detail.unwrap()
        };
        assert!(hardware(true).contains("does not cover the machine that runs the model"));
        assert!(!hardware(false).contains("gateway"));
    }

    #[tokio::test]
    async fn venice_real_aci_envelope_is_partial_without_claiming_any_verified_gate() {
        let norm = crate::venice::test_util::captured_venice_aci_draft().await;
        assert!(norm.aci_report.is_none());
        assert!(norm.intel_quote.is_some());
        let reason = norm
            .aci_keyset_uncredited_reason
            .as_deref()
            .expect("draft envelope records its uncredited keyset reason");
        assert!(reason.contains("workload were not verified"), "{reason}");

        let fallback_dstack = |tls_matches: Option<bool>| {
            let mut dstack = crate::venice::DstackVerificationResult {
                compose_hash_valid: None,
                compose_hash_vs_tcb: None,
                compose_manager_quote_verified: None,
                compose_manager_report_data_bound: None,
                compose_manager_same_td: None,
                images_verified: None,
                tls_fingerprint: Some("ff".repeat(32)),
                tls_matches_attested_key: tls_matches,
                tls_endpoint: None,
                compose_images: None,
                compose_images_provenance: None,
                compose_files: None,
                signing_public_key: None,
                extra_incomplete_reasons: vec![
                    reason.to_string(),
                    "draft-ACI fallback binds the padded signing address, not a TLS \
                     key, in report_data; the captured gateway certificate can \
                     neither match nor mismatch it"
                        .to_string(),
                ],
                ..dstack_with_verified_tdx()
            };
            dstack.report_data_binds_signer = Some(true);
            dstack.report_data_binds_nonce = Some(true);
            dstack
        };
        let output = CheckOutput::from_dstack(fallback_dstack(None));
        let mut target = test_target("venice", "real-aci-envelope");
        target.check_type = "venice".into();
        target.model = Some("e2ee-glm-5-3-p".into());
        assert_eq!(output.status, "partial", "{:?}", output.error);
        let error = output.error.as_deref().unwrap();
        assert!(error.contains("Evidence incomplete"), "{error}");
        assert!(error.contains("workload were not verified"), "{error}");
        assert!(
            error.contains("can neither match nor mismatch it"),
            "{error}"
        );
        assert!(output.hardware_evaluation.is_none());
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));
        assert!(matches!(gates.freshness.state, GateState::Verified));
        for gate in [
            &gates.channel,
            &gates.workload,
            &gates.source_provenance,
            &gates.route,
        ] {
            assert!(matches!(gate.state, GateState::NotProven), "{gate:?}");
        }

        let mismatched_output = CheckOutput::from_dstack(fallback_dstack(Some(false)));
        let mismatched_gates = derive_verification_gates(&target, &mismatched_output);
        assert!(matches!(mismatched_gates.channel.state, GateState::Failed));
        assert_eq!(
            classify_trust_tier(
                "venice",
                None,
                output.signing_public_key.as_deref(),
                &gates,
                &output.status
            )
            .as_deref(),
            Some("tee-only")
        );
    }

    #[test]
    fn aci_schema_gaps_leave_every_runner_gate_not_proven() {
        for error in crate::venice::test_util::aci_schema_gap_errors() {
            let output = CheckOutput::routed_err(error);
            let mut target = test_target("venice", "schema-gap");
            target.check_type = "venice".into();
            assert_eq!(output.status, "partial");
            assert!(matches!(
                output.hardware_evaluation,
                Some(HardwareEvaluation::NotEvaluated)
            ));
            assert!(output.tdx.is_none() && output.nvidia.is_none());
            assert!(
                output.report_data_binds_nonce.is_none()
                    && output.report_data_binds_signer.is_none()
            );
            let gates = derive_verification_gates(&target, &output);
            for gate in [
                &gates.hardware,
                &gates.tcb,
                &gates.freshness,
                &gates.channel,
                &gates.workload,
                &gates.source_provenance,
                &gates.route,
            ] {
                assert!(matches!(gate.state, GateState::NotProven), "{gate:?}");
            }
            assert_eq!(
                classify_trust_tier("venice", None, None, &gates, &output.status).as_deref(),
                Some("none")
            );
        }
    }

    #[test]
    fn routing_aci_quote_bound_identity_without_selected_legacy_signer_is_partial() {
        let mut result = dstack_with_verified_tdx();
        result.upstream_workload_id = Some("sha256:verified-aci-workload-id".into());
        result.report_data_binds_signer = None;
        result.signing_public_key = None;
        let output = CheckOutput::from_dstack(result);
        assert_eq!(output.status, "partial");
        assert_eq!(output.report_data_binds_signer, None);
    }

    #[test]
    fn routing_missing_compose_history_does_not_fail_or_pass_workload_gate() {
        let mut result = dstack_with_verified_tdx();
        result.compose_hash_valid = None;
        result.compose_hash_vs_tcb = None;
        result.compose_images = None;
        result.images_verified = None;
        let output = CheckOutput::from_dstack(result);
        let mut target = test_target("venice", "routing");
        target.check_type = "venice".into();
        let gates = derive_verification_gates(&target, &output);
        assert_eq!(output.status, "partial");
        assert_eq!(output.compose_hash_valid, None);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.workload.state, GateState::NotProven));
    }

    #[test]
    fn routing_appraisal_rejection_keeps_intel_advisories_failed() {
        let mut target = test_target("near", "routing");
        target.check_type = "near".into();
        for advisory in [
            "INTEL-SA-01192",
            "INTEL-SA-01245",
            "INTEL-SA-01312",
            "INTEL-SA-01313",
        ] {
            let err = VerifyError::Policy {
                reason: format!(
                    "TDX QVL status is not UpToDate: status=OutOfDate, advisories=[{advisory}]"
                ),
            };
            let output = CheckOutput::routed_err(err.hardware_appraisal());
            let gates = derive_verification_gates(&target, &output);
            assert_eq!(output.status, "failed");
            assert!(output.error.as_deref().unwrap().contains(advisory));
            assert!(matches!(gates.hardware.state, GateState::Failed));
            assert!(matches!(gates.tcb.state, GateState::Failed));
        }
    }

    #[test]
    fn unwrapped_certificate_appraisal_rejections_keep_failed_hardware_gates() {
        for provider in ["maple", "tinfoil"] {
            let mut target = test_target(provider, "certificate-rejection");
            target.check_type = provider.into();
            let output = CheckOutput::err(VerifyError::Certificate {
                reason: "invalid hardware endorsement signature".into(),
            });
            let gates = derive_verification_gates(&target, &output);
            assert_eq!(output.status, "failed");
            assert!(matches!(gates.hardware.state, GateState::Failed));
            if provider == "maple" {
                assert!(matches!(gates.tcb.state, GateState::NotProven));
            } else {
                assert!(matches!(gates.tcb.state, GateState::Failed));
            }
            assert!(output
                .error
                .as_deref()
                .unwrap()
                .contains("endorsement signature"));
        }
    }

    #[tokio::test]
    async fn routing_model_identity_rejection_does_not_claim_tcb_was_appraised() {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 8192];
            let _ = stream.read(&mut request);
            let body = r#"{"model":"wrong-model"}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        });
        let mut target = test_target("venice", "routing");
        target.check_type = "venice".into();
        target.model = Some("requested-model".into());
        target.url = format!("http://{addr}");
        let output = run_venice_check(&target, &Policy::default()).await;
        assert_eq!(output.status, "failed");
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::NotProven));
        assert!(matches!(gates.tcb.state, GateState::NotProven));
    }

    #[test]
    fn routing_early_decode_exit_does_not_claim_hardware_or_tcb_rejection() {
        let mut target = test_target("venice", "routing");
        target.check_type = "venice".into();
        let output = CheckOutput::routed_err(VerifyError::Decode {
            reason: "invalid JSON".into(),
        });
        let gates = derive_verification_gates(&target, &output);
        assert_eq!(output.status, "failed");
        assert!(matches!(gates.hardware.state, GateState::NotProven));
        assert!(matches!(gates.tcb.state, GateState::NotProven));
    }

    #[test]
    fn dstack_without_verified_quote_is_failed() {
        let output = CheckOutput::from_dstack(dstack_without_verified_quote());

        assert_eq!(output.status, "failed");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("TDX quote was not verified")));
    }

    #[test]
    fn dstack_with_hardware_bindings_but_no_source_or_route_proof_is_partial() {
        let output = CheckOutput::from_dstack(dstack_with_verified_tdx());

        assert_eq!(output.status, "partial");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("No signed workload provenance")));
    }

    fn dstack_with_verified_snp() -> crate::venice::DstackVerificationResult {
        let mut result = dstack_without_verified_quote();
        result.provider_slug = "near".to_string();
        result.tdx = None;
        result.snp = Some(crate::snp::SnpVerificationResult {
            tcb_not_proven_reason: Some(
                "Turin TCB not proven beyond the enforced microcode floor".to_string(),
            ),
            ..Default::default()
        });
        result.dstack_report_data_bound = Some(true);
        result.dstack_host_data_bound = Some(true);
        result.compose_hash_vs_tcb = Some(true);
        result.report_data_binds_signer = Some(true);
        result.report_data_binds_nonce = Some(true);
        result.gpu_evidence_present = Some(false);
        result.signing_public_key = Some("bb".repeat(32));
        result.signing_algo = Some("ed25519".to_string());
        result
    }

    #[test]
    fn dstack_with_verified_snp_report_is_partial_not_a_tdx_failure() {
        let output = CheckOutput::from_dstack(dstack_with_verified_snp());

        assert_eq!(output.status, "partial");
        let error = output.error.as_deref().expect("partial keeps its gaps");
        assert!(
            !error.contains("TDX quote was not verified"),
            "a verified SEV-SNP report satisfies the hardware gate: {error}"
        );
        assert!(output.snp.is_some());
        assert_eq!(output.dstack_report_data_bound, Some(true));
        assert_eq!(output.dstack_host_data_bound, Some(true));
    }

    #[test]
    fn dstack_snp_stack_binding_mismatch_is_failed() {
        let mut result = dstack_with_verified_snp();
        result.dstack_report_data_bound = Some(false);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "failed");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("dstack SNP stack report_data binding is false")));
    }

    #[test]
    fn dstack_snp_host_data_binding_mismatch_is_failed() {
        let mut result = dstack_with_verified_snp();
        result.dstack_host_data_bound = Some(false);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "failed");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("dstack SNP HOST_DATA (mr-config) binding is false")));
    }

    #[test]
    fn dstack_snp_compose_mismatch_is_failed() {
        let mut result = dstack_with_verified_snp();
        result.compose_hash_vs_tcb = Some(false);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "failed");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("TCB compose hash consistency is false")));
    }

    #[test]
    fn dstack_snp_gates_credit_the_snp_report_and_host_data_wording() {
        let target = test_target("near", "near-model");
        let output = CheckOutput::from_dstack(dstack_with_verified_snp());
        let gates = derive_verification_gates(&target, &output);

        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::NotProven));
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(gates
            .workload
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("HOST_DATA-pinned mr-config")));
        assert!(matches!(gates.freshness.state, GateState::Verified));
    }

    #[test]
    fn dstack_legacy_actions_hash_mismatch_does_not_fail_valid_tcb_hash() {
        let mut result = dstack_with_verified_tdx();
        result.compose_hash_valid = Some(false);
        result.compose_hash_vs_tcb = Some(true);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "partial");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| !err.contains("Compose manager actions hash")));
    }

    #[test]
    fn dstack_with_both_compose_hashes_mismatched_is_failed() {
        let mut result = dstack_with_verified_tdx();
        result.compose_hash_valid = Some(false);
        result.compose_hash_vs_tcb = Some(false);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "failed");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("Compose manager actions hash")));
    }

    #[test]
    fn redpill_chutes_with_e2e_binding_and_verified_gpu_but_no_provenance_is_partial() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "redpill".to_string();
        result.tee_provider = "chutes".to_string();
        result.chutes_format = true;
        result.compose_images = None;
        result.images_verified = None;
        result.gpu_evidence_present = Some(true);
        result.nvidia = Some(verified_nvidia_result());
        result.report_data_binds_signer = Some(true);
        result.report_data_binds_nonce = Some(true);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "partial");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("Evidence incomplete")));
    }

    #[test]
    fn redpill_chutes_registry_digest_does_not_prove_workload_or_route() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "redpill".to_string();
        result.tee_provider = "chutes".to_string();
        result.chutes_format = true;
        result.compose_images = Some(vec![
            "registry.chutes.ai/chutes/sglang@sha256:".to_string() + &"11".repeat(32),
        ]);
        result.images_verified = Some(true);
        result.gpu_evidence_present = Some(true);
        result.nvidia = Some(verified_nvidia_result());
        result.report_data_binds_signer = Some(true);
        result.report_data_binds_nonce = Some(true);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "partial");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("No quote-bound signed workload/source provenance")));
    }

    #[test]
    fn redpill_chutes_without_e2e_binding_is_failed() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "redpill".to_string();
        result.tee_provider = "chutes".to_string();
        result.chutes_format = true;
        result.compose_images = None;
        result.images_verified = None;
        result.gpu_evidence_present = Some(true);
        result.nvidia = Some(verified_nvidia_result());
        result.report_data_binds_signer = Some(false);
        result.report_data_binds_nonce = Some(false);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "failed");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("E2E public key binding")));
    }

    #[test]
    fn redpill_chutes_without_gpu_evidence_is_failed() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "redpill".to_string();
        result.tee_provider = "chutes".to_string();
        result.chutes_format = true;
        result.compose_images = None;
        result.images_verified = None;
        result.gpu_evidence_present = Some(false);
        result.report_data_binds_signer = Some(true);
        result.report_data_binds_nonce = Some(true);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "failed");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("NVIDIA GPU evidence")));
    }

    #[test]
    fn redpill_chutes_without_verified_quote_is_failed_not_unreachable() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "redpill".to_string();
        result.tee_provider = "chutes".to_string();
        result.chutes_format = true;
        result.tdx = None;
        result.compose_images = None;
        result.images_verified = None;
        result.gpu_evidence_present = Some(false);
        result.report_data_binds_signer = Some(false);
        result.report_data_binds_nonce = Some(false);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "failed");
        assert_ne!(output.status, "unreachable");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("TDX quote was not verified")));
    }

    #[test]
    fn dstack_with_verified_hardware_but_unpinned_images_is_partial() {
        let mut result = dstack_with_verified_tdx();
        result.images_verified = None;
        result.compose_images = Some(vec!["example.com/app:latest".to_string()]);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "partial");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("Container images are not all digest-pinned")));
    }

    #[test]
    fn dstack_quote_bound_compose_hash_does_not_require_compose_manager_actions() {
        let mut result = dstack_with_verified_tdx();
        result.compose_hash_valid = Some(true);
        result.compose_hash_vs_tcb = Some(true);
        result.images_verified = Some(true);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "partial");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("No signed workload provenance")));
    }

    #[test]
    fn dstack_gateway_tls_mismatch_is_not_a_critical_failure() {
        let mut result = dstack_with_verified_tdx();
        result.tls_matches_attested_key = Some(false);

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "partial");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| !err.contains("TLS certificate binding")));
    }

    #[test]
    fn dstack_without_nonce_binding_is_failed() {
        let mut result = dstack_with_verified_tdx();
        result.report_data_binds_nonce = None;

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "failed");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("Report-data nonce binding")));
    }

    #[test]
    fn dstack_redpill_without_nonce_binding_is_failed() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "redpill".to_string();
        result.report_data_binds_nonce = None;

        let output = CheckOutput::from_dstack(result);

        assert_eq!(output.status, "failed");
        assert!(output
            .error
            .as_deref()
            .is_some_and(|err| err.contains("Report-data nonce binding")));
    }

    fn test_target(provider: &str, id: &str) -> CheckTarget {
        CheckTarget {
            provider: provider.to_string(),
            id: id.to_string(),
            label: id.to_string(),
            check_type: "health".to_string(),
            url: "https://example.invalid".to_string(),
            host: None,
            model: None,
            metadata: HashMap::new(),
        }
    }

    #[test]
    fn recorded_targets_remove_secrets_but_keep_reconstruction_fields() {
        let mut target = test_target("alpha", "alpha-1");
        target.url =
            "https://user:pass@example.invalid/attest?nonce=abc&access_token=secret".into();
        target.metadata.insert("api_key".into(), "secret".into());
        target
            .metadata
            .insert("access_token".into(), "secret".into());
        target
            .metadata
            .insert("chutes_api_key".into(), "secret".into());
        target
            .metadata
            .insert("revision".into(), "sha256:abc".into());
        let recorded = RecordedTarget::from(&target);

        assert!(!recorded.metadata.contains_key("api_key"));
        assert!(!recorded.metadata.contains_key("access_token"));
        assert!(!recorded.metadata.contains_key("chutes_api_key"));
        assert_eq!(
            recorded.metadata.get("revision").map(String::as_str),
            Some("sha256:abc")
        );
        assert!(recorded.url.contains("redacted:redacted@"));
        assert!(recorded.url.contains("nonce=abc"));
        assert!(recorded.url.contains("access_token=redacted"));
        assert!(!recorded.url.contains("secret"));
    }

    fn test_result(target: &CheckTarget) -> CheckResult {
        CheckResult {
            provider: target.provider.clone(),
            id: target.id.clone(),
            label: target.label.clone(),
            model: target.model.clone(),
            status: "verified".to_string(),
            ts: chrono::Utc::now().to_rfc3339(),
            latency_ms: 0,
            evidence_attempts: None,
            error: None,
            tdx: None,
            snp: None,
            nvidia: None,
            compose_hash_valid: None,
            compose_hash_vs_tcb: None,
            dstack_report_data_bound: None,
            dstack_host_data_bound: None,
            images_verified: None,
            compose_manager_quote_verified: None,
            compose_manager_report_data_bound: None,
            compose_manager_same_td: None,
            tls_fingerprint: None,
            tls_matches: None,
            tls_endpoint: None,
            gateway_quote_verified: None,
            gateway_tls_bound: None,
            version: None,
            last_deploy_tag: None,
            app_name: None,
            app_id: None,
            report_data_binds_signer: None,
            channel_key_unproven: None,
            report_data_binds_nonce: None,
            compose_images: None,
            compose_images_provenance: None,
            compose_files: None,
            sigstore_match: None,
            sigstore_bundle_verified: None,
            sigstore_tag: None,
            release_digest: None,
            sigstore_repo: None,
            privatemode_sdk: None,
            prem: None,
            served_models: None,
            backend_host: None,
            backend_tdx: None,
            backend_snp: None,
            backend_tls_matches: None,
            backend_sigstore_repo: None,
            backend_sigstore_tag: None,
            backend_sigstore_match: None,
            backend_sigstore_bundle_verified: None,
            backend_sigstore_error: None,
            backend_sigstore_error_is_transient: None,
            backend_release_digest: None,
            backend_images_verified: None,
            certificate_domain_matches: None,
            certificate_binds_hpke: None,
            certificate_binds_attestation: None,
            cert_chain_trusted: None,
            router_tls_live: None,
            router_config_images: None,
            backend_config_images: None,
            config_images: None,
            manifest_pinned_measurements: None,
            manifest_workloads: None,
            maple: None,
            c8s_pins: None,
            rtmr0: None,
            mrtd: None,
            os_image_hash: None,
            source_url: None,
            signing_public_key: None,
            signing_algo: None,
            e2ee_public_key: None,
            e2ee_key_algo: None,
            tinfoil_direct_enclave: None,
            delegated_admission: None,
            quotes_gateway: None,
            trust_tier: Some("hw-verified-tls".to_string()),
            workload_reference: None,
            route: RouteEvidence::default(),
            gates: VerificationGates::default(),
            evidence_meta: EvidenceMetadata::default(),
            evidence_artifacts: Vec::new(),
        }
    }

    #[test]
    fn run_results_counts_partial_separately() {
        let target = test_target("alpha", "alpha-1");
        let verified = test_result(&target);
        let mut partial = test_result(&target);
        partial.id = "alpha-2".to_string();
        partial.status = "partial".to_string();

        let run = RunResults::from_checks(vec![verified, partial]);

        assert_eq!(run.summary.total, 2);
        assert_eq!(run.summary.verified, 1);
        assert_eq!(run.summary.partial, 1);
        assert_eq!(run.summary.failed, 0);
        assert_eq!(run.summary.unreachable, 0);
    }

    #[test]
    fn target_set_hash_includes_full_target_configuration_hashes() {
        let target = test_target("alpha", "alpha-1");
        let mut original = test_result(&target);
        original.evidence_meta.target_hash = "target-config-a".to_string();
        let mut changed = test_result(&target);
        changed.evidence_meta.target_hash = "target-config-b".to_string();

        assert_ne!(target_set_hash(&[original]), target_set_hash(&[changed]));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn run_all_parallelizes_providers_but_keeps_each_provider_sequential() {
        let targets = vec![
            test_target("alpha", "alpha-1"),
            test_target("beta", "beta-1"),
            test_target("alpha", "alpha-2"),
            test_target("beta", "beta-2"),
        ];
        let active_total = Arc::new(AtomicUsize::new(0));
        let max_total = Arc::new(AtomicUsize::new(0));
        let active_by_provider = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
        let max_by_provider = Arc::new(Mutex::new(HashMap::<String, usize>::new()));

        let results = run_all_grouped_with(&targets, &Policy::default(), {
            let active_total = Arc::clone(&active_total);
            let max_total = Arc::clone(&max_total);
            let active_by_provider = Arc::clone(&active_by_provider);
            let max_by_provider = Arc::clone(&max_by_provider);

            move |target, _policy| {
                let active_total = Arc::clone(&active_total);
                let max_total = Arc::clone(&max_total);
                let active_by_provider = Arc::clone(&active_by_provider);
                let max_by_provider = Arc::clone(&max_by_provider);

                async move {
                    let total = active_total.fetch_add(1, Ordering::SeqCst) + 1;
                    max_total.fetch_max(total, Ordering::SeqCst);

                    {
                        let mut active = active_by_provider.lock().unwrap();
                        let current = active.entry(target.provider.clone()).or_default();
                        *current += 1;

                        let mut maximums = max_by_provider.lock().unwrap();
                        let max = maximums.entry(target.provider.clone()).or_default();
                        *max = (*max).max(*current);
                    }

                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

                    {
                        let mut active = active_by_provider.lock().unwrap();
                        *active.get_mut(&target.provider).unwrap() -= 1;
                    }
                    active_total.fetch_sub(1, Ordering::SeqCst);

                    test_result(&target)
                }
            }
        })
        .await;

        assert!(
            max_total.load(Ordering::SeqCst) > 1,
            "expected different provider groups to run concurrently"
        );
        assert!(
            max_by_provider
                .lock()
                .unwrap()
                .values()
                .all(|active| *active == 1),
            "expected checks within each provider group to stay sequential"
        );
        assert_eq!(
            results
                .iter()
                .map(|result| result.id.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha-1", "beta-1", "alpha-2", "beta-2"]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn run_all_parallelizes_chutes_model_checks_within_provider() {
        std::env::set_var("CHUTES_VERIFY_CONCURRENCY", "3");
        let targets = vec![
            test_target("chutes", "chutes-1"),
            test_target("chutes", "chutes-2"),
            test_target("chutes", "chutes-3"),
        ];
        let active_total = Arc::new(AtomicUsize::new(0));
        let max_total = Arc::new(AtomicUsize::new(0));

        let results = run_all_grouped_with(&targets, &Policy::default(), {
            let active_total = Arc::clone(&active_total);
            let max_total = Arc::clone(&max_total);

            move |target, _policy| {
                let active_total = Arc::clone(&active_total);
                let max_total = Arc::clone(&max_total);

                async move {
                    let total = active_total.fetch_add(1, Ordering::SeqCst) + 1;
                    max_total.fetch_max(total, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    active_total.fetch_sub(1, Ordering::SeqCst);
                    test_result(&target)
                }
            }
        })
        .await;
        std::env::remove_var("CHUTES_VERIFY_CONCURRENCY");

        assert!(
            max_total.load(Ordering::SeqCst) > 1,
            "expected Chutes model checks to run concurrently"
        );
        assert_eq!(
            results
                .iter()
                .map(|result| result.id.as_str())
                .collect::<Vec<_>>(),
            vec!["chutes-1", "chutes-2", "chutes-3"]
        );
    }

    #[test]
    fn catalog_filter_keeps_only_venice_tee_e2ee_models() {
        let body = serde_json::json!({
            "data": [
                {
                    "id": "e2ee-private-chat",
                    "model_spec": {
                        "capabilities": {
                            "supportsTeeAttestation": true,
                            "supportsE2EE": true,
                        },
                    },
                },
                {
                    "id": "e2ee-missing-flag",
                    "model_spec": {
                        "capabilities": {
                            "supportsTeeAttestation": true,
                        },
                    },
                },
                {
                    "modelName": "e2ee-fallback-model",
                },
            ],
        });

        let catalog = extract_model_ids_for_provider("venice", &body);

        assert_eq!(catalog.len(), 2);
        assert!(catalog.contains("e2ee-private-chat"));
        assert!(catalog.contains("e2ee-fallback-model"));
        assert!(!catalog.contains("e2ee-missing-flag"));
    }

    #[test]
    fn catalog_filter_keeps_all_tinfoil_models() {
        let body = serde_json::json!({
            "data": [
                {
                    "modelName": "chat-model",
                    "type": "chat",
                    "endpoints": ["/v1/chat/completions"],
                },
                {
                    "modelName": "audio-model",
                    "type": "audio",
                    "endpoints": ["/v1/audio/transcriptions"],
                },
                {
                    "modelName": "doc-model",
                    "type": "document",
                    "endpoints": ["/v1/convert/file"],
                },
                {
                    "modelName": "embed-model",
                    "type": "embedding",
                    "endpoints": ["/v1/embeddings"],
                },
            ],
        });

        let catalog = extract_model_ids_for_provider("tinfoil", &body);

        assert_eq!(catalog.len(), 4);
        assert!(catalog.contains("chat-model"));
        assert!(catalog.contains("audio-model"));
        assert!(catalog.contains("doc-model"));
        assert!(catalog.contains("embed-model"));
    }

    #[test]
    fn catalog_filter_keeps_near_teen_with_text_only_outputs() {
        let body = serde_json::json!({
            "data": [
                {
                    "id": "nearai/text-model",
                    "owned_by": "nearai",
                    "architecture": {
                        "outputModalities": ["text"]
                    },
                },
                {
                    "id": "nearai/video-model",
                    "owned_by": "nearai",
                    "architecture": {
                        "outputModalities": ["video"]
                    },
                },
                {
                    "id": "ext/foreign-model",
                    "owned_by": "thirdparty",
                    "architecture": {
                        "outputModalities": ["text"]
                    },
                },
            ],
        });

        let catalog = extract_model_ids_for_provider("near", &body);

        assert_eq!(catalog.len(), 1);
        assert!(catalog.contains("nearai/text-model"));
        assert!(!catalog.contains("nearai/video-model"));
        assert!(!catalog.contains("ext/foreign-model"));
    }

    #[test]
    fn tinfoil_with_tls_binding_mismatch_is_failed() {
        let mut result = tinfoil_with_verified_tdx();
        result.tls_matches_attested_key = Some(false);

        let failures = tinfoil_failure_reasons(&result, Some("owner/repo"), true, None);

        assert!(failures
            .iter()
            .any(|failure| failure.contains("TLS certificate binding")));
    }

    #[test]
    fn tinfoil_sigstore_mismatch_is_a_critical_failure() {
        let mut result = tinfoil_with_verified_tdx();
        result.sigstore_match = Some(false);

        let failures = tinfoil_failure_reasons(&result, Some("example/repo"), true, None);
        let mismatch = failures
            .iter()
            .find(|failure| failure.contains("Sigstore expected measurement match"))
            .expect("expected Sigstore mismatch failure");

        assert_eq!(mismatch.disposition, FailureDisposition::Critical);
    }

    #[test]
    fn tinfoil_source_outage_keeps_verified_hardware_incomplete_not_unreachable() {
        let mut result = tinfoil_with_verified_tdx();
        result.sigstore_error = Some("GitHub unavailable".to_string());
        result.sigstore_error_is_transient = true;
        result.sigstore_bundle_verified = None;
        result.sigstore_match = None;
        result.images_verified = None;
        let (status, _) = tinfoil_status(&result, Some("example/repo"), true);
        assert_eq!(status, "partial");
    }

    #[test]
    fn tinfoil_source_outage_cannot_hide_a_known_tls_mismatch() {
        let mut result = tinfoil_with_verified_tdx();
        result.sigstore_error = Some("GitHub unavailable".to_string());
        result.sigstore_error_is_transient = true;
        result.tls_matches_attested_key = Some(false);
        let (status, _) = tinfoil_status(&result, Some("example/repo"), true);
        assert_eq!(status, "failed");
    }

    #[test]
    fn tinfoil_gateway_does_not_require_tls_binding() {
        let mut result = tinfoil_with_verified_tdx();
        result.tls_matches_attested_key = Some(false);

        let failures = tinfoil_failure_reasons(&result, Some("owner/repo"), false, None);

        assert!(failures
            .iter()
            .all(|failure| !failure.contains("TLS certificate binding")));
    }

    #[test]
    fn tinfoil_without_provenance_policy_is_partial() {
        let result = tinfoil_with_verified_tdx();

        let failures = tinfoil_failure_reasons(&result, None, true, None);
        let (status, error) = status_from_failures(failures.clone());

        assert!(failures
            .iter()
            .any(|failure| failure.contains("No Sigstore provenance policy")));
        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("Evidence incomplete")));
    }

    fn tinfoil_route_with_verified_router() -> crate::tinfoil::TinfoilModelRouteResult {
        crate::tinfoil::TinfoilModelRouteResult {
            router: tinfoil_with_verified_tdx(),
            model: "test-model".to_string(),
            enclave_host: Some("test-model-inf12.tinfoil.sh".to_string()),
            predicates: vec![
                "https://tinfoil.sh/predicate/sev-snp-guest/v2".to_string(),
                "https://tinfoil.sh/predicate/tdx-guest/v2".to_string(),
            ],
            inference_served: Some(true),
            inference_status: Some(200),
            inference_error: None,
            inference_probe_skipped_reason: None,
            hpke_public_key: Some("ab".repeat(32)),
            hpke_binds_report: Some(true),
            hpke_fetch_error: None,
            admission: None,
        }
    }

    #[test]
    fn tinfoil_route_full_chain_is_partial_due_to_delegated_backend() {
        let result = tinfoil_route_with_verified_router();

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));

        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("delegated to the verified router chain")));
    }

    fn verified_router_admission() -> crate::tinfoil::RouterAdmission {
        crate::tinfoil::RouterAdmission {
            verified: true,
            router_commit: Some("0f1270114bd6066772a83540b8a491c0450b6e0d".to_string()),
            model_repo: Some("tinfoilsh/confidential-gpt-oss-120b".to_string()),
            model_project: None,
            replica: None,
            release_tag: Some("v0.0.29".to_string()),
            release_digest: Some("99".repeat(32)),
            catalog_repo_mismatch: false,
            deployment_env_guard: Some("clean".to_string()),
            failure_reason: None,
            router_model: Some("gpt-oss-120b".to_string()),
            replica_listed: None,
            replica_listing_gap: None,
        }
    }

    fn router_model_output() -> CheckOutput {
        let mut out = CheckOutput::ok("verified");
        out.snp = Some(verified_router_snp());
        out.tls_matches = Some(true);
        out.report_data_binds_signer = Some(true);
        out.e2ee_public_key = Some("ab".repeat(32));
        out.e2ee_key_algo = Some("hpke".to_string());
        out.sigstore_match = Some(true);
        out.sigstore_bundle_verified = Some(true);
        out.sigstore_tag = Some("v0.0.179".to_string());
        out.release_digest = Some("77".repeat(32));
        out.images_verified = Some(true);
        out.tinfoil_direct_enclave = Some(false);
        out.route = Some(RouteEvidence {
            route_binding: "verified".to_string(),
            ..Default::default()
        });
        out
    }

    fn router_model_target() -> CheckTarget {
        let mut target = test_target("tinfoil", "tinfoil-gpt-oss-120b");
        target.check_type = "tinfoil".to_string();
        target.model = Some("gpt-oss-120b".to_string());
        target
    }

    #[test]
    fn router_admission_credited_verifies_delegated_gates() {
        let target = router_model_target();
        let mut out = router_model_output();
        out.delegated_admission = Some(verified_router_admission());

        let gates = derive_verification_gates(&target, &out);

        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(matches!(gates.source_provenance.state, GateState::Verified));
        for (name, gate) in [
            ("hardware", &gates.hardware),
            ("tcb", &gates.tcb),
            ("freshness", &gates.freshness),
            ("channel", &gates.channel),
        ] {
            assert!(
                matches!(gate.state, GateState::Verified),
                "{name} expected verified, got {:?} ({:?})",
                gate.state,
                gate.detail
            );
        }
        assert!(matches!(gates.route.state, GateState::NotProven));
        let detail = gates.workload.detail.as_deref().unwrap_or_default();
        assert!(detail.contains(
            "Verified via attested router admission: the attested router only admits \
             enclaves matching a signed release of `tinfoilsh/confidential-gpt-oss-120b`. \
             The backend's measurement was not observed directly."
        ));
        assert!(!detail.contains("matches a signed release from the configured signer"));
        assert_eq!(
            gates.source_provenance.detail.as_deref(),
            gates.workload.detail.as_deref()
        );

        let reference = derive_workload_reference(&target, &out)
            .expect("credited admission yields the router-admission reference");
        assert_eq!(reference.basis, "router-admission");
        assert_eq!(
            reference.components.get("router_tag").map(String::as_str),
            Some("v0.0.179")
        );
        assert_eq!(
            reference
                .components
                .get("router_source_commit")
                .map(String::as_str),
            Some("0f1270114bd6066772a83540b8a491c0450b6e0d")
        );
        assert_eq!(
            reference.components.get("model_repo").map(String::as_str),
            Some("tinfoilsh/confidential-gpt-oss-120b")
        );
        assert_eq!(
            reference
                .components
                .get("model_repo_newest_signed_release_tag")
                .map(String::as_str),
            Some("v0.0.29")
        );

        let result = {
            let mut r = tinfoil_route_with_verified_router();
            r.admission = Some(verified_router_admission());
            r
        };
        let credited = router_admission_credited(
            &Policy::default(),
            result.admission.as_ref(),
            result.router.images_verified,
            None,
            true,
        );
        let (status, error) =
            tinfoil_route_status_with_admission(&result, Some("example/repo"), credited);
        assert_eq!(status, "partial");
        let error = error.unwrap();
        assert!(!error.contains("delegated"), "{error}");
        assert!(error.contains("no model server was attested"), "{error}");
    }

    fn replica_router_admission() -> crate::tinfoil::RouterAdmission {
        crate::tinfoil::RouterAdmission {
            model_repo: None,
            model_project: Some("tinfoil-inference/gpt-oss-120b".to_string()),
            release_tag: None,
            release_digest: None,
            replica: Some(crate::tinfoil_v3::ReplicaEvidence {
                host: "gpt-oss-120b-inf1-0.tinfoil.containers.tinfoil.dev".to_string(),
                platform: "tdx".to_string(),
                nonce: "11".repeat(32),
                project: "tinfoil-inference/gpt-oss-120b".to_string(),
                config_name: "/tinfoil-inference/gpt-oss-120b/v0.0.35".to_string(),
                config_digest: "22".repeat(32),
                served_models: vec!["gpt-oss-120b".to_string()],
                model_weights: vec!["openai/gpt-oss-120b@b5c9".to_string()],
                container_images: vec!["ghcr.io/tinfoilsh/inference/vllm@sha256:aa".to_string()],
                runtime_repo: "tinfoilsh/cvmimage".to_string(),
                runtime_tag: "v0.15.9+gpu".to_string(),
                runtime_digest: "33".repeat(32),
                launch_measurement: "44".repeat(48),
                runtime_provenance: Some(
                    "https://github.com/tinfoilsh/cvmimage/.github/workflows/release.yml@refs/tags/v0.15.9"
                        .to_string(),
                ),
                runtime_provenance_error: None,
                container_provenance: vec![crate::tinfoil_v3::ContainerProvenance {
                    image: "ghcr.io/tinfoilsh/inference/vllm@sha256:aa".to_string(),
                    identity: Some(
                        "https://github.com/tinfoilsh/inference/.github/workflows/containers.yml@refs/tags/v0.1.17"
                            .to_string(),
                    ),
                    error: None,
                }],
                tls_key_fp: Some("55".repeat(32)),
                hpke_key: Some("66".repeat(32)),
                tcb_out_of_date: None,
                tcb_not_proven: None,
                tcb_endorsed_minimum: None,
            }),
            replica_listed: Some(true),
            ..verified_router_admission()
        }
    }

    #[test]
    fn replica_admission_credits_workload_and_names_the_replica() {
        let target = router_model_target();
        let mut out = router_model_output();
        out.delegated_admission = Some(replica_router_admission());

        let gates = derive_verification_gates(&target, &out);
        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(matches!(gates.source_provenance.state, GateState::Verified));
        let workload = gates.workload.detail.as_deref().unwrap_or_default();
        assert!(workload.contains("directly attested replica"));
        assert!(workload.contains("`tinfoil-inference/gpt-oss-120b`"));
        assert!(!workload.contains("was not observed"));
        let source = gates
            .source_provenance
            .detail
            .as_deref()
            .unwrap_or_default();
        assert!(source.contains("signed by Tinfoil's config registry, not by a CI build"));

        let reference = derive_workload_reference(&target, &out).unwrap();
        assert_eq!(reference.basis, "router-pinned-replica");
        assert_eq!(
            reference
                .components
                .get("model_project")
                .map(String::as_str),
            Some("tinfoil-inference/gpt-oss-120b")
        );
        let mut other = router_model_output();
        let mut moved = replica_router_admission();
        if let Some(replica) = moved.replica.as_mut() {
            replica.config_name = "/tinfoil-inference/gpt-oss-120b/v0.0.36".to_string();
            replica.host = "gpt-oss-120b-inf2-0.tinfoil.containers.tinfoil.dev".to_string();
        }
        other.delegated_admission = Some(moved);
        assert_eq!(
            derive_workload_reference(&target, &other).unwrap().digest,
            reference.digest
        );
    }

    #[test]
    fn replica_without_build_provenance_keeps_source_not_proven() {
        let target = router_model_target();
        let mut out = router_model_output();
        let mut admission = replica_router_admission();
        if let Some(replica) = admission.replica.as_mut() {
            replica.container_provenance[0].identity = None;
            replica.container_provenance[0].error =
                Some("registry manifest unavailable".to_string());
        }
        out.delegated_admission = Some(admission.clone());

        let gates = derive_verification_gates(&target, &out);
        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        let detail = gates
            .source_provenance
            .detail
            .as_deref()
            .unwrap_or_default();
        assert!(detail
            .starts_with("This check verified the replica's workload but not build provenance"));
        assert!(detail.contains("registry manifest unavailable"));

        let result = {
            let mut r = tinfoil_route_with_verified_router();
            r.admission = Some(admission);
            r
        };
        let credited = router_admission_credited(
            &Policy::default(),
            result.admission.as_ref(),
            result.router.images_verified,
            None,
            true,
        );
        assert!(credited);
        let (status, error) =
            tinfoil_route_status_with_admission(&result, Some("example/repo"), credited);
        assert_eq!(status, "partial");
        assert!(
            error.is_some_and(
                |e| e.contains("Source provenance not verified for the attested replica")
            )
        );
    }

    #[test]
    fn router_admission_flag_off_keeps_delegated_gates_not_proven() {
        let target = router_model_target();
        let mut out = router_model_output();
        out.delegated_admission = Some(verified_router_admission());
        let flag_off = Policy {
            credit_router_admission: false,
            ..Policy::default()
        };

        let gates = derive_verification_gates_with_policy(&target, &out, &flag_off);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        assert!(derive_workload_reference_with_policy(&target, &out, &flag_off).is_none());

        let result = {
            let mut r = tinfoil_route_with_verified_router();
            r.admission = out.delegated_admission.clone();
            r
        };
        let credited = router_admission_credited(
            &flag_off,
            result.admission.as_ref(),
            result.router.images_verified,
            None,
            true,
        );
        let (status, error) =
            tinfoil_route_status_with_admission(&result, Some("example/repo"), credited);
        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("delegated to the verified router chain")));
    }

    #[test]
    fn router_admission_guard_blocked_denies_credit() {
        let target = router_model_target();
        for guard in [
            Some("blocked: deployment env sets INIT_CONFIG_URL".to_string()),
            Some("absent".to_string()),
            Some("blocked: deployment config is not parseable YAML".to_string()),
            None,
        ] {
            let mut out = router_model_output();
            let mut admission = verified_router_admission();
            admission.deployment_env_guard = guard.clone();
            out.delegated_admission = Some(admission);

            let gates = derive_verification_gates(&target, &out);
            assert!(
                matches!(gates.workload.state, GateState::NotProven),
                "guard {guard:?} must deny workload credit"
            );
            assert!(
                matches!(gates.source_provenance.state, GateState::NotProven),
                "guard {guard:?} must deny provenance credit"
            );
            assert!(
                derive_workload_reference(&target, &out).is_none(),
                "guard {guard:?} must deny the router-admission reference"
            );
        }

        let result = {
            let mut r = tinfoil_route_with_verified_router();
            let mut admission = verified_router_admission();
            admission.deployment_env_guard =
                Some("blocked: deployment env sets INIT_CONFIG_URL".to_string());
            r.admission = Some(admission);
            r
        };
        let credited = router_admission_credited(
            &Policy::default(),
            result.admission.as_ref(),
            result.router.images_verified,
            None,
            true,
        );
        let (status, error) =
            tinfoil_route_status_with_admission(&result, Some("example/repo"), credited);
        assert_eq!(status, "partial");
        let error = error.expect("guard-blocked admission stays partial");
        assert!(error.contains("delegated to the verified router chain"));
        assert!(
            error.contains("INIT_CONFIG_URL"),
            "expected the specific guard outcome in {error:?}"
        );
    }

    #[test]
    fn router_admission_policy_rejected_router_earns_no_credit() {
        let target = router_model_target();
        let mut out = router_model_output();
        out.snp = Some({
            let mut snp = verified_router_snp();
            snp.policy_rejection = Some("measurement is not in the allowlist".to_string());
            snp
        });
        out.delegated_admission = Some(verified_router_admission());

        let gates = derive_verification_gates(&target, &out);
        assert!(
            matches!(gates.workload.state, GateState::NotProven),
            "a policy-rejected router must not verify the workload gate"
        );
        assert!(
            matches!(gates.source_provenance.state, GateState::NotProven),
            "a policy-rejected router must not verify the provenance gate"
        );
        assert!(
            derive_workload_reference(&target, &out).is_none(),
            "a policy-rejected router must not earn the router-admission basis"
        );

        let result = {
            let mut r = tinfoil_route_with_verified_router();
            r.router.snp = Some({
                let mut snp = verified_router_snp();
                snp.policy_rejection = Some("measurement is not in the allowlist".to_string());
                snp
            });
            r.admission = Some(verified_router_admission());
            r
        };
        let credited = router_admission_credited(
            &Policy::default(),
            result.admission.as_ref(),
            result.router.images_verified,
            quote_policy_rejection(result.router.tdx.as_ref(), result.router.snp.as_ref()),
            true,
        );
        assert!(!credited);
        let (status, _) =
            tinfoil_route_status_with_admission(&result, Some("example/repo"), credited);
        assert_eq!(status, "partial");
    }

    #[test]
    fn router_admission_reference_digest_ignores_the_model_repo_release() {
        let target = router_model_target();
        let with_release = {
            let mut out = router_model_output();
            out.delegated_admission = Some(verified_router_admission());
            out
        };
        let without_release = {
            let mut out = router_model_output();
            let mut admission = verified_router_admission();
            admission.release_tag = None;
            admission.release_digest = None;
            out.delegated_admission = Some(admission);
            out
        };

        let with_ref = derive_workload_reference(&target, &with_release)
            .expect("credited admission yields the router-admission reference");
        let without_ref = derive_workload_reference(&target, &without_release)
            .expect("missing release components still yield the reference");
        assert_eq!(with_ref.digest, without_ref.digest);
        assert!(with_ref
            .components
            .contains_key("model_repo_newest_signed_release_tag"));
        assert!(with_ref
            .components
            .contains_key("model_repo_newest_signed_release_digest"));
        assert!(!without_ref
            .components
            .contains_key("model_repo_newest_signed_release_tag"));
    }

    #[test]
    fn router_admission_unverified_router_images_earn_no_credit() {
        let target = router_model_target();
        let mut out = router_model_output();
        out.images_verified = None;
        out.delegated_admission = Some(verified_router_admission());

        let gates = derive_verification_gates(&target, &out);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        assert!(derive_workload_reference(&target, &out).is_none());

        let result = {
            let mut r = tinfoil_route_with_verified_router();
            r.router.images_verified = None;
            r.admission = Some(verified_router_admission());
            r
        };
        let credited = router_admission_credited(
            &Policy::default(),
            result.admission.as_ref(),
            result.router.images_verified,
            None,
            true,
        );
        let (status, error) =
            tinfoil_route_status_with_admission(&result, Some("example/repo"), credited);
        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("delegated to the verified router chain")));
    }

    #[test]
    fn router_admission_unverified_or_absent_keeps_delegated_gates() {
        let target = router_model_target();

        let mut out = router_model_output();
        out.delegated_admission = Some(crate::tinfoil::RouterAdmission::failed(
            "model_repo_release_unverified: no Sigstore-verified release found",
        ));
        let gates = derive_verification_gates(&target, &out);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        assert!(derive_workload_reference(&target, &out).is_none());
        let result = {
            let mut r = tinfoil_route_with_verified_router();
            r.admission = out.delegated_admission.clone();
            r
        };
        let credited = router_admission_credited(
            &Policy::default(),
            result.admission.as_ref(),
            result.router.images_verified,
            None,
            true,
        );
        let (status, error) =
            tinfoil_route_status_with_admission(&result, Some("example/repo"), credited);
        assert_eq!(status, "partial");
        let error = error.expect("unverified admission stays partial");
        assert!(error.contains("delegated to the verified router chain"));
        assert!(
            error.contains("model_repo_release_unverified"),
            "expected the specific admission failure in {error:?}"
        );

        let out = router_model_output();
        let gates = derive_verification_gates(&target, &out);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        assert!(derive_workload_reference(&target, &out).is_none());
    }

    #[test]
    fn ppq_credited_admission_verifies_delegated_gates_route_stays_not_proven() {
        let mut target = test_target("ppq", "ppq-gpt-oss-120b");
        target.check_type = "ppq".to_string();
        let mut out = CheckOutput::ok("partial");
        out.snp = Some(verified_router_snp());
        out.tls_matches = Some(true);
        out.report_data_binds_signer = Some(true);
        out.e2ee_public_key = Some("ab".repeat(32));
        out.e2ee_key_algo = Some("hpke".to_string());
        out.sigstore_match = Some(true);
        out.sigstore_bundle_verified = Some(true);
        out.sigstore_tag = Some("v0.0.179".to_string());
        out.release_digest = Some("77".repeat(32));
        out.images_verified = Some(true);
        out.delegated_admission = Some(verified_router_admission());
        out.router_tls_live = Some(true);

        let gates = derive_verification_gates(&target, &out);
        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(matches!(gates.source_provenance.state, GateState::Verified));
        assert!(matches!(gates.route.state, GateState::NotProven));
        let reference = derive_workload_reference(&target, &out)
            .expect("credited admission yields the router-admission reference");
        assert_eq!(reference.basis, "router-admission");

        out.router_tls_live = Some(false);
        let gates = derive_verification_gates(&target, &out);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        assert!(derive_workload_reference(&target, &out).is_none());
        out.router_tls_live = None;
        let gates = derive_verification_gates(&target, &out);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(derive_workload_reference(&target, &out).is_none());

        let result = crate::ppq::PpqVerificationResult {
            snp: Some(verified_router_snp()),
            hpke_public_key: Some("ab".repeat(32)),
            certificate_binds_hpke: Some(true),
            certificate_binds_attestation: Some(true),
            cert_domain_matches: Some(true),
            sigstore_bundle_verified: Some(true),
            sigstore_match: Some(true),
            images_verified: Some(true),
            router_tls_live: Some(true),
            admission: Some(verified_router_admission()),
            ..Default::default()
        };
        let credited = router_admission_credited(
            &Policy::default(),
            result.admission.as_ref(),
            result.images_verified,
            None,
            result.router_tls_live == Some(true),
        );
        let failures = ppq_failure_reasons_with_admission(&result, credited);
        assert!(!failures
            .iter()
            .any(|failure| failure.contains("delegated to the verified router chain")));
        let credited = router_admission_credited(
            &Policy {
                credit_router_admission: false,
                ..Policy::default()
            },
            result.admission.as_ref(),
            result.images_verified,
            None,
            result.router_tls_live == Some(true),
        );
        let failures_uncredited = ppq_failure_reasons_with_admission(&result, credited);
        assert!(failures_uncredited
            .iter()
            .any(|failure| failure.contains("delegated to the verified router chain")));
        let stale = crate::ppq::PpqVerificationResult {
            router_tls_live: Some(false),
            ..result
        };
        let credited = router_admission_credited(
            &Policy::default(),
            stale.admission.as_ref(),
            stale.images_verified,
            None,
            stale.router_tls_live == Some(true),
        );
        assert!(!credited, "a contradicted router quote earns no credit");
        let unproven = crate::ppq::PpqVerificationResult {
            router_tls_live: None,
            ..stale
        };
        let credited = router_admission_credited(
            &Policy::default(),
            unproven.admission.as_ref(),
            unproven.images_verified,
            None,
            unproven.router_tls_live == Some(true),
        );
        assert!(!credited, "an unobserved router key earns no credit");
        let failures_stale = ppq_failure_reasons_with_admission(&unproven, credited);
        assert!(failures_stale
            .iter()
            .any(|failure| failure.contains("proved the served router quote's key")));
    }

    #[test]
    fn the_route_needs_the_router_to_list_the_attested_replica() {
        let unlisted = || crate::tinfoil::RouterAdmission {
            replica_listed: Some(false),
            replica_listing_gap: Some("the router does not list replica x".to_string()),
            ..replica_router_admission()
        };
        let ppq_result = |admission| crate::ppq::PpqVerificationResult {
            snp: Some(verified_router_snp()),
            hpke_public_key: Some("ab".repeat(32)),
            certificate_binds_hpke: Some(true),
            certificate_binds_attestation: Some(true),
            cert_domain_matches: Some(true),
            cert_chain_trusted: Some(true),
            sigstore_bundle_verified: Some(true),
            sigstore_match: Some(true),
            images_verified: Some(true),
            router_tls_live: Some(true),
            admission: Some(admission),
            ..Default::default()
        };
        let mut ppq = test_target("ppq", "ppq-gpt-oss-120b");
        ppq.check_type = "ppq".to_string();
        let tinfoil = router_model_target();
        for (admission, listed) in [(replica_router_admission(), true), (unlisted(), false)] {
            let expected = if listed { "verified" } else { "partial" };

            let mut out = router_model_output();
            out.route = None;
            out.tinfoil_direct_enclave = None;
            out.router_tls_live = Some(true);
            out.delegated_admission = Some(admission.clone());
            let gates = derive_verification_gates(&ppq, &out);
            assert_eq!(matches!(gates.route.state, GateState::Verified), listed);
            let (status, _) = ppq_status_with_admission(&ppq_result(admission.clone()), true);
            assert_eq!(status, expected);
            out.report_data_binds_signer = Some(false);
            let gates = derive_verification_gates(&ppq, &out);
            assert!(!matches!(gates.route.state, GateState::Verified));

            let mut out = router_model_output();
            out.delegated_admission = Some(admission.clone());
            let gates = derive_verification_gates(&tinfoil, &out);
            assert_eq!(matches!(gates.route.state, GateState::Verified), listed);
            let mut result = tinfoil_route_with_verified_router();
            result.admission = Some(admission);
            let (status, _) =
                tinfoil_route_status_with_admission(&result, Some("example/repo"), true);
            assert_eq!(status, expected);
        }
        for (out_of_date, not_proven) in [(true, false), (false, true)] {
            let mut admission = replica_router_admission();
            let replica = admission.replica.as_mut().unwrap();
            replica.tcb_out_of_date = out_of_date.then(|| "behind".to_string());
            replica.tcb_not_proven = not_proven.then(|| "no published minimum".to_string());
            let (status, _) = ppq_status_with_admission(&ppq_result(admission.clone()), true);
            let mut out = router_model_output();
            out.status = status;
            out.delegated_admission = Some(admission);
            apply_tcb_out_of_date(&mut out);
            assert_eq!(out.status, "partial");
            let gates = derive_verification_gates(&tinfoil, &out);
            assert!(!matches!(gates.tcb.state, GateState::Verified));
        }
        let (status, _) = ppq_status_with_admission(&ppq_result(replica_router_admission()), false);
        assert_eq!(status, "partial");
    }

    #[test]
    fn direct_enclave_check_earns_no_router_admission_basis() {
        let mut target = test_target("tinfoil", "tinfoil-pii-filter");
        target.check_type = "tinfoil".to_string();
        target.model = Some("pii-filter".to_string());
        let mut out = CheckOutput::ok("verified");
        out.snp = Some(verified_router_snp());
        out.tls_matches = Some(true);
        out.sigstore_match = Some(true);
        out.sigstore_bundle_verified = Some(true);
        out.sigstore_tag = Some("v0.0.7+b200".to_string());
        out.release_digest = Some("55".repeat(32));
        out.images_verified = Some(true);
        out.tinfoil_direct_enclave = Some(true);

        let reference = derive_workload_reference(&target, &out)
            .expect("direct signed-release check records its own reference");
        assert_eq!(reference.basis, "signed-release");
        let gates = derive_verification_gates(&target, &out);
        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(
            !gates
                .workload
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("router admission"),
            "a direct-enclave check's detail must not describe router admission"
        );
    }

    #[test]
    fn tinfoil_route_hpke_mismatch_is_critical() {
        let mut result = tinfoil_route_with_verified_router();
        result.hpke_binds_report = Some(false);

        let failures = tinfoil_route_failure_reasons(&result, Some("example/repo"));
        let mismatch = failures
            .iter()
            .find(|failure| failure.contains("EHBP HPKE key does not match"))
            .expect("expected HPKE binding failure");

        assert_eq!(mismatch.disposition, FailureDisposition::Critical);
    }

    #[test]
    fn tinfoil_route_unserved_model_is_unreachable() {
        let mut result = tinfoil_route_with_verified_router();
        result.inference_served = Some(false);
        result.inference_status = Some(503);
        result.inference_error = Some("HTTP 503".to_string());

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));

        assert_eq!(status, "unreachable");
        assert!(error.as_deref().is_some_and(|err| err.contains("HTTP 503")));
    }

    #[test]
    fn tinfoil_route_auth_rejected_probe_is_unreachable() {
        let mut result = tinfoil_route_with_verified_router();
        result.inference_served = Some(false);
        result.inference_status = Some(401);
        result.inference_error = Some("HTTP 401".to_string());

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));

        assert_eq!(status, "unreachable");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("TINFOIL_API_KEY")));
    }

    #[test]
    fn tinfoil_route_critical_failure_beats_unreachable_probe() {
        let mut result = tinfoil_route_with_verified_router();
        result.hpke_binds_report = Some(false);
        result.inference_served = Some(false);
        result.inference_status = Some(503);
        result.inference_error = Some("HTTP 503".to_string());

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));

        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("EHBP HPKE key does not match")));
    }

    #[test]
    fn tinfoil_route_critical_failure_beats_transient_sigstore() {
        let mut result = tinfoil_route_with_verified_router();
        result.hpke_binds_report = Some(false);
        result.router.sigstore_error_is_transient = true;
        result.router.sigstore_error = Some("rekor timeout".to_string());

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));

        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("EHBP HPKE key does not match")));
    }

    #[test]
    fn tinfoil_route_probe_transport_error_is_unreachable() {
        let mut result = tinfoil_route_with_verified_router();
        result.inference_served = None;
        result.inference_status = None;
        result.inference_error = Some("connection timed out".to_string());

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));

        assert_eq!(status, "unreachable");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("connection timed out")));
    }

    #[test]
    fn tinfoil_route_without_api_key_is_partial_not_failed() {
        let mut result = tinfoil_route_with_verified_router();
        result.inference_served = None;
        result.inference_status = None;
        result.enclave_host = None;
        result.predicates = Vec::new();

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));

        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("TINFOIL_API_KEY not configured")));
    }

    #[test]
    fn tinfoil_route_billable_probe_gate_off_is_partial_with_the_opt_in_reason() {
        let mut result = tinfoil_route_with_verified_router();
        result.inference_served = None;
        result.inference_status = None;
        result.inference_error = None;
        result.enclave_host = None;
        result.predicates = Vec::new();
        result.inference_probe_skipped_reason =
            Some(crate::tinfoil::BILLABLE_PROBE_DISABLED_REASON.to_string());

        let route = tinfoil_route_evidence(&result);
        assert_eq!(route.route_binding, "not-verified");

        let failures = tinfoil_route_failure_reasons(&result, Some("example/repo"));
        assert!(failures
            .iter()
            .all(|failure| failure.disposition != FailureDisposition::Critical));

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));
        assert_eq!(status, "partial");
        assert!(error.as_deref().is_some_and(|err| err
            .contains("Billable inference probe not enabled (needs TINFOIL_BILLABLE_PROBES=1)")));
        assert!(error
            .as_deref()
            .is_some_and(|err| !err.contains("unreachable")));
    }

    #[test]
    fn tinfoil_route_billable_probe_gate_off_cannot_hide_a_critical_failure() {
        let mut result = tinfoil_route_with_verified_router();
        result.inference_served = None;
        result.inference_status = None;
        result.inference_error = None;
        result.enclave_host = None;
        result.predicates = Vec::new();
        result.inference_probe_skipped_reason =
            Some(crate::tinfoil::BILLABLE_PROBE_DISABLED_REASON.to_string());
        result.hpke_binds_report = Some(false);

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));

        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("EHBP HPKE key does not match")));
    }

    #[test]
    fn tinfoil_route_missing_enclave_disclosure_is_incomplete() {
        let mut result = tinfoil_route_with_verified_router();
        result.enclave_host = None;

        let failures = tinfoil_route_failure_reasons(&result, Some("example/repo"));

        assert!(failures
            .iter()
            .any(|failure| failure.contains("did not disclose the serving enclave")));
    }

    #[test]
    fn tinfoil_route_unbound_tls_cert_is_not_a_failure() {
        let mut result = tinfoil_route_with_verified_router();
        result.router.tls_matches_attested_key = Some(false);

        let (status, error) = tinfoil_route_status(&result, Some("example/repo"));

        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("did not terminate at the enclave-bound certificate")));
        assert!(tinfoil_route_failure_reasons(&result, Some("example/repo"))
            .iter()
            .all(|failure| failure.disposition != FailureDisposition::Critical));
    }

    #[test]
    fn tinfoil_route_unbound_tls_demotes_tier_to_app_e2ee() {
        let mut target = test_target("tinfoil", "tinfoil-model");
        target.check_type = "tinfoil".to_string();
        target.model = Some("test-model".to_string());
        let mut result = CheckOutput::ok("partial");
        result.tdx = Some(verified_tdx_result());
        result.tls_matches = Some(false);
        result.e2ee_public_key = Some("ab".repeat(32));
        result.e2ee_key_algo = Some("hpke".to_string());
        result.report_data_binds_signer = Some(true);

        let gates = derive_verification_gates(&target, &result);
        let tier = classify_trust_tier(
            "tinfoil",
            tier_tls_matches(
                &target,
                result.tls_matches,
                result.tinfoil_direct_enclave == Some(true),
            ),
            result.e2ee_public_key.as_deref(),
            &gates,
            &result.status,
        );

        assert!(matches!(gates.channel.state, GateState::Verified));
        assert_eq!(tier.as_deref(), Some("app-e2ee"));
    }

    #[test]
    fn tinfoil_model_check_tier_is_capped_at_app_e2ee() {
        let mut target = test_target("tinfoil", "tinfoil-model");
        target.check_type = "tinfoil".to_string();
        target.model = Some("test-model".to_string());
        let mut result = CheckOutput::ok("partial");
        result.tdx = Some(verified_tdx_result());
        result.tls_matches = Some(true);
        result.e2ee_public_key = Some("ab".repeat(32));
        result.e2ee_key_algo = Some("hpke".to_string());
        result.report_data_binds_signer = Some(true);

        let gates = derive_verification_gates(&target, &result);
        let tier = classify_trust_tier(
            "tinfoil",
            tier_tls_matches(
                &target,
                result.tls_matches,
                result.tinfoil_direct_enclave == Some(true),
            ),
            result.e2ee_public_key.as_deref(),
            &gates,
            &result.status,
        );

        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert_eq!(tier.as_deref(), Some("app-e2ee"));

        target.model = None;
        assert_eq!(
            tier_tls_matches(&target, Some(true), false),
            Some(true),
            "router target keeps its TLS observation"
        );
    }

    fn tinfoil_direct_enclave_verified() -> crate::tinfoil::TinfoilDirectEnclaveResult {
        crate::tinfoil::TinfoilDirectEnclaveResult {
            host: "pii-filter.tinfoil.sh".to_string(),
            enclave: tinfoil_with_verified_tdx(),
            model: "pii-filter".to_string(),
            repo: Some("example/repo".to_string()),
            inference_served: Some(true),
            inference_status: Some(200),
            inference_error: None,
            inference_probe_skipped_reason: None,
            probe_tls_fingerprint: Some("aa".repeat(32)),
            probe_tls_matches_report: Some(true),
            probe_tls_note: None,
        }
    }

    #[test]
    fn tinfoil_direct_enclave_quote_bound_probe_is_verified() {
        let result = tinfoil_direct_enclave_verified();

        let route = tinfoil_direct_enclave_route_evidence(&result);
        assert_eq!(route.route_binding, "verified");

        let (status, error) = tinfoil_direct_enclave_status(&result, Some("example/repo"), None);
        assert_eq!(status, "verified");
        assert!(error.is_none());
    }

    #[test]
    fn tinfoil_direct_enclave_without_probe_tls_binding_is_partial_not_verified() {
        let mut result = tinfoil_direct_enclave_verified();
        result.probe_tls_fingerprint = None;
        result.probe_tls_matches_report = None;
        result.probe_tls_note =
            Some("the probe connection did not expose its peer certificate".to_string());

        let route = tinfoil_direct_enclave_route_evidence(&result);
        assert_eq!(route.route_binding, "not-verified");

        let (status, error) = tinfoil_direct_enclave_status(&result, Some("example/repo"), None);
        assert_eq!(status, "partial");
        assert!(error.as_deref().is_some_and(|err| {
            err.contains("Inference probe TLS binding not established")
                && err.contains("did not expose its peer certificate")
        }));
    }

    #[test]
    fn tinfoil_direct_enclave_billable_probe_gate_off_is_partial_not_unreachable() {
        let mut result = tinfoil_direct_enclave_verified();
        result.inference_served = None;
        result.inference_status = None;
        result.inference_error = None;
        result.inference_probe_skipped_reason =
            Some(crate::tinfoil::BILLABLE_PROBE_DISABLED_REASON.to_string());
        result.probe_tls_fingerprint = None;
        result.probe_tls_matches_report = None;
        result.probe_tls_note = Some(format!(
            "inference probe was not run ({})",
            crate::tinfoil::BILLABLE_PROBE_DISABLED_REASON
        ));

        let failures = tinfoil_direct_enclave_failure_reasons(&result, Some("example/repo"), None);
        assert!(failures
            .iter()
            .all(|failure| failure.disposition != FailureDisposition::Critical));

        let (status, error) = tinfoil_direct_enclave_status(&result, Some("example/repo"), None);
        assert_eq!(status, "partial");
        assert!(error.as_deref().is_some_and(|err| err
            .contains("Billable inference probe not enabled (needs TINFOIL_BILLABLE_PROBES=1)")));
    }

    fn tinfoil_direct_enclave_probe_not_run() -> crate::tinfoil::TinfoilDirectEnclaveResult {
        let mut result = tinfoil_direct_enclave_verified();
        result.inference_served = None;
        result.inference_status = None;
        result.inference_error = None;
        result.inference_probe_skipped_reason =
            Some(crate::tinfoil::BILLABLE_PROBE_DISABLED_REASON.to_string());
        result.probe_tls_fingerprint = None;
        result.probe_tls_matches_report = None;
        result.probe_tls_note = Some(format!(
            "inference probe was not run ({})",
            crate::tinfoil::BILLABLE_PROBE_DISABLED_REASON
        ));
        result
    }

    fn tinfoil_direct_enclave_gates(
        result: crate::tinfoil::TinfoilDirectEnclaveResult,
    ) -> (CheckOutput, VerificationGates) {
        let mut target = test_target("tinfoil", "tinfoil-pii-filter");
        target.check_type = "tinfoil".to_string();
        target.model = Some("pii-filter".to_string());
        let output = tinfoil_direct_enclave_output(
            result,
            Some("example/repo"),
            None,
            "https://pii-filter.tinfoil.sh/.well-known/tinfoil-attestation".to_string(),
        );
        let gates = derive_verification_gates(&target, &output);
        (output, gates)
    }

    #[test]
    fn tinfoil_direct_enclave_free_tls_match_credits_freshness_channel_and_route() {
        let result = tinfoil_direct_enclave_probe_not_run();
        assert_eq!(result.enclave.tls_matches_attested_key, Some(true));

        let (output, gates) = tinfoil_direct_enclave_gates(result);

        assert_eq!(output.tls_matches, Some(true));
        assert!(matches!(gates.freshness.state, GateState::Verified));
        assert!(matches!(gates.channel.state, GateState::Verified));
        assert!(matches!(gates.route.state, GateState::Verified));
        let route = output.route.as_ref().expect("route evidence");
        assert_eq!(route.route_binding, "verified");
        assert_eq!(
            route.route_binding_basis.as_deref(),
            Some("direct-attested-endpoint")
        );
        assert_eq!(output.status, "partial");
    }

    #[test]
    fn tinfoil_direct_enclave_free_tls_mismatch_or_missing_capture_earns_nothing() {
        for capture in [Some(false), None] {
            let mut result = tinfoil_direct_enclave_probe_not_run();
            result.enclave.tls_matches_attested_key = capture;

            let (output, gates) = tinfoil_direct_enclave_gates(result);

            assert_eq!(output.tls_matches, None, "capture {capture:?}");
            assert!(matches!(gates.freshness.state, GateState::NotProven));
            assert!(matches!(gates.channel.state, GateState::NotProven));
            assert!(matches!(gates.route.state, GateState::NotProven));
            let route = output.route.as_ref().expect("route evidence");
            assert_eq!(route.route_binding, "not-verified");
            assert_eq!(route.route_binding_basis, None);
            assert_eq!(output.status, "partial");
        }
    }

    #[test]
    fn tinfoil_direct_enclave_probe_attempt_is_not_overridden_by_the_free_capture() {
        let mut mismatch = tinfoil_direct_enclave_verified();
        mismatch.probe_tls_fingerprint = Some("ff".repeat(32));
        mismatch.probe_tls_matches_report = Some(false);
        let (output, gates) = tinfoil_direct_enclave_gates(mismatch);
        assert_eq!(output.tls_matches, Some(false));
        assert_eq!(output.status, "failed");
        assert!(matches!(gates.channel.state, GateState::Failed));
        assert!(!matches!(gates.route.state, GateState::Verified));

        let mut unobserved = tinfoil_direct_enclave_verified();
        unobserved.inference_served = None;
        unobserved.inference_status = None;
        unobserved.inference_error = Some("connection reset".to_string());
        unobserved.probe_tls_fingerprint = None;
        unobserved.probe_tls_matches_report = None;
        let (output, gates) = tinfoil_direct_enclave_gates(unobserved);
        assert_eq!(output.tls_matches, None);
        assert_eq!(output.status, "unreachable");
        assert!(!matches!(gates.route.state, GateState::Verified));

        let (output, gates) = tinfoil_direct_enclave_gates(tinfoil_direct_enclave_verified());
        assert_eq!(output.status, "verified");
        assert!(matches!(gates.route.state, GateState::Verified));
        assert_eq!(
            output
                .route
                .as_ref()
                .and_then(|route| route.route_binding_basis.as_deref()),
            None
        );
    }

    #[test]
    fn tinfoil_direct_enclave_billable_probe_gate_off_cannot_hide_a_tls_mismatch() {
        let mut result = tinfoil_direct_enclave_verified();
        result.inference_served = None;
        result.inference_status = None;
        result.inference_error = None;
        result.inference_probe_skipped_reason =
            Some(crate::tinfoil::BILLABLE_PROBE_DISABLED_REASON.to_string());
        result.probe_tls_fingerprint = Some("ff".repeat(32));
        result.probe_tls_matches_report = Some(false);

        let (status, error) = tinfoil_direct_enclave_status(&result, Some("example/repo"), None);

        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("does not match the enclave quote")));
    }

    #[test]
    fn tinfoil_direct_enclave_probe_tls_mismatch_is_failed() {
        let mut result = tinfoil_direct_enclave_verified();
        result.probe_tls_fingerprint = Some("ff".repeat(32));
        result.probe_tls_matches_report = Some(false);

        let route = tinfoil_direct_enclave_route_evidence(&result);
        assert_eq!(route.route_binding, "not-verified");

        let failures = tinfoil_direct_enclave_failure_reasons(&result, Some("example/repo"), None);
        let mismatch = failures
            .iter()
            .find(|failure| failure.contains("TLS key does not match the enclave quote"))
            .expect("expected probe TLS mismatch failure");
        assert_eq!(mismatch.disposition, FailureDisposition::Critical);

        let (status, error) = tinfoil_direct_enclave_status(&result, Some("example/repo"), None);
        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("does not match the enclave quote")));
    }

    #[test]
    fn tinfoil_direct_enclave_critical_failure_beats_unreachable_probe() {
        let mut result = tinfoil_direct_enclave_verified();
        result.enclave.sigstore_match = Some(false);
        result.inference_served = Some(false);
        result.inference_status = Some(503);
        result.inference_error = Some("HTTP 503".to_string());

        let (status, error) = tinfoil_direct_enclave_status(&result, Some("example/repo"), None);

        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("Sigstore expected measurement match")));
    }

    #[test]
    fn tinfoil_direct_enclave_catalog_repo_matching_reviewed_policy_is_credited() {
        let (repo, refused) =
            reviewed_direct_enclave_repo("pii-filter", Some("tinfoilsh/confidential-pii-cpu"));
        assert_eq!(repo, Some("tinfoilsh/confidential-pii-cpu"));
        assert!(refused.is_none());

        let mut result = tinfoil_direct_enclave_verified();
        result.repo = Some("tinfoilsh/confidential-pii-cpu".to_string());
        let (status, error) = tinfoil_direct_enclave_status(&result, repo, refused.as_deref());
        assert_eq!(status, "verified");
        assert!(error.is_none());
    }

    #[test]
    fn tinfoil_direct_enclave_catalog_repo_outside_policy_is_partial_no_provenance() {
        let (repo, refused) =
            reviewed_direct_enclave_repo("pii-filter", Some("attacker/signer-repo"));
        assert_eq!(repo, None);
        let refused = refused.expect("unreviewed catalog repo must carry a refusal reason");
        assert_eq!(
            refused,
            "catalog repo attacker/signer-repo not in the reviewed provenance policy"
        );

        let (repo, refused) = reviewed_direct_enclave_repo(
            "some-other-model",
            Some("tinfoilsh/confidential-pii-cpu"),
        );
        assert_eq!(repo, None);
        assert!(refused.is_some());

        let mut result = tinfoil_direct_enclave_verified();
        result.repo = Some("attacker/signer-repo".to_string());
        let refused_reason =
            "catalog repo attacker/signer-repo not in the reviewed provenance policy";
        let (status, error) = tinfoil_direct_enclave_status(&result, None, Some(refused_reason));
        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains(refused_reason)));
        assert!(error
            .as_deref()
            .is_some_and(|err| !err.contains("No Sigstore provenance policy configured")));

        let mut target = test_target("tinfoil", "tinfoil-model");
        target.check_type = "tinfoil".to_string();
        target.model = Some("pii-filter".to_string());
        let mut output = CheckOutput::ok("partial");
        output.tdx = Some(verified_tdx_result());
        output.tls_matches = Some(true);
        output.tinfoil_direct_enclave = Some(true);
        output.sigstore_repo = None;
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));
        assert!(matches!(gates.channel.state, GateState::Verified));
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
    }

    #[test]
    fn tinfoil_direct_enclave_catalog_repo_omission_is_partial_not_failed() {
        let mut result = tinfoil_direct_enclave_verified();
        result.repo = None;
        let (status, error) = tinfoil_direct_enclave_status(&result, None, None);
        assert_eq!(status, "partial");
        assert!(error.as_deref().is_some_and(
            |err| err.contains("No Sigstore provenance policy configured for Tinfoil target")
        ));

        let mut target = test_target("tinfoil", "tinfoil-model");
        target.check_type = "tinfoil".to_string();
        target.model = Some("pii-filter".to_string());
        let mut output = CheckOutput::ok("partial");
        output.tdx = Some(verified_tdx_result());
        output.tls_matches = Some(true);
        output.tinfoil_direct_enclave = Some(true);
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));
        assert!(matches!(gates.channel.state, GateState::Verified));
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
    }

    #[test]
    fn tinfoil_direct_enclave_gates_credit_proven_workload_source_and_tls_tier() {
        let mut target = test_target("tinfoil", "tinfoil-model");
        target.check_type = "tinfoil".to_string();
        target.model = Some("pii-filter".to_string());
        let mut result = CheckOutput::ok("verified");
        result.tdx = Some(verified_tdx_result());
        result.tls_matches = Some(true);
        result.sigstore_match = Some(true);
        result.sigstore_bundle_verified = Some(true);
        result.images_verified = Some(true);
        result.tinfoil_direct_enclave = Some(true);

        let gates = derive_verification_gates(&target, &result);
        let tier = classify_trust_tier(
            "tinfoil",
            tier_tls_matches(
                &target,
                result.tls_matches,
                result.tinfoil_direct_enclave == Some(true),
            ),
            result.e2ee_public_key.as_deref(),
            &gates,
            &result.status,
        );

        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(matches!(gates.source_provenance.state, GateState::Verified));
        assert_eq!(tier.as_deref(), Some("hw-verified-tls"));

        result.tinfoil_direct_enclave = Some(false);
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        assert_eq!(
            tier_tls_matches(
                &target,
                result.tls_matches,
                result.tinfoil_direct_enclave == Some(true)
            ),
            None
        );
    }

    #[test]
    fn tinfoil_direct_enclave_gates_only_credit_proven_evidence() {
        let mut target = test_target("tinfoil", "tinfoil-model");
        target.check_type = "tinfoil".to_string();
        target.model = Some("pii-filter".to_string());
        let mut result = CheckOutput::ok("partial");
        result.tdx = Some(verified_tdx_result());
        result.tls_matches = None;
        result.tinfoil_direct_enclave = Some(true);

        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        assert_eq!(
            tier_tls_matches(
                &target,
                result.tls_matches,
                result.tinfoil_direct_enclave == Some(true)
            ),
            None
        );
    }

    #[test]
    fn failure_classification_does_not_depend_on_message_text() {
        let partial = status_from_failures(vec![VerificationFailure::incomplete(
            "wording without the old magic substrings",
        )]);
        let critical = status_from_failures(vec![VerificationFailure::critical(
            "this critical error happens to mention provenance",
        )]);

        assert_eq!(partial.0, "partial");
        assert_eq!(critical.0, "failed");
    }

    fn maple_document_fixture(has_public_key: bool) -> crate::maple::MapleNitroResult {
        crate::maple::MapleNitroResult {
            source_url: "https://enclave.trymaple.ai/attestation/test".to_string(),
            module_id: "maple".to_string(),
            digest: "SHA384".to_string(),
            timestamp: 1,
            pcrs: (0..=2)
                .map(|index| (index, format!("{index}a").repeat(48)))
                .collect(),
            cert_chain_verified: true,
            signature_verified: true,
            nonce_verified: true,
            has_public_key,
            public_key_hex: has_public_key.then(|| "ab".repeat(32)),
            user_data_hex: None,
            public_key_usable: has_public_key,
        }
    }

    fn maple_session_fixture(
        user_data_binds_client_key: bool,
        public_key_usable: bool,
    ) -> crate::maple::MapleV2SessionResult {
        crate::maple::MapleV2SessionResult {
            source_url: "https://enclave.trymaple.ai/v2/session".to_string(),
            attestation: crate::maple::MapleNitroResult {
                source_url: "https://enclave.trymaple.ai/v2/session".to_string(),
                module_id: "maple".to_string(),
                digest: "SHA384".to_string(),
                timestamp: 1,
                pcrs: (0..=2)
                    .map(|index| (index, format!("{index}a").repeat(48)))
                    .collect(),
                cert_chain_verified: true,
                signature_verified: true,
                nonce_verified: true,
                has_public_key: public_key_usable,
                public_key_hex: public_key_usable.then(|| "09".repeat(32)),
                user_data_hex: user_data_binds_client_key
                    .then(|| hex::encode(crate::maple::session_user_data(&[0x42u8; 32]))),
                public_key_usable,
            },
            user_data_binds_client_key,
            session_id_match: Some(true),
        }
    }

    fn maple_evidence_fixture(
        pcr0_pinned: bool,
        session: Option<crate::maple::MapleV2SessionResult>,
    ) -> crate::maple::MapleEvidence {
        crate::maple::MapleEvidence {
            document: maple_document_fixture(false),
            pcr0_pinned,
            pcr0_pin_reason: (!pcr0_pinned)
                .then(|| "not present in the fixture history".to_string()),
            session,
            build: None,
            build_gap: Some("not checked in this fixture".to_string()),
        }
    }

    fn c8s_pins(pinned: bool, route: bool) -> crate::c8s::C8sReleasePins {
        let mut pins = crate::c8s::C8sReleasePins::unevaluated("v0.16.9");
        pins.sigstore_verified = Some(true);
        pins.bundle_release_name = Some("v0.16.9".to_string());
        pins.bundle_schema = Some(crate::c8s::RELEASE_BUNDLE_SCHEMA.to_string());
        pins.bundle_names_allowlist = true;
        pins.release_allowlist_sha256_match = Some(true);
        pins.mrtd_match = Some(pinned);
        pins.rtmr1_match = Some(pinned);
        pins.rtmr2_match = Some(pinned);
        pins.route_digest_match = Some(route);
        pins.route_manifest_pinned = Some(route);
        pins
    }

    #[test]
    fn confidentialai_release_pins_verify_workload_and_route_gates() {
        let mut target = test_target("confidentialai", "api.confidential.ai");
        target.check_type = "confidentialai".to_string();
        let result = CheckOutput {
            c8s_pins: Some(c8s_pins(true, true)),
            ..CheckOutput::ok("partial")
        };
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(gates
            .workload
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("v0.16.9")));
        assert!(matches!(gates.route.state, GateState::Verified));
        assert!(matches!(gates.source_provenance.state, GateState::Verified));
        assert!(gates
            .source_provenance
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("Cosign-verified v0.16.9 release bundle")));
    }

    fn c8s_pins_all_but_routes_token() -> crate::c8s::C8sReleasePins {
        let mut pins = c8s_pins(true, true);
        pins.live_allowlist_matches_release = Some(true);
        pins.allowlist_stamp_match = Some(true);
        pins
    }

    #[test]
    fn confidentialai_routes_token_under_the_rtmr3_bound_key_completes_the_check() {
        let mut target = test_target("confidentialai", "api.confidential.ai");
        target.check_type = "confidentialai".to_string();

        let mut pins = c8s_pins_all_but_routes_token();
        pins.route_token_error = Some("RTMR3 is not the launch seed".to_string());
        let failures = confidentialai_failures(&[], &mut pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Incomplete);
        assert!(failures[0].message.contains("RTMR3 is not the launch seed"));
        assert_eq!(status_from_failures(failures).0, "partial");

        let mut pins = c8s_pins_all_but_routes_token();
        pins.route_token_verified = Some(true);
        pins.route_token_operator_key_sha256 = Some("ab".repeat(32));
        let failures = confidentialai_failures(&[], &mut pins);
        assert_eq!(
            status_from_failures(failures),
            ("verified".to_string(), None)
        );
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(pins),
                ..CheckOutput::ok("verified")
            },
        );
        assert!(matches!(gates.route.state, GateState::Verified));
        assert!(gates
            .route
            .detail
            .as_deref()
            .is_some_and(|d| d.contains(&"ab".repeat(32))));

        let mut pins = c8s_pins_all_but_routes_token();
        pins.route_token_verified = Some(false);
        pins.route_token_operator_key_sha256 = Some("ab".repeat(32));
        let failures = confidentialai_failures(&[], &mut pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Critical);
        assert_eq!(status_from_failures(failures).0, "failed");
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(pins),
                ..CheckOutput::ok("failed")
            },
        );
        assert!(matches!(gates.route.state, GateState::Failed));

        let mut pins = c8s_pins_all_but_routes_token();
        pins.route_token_verified = Some(true);
        let failures = confidentialai_failures(&["nonce".to_string()], &mut pins);
        assert_eq!(status_from_failures(failures).0, "failed");
    }

    #[test]
    fn confidentialai_live_allowlist_mismatch_fails_workload_and_source_gates() {
        let mut target = test_target("confidentialai", "api.confidential.ai");
        target.check_type = "confidentialai".to_string();
        let mut pins = c8s_pins(true, true);
        pins.live_allowlist_sha256 = Some("cd".repeat(32));
        pins.live_allowlist_matches_release = Some(false);
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(pins),
                ..CheckOutput::ok("failed")
            },
        );
        assert!(matches!(gates.workload.state, GateState::Failed));
        assert!(matches!(gates.source_provenance.state, GateState::Failed));
    }

    #[test]
    fn confidentialai_allowlist_drift_under_an_incomplete_search_stays_not_proven() {
        let mut target = test_target("confidentialai", "api.confidential.ai");
        target.check_type = "confidentialai".to_string();
        let mut pins = c8s_pins(true, true);
        pins.live_allowlist_matches_release = Some(false);
        pins.release_search_error =
            Some("Network error: c8s-release-bundle fetch failed".to_string());
        pins.release_search_error_is_transient = Some(true);
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(pins),
                ..CheckOutput::ok("partial")
            },
        );
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
    }

    #[test]
    fn confidentialai_node_image_or_route_mismatch_fails_closed() {
        let mut target = test_target("confidentialai", "api.confidential.ai");
        target.check_type = "confidentialai".to_string();
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(c8s_pins(false, true)),
                ..CheckOutput::ok("failed")
            },
        );
        assert!(matches!(gates.workload.state, GateState::Failed));
        assert!(matches!(gates.route.state, GateState::Verified));

        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(c8s_pins(true, false)),
                ..CheckOutput::ok("failed")
            },
        );
        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(matches!(gates.route.state, GateState::Failed));
    }

    #[test]
    fn confidentialai_unverified_release_fails_and_unevaluated_pins_stay_not_proven() {
        let mut target = test_target("confidentialai", "api.confidential.ai");
        target.check_type = "confidentialai".to_string();

        let mut bad_signature = c8s_pins(true, true);
        bad_signature.sigstore_verified = Some(false);
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(bad_signature),
                ..CheckOutput::ok("failed")
            },
        );
        assert!(matches!(gates.workload.state, GateState::Failed));
        assert!(gates
            .workload
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("Sigstore")));
        assert!(matches!(gates.source_provenance.state, GateState::Failed));

        let mut unreachable = crate::c8s::C8sReleasePins::unevaluated("v0.16.9");
        unreachable.sigstore_error = Some("tuf: offline".to_string());
        unreachable.sigstore_error_is_transient = Some(true);
        unreachable.route_error = Some("HTTP 503".to_string());
        unreachable.route_error_is_transient = Some(true);
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(unreachable),
                ..CheckOutput::ok("partial")
            },
        );
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(gates.route.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));

        let gates = derive_verification_gates(&target, &CheckOutput::ok("unreachable"));
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(gates.route.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
    }

    #[test]
    fn confidentialai_pinned_node_image_accepts_gpu_measured_boot_gate() {
        let mut pins = c8s_pins(true, true);
        assert!(confidentialai_gpu_failure(&mut pins).is_none());
        assert!(pins
            .notes
            .iter()
            .any(|note| note.contains("measured-boot gate in pinned node image")));
    }

    #[test]
    fn confidentialai_unpinned_node_image_keeps_gpu_incomplete_reason() {
        for mut pins in [
            c8s_pins(false, true),
            crate::c8s::C8sReleasePins::unevaluated("v0.16.9"),
        ] {
            let failure = confidentialai_gpu_failure(&mut pins).expect("GPU gap stays incomplete");
            assert_eq!(failure.disposition, FailureDisposition::Incomplete);
            assert!(failure.contains("measured-boot gate in the node image"));
            assert!(pins.notes.is_empty());
        }
    }

    #[test]
    fn confidentialai_live_allowlist_match_needs_no_failure_reason() {
        let mut pins = c8s_pins(true, true);
        pins.release_allowlist_sha256 = Some("ab".repeat(32));
        pins.live_allowlist_sha256 = Some("ab".repeat(32));
        pins.live_allowlist_matches_release = Some(true);
        assert!(confidentialai_live_allowlist_failures(&pins).is_empty());
    }

    #[test]
    fn confidentialai_live_allowlist_mismatch_fails_closed() {
        let mut pins = c8s_pins(true, true);
        pins.release_allowlist_sha256 = Some("ab".repeat(32));
        pins.live_allowlist_sha256 = Some("cd".repeat(32));
        pins.live_allowlist_matches_release = Some(false);
        let failures = confidentialai_live_allowlist_failures(&pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Critical);
    }

    #[test]
    fn confidentialai_live_allowlist_fetch_error_is_incomplete_not_failed() {
        let mut pins = c8s_pins(true, true);
        pins.live_allowlist_error =
            Some("Network error: c8s-live-allowlist endpoint returned HTTP 503".to_string());
        let failures = confidentialai_live_allowlist_failures(&pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Incomplete);

        pins.live_allowlist_error =
            Some("live allowlist served with non-JSON Content-Type \"text/html\"".to_string());
        let failures = confidentialai_live_allowlist_failures(&pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Incomplete);
    }

    #[test]
    fn confidentialai_live_allowlist_not_compared_is_incomplete() {
        let mut pins = c8s_pins(true, true);
        pins.live_allowlist_sha256 = Some("ab".repeat(32));
        let failures = confidentialai_live_allowlist_failures(&pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Incomplete);
        assert!(failures[0].message.starts_with(
            "this verifier did not compare the live allowlist with the signed v0.16.9 release"
        ));
    }

    fn c8s_v2_pins() -> crate::c8s::C8sReleasePins {
        let mut pins = c8s_pins(true, true);
        pins.release_tag = "v0.23.7".to_string();
        pins.bundle_release_name = Some("v0.23.7".to_string());
        pins.bundle_schema = Some(crate::c8s::RELEASE_BUNDLE_SCHEMA_V2.to_string());
        pins.bundle_names_allowlist = false;
        pins.release_allowlist_sha256_match = None;
        pins.live_allowlist_sha256 = Some("ab".repeat(32));
        pins
    }

    #[test]
    fn confidentialai_v2_allowlist_match_is_credited_in_the_workload_gate() {
        let mut target = test_target("confidentialai", "api.confidential.ai");
        target.check_type = "confidentialai".to_string();
        let mut pins = c8s_v2_pins();
        pins.live_allowlist_names_release = Some(true);
        pins.live_allowlist_matches_release = Some(true);
        pins.live_allowlist_method = Some(crate::c8s::LiveAllowlistMethod::ReleaseBundleChecks);
        assert!(confidentialai_live_allowlist_failures(&pins).is_empty());
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(pins),
                ..CheckOutput::ok("partial")
            },
        );
        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(gates.workload.detail.as_deref().is_some_and(
            |d| d.contains("v0.23.7") && d.contains("The live allowlist names that bundle")
        ));
    }

    #[test]
    fn confidentialai_v2_allowlist_difference_fails_closed_and_says_what_differs() {
        let mut target = test_target("confidentialai", "api.confidential.ai");
        target.check_type = "confidentialai".to_string();
        let mut pins = c8s_v2_pins();
        pins.live_allowlist_names_release = Some(true);
        pins.live_allowlist_matches_release = Some(false);
        pins.live_allowlist_method = Some(crate::c8s::LiveAllowlistMethod::ReleaseBundleChecks);
        pins.live_allowlist_differences = vec![
            "its workload gateway runs image sha256:00, which the bundle does not name".to_string(),
            "its components differ from the C8s v0.137.4 component-set-tdx.json the bundle pins (entry c8s-acme of 0.137.4 differs)".to_string(),
        ];
        let failures = confidentialai_live_allowlist_failures(&pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Critical);
        assert!(failures[0]
            .message
            .contains("names the Cosign-verified v0.23.7 release bundle but does not match it"));
        assert!(failures[0]
            .message
            .contains("sha256:00, which the bundle does not name and its components differ"));
        assert!(
            !failures[0].message.contains(';'),
            "one reason, no reason separator"
        );
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(pins),
                ..CheckOutput::ok("failed")
            },
        );
        assert!(matches!(gates.workload.state, GateState::Failed));
        assert!(gates.workload.detail.as_deref().is_some_and(
            |d| d.contains("names the signed v0.23.7 release bundle but does not match it")
        ));
    }

    #[test]
    fn confidentialai_v2_allowlist_not_compared_says_what_this_verifier_did_not_do() {
        let mut target = test_target("confidentialai", "api.confidential.ai");
        target.check_type = "confidentialai".to_string();
        let mut pins = c8s_v2_pins();
        pins.live_allowlist_names_release = Some(true);
        pins.live_allowlist_compare_error = Some(
            "it could not fetch the C8s v0.137.4 component-set-tdx.json the bundle pins (HTTP 503)"
                .to_string(),
        );
        let failures = confidentialai_live_allowlist_failures(&pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Incomplete);
        assert_eq!(
            failures[0].message,
            "this verifier did not compare the live allowlist with the signed v0.23.7 release: it could not fetch the C8s v0.137.4 component-set-tdx.json the bundle pins (HTTP 503)"
        );
        let gates = derive_verification_gates(
            &target,
            &CheckOutput {
                c8s_pins: Some(pins),
                ..CheckOutput::ok("partial")
            },
        );
        assert!(matches!(gates.workload.state, GateState::Verified));
        assert!(gates
            .workload
            .detail
            .as_deref()
            .is_some_and(|d| !d.contains("allowlist")));
    }

    #[test]
    fn confidentialai_stamp_match_needs_no_failure_reason() {
        let mut pins = c8s_pins(true, true);
        pins.allowlist_stamp_name = Some("gateway".to_string());
        pins.allowlist_stamp_version = Some("4".to_string());
        pins.allowlist_stamp_digest = Some("ab".repeat(32));
        pins.allowlist_stamp_match = Some(true);
        assert!(confidentialai_stamp_failures(&pins).is_empty());
    }

    #[test]
    fn confidentialai_stamp_drift_is_incomplete_not_failed() {
        let mut pins = c8s_pins(true, true);
        pins.allowlist_stamp_digest = Some("ab".repeat(32));
        pins.live_allowlist_sha256 = Some("cd".repeat(32));
        pins.allowlist_stamp_match = Some(false);
        let failures = confidentialai_stamp_failures(&pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Incomplete);
    }

    #[test]
    fn confidentialai_stamp_absent_malformed_or_unevaluated_stay_incomplete() {
        let mut pins = c8s_pins(true, true);
        pins.allowlist_stamp_error =
            Some("the mesh leaf carries no matched-workload stamp".to_string());
        let failures = confidentialai_stamp_failures(&pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Incomplete);

        let mut pins = c8s_pins(true, true);
        pins.allowlist_stamp_digest = Some("ab".repeat(32));
        pins.live_allowlist_error = Some("Network error: HTTP 503".to_string());
        let failures = confidentialai_stamp_failures(&pins);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].disposition, FailureDisposition::Incomplete);
    }

    #[test]
    fn maple_pinned_pcr0_and_verified_session_is_partial() {
        let evidence = maple_evidence_fixture(true, Some(maple_session_fixture(true, true)));
        let failures = maple_failure_reasons(&evidence);
        let (status, error) = status_from_failures(failures);

        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("build provenance was not verified")));
    }

    #[test]
    fn maple_verified_build_record_credits_workload_and_source() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        let evidence = |pinned: bool| crate::maple::MapleEvidence {
            build: Some(crate::ghattest::AttestationProvenance {
                source_repository: "MaplePrivacyLabs/Maple".to_string(),
                source_commit: "90".repeat(20),
                workflow: "https://github.com/MaplePrivacyLabs/Maple/w.yml@refs/heads/master"
                    .to_string(),
                runner_environment: Some("self-hosted".to_string()),
                commit_certified: true,
            }),
            build_gap: None,
            ..maple_evidence_fixture(pinned, Some(maple_session_fixture(true, true)))
        };
        let gates = |evidence: crate::maple::MapleEvidence| {
            let result = CheckOutput {
                maple: Some(evidence),
                ..CheckOutput::ok("partial")
            };
            derive_verification_gates(&target, &result)
        };
        assert_eq!(
            status_from_failures(maple_failure_reasons(&evidence(true))).0,
            "verified"
        );
        let credited = gates(evidence(true));
        assert!(matches!(credited.workload.state, GateState::Verified));
        assert!(matches!(
            credited.source_provenance.state,
            GateState::Verified
        ));
        assert!(credited
            .workload
            .detail
            .unwrap()
            .contains("not hosted by GitHub"));

        let unpinned = gates(evidence(false));
        assert!(!matches!(unpinned.workload.state, GateState::Verified));
        assert!(!matches!(
            unpinned.source_provenance.state,
            GateState::Verified
        ));

        let mut forged = evidence(true);
        forged.document.signature_verified = false;
        let forged = gates(forged);
        assert!(!matches!(forged.workload.state, GateState::Verified));
        assert!(!matches!(
            forged.source_provenance.state,
            GateState::Verified
        ));

        let mut forged_session = evidence(true);
        forged_session
            .session
            .as_mut()
            .unwrap()
            .attestation
            .signature_verified = false;
        assert!(!forged_session.session_verified());
        assert_eq!(
            status_from_failures(maple_failure_reasons(&forged_session)).0,
            "failed"
        );
    }

    #[test]
    fn maple_session_from_another_build_fails() {
        for index in 0..=2 {
            let mut evidence =
                maple_evidence_fixture(true, Some(maple_session_fixture(true, true)));
            assert!(evidence.session_verified());
            evidence.document.pcrs.insert(index, "ff".repeat(48));
            assert!(!evidence.session_verified());
            assert_eq!(
                status_from_failures(maple_failure_reasons(&evidence)).0,
                "failed"
            );
            assert_eq!(evidence.session_binding(), Some(false));
            evidence.document.pcrs.remove(&index);
            evidence
                .session
                .as_mut()
                .unwrap()
                .attestation
                .pcrs
                .remove(&index);
            assert_eq!(evidence.session_binding(), None);
            assert_eq!(
                status_from_failures(maple_failure_reasons(&evidence)).0,
                "partial"
            );
        }
    }

    #[test]
    fn maple_get_without_public_key_scores_hardware_freshness_channel_and_tcb() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        let evidence = maple_evidence_fixture(true, Some(maple_session_fixture(true, true)));
        let session_key = evidence
            .session
            .as_ref()
            .and_then(|s| s.attestation.public_key_hex.clone());
        let result = CheckOutput {
            e2ee_public_key: session_key,
            e2ee_key_algo: Some("x25519".to_string()),
            report_data_binds_signer: Some(true),
            report_data_binds_nonce: Some(true),
            maple: Some(evidence),
            ..CheckOutput::ok("partial")
        };
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.freshness.state, GateState::Verified));
        assert!(matches!(gates.channel.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));
    }

    #[test]
    fn maple_pinned_pcr0_does_not_credit_workload() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        let evidence = maple_evidence_fixture(true, Some(maple_session_fixture(true, true)));
        let result = CheckOutput {
            report_data_binds_signer: Some(true),
            report_data_binds_nonce: Some(true),
            maple: Some(evidence),
            ..CheckOutput::ok("partial")
        };
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.workload.state, GateState::NotProven));
    }

    #[test]
    fn maple_unpinned_pcr0_fails_tcb_and_status_closed() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        let evidence = maple_evidence_fixture(false, Some(maple_session_fixture(true, true)));
        let result = CheckOutput {
            report_data_binds_signer: Some(true),
            report_data_binds_nonce: Some(true),
            maple: Some(evidence.clone()),
            ..CheckOutput::ok("failed")
        };
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.tcb.state, GateState::Failed));
        assert!(gates
            .tcb
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("not pinned")));

        let failures = maple_failure_reasons(&evidence);
        let (status, error) = status_from_failures(failures);
        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("PCR0 is not pinned")));
    }

    #[test]
    fn maple_failed_quote_checks_are_failed() {
        let mut document = maple_document_fixture(false);
        document.signature_verified = false;
        let evidence = crate::maple::MapleEvidence {
            document,
            pcr0_pinned: true,
            pcr0_pin_reason: None,
            session: Some(maple_session_fixture(true, true)),
            build: None,
            build_gap: None,
        };

        let failures = maple_failure_reasons(&evidence);
        let (status, error) = status_from_failures(failures);

        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("COSE signature")));
    }

    #[test]
    fn maple_session_with_forged_signature_fails_channel_and_status() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        let mut session = maple_session_fixture(true, true);
        session.attestation.signature_verified = false;
        let evidence = maple_evidence_fixture(true, Some(session));
        let result = CheckOutput {
            report_data_binds_signer: Some(false),
            report_data_binds_nonce: Some(true),
            maple: Some(evidence.clone()),
            ..CheckOutput::ok("failed")
        };
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.channel.state, GateState::Failed));

        let (status, error) = status_from_failures(maple_failure_reasons(&evidence));
        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("session document signature")));
    }

    #[test]
    fn maple_session_from_unpinned_enclave_fails_channel_and_status() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        let mut session = maple_session_fixture(true, true);
        session.attestation.pcrs.insert(0, "ff".repeat(48));
        let evidence = maple_evidence_fixture(true, Some(session));
        assert_eq!(evidence.session_binding(), Some(false));
        let result = CheckOutput {
            report_data_binds_signer: Some(false),
            report_data_binds_nonce: Some(true),
            maple: Some(evidence.clone()),
            ..CheckOutput::ok("failed")
        };
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.channel.state, GateState::Failed));

        let (status, error) = status_from_failures(maple_failure_reasons(&evidence));
        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("different enclave build")));
    }

    #[test]
    fn maple_session_with_unusable_key_is_failed_and_channel_fails() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        let evidence = maple_evidence_fixture(true, Some(maple_session_fixture(true, false)));
        let result = CheckOutput {
            report_data_binds_signer: Some(false),
            report_data_binds_nonce: Some(true),
            maple: Some(evidence.clone()),
            ..CheckOutput::ok("failed")
        };
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.channel.state, GateState::Failed));

        let failures = maple_failure_reasons(&evidence);
        let (status, error) = status_from_failures(failures);
        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("usable 32-byte X25519")));
    }

    #[test]
    fn maple_session_with_wrong_user_data_fails_channel_and_status() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        let evidence = maple_evidence_fixture(true, Some(maple_session_fixture(false, true)));
        let result = CheckOutput {
            report_data_binds_signer: Some(false),
            report_data_binds_nonce: Some(true),
            maple: Some(evidence.clone()),
            ..CheckOutput::ok("failed")
        };
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.channel.state, GateState::Failed));

        let failures = maple_failure_reasons(&evidence);
        let (status, error) = status_from_failures(failures);
        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("does not bind the client public key")));
    }

    #[test]
    fn maple_session_handshake_not_completing_fails_closed() {
        let evidence = maple_evidence_fixture(true, None);
        let failures = maple_failure_reasons(&evidence);
        let (status, error) = status_from_failures(failures);
        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("handshake did not complete")));
    }

    #[test]
    fn maple_hardware_gate_ignores_public_key_presence() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();

        let keyless = CheckOutput {
            report_data_binds_nonce: Some(true),
            maple: Some(maple_evidence_fixture(true, None)),
            ..CheckOutput::ok("failed")
        };
        let gates = derive_verification_gates(&target, &keyless);
        assert!(matches!(gates.hardware.state, GateState::Verified));

        let mut document = maple_document_fixture(true);
        document.signature_verified = false;
        let broken_signature = CheckOutput {
            report_data_binds_nonce: Some(true),
            maple: Some(crate::maple::MapleEvidence {
                document,
                pcr0_pinned: true,
                pcr0_pin_reason: None,
                session: None,
                build: None,
                build_gap: None,
            }),
            ..CheckOutput::ok("failed")
        };
        let gates = derive_verification_gates(&target, &broken_signature);
        assert!(matches!(gates.hardware.state, GateState::Failed));
    }

    #[test]
    fn chutes_report_data_hash_uses_nonce_and_e2e_pubkey() {
        let nonce = "00".repeat(32);
        let pubkey = "test-public-key";
        let expected = hex::encode(sha2::Sha256::digest(format!("{nonce}{pubkey}").as_bytes()));

        assert_eq!(chutes_expected_report_data(&nonce, pubkey), expected);
    }

    #[test]
    fn chutes_report_data_binding_checks_first_32_bytes() {
        let nonce = "11".repeat(32);
        let pubkey = "test-public-key";
        let expected = chutes_expected_report_data(&nonce, pubkey);
        let tdx = crate::tdx::TdxVerificationResult {
            tee_tcb_svn: "00".repeat(16),
            mr_seam: "00".repeat(48),
            mr_signer_seam: "00".repeat(48),
            td_attributes: "00".repeat(8),
            xfam: "00".repeat(8),
            mr_td: "00".repeat(48),
            mr_config_id: "00".repeat(48),
            report_data: format!("{}{}", expected, "00".repeat(32)),
            rtmr0: "00".repeat(48),
            rtmr1: "00".repeat(48),
            rtmr2: "00".repeat(48),
            rtmr3: "00".repeat(48),
            tcb_level: "status=UpToDate".into(),
            ..Default::default()
        };

        let legacy = ChutesQuoteBoundEvidence::default();
        assert!(legacy.binds(&tdx, &nonce, pubkey));
        assert!(!legacy.binds(&tdx, &"22".repeat(32), pubkey));
    }

    fn bound_workload(chute_id: &str, image_digest: &str) -> ChutesWorkload {
        ChutesWorkload {
            image_digest: image_digest.to_string(),
            chute_id: chute_id.to_string(),
            config_id: "config-1".to_string(),
        }
    }

    #[test]
    fn chutes_quote_bound_declared_digest_replaces_the_unbound_digest_gap() {
        let digest = format!("sha256:{}", "11".repeat(32));
        let config_images = vec![format!("registry.chutes.ai/chutes/sglang@{digest}")];
        let workload = bound_workload("chute-1", &digest);
        let failures = chutes_failure_reasons(
            true,
            true,
            true,
            Some(true),
            Some(&config_images),
            Some(ChutesBoundWorkloadCheck {
                bound: &workload,
                chute_id: "chute-1",
                instance_config_id: Some("config-1"),
                declared_image_digest: Some(digest.as_str()),
            }),
        );
        let (status, error) = status_from_failures(failures);

        assert_eq!(status, "partial");
        let error = error.unwrap();
        assert!(
            error.contains("binds the chute's declared image digest"),
            "{error}"
        );
        assert!(!error.contains("not cryptographically bound"), "{error}");
    }

    #[test]
    fn chutes_quote_for_another_chute_fails_and_a_different_digest_is_named() {
        let declared = format!("sha256:{}", "11".repeat(32));
        let running = format!("sha256:{}", "22".repeat(32));
        let config_images = vec![format!("registry.chutes.ai/chutes/sglang@{declared}")];
        let other_chute = bound_workload("chute-2", &declared);
        let (status, error) = status_from_failures(chutes_failure_reasons(
            true,
            true,
            true,
            Some(true),
            Some(&config_images),
            Some(ChutesBoundWorkloadCheck {
                bound: &other_chute,
                chute_id: "chute-1",
                instance_config_id: Some("config-1"),
                declared_image_digest: Some(declared.as_str()),
            }),
        ));
        assert_eq!(status, "failed");
        assert!(error.is_some_and(|error| error.contains("chute-2, not this chute (chute-1)")));

        let other_image = bound_workload("chute-1", &running);
        let (status, error) = status_from_failures(chutes_failure_reasons(
            true,
            true,
            true,
            Some(true),
            Some(&config_images),
            Some(ChutesBoundWorkloadCheck {
                bound: &other_image,
                chute_id: "chute-1",
                instance_config_id: Some("config-1"),
                declared_image_digest: Some(declared.as_str()),
            }),
        ));
        assert_eq!(status, "partial");
        assert!(error.is_some_and(|error| error.contains(&running) && error.contains(&declared)));
    }

    #[test]
    fn chutes_quote_for_another_launch_config_fails() {
        let declared = format!("sha256:{}", "11".repeat(32));
        let workload = bound_workload("chute-1", &declared);
        let (status, error) = status_from_failures(chutes_failure_reasons(
            true,
            true,
            true,
            Some(true),
            Some(&vec![format!(
                "registry.chutes.ai/chutes/sglang@{declared}"
            )]),
            Some(ChutesBoundWorkloadCheck {
                bound: &workload,
                chute_id: "chute-1",
                instance_config_id: Some("config-2"),
                declared_image_digest: Some(declared.as_str()),
            }),
        ));
        assert_eq!(status, "failed");
        assert!(error.is_some_and(|error| error.contains("config-1") && error.contains("config-2")));
        let result = CheckOutput {
            quoted_workload_mismatch: true,
            ..CheckOutput::ok("failed")
        };
        let gates = derive_verification_gates(&test_target("chutes", "chutes-m"), &result);
        assert!(matches!(gates.workload.state, GateState::Failed));
    }

    #[test]
    fn chutes_channel_needs_a_reviewed_vm_image_that_named_its_caller() {
        let policy = crate::policy::ChutesPolicy::default();
        let named = ChutesQuoteBoundEvidence {
            workload: Some(bound_workload(
                "chute-1",
                &format!("sha256:{}", "11".repeat(32)),
            )),
            gpu_evidence_raw: Some("[]".to_string()),
            nvswitch_evidence_raw: Some("[]".to_string()),
        };
        let unnamed = ChutesQuoteBoundEvidence {
            workload: None,
            ..named.clone()
        };
        let unsigned_name = ChutesQuoteBoundEvidence {
            nvswitch_evidence_raw: None,
            ..named.clone()
        };
        let reviewed = |index: usize| {
            let image = &policy.workload_vm_images[index];
            crate::tdx::TdxVerificationResult {
                mr_td: image.mr_td.to_uppercase(),
                rtmr1: image.rtmr1.clone(),
                rtmr2: image.rtmr2.clone(),
                rtmr3: image.rtmr3.clone(),
                ..verified_tdx_result()
            }
        };
        let older = crate::tdx::TdxVerificationResult {
            mr_td: policy.workload_vm_images[0].mr_td.clone(),
            ..verified_tdx_result()
        };
        let mut mixed = reviewed(0);
        mixed.rtmr3 = policy.workload_vm_images[1].rtmr3.clone();

        let mut target = test_target("chutes", "chutes-model");
        target.check_type = "chutes".to_string();
        let channel = |tdx: &crate::tdx::TdxVerificationResult,
                       bound: &ChutesQuoteBoundEvidence,
                       binds: bool| {
            let result = CheckOutput {
                tdx: Some(tdx.clone()),
                report_data_binds_signer: Some(binds),
                report_data_binds_nonce: Some(binds),
                e2ee_public_key: Some("key".to_string()),
                channel_key_unproven: bound.channel_key_unproven(tdx, &policy),
                ..CheckOutput::ok("partial")
            };
            let gates = derive_verification_gates(&target, &result);
            (gates.channel.state, gates.freshness.state)
        };

        for index in 0..policy.workload_vm_images.len() {
            let (state, _) = channel(&reviewed(index), &named, true);
            assert!(matches!(state, GateState::Verified));
        }
        for (tdx, bound) in [
            (&reviewed(0), &unnamed),
            (&reviewed(0), &unsigned_name),
            (&older, &ChutesQuoteBoundEvidence::default()),
            (&older, &named),
            (&mixed, &named),
        ] {
            let (state, freshness) = channel(tdx, bound, true);
            assert!(matches!(state, GateState::NotProven));
            assert!(matches!(freshness, GateState::Verified));
        }
        let (state, _) = channel(&older, &named, false);
        assert!(matches!(state, GateState::Failed));
    }

    #[test]
    fn chutes_with_bound_key_verified_gpu_but_tagged_image_is_partial() {
        let config_images = vec!["registry.chutes.ai/chutes/sglang:latest".to_string()];
        let failures = chutes_failure_reasons(true, true, true, None, Some(&config_images), None);
        let (status, error) = status_from_failures(failures);

        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("Evidence incomplete")));
    }

    #[test]
    fn chutes_digest_exists_but_is_not_quote_bound() {
        let config_images =
            vec!["registry.chutes.ai/chutes/sglang@sha256:".to_string() + &"11".repeat(32)];
        let failures =
            chutes_failure_reasons(true, true, true, Some(true), Some(&config_images), None);
        let (status, error) = status_from_failures(failures);

        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| { err.contains("image digest is not cryptographically bound") }));
    }

    #[test]
    fn chutes_without_verified_gpu_is_failed() {
        let config_images =
            vec!["registry.chutes.ai/chutes/sglang@sha256:".to_string() + &"11".repeat(32)];
        let failures =
            chutes_failure_reasons(true, true, false, Some(true), Some(&config_images), None);
        let (status, error) = status_from_failures(failures);

        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("NVIDIA GPU evidence verification")));
    }

    #[test]
    fn nanogpt_dstack_tdx_only_is_partial_when_compose_evidence_is_absent() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "nanogpt".to_string();
        result.compose_hash_valid = None;
        result.compose_hash_vs_tcb = None;
        result.images_verified = None;
        result.compose_images = None;
        result.last_deploy_tag = None;
        result.last_deploy_commit = None;

        assert_eq!(nanogpt_compose_hash_valid(&result), None);
        let failures = nanogpt_dstack_failure_reasons(&result);
        let (status, error) = status_from_failures(failures);

        assert_eq!(status, "partial");
        assert!(error
            .as_deref()
            .is_some_and(|err| err.contains("Evidence incomplete")));
    }

    #[test]
    fn nanogpt_dstack_rejects_present_false_compose_evidence() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "nanogpt".to_string();
        result.compose_hash_valid = Some(false);
        result.compose_hash_vs_tcb = Some(false);
        result.images_verified = Some(true);

        assert_eq!(nanogpt_compose_hash_valid(&result), Some(false));
        let failures = nanogpt_dstack_failure_reasons(&result);

        assert!(failures
            .iter()
            .any(|failure| failure.contains("Compose manager actions hash")));
        assert!(failures
            .iter()
            .any(|failure| failure.contains("TCB compose hash consistency")));
    }

    #[test]
    fn nanogpt_dstack_without_verifier_challenge_is_failed() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "nanogpt".to_string();
        result.report_data_binds_nonce = None;

        let failures = nanogpt_dstack_failure_reasons(&result);
        let (status, error) = status_from_failures(failures);

        assert_eq!(status, "failed");
        assert!(error
            .as_deref()
            .is_some_and(|message| message.contains("Report-data nonce binding")));
    }

    #[test]
    fn ppq_status_marks_missing_hpke_binding_as_failed() {
        let result = crate::ppq::PpqVerificationResult {
            hpke_public_key: Some("abcd".to_string()),
            certificate_binds_hpke: Some(false),
            ..Default::default()
        };

        let (status, _) = ppq_status(&result);
        assert_eq!(status, "failed");
    }

    #[test]
    fn ppq_delegated_backend_is_incomplete_not_failed() {
        let result = crate::ppq::PpqVerificationResult::default();

        let failures = ppq_failure_reasons(&result);
        let delegated = failures
            .iter()
            .find(|failure| failure.contains("delegated to the verified router chain"))
            .expect("expected delegated-backend incomplete");

        assert_eq!(delegated.disposition, FailureDisposition::Incomplete);
    }

    #[test]
    fn ppq_status_marks_missing_router_quote_as_failed() {
        let result = crate::ppq::PpqVerificationResult::default();

        let (status, _) = ppq_status(&result);
        assert_eq!(status, "failed");
    }

    #[test]
    fn ppq_status_rejects_mismatched_certificate_bindings() {
        let result = crate::ppq::PpqVerificationResult {
            certificate_binds_hpke: Some(false),
            certificate_binds_attestation: Some(false),
            ..Default::default()
        };

        let failures = ppq_failure_reasons(&result);

        assert!(failures
            .iter()
            .any(|failure| failure.contains("certificate HPKE key binding")));
        assert!(failures
            .iter()
            .any(|failure| failure.contains("attestation document hash binding")));
    }

    #[test]
    fn ppq_trusted_certificate_chain_drops_cert_domain_reason() {
        let result = crate::ppq::PpqVerificationResult {
            cert_chain_trusted: Some(true),
            ..Default::default()
        };

        let failures = ppq_failure_reasons(&result);

        assert!(!failures
            .iter()
            .any(|failure| failure.contains("trusted certificate chain")));
    }

    #[test]
    fn ppq_stale_router_attestation_is_incomplete_not_failed() {
        let result = crate::ppq::PpqVerificationResult {
            snp: Some(crate::snp::SnpVerificationResult::default()),
            hpke_public_key: Some("abcd".to_string()),
            cert_domain_matches: Some(true),
            cert_chain_trusted: Some(false),
            router_tls_live: Some(false),
            router_key_mismatch: true,
            certificate_binds_hpke: Some(true),
            certificate_binds_attestation: Some(true),
            sigstore_bundle_verified: Some(true),
            sigstore_match: Some(true),
            images_verified: Some(true),
            ..Default::default()
        };

        let failures = ppq_failure_reasons(&result);
        let (status, error) = status_from_failures(failures);

        assert_eq!(status, "partial");
        assert!(error.as_deref().is_some_and(|message| message
            .contains("PPQ-served router attestation does not match the live router key")));
    }

    #[test]
    fn ppq_freshness_gate_verifies_on_live_router_key() {
        let mut target = test_target("ppq", "ppq-model");
        target.check_type = "ppq".to_string();
        let mut result = CheckOutput::ok("partial");
        result.router_tls_live = Some(true);

        let gates = derive_verification_gates(&target, &result);

        assert!(matches!(gates.freshness.state, GateState::Verified));
    }

    #[test]
    fn ppq_freshness_gate_stays_not_proven_without_live_key_proof() {
        let mut target = test_target("ppq", "ppq-model");
        target.check_type = "ppq".to_string();
        for router_tls_live in [None, Some(false)] {
            let mut result = CheckOutput::ok("partial");
            result.router_tls_live = router_tls_live;

            let gates = derive_verification_gates(&target, &result);

            assert!(
                matches!(gates.freshness.state, GateState::NotProven),
                "router_tls_live={router_tls_live:?}"
            );
        }
    }

    #[test]
    fn ppq_check_result_serializes_router_key_appraisal() {
        let mut target = test_target("ppq", "ppq-model");
        target.check_type = "ppq".to_string();
        let mut result = test_result(&target);
        result.cert_chain_trusted = Some(true);
        result.router_tls_live = Some(true);

        let json = serde_json::to_value(&result).unwrap();

        assert_eq!(json["cert_chain_trusted"], serde_json::json!(true));
        assert_eq!(json["router_tls_live"], serde_json::json!(true));
    }

    #[test]
    fn unmapped_ppq_router_proof_is_not_model_workload_provenance() {
        let mut target = test_target("ppq", "ppq-unmapped");
        target.check_type = "ppq".to_string();
        let mut result = CheckOutput::ok("partial");
        result.sigstore_bundle_verified = Some(true);
        result.sigstore_match = Some(true);
        result.images_verified = Some(true);

        let gates = derive_verification_gates(&target, &result);

        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
    }

    fn trust_gates(channel_verified: bool) -> VerificationGates {
        let mut gates = VerificationGates {
            hardware: gate(GateState::Verified, "test hardware evidence"),
            ..VerificationGates::default()
        };
        if channel_verified {
            gates.channel = gate(GateState::Verified, "test channel evidence");
        }
        gates
    }

    #[test]
    fn trust_tier_hw_verified_tls_when_tls_matches() {
        let tier = classify_trust_tier("tinfoil", Some(true), None, &trust_gates(true), "verified");
        assert_eq!(tier.as_deref(), Some("hw-verified-tls"));
    }

    #[test]
    fn trust_tier_app_e2ee_when_signing_key_present() {
        let tier = classify_trust_tier(
            "venice",
            None,
            Some("some-public-key"),
            &trust_gates(true),
            "verified",
        );
        assert_eq!(tier.as_deref(), Some("app-e2ee"));
    }

    #[test]
    fn trust_tier_does_not_infer_app_e2ee_from_key_presence_alone() {
        let tier = classify_trust_tier(
            "venice",
            None,
            Some("some-public-key"),
            &trust_gates(false),
            "partial",
        );
        assert_eq!(tier.as_deref(), Some("tee-only"));
    }

    #[test]
    fn trust_tier_app_e2ee_for_maple_nitro_e2ee_key() {
        let tier = classify_trust_tier(
            "maple",
            None,
            Some("x25519-public-key-hex"),
            &trust_gates(true),
            "verified",
        );
        assert_eq!(tier.as_deref(), Some("app-e2ee"));
    }

    #[test]
    fn trust_tier_app_e2ee_for_ppq_hpke_key() {
        let tier = classify_trust_tier(
            "ppq",
            None,
            Some("hpke-public-key"),
            &trust_gates(true),
            "verified",
        );

        assert_eq!(tier.as_deref(), Some("app-e2ee"));
    }

    #[test]
    fn trust_tier_tee_only_when_no_tls_no_e2ee() {
        let tier = classify_trust_tier("venice", None, None, &trust_gates(false), "verified");
        assert_eq!(tier.as_deref(), Some("tee-only"));
    }

    #[test]
    fn trust_tier_none_when_not_verified() {
        let tier = classify_trust_tier(
            "health",
            None,
            None,
            &VerificationGates::default(),
            "failed",
        );
        assert_eq!(tier.as_deref(), Some("none"));
    }

    #[test]
    fn unmapped_ppq_model_uses_declared_tinfoil_workload_operator() {
        let mut target = test_target("ppq", "ppq-glm-5-2");
        target.check_type = "ppq".to_string();
        target.model = Some("private/glm-5-2".to_string());
        let mut result = CheckOutput::ok("partial");
        result.sigstore_bundle_verified = Some(true);
        result.sigstore_match = Some(true);

        let route = derive_route_evidence(&target, &result);

        assert_eq!(
            route
                .router
                .as_ref()
                .map(|party| party.organization.as_str()),
            Some("tinfoil")
        );
        assert_eq!(
            route
                .workload_operator
                .as_ref()
                .map(|party| party.confidence.as_str()),
            Some("declared")
        );
        assert_eq!(route.route_binding, "not-verified");
    }

    #[test]
    fn unreachable_direct_target_does_not_claim_verified_operator_identity() {
        let mut target = test_target("tinfoil", "tinfoil-model");
        target.check_type = "tinfoil".to_string();
        let result = CheckOutput::err(VerifyError::Network {
            reason: "offline".to_string(),
        });

        let route = derive_route_evidence(&target, &result);

        assert_eq!(
            route
                .workload_operator
                .as_ref()
                .map(|party| party.confidence.as_str()),
            Some("declared")
        );
    }

    #[test]
    fn failed_legacy_compose_hash_marks_the_workload_gate_failed() {
        let mut target = test_target("venice", "venice-model");
        target.check_type = "venice".to_string();
        let mut result = CheckOutput::ok("failed");
        result.compose_hash_valid = Some(false);

        let gates = derive_verification_gates(&target, &result);

        assert!(matches!(gates.workload.state, GateState::Failed));
    }

    #[test]
    fn direct_tinfoil_tls_binding_verifies_freshness_and_route() {
        let mut target = test_target("tinfoil", "tinfoil-model");
        target.check_type = "tinfoil".to_string();
        let mut result = CheckOutput::ok("verified");
        result.tls_matches = Some(true);

        let gates = derive_verification_gates(&target, &result);
        let route = derive_route_evidence(&target, &result);

        assert!(matches!(gates.freshness.state, GateState::Verified));
        assert!(matches!(gates.route.state, GateState::Verified));
        assert_eq!(route.route_binding, "verified");
    }

    #[test]
    fn tinfoil_router_self_route_is_verified_by_its_channel_binding() {
        let mut target = test_target("tinfoil", "tinfoil-router");
        target.check_type = "tinfoil".to_string();
        target
            .metadata
            .insert("channel".to_string(), "gateway".to_string());
        target
            .metadata
            .insert("route_self".to_string(), "true".to_string());
        let mut result = CheckOutput::ok("verified");
        result.tdx = Some(verified_tdx_result());
        result.tls_matches = Some(true);
        result.report_data_binds_nonce = Some(true);
        result.sigstore_bundle_verified = Some(true);
        result.sigstore_match = Some(true);
        result.images_verified = Some(true);

        let gates = derive_verification_gates(&target, &result);
        let route = derive_route_evidence(&target, &result);

        assert!(matches!(gates.channel.state, GateState::Verified));
        assert!(matches!(gates.route.state, GateState::Verified));
        for gate in [
            &gates.hardware,
            &gates.tcb,
            &gates.freshness,
            &gates.channel,
            &gates.workload,
            &gates.source_provenance,
            &gates.route,
        ] {
            assert!(
                matches!(gate.state, GateState::Verified),
                "every gate verified, got {gate:?}"
            );
        }
        assert_eq!(route.route_binding, "verified");
        assert_eq!(
            route.route_binding_basis.as_deref(),
            Some("direct-attested-endpoint")
        );
    }

    #[test]
    fn tinfoil_router_self_route_needs_the_tls_binding() {
        let mut target = test_target("tinfoil", "tinfoil-router");
        target.check_type = "tinfoil".to_string();
        target
            .metadata
            .insert("channel".to_string(), "gateway".to_string());
        target
            .metadata
            .insert("route_self".to_string(), "true".to_string());
        let mut result = CheckOutput::ok("partial");
        result.tls_matches = Some(false);

        let gates = derive_verification_gates(&target, &result);
        let route = derive_route_evidence(&target, &result);

        assert!(!matches!(gates.route.state, GateState::Verified));
        assert_eq!(route.route_binding, "not-verified");
    }

    #[test]
    fn maple_self_route_is_verified_by_its_session() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        target
            .metadata
            .insert("route_self".to_string(), "true".to_string());
        let evidence = maple_evidence_fixture(true, Some(maple_session_fixture(true, true)));
        let result = CheckOutput {
            report_data_binds_signer: Some(true),
            report_data_binds_nonce: Some(true),
            maple: Some(evidence),
            ..CheckOutput::ok("partial")
        };

        let gates = derive_verification_gates(&target, &result);
        let route = derive_route_evidence(&target, &result);

        assert!(matches!(gates.channel.state, GateState::Verified));
        assert!(matches!(gates.route.state, GateState::Verified));
        assert_eq!(route.route_binding, "verified");
        assert_eq!(
            route.route_binding_basis.as_deref(),
            Some("direct-attested-endpoint")
        );
    }

    #[test]
    fn maple_self_route_needs_a_verified_session() {
        let mut target = test_target("maple", "maple-enclave");
        target.check_type = "maple".to_string();
        target
            .metadata
            .insert("route_self".to_string(), "true".to_string());
        let result = CheckOutput {
            report_data_binds_signer: Some(false),
            report_data_binds_nonce: Some(true),
            maple: Some(maple_evidence_fixture(true, None)),
            ..CheckOutput::ok("failed")
        };

        let gates = derive_verification_gates(&target, &result);
        let route = derive_route_evidence(&target, &result);

        assert!(!matches!(gates.route.state, GateState::Verified));
        assert_eq!(route.route_binding, "not-verified");
    }

    #[test]
    fn tinfoil_gateway_channel_is_not_a_failed_gate() {
        let mut target = test_target("tinfoil", "tinfoil-router");
        target.check_type = "tinfoil".to_string();
        target
            .metadata
            .insert("channel".to_string(), "gateway".to_string());
        let mut result = CheckOutput::ok("verified");
        result.tls_matches = Some(false);

        let gates = derive_verification_gates(&target, &result);

        assert!(matches!(gates.channel.state, GateState::NotApplicable));
        assert!(matches!(gates.route.state, GateState::NotApplicable));
    }

    #[test]
    fn nanogpt_gateway_missing_channel_and_workload_are_not_failed_gates() {
        let mut target = test_target("nanogpt", "nanogpt-model");
        target.check_type = "nanogpt".to_string();
        target
            .metadata
            .insert("channel".to_string(), "external-gateway".to_string());
        let mut result = CheckOutput::ok("partial");
        result.tdx = Some(verified_tdx_result());
        result.tls_matches = Some(false);
        result.report_data_binds_nonce = Some(true);

        let gates = derive_verification_gates(&target, &result);

        assert!(matches!(gates.channel.state, GateState::NotApplicable));
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        assert!(matches!(gates.route.state, GateState::NotProven));
    }

    #[test]
    fn nanogpt_aci_router_is_corroborated_without_claiming_a_bound_route() {
        let mut result = dstack_with_verified_tdx();
        result.provider_slug = "nanogpt".to_string();
        result.upstream_router = Some("redpill".to_string());
        result.upstream_router_identity_verified = Some(true);
        result.upstream_tls_domain = Some("api.redpill.ai".to_string());
        result.upstream_workload_id = Some("sha256:workload".to_string());

        let route = route_from_dstack(&result);

        assert_eq!(route.route_binding, "not-verified");
        assert_eq!(
            route
                .router
                .as_ref()
                .map(|party| party.organization.as_str()),
            Some("redpill")
        );
        assert_eq!(
            route.router.as_ref().map(|party| party.confidence.as_str()),
            Some("corroborated")
        );
        assert_eq!(route.deployment_id.as_deref(), Some("sha256:workload"));
    }

    fn privatemode_target() -> CheckTarget {
        let mut target = test_target("privatemode", "privatemode-api");
        target.check_type = "privatemode".to_string();
        target
    }

    fn verified_privatemode_evidence() -> crate::privatemode_sdk::PrivatemodeSdkEvidence {
        crate::privatemode_sdk::PrivatemodeSdkEvidence {
            protocol: "sdk-v1".to_string(),
            attestation_type: "1.3.9901.2.1".to_string(),
            contrast_version: Some("v1.24.0".to_string()),
            coordinator_generation: None,
            quote_verified: true,
            amd_roots_anchored: true,
            platform_identity_verified: true,
            tcb_satisfied: true,
            guest_policy_satisfied: true,
            platform_info_satisfied: true,
            mitigation_vectors_satisfied: true,
            measurement_matches_manifest: true,
            report_data_binds_nonce: true,
            manifest_active_match: true,
            manifest_history_depth: 1,
            policy_hashes_match: true,
            host_data_binds_policy: true,
            mesh_cert_chain_verified: true,
            mesh_cert_validity_ok: true,
            mesh_cert_san_authorized: true,
            handshake_signature_verified: true,
            channel_binding_observed: true,
            api_models_fetched: true,
            manifest_release_tag: None,
            manifest_release_sha256: None,
        }
    }

    #[test]
    fn privatemode_manifest_only_is_not_verified_hardware() {
        let target = privatemode_target();
        let mut result = CheckOutput::ok("verified");
        result.manifest_pinned_measurements = Some(vec!["manifest-sha256:abc".to_string()]);
        result.manifest_workloads = Some(vec!["workload-foo".to_string()]);
        result.privatemode_sdk = None;

        let gates = derive_verification_gates(&target, &result);
        let route = derive_route_evidence(&target, &result);

        assert!(!matches!(gates.hardware.state, GateState::Verified));
        assert!(!matches!(gates.workload.state, GateState::Verified));
        assert_eq!(
            route
                .tee_platform
                .as_ref()
                .map(|party| party.confidence.as_str()),
            Some("declared")
        );
    }

    #[test]
    fn privatemode_hardware_gate_uses_typed_evidence() {
        let target = privatemode_target();
        let mut result = CheckOutput::ok("verified");
        result.privatemode_sdk = Some(verified_privatemode_evidence());
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));

        result.privatemode_sdk.as_mut().unwrap().tcb_satisfied = false;
        let gates = derive_verification_gates(&target, &result);
        assert!(!matches!(gates.hardware.state, GateState::Verified));
    }

    #[test]
    fn privatemode_channel_gate_uses_channel_binding_observed() {
        let target = privatemode_target();
        let mut result = CheckOutput::ok("verified");
        result.privatemode_sdk = Some(verified_privatemode_evidence());
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.channel.state, GateState::Verified));

        result
            .privatemode_sdk
            .as_mut()
            .unwrap()
            .channel_binding_observed = false;
        let gates = derive_verification_gates(&target, &result);
        assert!(!matches!(gates.channel.state, GateState::Verified));
    }

    #[test]
    fn privatemode_manifest_match_is_a_provider_published_reference() {
        let target = privatemode_target();
        let mut result = CheckOutput::ok("partial");
        result.privatemode_sdk = Some(verified_privatemode_evidence());
        result.snp = Some(verified_router_snp());
        result.manifest_pinned_measurements = Some(vec!["manifest-sha256:aa".to_string()]);
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(gates
            .workload
            .detail
            .as_deref()
            .unwrap()
            .contains("manifest the provider publishes"));
        let reference =
            derive_workload_reference(&target, &result).expect("the bound reference is recorded");
        assert_eq!(reference.basis, "provider-published");

        result.manifest_pinned_measurements = Some(vec!["manifest-sha256:bb".to_string()]);
        assert_ne!(
            derive_workload_reference(&target, &result).unwrap().digest,
            reference.digest
        );

        result.privatemode_sdk.as_mut().unwrap().policy_hashes_match = false;
        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(gates
            .workload
            .detail
            .as_deref()
            .unwrap()
            .contains("No expected workload measurement"));
        assert!(derive_workload_reference(&target, &result).is_none());
    }

    #[test]
    fn privatemode_release_pin_joins_the_provider_published_reference() {
        let target = privatemode_target();
        let mut result = CheckOutput::ok("partial");
        let mut evidence = verified_privatemode_evidence();
        evidence.manifest_release_tag = Some("v1.64.0".to_string());
        evidence.manifest_release_sha256 = Some("aa".repeat(32));
        result.privatemode_sdk = Some(evidence);
        result.snp = Some(verified_router_snp());
        result.manifest_pinned_measurements = Some(vec!["manifest-sha256:aa".to_string()]);

        let gates = derive_verification_gates(&target, &result);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        let reference =
            derive_workload_reference(&target, &result).expect("the bound reference is recorded");
        assert_eq!(reference.basis, "provider-published");
        assert_eq!(
            reference
                .components
                .get("manifest_release_tag")
                .map(String::as_str),
            Some("v1.64.0")
        );
        assert_eq!(
            reference
                .components
                .get("manifest_release_sha256")
                .map(String::as_str),
            Some("aa".repeat(32).as_str())
        );
    }

    #[test]
    fn privatemode_reference_digest_is_stable_with_and_without_the_release_tag() {
        let target = privatemode_target();
        let mut result = CheckOutput::ok("partial");
        result.privatemode_sdk = Some(verified_privatemode_evidence());
        result.snp = Some(verified_router_snp());
        result.manifest_pinned_measurements = Some(vec!["manifest-sha256:aa".to_string()]);
        let without_tag = derive_workload_reference(&target, &result)
            .expect("the bound reference is recorded")
            .digest;

        result
            .privatemode_sdk
            .as_mut()
            .unwrap()
            .manifest_release_tag = Some("v1.64.0".to_string());
        result
            .privatemode_sdk
            .as_mut()
            .unwrap()
            .manifest_release_sha256 = Some("aa".repeat(32));
        let with_tag =
            derive_workload_reference(&target, &result).expect("the bound reference is recorded");
        assert_eq!(with_tag.digest, without_tag);
        assert!(with_tag.components.contains_key("manifest_release_tag"));
    }

    #[test]
    fn privatemode_unmatched_release_adds_an_incomplete_reason() {
        let verification = crate::privatemode_sdk::PrivatemodeVerification {
            evidence: verified_privatemode_evidence(),
            snp: None,
            manifest_pinned_measurements: vec![],
            manifest_workloads: vec![],
            served_models: None,
            models_error: None,
            secret_error: None,
            manifest_mismatch: None,
            manifest_sha256: "aa".repeat(32),
            manifest_release_unmatched: true,
            version: None,
        };
        let (status, error) = privatemode_sdk_status(&verification);
        assert_eq!(status, "partial");
        assert!(
            error
                .as_deref()
                .unwrap_or_default()
                .contains("live manifest is not any published privatemode-public release"),
            "expected the release-pin drift reason, got: {error:?}"
        );

        let verification = crate::privatemode_sdk::PrivatemodeVerification {
            manifest_release_unmatched: false,
            ..verification
        };
        let (_, error) = privatemode_sdk_status(&verification);
        assert!(
            !error
                .as_deref()
                .unwrap_or_default()
                .contains("privatemode-public release"),
            "an unresolved pin must not add the drift reason, got: {error:?}"
        );
    }

    #[test]
    fn only_a_signed_release_verifies_the_workload_gate() {
        let mut dstack_target = test_target("near", "near-model");
        dstack_target.check_type = "near".to_string();
        let mut dstack = CheckOutput::ok("partial");
        dstack.tdx = Some(verified_tdx_result());
        dstack.compose_hash_vs_tcb = Some(true);
        let gates = derive_verification_gates(&dstack_target, &dstack);
        assert!(matches!(gates.workload.state, GateState::NotProven));
        assert!(gates
            .workload
            .detail
            .as_deref()
            .unwrap()
            .contains("the reference is provider-published"));

        let reference = derive_workload_reference(&dstack_target, &dstack)
            .expect("the bound compose is recorded as the reference");
        assert_eq!(reference.basis, "provider-published");
        assert_eq!(
            reference
                .components
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["tdx_mr_config_id", "tdx_mr_td", "tdx_rtmr1", "tdx_rtmr2"],
            "only quote-derived values are hashed"
        );
        let mut next_run = CheckOutput::ok("partial");
        next_run.tdx = Some(verified_tdx_result());
        next_run.tdx.as_mut().unwrap().report_data = "ff".repeat(64);
        next_run.compose_hash_vs_tcb = Some(true);
        assert_eq!(
            derive_workload_reference(&dstack_target, &next_run)
                .unwrap()
                .digest,
            reference.digest
        );
        next_run.tdx.as_mut().unwrap().mr_config_id = format!("01{}", "ab".repeat(47));
        assert_ne!(
            derive_workload_reference(&dstack_target, &next_run)
                .unwrap()
                .digest,
            reference.digest
        );

        let mut tinfoil_target = test_target("tinfoil", "tinfoil-router");
        tinfoil_target.check_type = "tinfoil".to_string();
        let mut signed = CheckOutput::ok("verified");
        signed.snp = Some(verified_router_snp());
        signed.sigstore_match = Some(true);
        signed.sigstore_tag = Some("v0.0.175".to_string());
        signed.release_digest = Some("44da5457".to_string());
        let gates = derive_verification_gates(&tinfoil_target, &signed);
        assert!(matches!(gates.workload.state, GateState::Verified));
        assert_eq!(
            derive_workload_reference(&tinfoil_target, &signed)
                .unwrap()
                .basis,
            "signed-release"
        );

        tinfoil_target.model = Some("some-model".to_string());
        assert!(derive_workload_reference(&tinfoil_target, &signed).is_none());
    }

    #[test]
    fn tsme_off_snp_report_passes_tcb_with_an_explanation() {
        let mut target = test_target("nanogpt", "nanogpt-model");
        target.check_type = "nanogpt".to_string();
        let mut output = CheckOutput::ok("verified");
        output.snp = Some(verified_router_snp());
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.tcb.state, GateState::Verified));
        assert!(!gates.tcb.detail.as_deref().unwrap_or("").contains("TSME"));

        output.snp.as_mut().unwrap().platform_tsme = false;
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Verified));
        assert!(gates.tcb.detail.as_deref().unwrap_or("").contains("TSME"));
        assert!(!crate::policy::Policy::default().snp.require_tsme);
    }

    #[test]
    fn policy_rejection_keeps_the_authenticated_quote_and_fails_only_the_tcb_gate() {
        let mut target = test_target("nanogpt", "nanogpt-model");
        target.check_type = "nanogpt".to_string();
        let rejection = || {
            let mut snp = verified_router_snp();
            snp.policy_rejection = Some("Platform TSME disabled".to_string());
            VerifyError::PolicyRejected {
                reason: "Platform TSME disabled".to_string(),
                evidence: Box::new(RejectedEvidence::Snp(snp)),
            }
        };

        for output in [
            CheckOutput::err(rejection()),
            CheckOutput::routed_err(rejection().hardware_appraisal()),
        ] {
            assert_eq!(output.status, "failed");
            assert_eq!(
                output.error.as_deref(),
                Some("Policy check failed: Platform TSME disabled")
            );
            assert!(output.snp.is_some(), "the authenticated report is kept");
            let gates = derive_verification_gates(&target, &output);
            assert!(matches!(gates.hardware.state, GateState::Verified));
            assert!(matches!(gates.tcb.state, GateState::Failed));
            assert!(gates
                .tcb
                .detail
                .as_deref()
                .unwrap()
                .contains("Platform TSME disabled"));
            assert_eq!(
                classify_trust_tier(&target.check_type, None, None, &gates, &output.status)
                    .as_deref(),
                Some("none"),
                "a rejected quote earns no tier"
            );
            assert!(derive_workload_reference(&target, &output).is_none());
            assert!(!appraised_quote_present(&output));
        }

        let forged = CheckOutput::err(VerifyError::SnpReport {
            reason: "SNP signature verification failed".to_string(),
        });
        assert!(forged.snp.is_none());
        let gates = derive_verification_gates(&target, &forged);
        assert!(matches!(gates.hardware.state, GateState::Failed));
        assert!(matches!(gates.tcb.state, GateState::Failed));
    }

    #[test]
    fn out_of_date_tcb_is_its_own_outcome_and_never_fully_verified() {
        let reason = "Genoa B1 platform TCB is below the AMD-published minimum: \
                      AMD-SB-3027 (Low) requires microcode >= 0x56";
        let out_of_date_snp = || {
            let mut snp = verified_router_snp();
            snp.tcb_out_of_date = Some(reason.to_string());
            snp
        };
        let mut target = test_target("tinfoil", "tinfoil-enclave");
        target.check_type = "tinfoil".to_string();

        let mut output = CheckOutput::ok("verified");
        output.snp = Some(out_of_date_snp());
        output.tls_matches = Some(true);
        output.sigstore_match = Some(true);
        apply_tcb_out_of_date(&mut output);
        assert_eq!(output.status, "partial", "verified drops to partial");
        assert_eq!(
            output.error.as_deref(),
            Some(format!("Evidence incomplete: Platform TCB is out of date: {reason}").as_str())
        );

        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Outdated));
        assert_eq!(gates.tcb.detail.as_deref(), Some(reason));
        assert_eq!(
            serde_json::to_value(&gates.tcb.state).unwrap(),
            serde_json::json!("outdated")
        );
        assert!(
            matches!(gates.workload.state, GateState::Verified),
            "the rest of the evidence is still appraised"
        );
        assert_eq!(
            classify_trust_tier(&target.check_type, Some(true), None, &gates, &output.status)
                .as_deref(),
            Some("hw-verified-tls"),
            "the bound channel keeps its tier"
        );

        let mut partial = CheckOutput::ok("partial");
        partial.error = Some("Evidence incomplete: route not proven".to_string());
        partial.snp = Some(out_of_date_snp());
        apply_tcb_out_of_date(&mut partial);
        assert_eq!(partial.status, "partial");
        assert_eq!(
            partial.error.as_deref(),
            Some(
                format!(
                    "Evidence incomplete: route not proven; Platform TCB is out of date: {reason}"
                )
                .as_str()
            )
        );
        let mut failed = CheckOutput::ok("failed");
        failed.error = Some("Trust decision failed: nonce mismatch".to_string());
        failed.snp = Some(out_of_date_snp());
        apply_tcb_out_of_date(&mut failed);
        assert_eq!(failed.status, "failed");
        assert_eq!(
            failed.error.as_deref(),
            Some("Trust decision failed: nonce mismatch")
        );

        let mut relayed = CheckOutput::ok("partial");
        relayed.tdx = Some(verified_tdx_result());
        relayed.backend_snp = Some(out_of_date_snp());
        let mut near = test_target("near", "near-model");
        near.check_type = "near".to_string();
        let gates = derive_verification_gates(&near, &relayed);
        assert!(matches!(gates.tcb.state, GateState::Outdated));
        assert!(gates
            .tcb
            .detail
            .as_deref()
            .unwrap()
            .starts_with("Upstream enclave: Genoa B1"));

        let mut tdx = verified_tdx_result();
        tdx.tcb_out_of_date = Some("Intel reports TCB status OutOfDate".to_string());
        let mut intel = CheckOutput::ok("partial");
        intel.tdx = Some(tdx);
        let gates = derive_verification_gates(&near, &intel);
        assert!(matches!(gates.hardware.state, GateState::Verified));
        assert!(matches!(gates.tcb.state, GateState::Outdated));
    }

    #[test]
    fn amd_baseline_is_informational_only_for_gates_status_and_tier() {
        let mut target = test_target("tinfoil", "tinfoil-enclave");
        target.check_type = "tinfoil".to_string();

        let behind_baseline = crate::snp::AmdBaseline {
            verdict: crate::snp::AmdBaselineVerdict::Behind,
            generation: "Turin".to_string(),
            variant: Some("Turin C1".to_string()),
            summary: "behind AMD latest: snp 5 < 8 (AMD-SB-3059)".to_string(),
            reference_note: "AMD-published TCB values tracked by policy".to_string(),
            tcbs: crate::snp::AmdBaselineTcbs {
                current: vec![crate::snp::AmdBaselineComponent {
                    component: crate::snp::AmdBaselineComponentKind::Snp,
                    actual: 5,
                    reference: Some(8),
                    source: Some("AMD-SB-3059".to_string()),
                    verdict: crate::snp::AmdBaselineComponentVerdict::Below,
                    unmet_bulletins: vec![crate::snp::AmdBaselineUnmet {
                        bulletin: "AMD-SB-3059".to_string(),
                        value: 8,
                    }],
                }],
                reported: Vec::new(),
                committed: Vec::new(),
                launch: Vec::new(),
            },
        };

        let output = |amd_baseline: Option<crate::snp::AmdBaseline>| {
            let mut output = CheckOutput::ok("verified");
            let mut snp = verified_router_snp();
            snp.tcb_endorsed_minimum = Some(
                "Tinfoil-endorsed minimum (provider-endorsed, not AMD-published) of signed \
                 platform policy \"amd-turin-prod\" (platform-v0.1.15): fmc>=1 bl>=1 tee>=1 \
                 snp>=4 ucode>=82"
                    .to_string(),
            );
            snp.amd_baseline = amd_baseline;
            output.snp = Some(snp);
            output.tls_matches = Some(true);
            apply_tcb_out_of_date(&mut output);
            output
        };
        let with = output(Some(behind_baseline.clone()));
        let without = output(None);
        let gates_with = derive_verification_gates(&target, &with);
        let gates_without = derive_verification_gates(&target, &without);
        assert_eq!(
            serde_json::to_value(&gates_with).unwrap(),
            serde_json::to_value(&gates_without).unwrap()
        );
        assert!(matches!(gates_with.tcb.state, GateState::Verified));
        assert!(gates_with
            .tcb
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("Tinfoil-endorsed"));
        assert_eq!(with.status, without.status);
        assert_eq!(with.error, without.error);
        assert_eq!(
            classify_trust_tier(
                &target.check_type,
                Some(true),
                None,
                &gates_with,
                &with.status
            ),
            classify_trust_tier(
                &target.check_type,
                Some(true),
                None,
                &gates_without,
                &without.status
            )
        );

        let output = |amd_baseline: Option<crate::snp::AmdBaseline>| {
            let mut output = CheckOutput::ok("verified");
            let mut snp = verified_router_snp();
            snp.tcb_out_of_date = Some(
                "Genoa B1 platform TCB is below the AMD-published minimum: \
                 AMD-SB-3027 (Low) requires microcode >= 0x56"
                    .to_string(),
            );
            snp.amd_baseline = amd_baseline;
            output.snp = Some(snp);
            output.tls_matches = Some(true);
            apply_tcb_out_of_date(&mut output);
            output
        };
        let with = output(Some(behind_baseline));
        let without = output(None);
        assert_eq!(
            serde_json::to_value(derive_verification_gates(&target, &with)).unwrap(),
            serde_json::to_value(derive_verification_gates(&target, &without)).unwrap()
        );
        assert!(matches!(
            derive_verification_gates(&target, &with).tcb.state,
            GateState::Outdated
        ));
        assert_eq!(with.status, "partial");
        assert_eq!(with.error, without.error);
    }

    #[test]
    fn privatemode_route_confidence_follows_hardware_evidence() {
        let target = privatemode_target();
        let mut result = CheckOutput::ok("verified");
        result.privatemode_sdk = Some(verified_privatemode_evidence());
        let route = derive_route_evidence(&target, &result);
        assert_eq!(
            route
                .tee_platform
                .as_ref()
                .map(|party| party.confidence.as_str()),
            Some("verified")
        );

        result
            .privatemode_sdk
            .as_mut()
            .unwrap()
            .manifest_active_match = false;
        let route = derive_route_evidence(&target, &result);
        assert_eq!(
            route
                .tee_platform
                .as_ref()
                .map(|party| party.confidence.as_str()),
            Some("declared")
        );
    }

    #[test]
    fn privatemode_channel_observation_is_not_app_e2ee() {
        let mut gates = trust_gates(true);
        gates.hardware = gate(GateState::Verified, "test hardware");
        let tier = classify_trust_tier(
            "privatemode",
            None,
            Some("mesh-cert-key"),
            &gates,
            "verified",
        );
        assert_eq!(tier.as_deref(), Some("tee-only"));
    }

    #[tokio::test]
    async fn per_check_timeout_retains_completed_peer_results() {
        use std::io::{Read as _, Write as _};

        std::env::set_var("ATTESTATION_CHECK_TIMEOUT_SECS", "2");

        let hang_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let hang_addr = hang_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in hang_listener.incoming().take(4).flatten() {
                let mut s = stream;
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                std::thread::sleep(std::time::Duration::from_secs(30));
                let _ = s.flush();
            }
        });

        let ok_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = ok_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        });

        let mut hung = test_target("timeoutfixture", "hung-1");
        hung.check_type = "health".to_string();
        hung.url = format!("http://127.0.0.1:{}/health", hang_addr.port());
        let mut peer = test_target("timeoutfixture", "peer-1");
        peer.check_type = "health".to_string();
        peer.url = format!("http://127.0.0.1:{}/health", ok_addr.port());

        let start = std::time::Instant::now();
        let results = run_all_grouped_with(
            &[hung, peer],
            &Policy::default(),
            |target, policy| async move { run_check(&target, &policy).await },
        )
        .await;
        let elapsed = start.elapsed();

        std::env::remove_var("ATTESTATION_CHECK_TIMEOUT_SECS");

        assert_eq!(results.len(), 2, "both checks must produce a result row");
        let peer_result = results.iter().find(|r| r.id == "peer-1").unwrap();
        assert_eq!(peer_result.status, "failed");
        let hung_result = results.iter().find(|r| r.id == "hung-1").unwrap();
        assert_ne!(
            hung_result.status, "verified",
            "a timed-out check can never report verified"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(20),
            "check deadline ({elapsed:?} elapsed) must bound a hung check"
        );
    }

    #[test]
    fn unbound_app_id_does_not_corroborate_infrastructure() {
        let mut result = dstack_with_verified_tdx();
        result.tee_provider = String::new();
        result.app_id = Some(PHALA_DSTACK_APP_ID.to_string());

        let route = route_from_dstack(&result);

        let confidence = route
            .tee_platform
            .as_ref()
            .map(|party| party.confidence.as_str());
        assert_ne!(
            confidence,
            Some("corroborated"),
            "unbound app_id must not corroborate the TEE platform"
        );
    }

    #[tokio::test]
    async fn completed_checks_survive_a_hung_peer_and_cancellation() {
        let path = std::env::temp_dir().join(format!(
            "attestation-progress-{}-{}.sqlite3",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        let targets = [test_target("fast", "fast-1"), test_target("hung", "hung-1")];
        let mut run = RunResults::from_checks_with_context(
            Vec::new(),
            &Policy::default(),
            &targets,
            &chrono::Utc::now().to_rfc3339(),
        );
        run.set_targets(&targets);
        let run_id = crate::storage::begin_run(&path, &run).unwrap();
        let completed = Arc::new(tokio::sync::Notify::new());
        let completed_for_task = Arc::clone(&completed);
        let task_path = path.clone();
        let task = tokio::spawn(async move {
            let recorded: std::collections::BTreeMap<_, _> = run
                .targets
                .iter()
                .map(|target| ((target.provider.as_str(), target.id.as_str()), target))
                .collect();
            let sink = |progress: RunProgress<'_>| -> anyhow::Result<()> {
                match progress {
                    RunProgress::AttemptUpdated(attempt) => {
                        crate::storage::record_progress(&task_path, run_id, attempt, None)?;
                        if attempt.provider == "fast" && attempt.status == "complete" {
                            completed_for_task.notify_one();
                        }
                    }
                    RunProgress::CheckCompleted { attempt, check } => {
                        let target = recorded
                            .get(&(check.provider.as_str(), check.id.as_str()))
                            .unwrap();
                        crate::storage::record_progress(
                            &task_path,
                            run_id,
                            attempt,
                            Some((check, target)),
                        )?;
                    }
                }
                Ok(())
            };
            let (checks, attempts) = run_all_grouped_with_opts(
                &targets,
                &Policy::default(),
                None,
                Some(&sink),
                |target, _policy| async move {
                    if target.provider == "hung" {
                        std::future::pending::<()>().await;
                    }
                    let mut result = test_result(&target);
                    result.status = "failed".to_string();
                    result.error = Some("Invalid fixture quote".to_string());
                    result
                },
            )
            .await
            .unwrap();
            drop(recorded);
            run.finish(checks, attempts);
            crate::storage::finalize_run(&task_path, run_id, &run).unwrap();
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), completed.notified())
            .await
            .expect("the independent fast provider must finish");
        let conn = rusqlite::Connection::open(&path).unwrap();
        let persisted: i64 = conn.query_row(
            "SELECT COUNT(*) FROM attestation_checks WHERE run_id = ?1 AND provider = 'fast' AND check_id = 'fast-1'",
            [run_id], |row| row.get(0),
        ).unwrap();
        drop(conn);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            persisted, 1,
            "a completed check must be durable before a hung peer or process cancellation"
        );
    }
    fn chutes_evidence_test_server(
        respond: impl Fn(&mut std::net::TcpStream) + Send + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        use std::io::Read as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let paths = Arc::new(Mutex::new(Vec::new()));
        let server_paths = Arc::clone(&paths);
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    break;
                };
                let mut request = [0u8; 8192];
                let _ = stream.read(&mut request);
                let text = String::from_utf8_lossy(&request);
                if let Some(path) = text.split_whitespace().nth(1) {
                    server_paths.lock().unwrap().push(path.to_string());
                }
                respond(&mut stream);
            }
        });
        (format!("http://{addr}"), paths, thread)
    }

    #[tokio::test]
    async fn chutes_evidence_fetch_times_out_on_slow_headers_without_retry() {
        use std::io::Write as _;
        let (base, paths, _server) = chutes_evidence_test_server(|stream| {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let body = "{}";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
        });
        let client = reqwest::Client::new();
        let result = fetch_chutes_evidence(
            &client,
            &base,
            "chute-1",
            "key",
            std::time::Duration::from_millis(50),
            CHUTES_EVIDENCE_MAX_BYTES,
            std::time::Duration::from_millis(10),
        )
        .await;
        match result {
            Err((attempts, _url, ChutesEvidenceFetchError::Transport { retryable, .. })) => {
                assert_eq!(attempts, 1);
                assert!(!retryable, "a timeout must not be retried");
            }
            other => panic!(
                "expected a transport timeout, got success = {}",
                other.is_ok()
            ),
        }
        assert_eq!(paths.lock().unwrap().len(), 1, "timeouts are never retried");
    }

    #[tokio::test]
    async fn chutes_evidence_fetch_times_out_on_slow_body_as_unreachable() {
        use std::io::Write as _;
        let (base, paths, _server) = chutes_evidence_test_server(|stream| {
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{{\"evidence\":"
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
            let _ = write!(stream, "[]}}");
        });
        let client = reqwest::Client::new();
        let result = fetch_chutes_evidence(
            &client,
            &base,
            "chute-1",
            "key",
            std::time::Duration::from_millis(50),
            CHUTES_EVIDENCE_MAX_BYTES,
            std::time::Duration::from_millis(10),
        )
        .await;
        match result {
            Err((attempts, _url, ChutesEvidenceFetchError::Transport { retryable, .. })) => {
                assert_eq!(attempts, 1);
                assert!(!retryable, "mid-body transport errors are not retried");
            }
            other => panic!(
                "expected a mid-body transport timeout, got success = {}",
                other.is_ok()
            ),
        }
        assert_eq!(paths.lock().unwrap().len(), 1, "timeouts are never retried");
    }

    #[tokio::test]
    async fn chutes_evidence_fetch_retries_a_refused_connect_once() {
        let client = reqwest::Client::new();
        let result = fetch_chutes_evidence(
            &client,
            "http://127.0.0.1:1",
            "chute-1",
            "key",
            std::time::Duration::from_secs(5),
            CHUTES_EVIDENCE_MAX_BYTES,
            std::time::Duration::ZERO,
        )
        .await;
        assert!(
            matches!(
                result,
                Err((
                    2,
                    _,
                    ChutesEvidenceFetchError::Transport {
                        retryable: true,
                        ..
                    }
                ))
            ),
            "a refused connect must be retried once, then fail retryable"
        );
    }

    #[tokio::test]
    async fn chutes_evidence_fetch_retries_connect_error_with_fresh_nonce() {
        let urls = Arc::new(Mutex::new(Vec::new()));
        let attempt_urls = Arc::clone(&urls);
        let body = concat!(
            "{\"evidence\":[{\"quote\":\"AAAA\",\"instance_id\":\"inst-1\",",
            "\"certificate\":null,\"gpu_evidence\":[]}]}"
        )
        .as_bytes()
        .to_vec();
        let fetch = match fetch_chutes_evidence_with(
            "http://127.0.0.1:1",
            "chute-1",
            std::time::Duration::ZERO,
            move |url: String| {
                let urls = Arc::clone(&attempt_urls);
                let body = body.clone();
                async move {
                    let n = {
                        let mut seen = urls.lock().unwrap();
                        seen.push(url);
                        seen.len()
                    };
                    if n == 1 {
                        Err(ChutesEvidenceFetchError::Transport {
                            reason: "connect refused".to_string(),
                            retryable: true,
                        })
                    } else {
                        Ok(body)
                    }
                }
            },
        )
        .await
        {
            Ok(fetch) => fetch,
            Err((attempts, _url, _err)) => {
                panic!("the injected retry must succeed, failed after {attempts} attempt(s)")
            }
        };

        assert_eq!(fetch.attempts, 2, "a refused connect is retried once");
        let seen = urls.lock().unwrap();
        assert_eq!(seen.len(), 2, "the injected attempt must run exactly twice");
        assert_ne!(seen[0], seen[1], "each attempt must mint a fresh nonce");
        assert_eq!(fetch.url, seen[1]);
        let nonce = fetch
            .url
            .rsplit("nonce=")
            .next()
            .expect("the fetch URL carries the nonce");
        assert_eq!(fetch.nonce, nonce);
        assert!(
            fetch.nonce.len() == 64 && fetch.nonce.bytes().all(|b| b.is_ascii_hexdigit()),
            "each nonce must be 32 bytes of hex, got: {}",
            fetch.nonce
        );
    }

    #[tokio::test]
    async fn chutes_evidence_fetch_gives_up_after_one_retry() {
        let calls = Arc::new(Mutex::new(0u32));
        let attempt_calls = Arc::clone(&calls);
        let result = fetch_chutes_evidence_with(
            "http://127.0.0.1:1",
            "chute-1",
            std::time::Duration::ZERO,
            move |_url: String| {
                let attempt_calls = Arc::clone(&attempt_calls);
                async move {
                    *attempt_calls.lock().unwrap() += 1;
                    Err(ChutesEvidenceFetchError::Transport {
                        reason: "connect refused".to_string(),
                        retryable: true,
                    })
                }
            },
        )
        .await;
        assert!(
            matches!(
                result,
                Err((
                    2,
                    _,
                    ChutesEvidenceFetchError::Transport {
                        retryable: true,
                        ..
                    }
                ))
            ),
            "a second retryable connect error must fail after exactly two attempts"
        );
        assert_eq!(*calls.lock().unwrap(), 2, "no third attempt may run");
    }

    #[tokio::test]
    async fn chutes_evidence_fetch_does_not_retry_http_errors() {
        use std::io::Write as _;
        let (base, paths, _server) = chutes_evidence_test_server(|stream| {
            let body = "not found";
            let _ = write!(
                stream,
                "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
        });
        let client = reqwest::Client::new();
        let result = fetch_chutes_evidence(
            &client,
            &base,
            "chute-1",
            "key",
            std::time::Duration::from_secs(1),
            CHUTES_EVIDENCE_MAX_BYTES,
            std::time::Duration::from_millis(10),
        )
        .await;
        assert!(
            matches!(
                result,
                Err((1, _, ChutesEvidenceFetchError::Http(status))) if status.as_u16() == 404
            ),
            "a 404 must surface as an HTTP error after exactly one attempt"
        );
        assert_eq!(
            paths.lock().unwrap().len(),
            1,
            "4xx responses are never retried"
        );
    }
    #[tokio::test]
    async fn chutes_evidence_fetch_fails_whole_unparsable_body() {
        use std::io::Write as _;
        let (base, paths, _server) = chutes_evidence_test_server(|stream| {
            let body = "this is not json";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
        });
        let client = reqwest::Client::new();
        let result = fetch_chutes_evidence(
            &client,
            &base,
            "chute-1",
            "key",
            std::time::Duration::from_secs(1),
            CHUTES_EVIDENCE_MAX_BYTES,
            std::time::Duration::from_millis(10),
        )
        .await;
        assert!(
            matches!(result, Err((1, _, ChutesEvidenceFetchError::Decode(_)))),
            "a whole unparsable body must surface as Decode after one attempt"
        );
        assert_eq!(paths.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn chutes_evidence_fetch_rejects_body_over_cap() {
        use std::io::Write as _;
        let oversized = "x".repeat(2048);
        let (base, paths, _server) = chutes_evidence_test_server(move |stream| {
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                oversized.len(),
                oversized
            );
        });
        let client = reqwest::Client::new();
        let result = fetch_chutes_evidence(
            &client,
            &base,
            "chute-1",
            "key",
            std::time::Duration::from_secs(1),
            1024,
            std::time::Duration::from_millis(10),
        )
        .await;
        match result {
            Err((attempts, _url, ChutesEvidenceFetchError::Rejected(_))) => {
                assert_eq!(attempts, 1);
            }
            other => panic!(
                "expected a rejected over-cap body, got success = {}",
                other.is_ok()
            ),
        }
        assert_eq!(paths.lock().unwrap().len(), 1);
    }

    fn provenance_image(
        image: &str,
        basis: Option<crate::ghattest::ProvenanceBasis>,
    ) -> crate::ghattest::ComposeImageProvenance {
        crate::ghattest::ComposeImageProvenance {
            image: image.to_string(),
            basis,
            repository: basis
                .map(|_| "nearai/cvm-compose-files".to_string()),
            commit: basis.map(|_| "ab".repeat(20)),
            workflow: basis.map(|_| {
                "https://github.com/nearai/cvm-compose-files/.github/workflows/publish.yml@refs/heads/main"
                    .to_string()
            }),
            note: None,
            reason: (basis.is_none())
                .then(|| "image is not covered by an attestation rule or a reviewed digest".to_string()),
        }
    }

    fn provenance_report(
        images: Vec<crate::ghattest::ComposeImageProvenance>,
    ) -> crate::ghattest::ComposeImagesProvenance {
        let mut report = crate::ghattest::ComposeImagesProvenance {
            images,
            signed: Vec::new(),
            reviewed_digest: Vec::new(),
            uncovered: Vec::new(),
            all_covered: true,
        };
        for entry in &report.images {
            match entry.basis {
                Some(crate::ghattest::ProvenanceBasis::Signed) => {
                    report.signed.push(entry.image.clone())
                }
                Some(crate::ghattest::ProvenanceBasis::ReviewedDigest) => {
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

    fn covered_provenance() -> crate::ghattest::ComposeImagesProvenance {
        provenance_report(vec![
            provenance_image(
                "nearaidev/vllm@sha256:aa",
                Some(crate::ghattest::ProvenanceBasis::Signed),
            ),
            provenance_image(
                "certbot/dns-cloudflare@sha256:bb",
                Some(crate::ghattest::ProvenanceBasis::ReviewedDigest),
            ),
            provenance_image(
                "nearaidev/sglang@sha256:cc",
                Some(crate::ghattest::ProvenanceBasis::Signed),
            ),
            provenance_image(
                "ghcr.io/astral-sh/uv@sha256:dd",
                Some(crate::ghattest::ProvenanceBasis::Signed),
            ),
        ])
    }

    fn verified_compose_file() -> crate::venice::ActiveComposeFile {
        crate::venice::ActiveComposeFile {
            file: "prod/pack-small-models.yaml".to_string(),
            commit: "ab".repeat(20),
            file_sha256: Some("cd".repeat(32)),
            verified: true,
            images: vec!["nearaidev/sglang@sha256:cc".to_string()],
            unpinned_services: Vec::new(),
            reason: None,
        }
    }

    fn complete_replay(
        files: Vec<crate::venice::ActiveComposeFile>,
    ) -> crate::venice::ComposeFilesReplay {
        crate::venice::ComposeFilesReplay {
            complete: true,
            incomplete_reason: None,
            files,
        }
    }

    fn quote_bound_output() -> CheckOutput {
        CheckOutput {
            status: "partial".to_string(),
            compose_hash_valid: Some(true),
            compose_hash_vs_tcb: Some(true),
            compose_manager_quote_verified: Some(true),
            compose_manager_report_data_bound: Some(true),
            compose_manager_same_td: Some(true),
            compose_images_provenance: Some(covered_provenance()),
            compose_images: Some(vec!["nearaidev/vllm@sha256:aa".to_string()]),
            compose_files: Some(complete_replay(vec![verified_compose_file()])),
            ..CheckOutput::ok("partial")
        }
    }

    #[test]
    fn dstack_source_provenance_verified_when_all_images_covered_and_quote_bound() {
        let mut target = test_target("near", "near-model");
        target.check_type = "near".into();
        target.model = Some("model".into());
        let output = quote_bound_output();
        let gates = derive_verification_gates(&target, &output);
        assert!(
            matches!(gates.source_provenance.state, GateState::Verified),
            "{:?}",
            gates.source_provenance.detail
        );
        let detail = gates.source_provenance.detail.unwrap();
        assert!(
            detail.contains("3 images by signed provenance, 1 by reviewed digest"),
            "{detail}"
        );
    }

    #[test]
    fn dstack_source_provenance_names_uncovered_images() {
        let mut target = test_target("near", "near-model");
        target.check_type = "near".into();
        target.model = Some("model".into());
        let mut output = quote_bound_output();
        output.compose_images_provenance = Some(provenance_report(vec![
            provenance_image(
                "nearaidev/vllm@sha256:aa",
                Some(crate::ghattest::ProvenanceBasis::Signed),
            ),
            provenance_image("nvcr.io/nvidia/k8s/dcgm-exporter@sha256:ee", None),
            provenance_image("privacy-filter", None),
        ]));
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        let detail = gates.source_provenance.detail.unwrap();
        assert!(detail.contains("dcgm-exporter"), "{detail}");
        assert!(detail.contains("privacy-filter"), "{detail}");
        assert!(
            detail.contains("1 image by signed provenance, 0 by reviewed digest"),
            "{detail}"
        );
    }

    #[test]
    fn dstack_source_provenance_not_proven_without_quote_binding() {
        let mut target = test_target("near", "near-model");
        target.check_type = "near".into();
        target.model = Some("model".into());
        let mut output = quote_bound_output();
        output.compose_manager_report_data_bound = Some(false);
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        let detail = gates.source_provenance.detail.unwrap();
        assert!(detail.contains("3 images by signed provenance"), "{detail}");
    }

    #[test]
    fn dstack_source_provenance_not_proven_when_a_compose_file_failed() {
        let mut target = test_target("near", "near-model");
        target.check_type = "near".into();
        target.model = Some("model".into());
        let mut output = quote_bound_output();
        let mut file = verified_compose_file();
        file.verified = false;
        file.reason = Some("compose file hash not recorded".to_string());
        output.compose_files = Some(complete_replay(vec![file]));
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        let detail = gates.source_provenance.detail.unwrap();
        assert!(detail.contains("pack-small-models.yaml"), "{detail}");
    }

    #[test]
    fn dstack_source_provenance_not_proven_when_replay_is_incomplete() {
        let mut target = test_target("near", "near-model");
        target.check_type = "near".into();
        target.model = Some("model".into());
        let mut output = quote_bound_output();
        output.compose_files = Some(crate::venice::ComposeFilesReplay {
            complete: false,
            incomplete_reason: Some(
                "the actions log is not a complete launch history for prod/pack-small-models.yaml"
                    .to_string(),
            ),
            files: vec![verified_compose_file()],
        });
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        let detail = gates.source_provenance.detail.unwrap();
        assert!(detail.contains("pack-small-models.yaml"), "{detail}");
    }

    #[test]
    fn dstack_source_provenance_not_proven_when_no_active_compose_file() {
        let mut target = test_target("near", "near-model");
        target.check_type = "near".into();
        target.model = Some("model".into());
        let mut output = quote_bound_output();
        output.compose_files = Some(crate::venice::ComposeFilesReplay {
            complete: false,
            incomplete_reason: Some(
                "no active compose file was identified from the actions log".to_string(),
            ),
            files: Vec::new(),
        });
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        let detail = gates.source_provenance.detail.unwrap();
        assert!(detail.contains("3 images by signed provenance"), "{detail}");
    }

    #[test]
    fn check_without_compose_manager_attestation_keeps_previous_gate() {
        let mut target = test_target("venice", "venice-model");
        target.check_type = "venice".into();
        target.model = Some("model".into());
        let output = CheckOutput {
            compose_hash_valid: Some(true),
            compose_hash_vs_tcb: Some(true),
            images_verified: Some(true),
            compose_images_provenance: Some(covered_provenance()),
            ..CheckOutput::ok("partial")
        };
        let gates = derive_verification_gates(&target, &output);
        assert!(matches!(
            gates.source_provenance.state,
            GateState::NotProven
        ));
        let detail = gates.source_provenance.detail.unwrap();
        assert!(!detail.contains("images by signed provenance"), "{detail}");
    }
}
