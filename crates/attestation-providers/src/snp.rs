//! AMD SEV-SNP attestation report verification.

use attestation_core::snp as core_snp;
use reqwest::{header::RETRY_AFTER, StatusCode};
use sev::certs::snp::{builtin, ca::Chain as CaChain, Certificate, Chain, Verifiable};
use sev::firmware::guest::AttestationReport;
use sev::parser::ByteParser;
use sev::Generation;

use sha2::Digest;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::error::{RejectedEvidence, VerifyError};
use crate::policy::{SnpPolicy, SnpVariantTcb, POLICY_VERSION};

const SNP_REPORT_SIZE: usize = 1184;
const AMD_KDS_MAX_ATTEMPTS: usize = 4;
const AMD_KDS_MIN_INTERVAL_MS: u64 = 1_500;
const AMD_KDS_MAX_RETRY_DELAY_SECS: u64 = 120;

/// sev 9 ships no Venice ARK/ASK, and a Venice TCB carries no bootloader or microcode SVN.
pub(crate) const VENICE_UNSUPPORTED: &str =
    "AMD Venice reports are not supported by this verifier (no built-in Venice ARK/ASK)";

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct VcekCacheKey {
    product_name: String,
    chip_id: String,
    fmc: Option<u8>,
    bootloader: u8,
    tee: u8,
    snp: u8,
    microcode: u8,
}

#[derive(Default)]
struct VcekCache {
    entries: HashMap<VcekCacheKey, Vec<u8>>,
}

impl VcekCache {
    fn get(&self, key: &VcekCacheKey) -> Option<Vec<u8>> {
        self.entries.get(key).cloned()
    }

    fn insert(&mut self, key: VcekCacheKey, cert: Vec<u8>) {
        self.entries.insert(key, cert);
    }
}

static VCEK_CACHE: OnceLock<Mutex<VcekCache>> = OnceLock::new();
static AMD_KDS_NEXT_REQUEST_AT: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SnpVerificationResult {
    pub chip_id: String,
    pub report_data: String,
    pub measurement: String,
    pub family_id: String,
    pub image_id: String,
    pub generation: String,
    pub current_tcb: String,
    pub reported_tcb: String,
    pub policy_bits: u64,
    pub platform_smt: bool,
    pub platform_tsme: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform_endorsement_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform_endorsement_tag: Option<String>,
    /// Set only when the TCB was credited on Tinfoil's signed `minimum_tcb` rather than an AMD-published minimum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcb_endorsed_minimum: Option<String>,
    pub debug_allowed: bool,
    pub vcek_fingerprint: String,
    pub tcb_not_proven_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcb_out_of_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_rejection: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amd_baseline: Option<AmdBaseline>,
}

/// Informational comparison with AMD's latest published values; never changes a gate, status or trust tier.
/// AMD publishes no current bootloader/tee/fmc value (AMD-SB-3034's Turin values were withdrawn 2026-09-24).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AmdBaseline {
    pub verdict: AmdBaselineVerdict,
    pub generation: String,
    /// `None` for a report without CPUID or an unlisted variant.
    pub variant: Option<String>,
    pub summary: String,
    pub reference_note: String,
    pub tcbs: AmdBaselineTcbs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AmdBaselineVerdict {
    Behind,
    Current,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AmdBaselineTcbs {
    pub current: Vec<AmdBaselineComponent>,
    pub reported: Vec<AmdBaselineComponent>,
    pub committed: Vec<AmdBaselineComponent>,
    pub launch: Vec<AmdBaselineComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AmdBaselineComponent {
    pub component: AmdBaselineComponentKind,
    pub actual: u8,
    /// Highest AMD-published value; `None` when AMD publishes none.
    pub reference: Option<u8>,
    /// The newest bulletin that publishes `reference`.
    pub source: Option<String>,
    pub verdict: AmdBaselineComponentVerdict,
    pub unmet_bulletins: Vec<AmdBaselineUnmet>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AmdBaselineComponentKind {
    Bootloader,
    Tee,
    Snp,
    Microcode,
    /// Turin reports only; omitted, never zeroed, elsewhere.
    Fmc,
}

impl AmdBaselineComponentKind {
    fn label(self) -> &'static str {
        match self {
            Self::Bootloader => "bl",
            Self::Tee => "tee",
            Self::Snp => "snp",
            Self::Microcode => "microcode",
            Self::Fmc => "fmc",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AmdBaselineComponentVerdict {
    AtOrAbove,
    Below,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AmdBaselineUnmet {
    pub bulletin: String,
    pub value: u8,
}

struct AmdReference {
    bulletin: String,
    value: u8,
}

/// "AMD-SB-3038" → 3038; 0 when the id carries no number.
fn bulletin_number(bulletin: &str) -> u64 {
    bulletin
        .rsplit_once('-')
        .and_then(|(_, number)| number.parse().ok())
        .unwrap_or(0)
}

fn appraise_amd_component(
    component: AmdBaselineComponentKind,
    actual: u8,
    references: &[AmdReference],
) -> AmdBaselineComponent {
    let Some(latest) = references.iter().map(|reference| reference.value).max() else {
        return AmdBaselineComponent {
            component,
            actual,
            reference: None,
            source: None,
            verdict: AmdBaselineComponentVerdict::Unknown,
            unmet_bulletins: Vec::new(),
        };
    };
    let source = references
        .iter()
        .filter(|reference| reference.value == latest)
        .max_by_key(|reference| bulletin_number(&reference.bulletin))
        .map(|reference| reference.bulletin.clone());
    let mut unmet_bulletins: Vec<AmdBaselineUnmet> = references
        .iter()
        .filter(|reference| reference.value > actual)
        .map(|reference| AmdBaselineUnmet {
            bulletin: reference.bulletin.clone(),
            value: reference.value,
        })
        .collect();
    unmet_bulletins.sort_by(|a, b| {
        b.value
            .cmp(&a.value)
            .then_with(|| a.bulletin.cmp(&b.bulletin))
    });
    AmdBaselineComponent {
        component,
        actual,
        reference: Some(latest),
        source,
        verdict: if actual >= latest {
            AmdBaselineComponentVerdict::AtOrAbove
        } else {
            AmdBaselineComponentVerdict::Below
        },
        unmet_bulletins,
    }
}

fn amd_baseline_components(
    tcb: &sev::firmware::host::TcbVersion,
    snp_references: &[AmdReference],
    microcode_references: &[AmdReference],
) -> Vec<AmdBaselineComponent> {
    let mut components = vec![
        appraise_amd_component(
            AmdBaselineComponentKind::Bootloader,
            svn(tcb.bootloader),
            &[],
        ),
        appraise_amd_component(AmdBaselineComponentKind::Tee, tcb.tee, &[]),
        appraise_amd_component(AmdBaselineComponentKind::Snp, tcb.snp, snp_references),
        appraise_amd_component(
            AmdBaselineComponentKind::Microcode,
            svn(tcb.microcode),
            microcode_references,
        ),
    ];
    if let Some(fmc) = tcb.fmc {
        components.push(appraise_amd_component(
            AmdBaselineComponentKind::Fmc,
            fmc,
            &[],
        ));
    }
    components
}

/// Enforced minimums (variant table, Turin microcode floor) are reused as references, not duplicated.
fn amd_references(
    report: &AttestationReport,
    policy: &SnpPolicy,
    generation: Generation,
) -> (Vec<AmdReference>, Vec<AmdReference>, Option<String>) {
    let mut snp = policy
        .published_snp_levels
        .iter()
        .filter(|level| level.generation == generation_name(generation))
        .map(|level| AmdReference {
            bulletin: level.bulletin.clone(),
            value: level.snp,
        })
        .collect::<Vec<_>>();
    let mut microcode = Vec::new();
    let mut variant = None;
    match generation {
        Generation::Milan | Generation::Genoa => {
            if let (Some(family), Some(model), Some(stepping)) =
                (report.cpuid_fam_id, report.cpuid_mod_id, report.cpuid_step)
            {
                if let Some(entry) = policy.variant_for(family, model, stepping) {
                    variant = Some(entry.variant.clone());
                    for minimum in &entry.minimums {
                        if let Some(value) = minimum.snp {
                            snp.push(AmdReference {
                                bulletin: minimum.bulletin.clone(),
                                value,
                            });
                        }
                        if let Some(value) = minimum.microcode {
                            microcode.push(AmdReference {
                                bulletin: minimum.bulletin.clone(),
                                value,
                            });
                        }
                    }
                }
            }
        }
        Generation::Turin => {
            if let Some((minimum, name)) = turin_microcode_minimum(report, policy) {
                variant = Some(name.to_string());
                microcode.push(AmdReference {
                    bulletin: "AMD-SB-3027".to_string(),
                    value: minimum,
                });
            }
        }
        // Refused before any TCB is appraised; no references.
        Generation::Venice => {}
    }
    (snp, microcode, variant)
}

fn amd_reference_note(policy: &SnpPolicy) -> String {
    let mut numbers = vec![bulletin_number("AMD-SB-3027")];
    for entry in &policy.variants {
        for minimum in &entry.minimums {
            numbers.push(bulletin_number(&minimum.bulletin));
        }
    }
    for level in &policy.published_snp_levels {
        numbers.push(bulletin_number(&level.bulletin));
    }
    numbers.sort_unstable();
    numbers.dedup();
    let listed = numbers
        .iter()
        .map(|number| number.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "AMD-published TCB values tracked by policy {POLICY_VERSION} (SB-{listed}); \
         AMD publishes none for bootloader/tee/fmc. This is not a CVE mapping."
    )
}

/// sev 9 leaves these `None` only on Venice, which is refused; 0 keeps any minimum check fail-closed.
pub(crate) fn svn(value: Option<u8>) -> u8 {
    value.unwrap_or(0)
}

fn generation_name(generation: Generation) -> &'static str {
    match generation {
        Generation::Milan => "Milan",
        Generation::Genoa => "Genoa",
        Generation::Turin => "Turin",
        Generation::Venice => "Venice",
    }
}

fn amd_baseline(
    report: &AttestationReport,
    policy: &SnpPolicy,
    generation: Generation,
) -> AmdBaseline {
    let (snp_references, microcode_references, variant) =
        amd_references(report, policy, generation);
    let tcbs = AmdBaselineTcbs {
        current: amd_baseline_components(
            &report.current_tcb,
            &snp_references,
            &microcode_references,
        ),
        reported: amd_baseline_components(
            &report.reported_tcb,
            &snp_references,
            &microcode_references,
        ),
        committed: amd_baseline_components(
            &report.committed_tcb,
            &snp_references,
            &microcode_references,
        ),
        launch: amd_baseline_components(&report.launch_tcb, &snp_references, &microcode_references),
    };
    // Spans all four sets: a current TCB at the latest level must not hide another set behind it.
    let sets = [
        ("current", &tcbs.current),
        ("reported", &tcbs.reported),
        ("committed", &tcbs.committed),
        ("launch", &tcbs.launch),
    ];
    let is_below =
        |component: &AmdBaselineComponent| component.verdict == AmdBaselineComponentVerdict::Below;
    let current = &tcbs.current;
    let verdict = if sets.iter().any(|(_, set)| set.iter().any(is_below)) {
        AmdBaselineVerdict::Behind
    } else if sets
        .iter()
        .any(|(_, set)| set.iter().any(|component| component.reference.is_some()))
    {
        AmdBaselineVerdict::Current
    } else {
        AmdBaselineVerdict::Unknown
    };
    let summary = match verdict {
        AmdBaselineVerdict::Behind => {
            let describe = |component: &AmdBaselineComponent| {
                format!(
                    "{} {} < {} ({})",
                    component.component.label(),
                    component.actual,
                    component.reference.unwrap_or_default(),
                    component.source.as_deref().unwrap_or_default()
                )
            };
            // Other sets are named only where they add a shortfall the earlier sets did not.
            let mut parts: Vec<String> = Vec::new();
            let mut named: Vec<String> = Vec::new();
            for (label, set) in sets {
                let behind = set
                    .iter()
                    .filter(|component| is_below(component))
                    .map(describe)
                    .collect::<Vec<_>>();
                let fresh = behind
                    .iter()
                    .filter(|text| !named.contains(text))
                    .cloned()
                    .collect::<Vec<_>>();
                named.extend(behind);
                if fresh.is_empty() {
                    continue;
                }
                let joined = fresh.join(", ");
                parts.push(if label == "current" {
                    joined
                } else {
                    format!("{label} TCB {joined}")
                });
            }
            format!("behind AMD latest: {}", parts.join("; "))
        }
        AmdBaselineVerdict::Current => {
            let unpublished = current
                .iter()
                .filter(|component| component.reference.is_none())
                .map(|component| component.component.label())
                .collect::<Vec<_>>()
                .join("/");
            if unpublished.is_empty() {
                "at or above AMD latest for every published component".to_string()
            } else {
                format!(
                    "at or above AMD latest for every published component \
                     ({unpublished}: AMD publishes no value)"
                )
            }
        }
        AmdBaselineVerdict::Unknown => "no AMD-published reference for this CPU".to_string(),
    };
    AmdBaseline {
        verdict,
        generation: generation_name(generation).to_string(),
        variant,
        summary,
        reference_note: amd_reference_note(policy),
        tcbs,
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedPlatformEndorsements {
    /// `platform-v*` release tag of `tinfoilsh/cvmimage` the signed artifact came from.
    pub tag: String,
    machines: HashMap<String, String>,
    policies: HashMap<String, EndorsedPlatformInfo>,
    /// Only policies whose minimums parsed cleanly; a policy without an entry earns no TCB credit.
    minimum_tcbs: HashMap<String, EndorsedMinimums>,
}

/// Components of `tcb` below `minimum`. A minimum component the report lacks counts as below.
fn endorsed_tcb_unmet(minimum: &EndorsedTcb, tcb: &sev::firmware::host::TcbVersion) -> Vec<String> {
    [
        ("fmc", tcb.fmc, minimum.fmc_spl),
        ("bl", tcb.bootloader, Some(minimum.bl_spl)),
        ("tee", Some(tcb.tee), Some(minimum.tee_spl)),
        ("snp", Some(tcb.snp), Some(minimum.snp_spl)),
        ("ucode", tcb.microcode, Some(minimum.ucode_spl)),
    ]
    .into_iter()
    .filter_map(|(name, reported, minimum)| {
        let minimum = minimum?;
        match reported {
            Some(reported) if reported >= minimum => None,
            Some(reported) => Some(format!("{name}={reported} < {minimum}")),
            None => Some(format!("{name} absent < {minimum}")),
        }
    })
    .collect()
}

pub use attestation_core::snp::{EndorsedMinimums, EndorsedPlatformInfo, EndorsedTcb};

impl VerifiedPlatformEndorsements {
    /// The caller must already have verified the predicate's signature.
    pub fn from_signed_predicate(
        predicate: &serde_json::Value,
        tag: impl Into<String>,
    ) -> Result<Self, VerifyError> {
        let bytes = serde_json::to_vec(predicate).map_err(|e| VerifyError::Decode {
            reason: format!("Invalid platform endorsements predicate: {e}"),
        })?;
        let parsed =
            core_snp::parse_platform_endorsements_predicate(&bytes, tag.into()).map_err(|e| {
                VerifyError::Decode {
                    reason: e.to_string(),
                }
            })?;
        Ok(Self {
            tag: parsed.tag,
            machines: parsed.machines.into_iter().collect(),
            policies: parsed.policies.into_iter().collect(),
            minimum_tcbs: parsed.minimum_tcbs.into_iter().collect(),
        })
    }

    pub fn minimum_tcb(&self, policy_name: &str) -> Option<&EndorsedMinimums> {
        self.minimum_tcbs.get(policy_name)
    }

    pub fn machine_count(&self) -> usize {
        self.machines.len()
    }

    pub fn expected_platform_info(
        &self,
        chip_id_hex: &str,
    ) -> Option<(&str, &EndorsedPlatformInfo)> {
        let policy_name = self.machines.get(chip_id_hex)?;
        let info = self.policies.get(policy_name)?;
        Some((policy_name.as_str(), info))
    }
}

#[derive(Debug, Clone)]
pub enum PlatformEndorsement {
    NotApplicable,
    Verified(Arc<VerifiedPlatformEndorsements>),
    Unavailable { reason: String },
}

/// Only the bits the endorsed policy lists are compared; unlisted bits are unconstrained.
fn platform_info_mismatches(
    report: &AttestationReport,
    expected: &EndorsedPlatformInfo,
) -> Vec<String> {
    core_snp::endorsed_platform_info_mismatches(u64::from(report.plat_info), expected)
}

pub fn parse_report(bytes: &[u8]) -> Result<AttestationReport, VerifyError> {
    if bytes.len() != SNP_REPORT_SIZE {
        return Err(VerifyError::SnpReport {
            reason: format!(
                "Wrong SNP report size: {} (expected {})",
                bytes.len(),
                SNP_REPORT_SIZE
            ),
        });
    }
    AttestationReport::from_bytes(bytes).map_err(|e| VerifyError::SnpReport {
        reason: format!("Invalid SNP report: {}", e),
    })
}

pub async fn verify_snp_report(
    report_bytes: &[u8],
    vcek_der: Option<&[u8]>,
    backend_id: &str,
    policy: &SnpPolicy,
    embedded_crls: Option<&[Vec<u8>]>,
    endorsement: PlatformEndorsement,
) -> Result<SnpVerificationResult, VerifyError> {
    crate::evidence::record_bytes(
        "sev-snp-report",
        "application/vnd.amd.sev-snp.report",
        None,
        report_bytes,
        std::collections::BTreeMap::from([("backend_id".to_string(), backend_id.to_string())]),
    );
    let report = parse_report(report_bytes)?;

    let generation = match (report.cpuid_fam_id, report.cpuid_mod_id) {
        (Some(family), Some(model)) => {
            Generation::identify_cpu(family, model).map_err(|e| VerifyError::SnpReport {
                reason: format!(
                    "Unknown AMD CPU gen family={:#x} model={:#x}: {}",
                    family, model, e
                ),
            })?
        }
        _ => Generation::Genoa,
    };

    let product_name = match generation {
        Generation::Milan => "Milan",
        Generation::Genoa => "Genoa",
        Generation::Turin => "Turin",
        Generation::Venice => "Venice",
    };

    let (ark_pem, ask_pem): (&[u8], &[u8]) = match generation {
        Generation::Milan => (builtin::milan::ARK, builtin::milan::ASK),
        Generation::Genoa => (builtin::genoa::ARK, builtin::genoa::ASK),
        Generation::Turin => (builtin::turin::ARK, builtin::turin::ASK),
        Generation::Venice => {
            return Err(VerifyError::SnpReport {
                reason: VENICE_UNSUPPORTED.to_string(),
            })
        }
    };
    let ca_chain = CaChain::from_pem(ark_pem, ask_pem).map_err(|e| VerifyError::SnpReport {
        reason: format!("Invalid AMD CA chain: {}", e),
    })?;

    let provider_supplied_vcek = vcek_der.is_some();
    let vcek_source_url = (!provider_supplied_vcek).then(|| {
        let key = vcek_cache_key(product_name, &report);
        vcek_kds_url(product_name, &report, &key)
    });
    let vcek_der: std::borrow::Cow<'_, [u8]> = match vcek_der {
        Some(der) => std::borrow::Cow::Borrowed(der),
        None => {
            std::borrow::Cow::Owned(fetch_vcek_from_kds(product_name, &report, backend_id).await?)
        }
    };
    crate::evidence::record_bytes(
        "amd-vcek-certificate",
        "application/pkix-cert",
        vcek_source_url.as_deref(),
        &vcek_der,
        std::collections::BTreeMap::from([
            ("backend_id".to_string(), backend_id.to_string()),
            ("product".to_string(), product_name.to_string()),
            (
                "source".to_string(),
                if provider_supplied_vcek {
                    "provider-bundle".to_string()
                } else {
                    "amd-kds".to_string()
                },
            ),
        ]),
    );
    // Authenticate before appraising policy: a policy rejection is published with the
    // evidence it rejected, so that evidence must be genuine.
    verify_snp_signature(&ca_chain, &report, &vcek_der)?;
    validate_snp_endorsement(
        &ca_chain,
        &report,
        &vcek_der,
        product_name,
        backend_id,
        embedded_crls,
    )
    .await?;

    let chip_id_hex = hex::encode(report.chip_id);
    let mut result = SnpVerificationResult {
        chip_id: chip_id_hex,
        report_data: hex::encode(&report.report_data[..64]),
        measurement: hex::encode(report.measurement),
        family_id: hex::encode(report.family_id),
        image_id: hex::encode(report.image_id),
        generation: product_name.to_string(),
        current_tcb: crate::privatemode_sdk::describe_tcb(
            &crate::privatemode_sdk::TcbParts::from_sev(report.current_tcb),
        ),
        reported_tcb: crate::privatemode_sdk::describe_tcb(
            &crate::privatemode_sdk::TcbParts::from_sev(report.reported_tcb),
        ),
        policy_bits: u64::from(report.policy),
        platform_smt: report.plat_info.smt_enabled(),
        platform_tsme: report.plat_info.tsme_enabled(),
        platform_endorsement_policy: None,
        platform_endorsement_tag: None,
        tcb_endorsed_minimum: None,
        debug_allowed: report.policy.debug_allowed(),
        vcek_fingerprint: hex::encode(sha2::Sha256::digest(&vcek_der)),
        tcb_not_proven_reason: None,
        tcb_out_of_date: None,
        policy_rejection: None,
        // Computed before check_snp_policy so rejected evidence carries it too.
        amd_baseline: Some(amd_baseline(&report, policy, generation)),
    };
    match check_snp_policy(&report, policy, Some(generation), endorsement.clone()) {
        Ok(appraisal) => {
            result.platform_endorsement_policy = appraisal.endorsed_policy.clone();
            if result.platform_endorsement_policy.is_some() {
                if let PlatformEndorsement::Verified(endorsements) = endorsement {
                    result.platform_endorsement_tag = Some(endorsements.tag.clone());
                }
            }
            result.tcb_endorsed_minimum = appraisal.endorsed_minimum;
            result.tcb_not_proven_reason = appraisal.not_proven;
            result.tcb_out_of_date = appraisal.out_of_date;
            Ok(result)
        }
        Err(VerifyError::Policy { reason }) => {
            result.policy_rejection = Some(reason.clone());
            Err(VerifyError::PolicyRejected {
                reason,
                evidence: Box::new(RejectedEvidence::Snp(result)),
            })
        }
        Err(other) => Err(other),
    }
}

fn verify_snp_signature(
    ca_chain: &CaChain,
    report: &AttestationReport,
    vcek_der: &[u8],
) -> Result<(), VerifyError> {
    let vcek = Certificate::from_der(vcek_der).map_err(|e| VerifyError::SnpReport {
        reason: format!("Invalid VCEK certificate: {}", e),
    })?;
    let chain = Chain {
        ca: ca_chain.clone(),
        vek: vcek,
    };
    (&chain, report)
        .verify()
        .map_err(|e| VerifyError::SnpReport {
            reason: format!("SNP signature verification failed: {}", e),
        })
}

/// The `sev` crate's `Chain::verify` checks signatures only. Validity windows, CA constraints,
/// HWID and TCB binding and revocation are checked here.
async fn validate_snp_endorsement(
    ca_chain: &CaChain,
    report: &AttestationReport,
    vcek_der: &[u8],
    product_name: &str,
    backend_id: &str,
    embedded_crls: Option<&[Vec<u8>]>,
) -> Result<(), VerifyError> {
    let ark_der = ca_chain
        .ark
        .to_der()
        .map_err(|e| VerifyError::Certificate {
            reason: format!("builtin ARK DER encode failed: {e}"),
        })?;
    let ask_der = ca_chain
        .ask
        .to_der()
        .map_err(|e| VerifyError::Certificate {
            reason: format!("builtin ASK DER encode failed: {e}"),
        })?;
    check_snp_endorsement_der(&ark_der, &ask_der, vcek_der, report)?;

    match embedded_crls {
        Some(blobs) => {
            let mut has_current_ark_crl = false;
            for blob in blobs {
                has_current_ark_crl |= check_embedded_crl_der(blob, &ark_der, &ask_der, vcek_der)?;
            }
            if has_current_ark_crl {
                Ok(())
            } else {
                enforce_amd_crl(product_name, &ark_der, &ask_der, vcek_der, backend_id).await
            }
        }
        None => enforce_amd_crl(product_name, &ark_der, &ask_der, vcek_der, backend_id).await,
    }
}

/// Returns false when the blob is not a current CRL issued by the ARK; the caller must then
/// enforce the KDS CRL.
fn check_embedded_crl_der(
    blob: &[u8],
    ark_der: &[u8],
    ask_der: &[u8],
    vcek_der: &[u8],
) -> Result<bool, VerifyError> {
    let Ok((_, crl)) = x509_parser::parse_x509_crl(blob) else {
        return Ok(false); // extras also contains non-CRL collateral
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let next_update_fresh = match crl.next_update() {
        Some(next) => next.timestamp() >= now,
        None => false,
    };
    if !next_update_fresh || crl.last_update().timestamp() > now {
        return Ok(false);
    }
    let (_, ark_cert) =
        x509_parser::parse_x509_certificate(ark_der).map_err(|e| VerifyError::Certificate {
            reason: format!("ARK parse failed for embedded CRL check: {e}"),
        })?;
    if crl.issuer() != ark_cert.subject() {
        return Ok(false);
    }
    crl.verify_signature(ark_cert.public_key())
        .map_err(|e| VerifyError::Certificate {
            reason: format!("embedded CRL signature does not verify under ARK: {e}"),
        })?;
    for der in [ark_der, ask_der, vcek_der] {
        let (_, cert) =
            x509_parser::parse_x509_certificate(der).map_err(|e| VerifyError::Certificate {
                reason: format!("chain cert parse failed during embedded CRL check: {e}"),
            })?;
        if cert.issuer() == crl.issuer()
            && crl
                .iter_revoked_certificates()
                .any(|rc| rc.raw_serial() == cert.raw_serial())
        {
            return Err(VerifyError::Certificate {
                reason: "embedded CRL revokes a certificate in the attestation chain".to_string(),
            });
        }
    }
    Ok(true)
}

fn check_snp_endorsement_der(
    ark_der: &[u8],
    ask_der: &[u8],
    vcek_der: &[u8],
    report: &AttestationReport,
) -> Result<(), VerifyError> {
    use crate::privatemode_sdk::{describe_tcb, tcb_eq, tcb_le, vcek_hwid, vcek_tcb, TcbParts};

    let (_, ark_cert) =
        x509_parser::parse_x509_certificate(ark_der).map_err(|e| VerifyError::Certificate {
            reason: format!("ARK parse failed: {e}"),
        })?;
    let (_, ask_cert) =
        x509_parser::parse_x509_certificate(ask_der).map_err(|e| VerifyError::Certificate {
            reason: format!("ASK parse failed: {e}"),
        })?;
    let (_, vcek_cert) =
        x509_parser::parse_x509_certificate(vcek_der).map_err(|e| VerifyError::Certificate {
            reason: format!("VCEK parse failed: {e}"),
        })?;

    let now = x509_parser::time::ASN1Time::now();
    for (name, cert) in [("ARK", &ark_cert), ("ASK", &ask_cert), ("VCEK", &vcek_cert)] {
        if !(cert.validity().not_before <= now && now <= cert.validity().not_after) {
            return Err(VerifyError::Certificate {
                reason: format!(
                    "{name} is outside its validity window ({}..{})",
                    cert.validity().not_before,
                    cert.validity().not_after
                ),
            });
        }
    }
    for (name, cert) in [("ARK", &ark_cert), ("ASK", &ask_cert)] {
        let constraints = cert
            .basic_constraints()
            .map_err(|error| VerifyError::Certificate {
                reason: format!("{name} basic constraints are invalid: {error}"),
            })?;
        let is_ca = constraints.as_ref().is_some_and(|value| value.value.ca);
        if !is_ca {
            return Err(VerifyError::Certificate {
                reason: format!("{name} is not a CA certificate"),
            });
        }
        if constraints
            .as_ref()
            .and_then(|value| value.value.path_len_constraint)
            .is_some_and(|limit| name == "ARK" && limit < 1)
        {
            return Err(VerifyError::Certificate {
                reason: format!("{name} path length excludes the ASK"),
            });
        }
        let usage = cert.key_usage().map_err(|error| VerifyError::Certificate {
            reason: format!("{name} key usage is invalid: {error}"),
        })?;
        if usage.is_some_and(|value| !value.value.key_cert_sign()) {
            return Err(VerifyError::Certificate {
                reason: format!("{name} cannot sign certificates"),
            });
        }
    }
    let vcek_ca = vcek_cert
        .basic_constraints()
        .map_err(|error| VerifyError::Certificate {
            reason: format!("VCEK basic constraints are invalid: {error}"),
        })?
        .is_some_and(|value| value.value.ca);
    if vcek_ca {
        return Err(VerifyError::Certificate {
            reason: "VCEK must be a leaf (ca:false)".to_string(),
        });
    }
    let usage = vcek_cert
        .key_usage()
        .map_err(|error| VerifyError::Certificate {
            reason: format!("VCEK key usage is invalid: {error}"),
        })?;
    if usage.is_some_and(|value| !value.value.digital_signature()) {
        return Err(VerifyError::Certificate {
            reason: "VCEK cannot sign reports".to_string(),
        });
    }
    // The `sev` crate's verify() checks signatures, not issuer and subject names.
    if ask_cert.issuer() != ark_cert.subject() {
        return Err(VerifyError::Certificate {
            reason: "ASK issuer does not match the pinned ARK subject".to_string(),
        });
    }
    if vcek_cert.issuer() != ask_cert.subject() {
        return Err(VerifyError::Certificate {
            reason: "VCEK issuer does not match the pinned ASK subject".to_string(),
        });
    }

    // Turin VCEKs carry only the leading 8 bytes of the chip id, so only the prefix the
    // certificate commits to is compared. `vcek_hwid` returns 64 or 8 bytes, nothing else.
    let hwid = vcek_hwid(&vcek_cert).ok_or_else(|| VerifyError::Certificate {
        reason: "VCEK HWID extension missing or malformed".to_string(),
    })?;
    if hwid[..] != report.chip_id[..hwid.len()] {
        return Err(VerifyError::Policy {
            reason: "report chip_id does not match VCEK HWID extension".to_string(),
        });
    }

    let cert_tcb = vcek_tcb(&vcek_cert).ok_or_else(|| VerifyError::Certificate {
        reason: "VCEK TCB extensions missing or malformed".to_string(),
    })?;
    let reported = TcbParts::from_sev(report.reported_tcb);
    let current = TcbParts::from_sev(report.current_tcb);
    if !tcb_eq(&reported, &cert_tcb) {
        return Err(VerifyError::Policy {
            reason: format!(
                "reported TCB {} does not match VCEK cert TCB {}",
                describe_tcb(&reported),
                describe_tcb(&cert_tcb)
            ),
        });
    }
    if !tcb_le(&cert_tcb, &current) {
        return Err(VerifyError::Policy {
            reason: format!(
                "VCEK cert TCB {} exceeds current TCB {}",
                describe_tcb(&cert_tcb),
                describe_tcb(&current)
            ),
        });
    }
    Ok(())
}

async fn enforce_amd_crl(
    product_name: &str,
    ark_der: &[u8],
    ask_der: &[u8],
    vcek_der: &[u8],
    backend_id: &str,
) -> Result<(), VerifyError> {
    let url = format!("https://kdsintf.amd.com/vcek/v1/{product_name}/crl");
    let crl_der = match fetch_amd_crl(&url, backend_id).await {
        Ok(der) => der,
        Err(fetch_err) => match cached_unexpired_crl(product_name) {
            Some(der) => der,
            None => return Err(fetch_err),
        },
    };
    let next_update_unix = check_amd_crl_der(&crl_der, ark_der, ask_der, vcek_der)?;
    cache_crl(product_name, &crl_der, next_update_unix);
    Ok(())
}

/// Returns the CRL's `nextUpdate` as a unix timestamp.
fn check_amd_crl_der(
    crl_der: &[u8],
    ark_der: &[u8],
    ask_der: &[u8],
    vcek_der: &[u8],
) -> Result<i64, VerifyError> {
    let (_, crl) = x509_parser::parse_x509_crl(crl_der).map_err(|e| VerifyError::Certificate {
        reason: format!("AMD KDS CRL is not a parseable X.509 CRL: {e}"),
    })?;
    let (_, ark_cert) =
        x509_parser::parse_x509_certificate(ark_der).map_err(|e| VerifyError::Certificate {
            reason: format!("ARK parse failed for CRL check: {e}"),
        })?;
    let (_, ask_cert) =
        x509_parser::parse_x509_certificate(ask_der).map_err(|e| VerifyError::Certificate {
            reason: format!("ASK parse failed for CRL check: {e}"),
        })?;
    let (_, vcek_cert) =
        x509_parser::parse_x509_certificate(vcek_der).map_err(|e| VerifyError::Certificate {
            reason: format!("VCEK parse failed for CRL check: {e}"),
        })?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let next_update = crl.next_update().ok_or_else(|| VerifyError::Collateral {
        reason: "AMD KDS CRL carries no nextUpdate".to_string(),
    })?;
    if next_update.timestamp() < now {
        return Err(VerifyError::Collateral {
            reason: format!("AMD KDS CRL is stale (nextUpdate {next_update})"),
        });
    }
    if crl.last_update().timestamp() > now
        || next_update.timestamp() < crl.last_update().timestamp()
    {
        return Err(VerifyError::Collateral {
            reason: "AMD KDS CRL is not currently valid".to_string(),
        });
    }
    if crl.issuer() != ark_cert.subject() {
        return Err(VerifyError::Certificate {
            reason: format!(
                "AMD KDS CRL issuer {} does not match the chain ARK",
                crl.issuer()
            ),
        });
    }
    crl.verify_signature(ark_cert.public_key())
        .map_err(|e| VerifyError::Certificate {
            reason: format!("AMD KDS CRL signature does not verify under ARK: {e}"),
        })?;
    for cert in [&ark_cert, &ask_cert, &vcek_cert] {
        if cert.issuer() == crl.issuer()
            && crl
                .iter_revoked_certificates()
                .any(|rc| rc.raw_serial() == cert.raw_serial())
        {
            return Err(VerifyError::Certificate {
                reason: "AMD KDS CRL revokes a certificate in the attestation chain".to_string(),
            });
        }
    }
    Ok(next_update.timestamp())
}

fn amd_kds_client() -> Result<reqwest::Client, VerifyError> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // Never follow redirects off the pinned KDS origin.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VerifyError::Network {
            reason: e.to_string(),
        })
}

async fn read_vcek(response: reqwest::Response) -> Result<Vec<u8>, VerifyError> {
    crate::evidence::bounded_response_body(response, 16 * 1024)
        .await
        .map_err(|e| VerifyError::Network {
            reason: format!("Failed to read VCEK: {}", e),
        })
}

async fn fetch_amd_crl(url: &str, backend_id: &str) -> Result<Vec<u8>, VerifyError> {
    throttle_amd_kds_request().await;
    let client = amd_kds_client()?;
    log::info!("[snp] Fetching AMD KDS CRL for {}", backend_id);
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| VerifyError::Collateral {
            reason: format!("AMD KDS CRL request failed: {e}"),
        })?;
    if !resp.status().is_success() {
        return Err(VerifyError::Collateral {
            reason: format!("AMD KDS CRL returned HTTP {}", resp.status()),
        });
    }
    let body = crate::evidence::bounded_response_body(resp, 256 * 1024)
        .await
        .map_err(|e| VerifyError::Collateral {
            reason: format!("failed to read AMD KDS CRL: {e}"),
        })?;
    crate::evidence::record_bytes(
        "amd-crl",
        "application/pkix-crl",
        Some(url),
        &body,
        std::collections::BTreeMap::from([("backend_id".to_string(), backend_id.to_string())]),
    );
    Ok(body)
}

struct CrlCacheEntry {
    der: Vec<u8>,
    next_update_unix: i64,
}

static CRL_CACHE: std::sync::LazyLock<Mutex<HashMap<String, CrlCacheEntry>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn cached_unexpired_crl(product_name: &str) -> Option<Vec<u8>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    CRL_CACHE
        .lock()
        .expect("CRL cache mutex poisoned")
        .get(product_name)
        .filter(|entry| entry.next_update_unix >= now)
        .map(|entry| entry.der.clone())
}

fn cache_crl(product_name: &str, der: &[u8], next_update_unix: i64) {
    CRL_CACHE.lock().expect("CRL cache mutex poisoned").insert(
        product_name.to_string(),
        CrlCacheEntry {
            der: der.to_vec(),
            next_update_unix,
        },
    );
}

async fn fetch_vcek_from_kds(
    product_name: &str,
    report: &AttestationReport,
    backend_id: &str,
) -> Result<Vec<u8>, VerifyError> {
    let key = vcek_cache_key(product_name, report);
    if let Some(cached) = cached_vcek(&key) {
        log::info!(
            "[snp] Reusing cached AMD KDS VCEK for {} chip={}",
            backend_id,
            &key.chip_id[..16.min(key.chip_id.len())]
        );
        return Ok(cached);
    }

    let vcek = fetch_vcek_from_kds_uncached(product_name, report, backend_id, &key).await?;
    cache_vcek(key, vcek.clone());
    Ok(vcek)
}

async fn fetch_vcek_from_kds_uncached(
    product_name: &str,
    report: &AttestationReport,
    backend_id: &str,
    key: &VcekCacheKey,
) -> Result<Vec<u8>, VerifyError> {
    let url = vcek_kds_url(product_name, report, key);

    log::info!(
        "[snp] Fetching VCEK from AMD KDS for {} chip={}",
        backend_id,
        &key.chip_id[..16.min(key.chip_id.len())]
    );

    let client = amd_kds_client()?;

    let mut last_error = String::new();
    for attempt in 0..AMD_KDS_MAX_ATTEMPTS {
        throttle_amd_kds_request().await;

        let response = match client.get(&url).send().await {
            Ok(response) => response,
            Err(e) => {
                last_error = format!("AMD KDS request failed: {}", e);
                if attempt + 1 < AMD_KDS_MAX_ATTEMPTS {
                    let delay = exponential_retry_delay_secs(2, attempt);
                    log::warn!("[snp] {}; retrying in {}s", last_error, delay.as_secs());
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Err(VerifyError::Network { reason: last_error });
            }
        };

        if response.status().is_success() {
            return read_vcek(response).await;
        }

        let status = response.status();
        let headers = response.headers().clone();
        let retry_after = headers
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_retry_after_seconds);
        let body = crate::evidence::bounded_response_body(response, 256 * 1024)
            .await
            .unwrap_or_default();
        crate::evidence::record_http_response(
            "vendor-collateral-error-response",
            &url,
            status.as_u16(),
            &headers,
            &body,
        );
        let body = String::from_utf8_lossy(&body);
        let excerpt = body.chars().take(200).collect::<String>();
        last_error = format!(
            "AMD KDS returned HTTP {}{}",
            status,
            if excerpt.is_empty() {
                String::new()
            } else {
                format!(": {}", excerpt)
            }
        );

        if attempt + 1 < AMD_KDS_MAX_ATTEMPTS {
            if let Some(delay) = kds_retry_delay(status, retry_after, attempt) {
                log::warn!("[snp] {}; retrying in {}s", last_error, delay.as_secs());
                tokio::time::sleep(delay).await;
                continue;
            }
        }

        return Err(VerifyError::Collateral { reason: last_error });
    }

    Err(VerifyError::Collateral { reason: last_error })
}

/// Turin KDS takes only the first 8 bytes (16 hex) of the chip id as hwID and requires
/// `fmcSPL`. Milan and Genoa use the full 64-byte hwID and four SPLs.
fn is_turin_product(product_name: &str) -> bool {
    product_name.eq_ignore_ascii_case("Turin")
}

fn vcek_kds_url(product_name: &str, report: &AttestationReport, key: &VcekCacheKey) -> String {
    if is_turin_product(product_name) {
        let chip_id = key.chip_id.chars().take(16).collect::<String>();
        return format!(
            "https://kdsintf.amd.com/vcek/v1/{}/{}?fmcSPL={}&blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
            product_name,
            chip_id,
            key.fmc.unwrap_or(0),
            svn(report.reported_tcb.bootloader),
            report.reported_tcb.tee,
            report.reported_tcb.snp,
            svn(report.reported_tcb.microcode)
        );
    }
    format!(
        "https://kdsintf.amd.com/vcek/v1/{}/{}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
        product_name,
        key.chip_id,
        svn(report.reported_tcb.bootloader),
        report.reported_tcb.tee,
        report.reported_tcb.snp,
        svn(report.reported_tcb.microcode)
    )
}

fn vcek_cache_key(product_name: &str, report: &AttestationReport) -> VcekCacheKey {
    VcekCacheKey {
        product_name: product_name.to_string(),
        chip_id: if is_turin_product(product_name) {
            hex::encode(&report.chip_id[..8])
        } else {
            hex::encode(report.chip_id)
        },
        fmc: if is_turin_product(product_name) {
            report.reported_tcb.fmc
        } else {
            None
        },
        bootloader: svn(report.reported_tcb.bootloader),
        tee: report.reported_tcb.tee,
        snp: report.reported_tcb.snp,
        microcode: svn(report.reported_tcb.microcode),
    }
}

fn cached_vcek(key: &VcekCacheKey) -> Option<Vec<u8>> {
    vcek_cache()
        .lock()
        .expect("VCEK cache mutex poisoned")
        .get(key)
}

fn cache_vcek(key: VcekCacheKey, cert: Vec<u8>) {
    vcek_cache()
        .lock()
        .expect("VCEK cache mutex poisoned")
        .insert(key, cert);
}

fn vcek_cache() -> &'static Mutex<VcekCache> {
    VCEK_CACHE.get_or_init(|| Mutex::new(VcekCache::default()))
}

async fn throttle_amd_kds_request() {
    let delay = reserve_amd_kds_request_slot(Instant::now());
    if delay > Duration::ZERO {
        tokio::time::sleep(delay).await;
    }
}

fn reserve_amd_kds_request_slot(now: Instant) -> Duration {
    let mut next_request_at = AMD_KDS_NEXT_REQUEST_AT
        .get_or_init(|| Mutex::new(None))
        .lock()
        .expect("AMD KDS throttle mutex poisoned");
    let scheduled = next_request_at.filter(|next| *next > now).unwrap_or(now);
    *next_request_at = Some(scheduled + Duration::from_millis(AMD_KDS_MIN_INTERVAL_MS));
    scheduled.saturating_duration_since(now)
}

fn kds_retry_delay(
    status: StatusCode,
    retry_after: Option<Duration>,
    attempt: usize,
) -> Option<Duration> {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return Some(retry_after.unwrap_or_else(|| exponential_retry_delay_secs(5, attempt)));
    }
    if status.is_server_error() {
        return Some(exponential_retry_delay_secs(2, attempt));
    }
    None
}

fn exponential_retry_delay_secs(base_secs: u64, attempt: usize) -> Duration {
    let multiplier = 1_u64 << attempt.min(4);
    Duration::from_secs((base_secs * multiplier).min(AMD_KDS_MAX_RETRY_DELAY_SECS))
}

fn parse_retry_after_seconds(value: &str) -> Option<Duration> {
    let seconds = value.trim().parse::<u64>().ok()?;
    Some(Duration::from_secs(
        seconds.min(AMD_KDS_MAX_RETRY_DELAY_SECS),
    ))
}

/// Turin variants by CPUID model and stepping, from AMD-SB-3027 (rev 2026-02-27). AMD publishes
/// no microcode minimum for any other Turin variant.
fn turin_microcode_minimum(
    report: &AttestationReport,
    policy: &SnpPolicy,
) -> Option<(u8, &'static str)> {
    match (report.cpuid_mod_id, report.cpuid_step) {
        (Some(0x02), Some(1)) => Some((policy.turin.c1_minimum_microcode, "Turin C1")),
        (Some(0x10) | Some(0x11), _) => {
            Some((policy.turin.dense_b0_minimum_microcode, "Turin Dense B0"))
        }
        _ => None,
    }
}

fn turin_tcb_not_proven_reason(report: &AttestationReport, microcode_unknown: bool) -> String {
    let mut reason = String::new();
    if microcode_unknown {
        reason.push_str(&format!(
            "Turin microcode minimum unknown for family={:#04x} model={:#04x} stepping={} \
             (AMD-SB-3027 publishes Turin C1 and Turin Dense B0 values only); ",
            report.cpuid_fam_id.unwrap_or(0),
            report.cpuid_mod_id.unwrap_or(0),
            report
                .cpuid_step
                .map(|step| step.to_string())
                .unwrap_or_else(|| "absent".to_string()),
        ));
    }
    reason.push_str(
        "no Turin bootloader/TEE/SNP/FMC minimum is enforced \
         (AMD-SB-3034 values withdrawn 2026-09-24; AMD's 2026 SNP firmware values \
         are not adopted by this policy yet); TCB not proven",
    );
    reason
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SnpTcbAppraisal {
    pub not_proven: Option<String>,
    pub out_of_date: Option<String>,
    pub endorsed_minimum: Option<String>,
    pub endorsed_policy: Option<String>,
}

fn check_turin_tcb(report: &AttestationReport, policy: &SnpPolicy) -> SnpTcbAppraisal {
    match turin_microcode_minimum(report, policy) {
        Some((minimum, variant)) => {
            let out_of_date = [
                ("Current", report.current_tcb),
                ("Reported", report.reported_tcb),
            ]
            .into_iter()
            .find(|(_, tcb)| svn(tcb.microcode) < minimum)
            .map(|(label, tcb)| {
                format!(
                    "{label} TCB below minimum: bl={} tee={} snp={} ucode={} \
                     ({variant} microcode minimum {minimum:#04x} per AMD-SB-3027, \
                     rated Low by AMD)",
                    svn(tcb.bootloader),
                    tcb.tee,
                    tcb.snp,
                    svn(tcb.microcode),
                )
            });
            SnpTcbAppraisal {
                not_proven: Some(turin_tcb_not_proven_reason(report, false)),
                out_of_date,
                endorsed_policy: None,
                endorsed_minimum: None,
            }
        }
        None => SnpTcbAppraisal {
            not_proven: Some(turin_tcb_not_proven_reason(report, true)),
            out_of_date: None,
            endorsed_policy: None,
            endorsed_minimum: None,
        },
    }
}

fn unmet_bulletins(tcb: &sev::firmware::host::TcbVersion, entry: &SnpVariantTcb) -> Vec<String> {
    entry
        .minimums
        .iter()
        .filter_map(|minimum| {
            let mut gaps = Vec::new();
            if minimum.snp.is_some_and(|floor| tcb.snp < floor) {
                gaps.push(format!("snp >= {:#04x}", minimum.snp.unwrap_or_default()));
            }
            if minimum
                .microcode
                .is_some_and(|floor| svn(tcb.microcode) < floor)
            {
                gaps.push(format!(
                    "microcode >= {:#04x}",
                    minimum.microcode.unwrap_or_default()
                ));
            }
            (!gaps.is_empty()).then(|| {
                format!(
                    "{} ({}) requires {}",
                    minimum.bulletin,
                    minimum.severity,
                    gaps.join(" and ")
                )
            })
        })
        .collect()
}

fn check_variant_tcb(report: &AttestationReport, policy: &SnpPolicy) -> SnpTcbAppraisal {
    let entry = match (report.cpuid_fam_id, report.cpuid_mod_id, report.cpuid_step) {
        (Some(family), Some(model), Some(stepping)) => policy.variant_for(family, model, stepping),
        _ => None,
    };
    let Some(entry) = entry else {
        let field = |value: Option<u8>, hex: bool| match value {
            Some(value) if hex => format!("{value:#04x}"),
            Some(value) => value.to_string(),
            None => "absent".to_string(),
        };
        return SnpTcbAppraisal {
            not_proven: Some(format!(
                "No AMD-published TCB minimum is configured for CPUID family={} model={} \
                 stepping={}; TCB not proven",
                field(report.cpuid_fam_id, true),
                field(report.cpuid_mod_id, true),
                field(report.cpuid_step, false),
            )),
            out_of_date: None,
            endorsed_policy: None,
            endorsed_minimum: None,
        };
    };
    let out_of_date = [
        ("current", report.current_tcb),
        ("reported", report.reported_tcb),
    ]
    .into_iter()
    .find_map(|(label, tcb)| {
        let unmet = unmet_bulletins(&tcb, entry);
        (!unmet.is_empty()).then(|| {
            // No ';' inside this reason: callers join reasons with "; ".
            format!(
                "{} platform TCB is below the AMD-published minimum: {} ({label} TCB reports \
                 snp={:#04x} microcode={:#04x}, bl={} tee={})",
                entry.variant,
                unmet.join(", "),
                tcb.snp,
                svn(tcb.microcode),
                svn(tcb.bootloader),
                tcb.tee,
            )
        })
    });
    SnpTcbAppraisal {
        not_proven: None,
        out_of_date,
        endorsed_policy: None,
        endorsed_minimum: None,
    }
}

/// Never relaxes or replaces an AMD rule: applies only where every enforced AMD minimum already passed.
/// Mirroring go-sev-guest's `MinimumTCB`/`MinimumLaunchTCB`, the current, reported and committed TCB
/// are held to `minimum_tcb` and the launch TCB to `minimum_launch_tcb`.
fn apply_endorsed_minimum_tcb(
    appraisal: &mut SnpTcbAppraisal,
    report: &AttestationReport,
    minimums: &EndorsedMinimums,
    policy_name: &str,
    tag: &str,
) {
    if appraisal.not_proven.is_none() || appraisal.out_of_date.is_some() {
        return;
    }
    if minimums.tcb.fmc_spl.is_none()
        || minimums
            .launch_tcb
            .is_some_and(|launch| launch.fmc_spl.is_none())
    {
        return;
    }
    let below = [
        ("current", report.current_tcb, Some(minimums.tcb)),
        ("reported", report.reported_tcb, Some(minimums.tcb)),
        ("committed", report.committed_tcb, Some(minimums.tcb)),
        ("launch", report.launch_tcb, minimums.launch_tcb),
    ]
    .into_iter()
    .find_map(|(label, tcb, minimum)| {
        let unmet = endorsed_tcb_unmet(&minimum?, &tcb);
        (!unmet.is_empty()).then(|| format!("{label} TCB {}", unmet.join(", ")))
    });
    let minimum = minimums.tcb;
    let basis = format!(
        "Tinfoil-endorsed minimum (provider-endorsed, not AMD-published) of signed platform \
         policy \"{policy_name}\" ({tag}): fmc>={} bl>={} tee>={} snp>={} ucode>={}",
        minimum.fmc_spl.unwrap_or_default(),
        minimum.bl_spl,
        minimum.tee_spl,
        minimum.snp_spl,
        minimum.ucode_spl,
    );
    match below {
        // One reason, no ';': callers join reasons with "; ".
        Some(below) => {
            appraisal.out_of_date = Some(format!("Platform TCB is below the {basis} ({below})"));
        }
        None => {
            appraisal.not_proven = None;
            appraisal.endorsed_minimum = Some(basis);
        }
    }
}

#[allow(clippy::absurd_extreme_comparisons)]
pub(crate) fn check_snp_policy(
    report: &AttestationReport,
    policy: &SnpPolicy,
    generation: Option<Generation>,
    endorsement: PlatformEndorsement,
) -> Result<SnpTcbAppraisal, VerifyError> {
    let guest_policy = report.policy;

    if guest_policy.debug_allowed() {
        return Err(VerifyError::Policy {
            reason: "SNP guest policy allows debug mode".to_string(),
        });
    }
    if guest_policy.migrate_ma_allowed() {
        return Err(VerifyError::Policy {
            reason: "SNP guest policy allows migration agents".to_string(),
        });
    }
    if !smt_policy_satisfied(
        guest_policy.smt_allowed(),
        report.plat_info.smt_enabled(),
        policy,
    ) {
        return Err(VerifyError::Policy {
            reason: "SNP policy requires SMT to be disabled".to_string(),
        });
    }

    let mut appraisal = match generation {
        Some(Generation::Milan) | Some(Generation::Genoa) => check_variant_tcb(report, policy),
        Some(Generation::Turin) => check_turin_tcb(report, policy),
        Some(Generation::Venice) => {
            return Err(VerifyError::SnpReport {
                reason: VENICE_UNSUPPORTED.to_string(),
            })
        }
        None => SnpTcbAppraisal {
            not_proven: Some(
                "SNP report does not identify its AMD CPU generation; \
                 no per-generation TCB minimum could be applied; TCB not proven"
                    .to_string(),
            ),
            out_of_date: None,
            endorsed_policy: None,
            endorsed_minimum: None,
        },
    };

    // A verified Tinfoil endorsement for this chip replaces the `require_tsme` rule. A chip the
    // list does not name keeps it.
    match endorsement {
        PlatformEndorsement::Verified(endorsements) => {
            let chip_id_hex = hex::encode(report.chip_id);
            if let Some((policy_name, expected)) = endorsements.expected_platform_info(&chip_id_hex)
            {
                let mismatches = platform_info_mismatches(report, expected);
                if !mismatches.is_empty() {
                    return Err(VerifyError::Policy {
                        reason: format!(
                            "PLATFORM_INFO differs from the endorsed Tinfoil platform \
                             policy \"{policy_name}\" ({}): {}",
                            endorsements.tag,
                            mismatches.join(", ")
                        ),
                    });
                }
                // A policy silent on TSME must not drop the monitor's own requirement, so
                // `require_tsme` still applies.
                if expected.tsme_enabled.is_none()
                    && policy.require_tsme
                    && !report.plat_info.tsme_enabled()
                {
                    return Err(VerifyError::Policy {
                        reason: "Platform TSME disabled".to_string(),
                    });
                }
                appraisal.endorsed_policy = Some(policy_name.to_string());
                // The platform matched its signed policy, so that policy's minimum_tcb may fill the Turin TCB gap.
                if matches!(generation, Some(Generation::Turin)) {
                    if let Some(minimums) = endorsements.minimum_tcb(policy_name) {
                        apply_endorsed_minimum_tcb(
                            &mut appraisal,
                            report,
                            minimums,
                            policy_name,
                            &endorsements.tag,
                        );
                    }
                }
            } else if policy.require_tsme && !report.plat_info.tsme_enabled() {
                return Err(VerifyError::Policy {
                    reason: "Platform TSME disabled".to_string(),
                });
            }
        }
        PlatformEndorsement::Unavailable { reason } => {
            // Deliberate: without the endorsement list a required but off TSME bit reads not
            // proven instead of failed, so a GitHub outage does not fail checks.
            if policy.require_tsme && !report.plat_info.tsme_enabled() {
                let endorsement_reason = format!(
                    "platform endorsement unavailable: {reason}, and the \
                     report's TSME bit is off; TCB not proven"
                );
                appraisal.not_proven = Some(match appraisal.not_proven {
                    Some(existing) => format!("{existing}; {endorsement_reason}"),
                    None => endorsement_reason,
                });
            }
        }
        PlatformEndorsement::NotApplicable => {
            if policy.require_tsme && !report.plat_info.tsme_enabled() {
                return Err(VerifyError::Policy {
                    reason: "Platform TSME disabled".to_string(),
                });
            }
        }
    }

    Ok(appraisal)
}

fn smt_policy_satisfied(
    guest_allows_smt: bool,
    platform_enables_smt: bool,
    policy: &SnpPolicy,
) -> bool {
    !policy.require_smt_disabled || (!guest_allows_smt && !platform_enables_smt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serve_once(response: &'static str) -> (std::net::SocketAddr, std::sync::mpsc::Receiver<()>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (seen, requests) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = seen.send(());
                let _ = stream.write_all(response.replace("{addr}", &addr.to_string()).as_bytes());
            }
        });
        (addr, requests)
    }

    #[tokio::test]
    async fn amd_kds_client_does_not_follow_redirects() {
        let (addr, requests) = serve_once(
            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let response = amd_kds_client()
            .unwrap()
            .get(format!("http://{addr}/vcek"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 302);
        requests.recv().unwrap();
        assert!(
            requests
                .recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "the redirect target was requested"
        );
    }

    #[tokio::test]
    async fn oversized_vcek_response_is_refused() {
        let (addr, _requests) =
            serve_once("HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n");
        let response = amd_kds_client()
            .unwrap()
            .get(format!("http://{addr}/vcek"))
            .send()
            .await
            .unwrap();
        let err = read_vcek(response).await.unwrap_err().to_string();
        assert!(err.contains("exceeds"), "{err}");
    }

    use std::time::Duration;

    #[test]
    fn restrictive_no_smt_configuration_is_accepted_by_default() {
        let policy = SnpPolicy::default();

        assert!(smt_policy_satisfied(false, false, &policy));
    }

    #[test]
    fn venice_generation_is_refused_rather_than_left_unproven() {
        let err = check_snp_policy(
            &turin_report(),
            &turin_policy(),
            Some(Generation::Venice),
            PlatformEndorsement::NotApplicable,
        )
        .expect_err("Venice cannot be authenticated or appraised: refused");
        assert!(
            matches!(&err, VerifyError::SnpReport { reason } if reason == VENICE_UNSUPPORTED),
            "{err}"
        );
    }

    #[test]
    fn vcek_cache_reuses_cert_for_same_product_chip_and_tcb() {
        let key = VcekCacheKey {
            product_name: "Genoa".to_string(),
            chip_id: "abc123".to_string(),
            fmc: None,
            bootloader: 10,
            tee: 0,
            snp: 23,
            microcode: 84,
        };
        let mut cache = VcekCache::default();

        assert!(cache.get(&key).is_none());

        cache.insert(key.clone(), vec![1, 2, 3]);

        assert_eq!(cache.get(&key).as_deref(), Some(&[1, 2, 3][..]));
    }

    fn fixture_report(bytes: &[u8]) -> AttestationReport {
        parse_report(bytes).expect("fixture SNP report must parse")
    }

    fn turin_report() -> AttestationReport {
        fixture_report(include_bytes!("../tests/fixtures/snp/turin-report.bin"))
    }

    fn genoa_router_report() -> AttestationReport {
        fixture_report(include_bytes!(
            "../tests/fixtures/snp/near-tinfoil-router-report.bin"
        ))
    }

    fn turin_ca_der() -> (Vec<u8>, Vec<u8>) {
        let chain = CaChain::from_pem(builtin::turin::ARK, builtin::turin::ASK)
            .expect("builtin Turin ARK/ASK must parse");
        (
            chain.ark.to_der().expect("ARK DER"),
            chain.ask.to_der().expect("ASK DER"),
        )
    }

    /// The Turin fixture is a captured NanoGPT deepseek-v4-1-flash report.
    #[test]
    fn turin_vcek_kds_url_uses_first_eight_hwid_bytes_and_fmc_spl() {
        let report = turin_report();
        let key = vcek_cache_key("Turin", &report);
        let url = vcek_kds_url("Turin", &report, &key);
        assert_eq!(
            url,
            format!(
                "https://kdsintf.amd.com/vcek/v1/Turin/{}?fmcSPL=1&blSPL=3&teeSPL=2&snpSPL=5&ucodeSPL=97",
                &key.chip_id[..16]
            )
        );
        assert_eq!(
            key.chip_id.len(),
            16,
            "Turin cache key abbreviates the hwID"
        );
        assert_eq!(key.fmc, Some(1));
        assert!(url.contains(&format!("/Turin/{}?", hex::encode(&report.chip_id[..8]))));
    }

    #[test]
    fn genoa_vcek_kds_url_keeps_full_hwid_without_fmc_spl() {
        let report = genoa_router_report();
        let key = vcek_cache_key("Genoa", &report);
        let url = vcek_kds_url("Genoa", &report, &key);
        assert_eq!(
            url,
            format!(
                "https://kdsintf.amd.com/vcek/v1/Genoa/{}?blSPL=10&teeSPL=0&snpSPL=27&ucodeSPL=88",
                hex::encode(report.chip_id)
            )
        );
        assert_eq!(key.fmc, None);
        assert_eq!(key.chip_id.len(), 128);
    }

    #[test]
    fn real_turin_vcek_endorses_real_turin_report() {
        let report = turin_report();
        let vcek = include_bytes!("../tests/fixtures/snp/turin-vcek.der");
        let (ark, ask) = turin_ca_der();
        check_snp_endorsement_der(&ark, &ask, vcek, &report)
            .expect("real Turin VCEK must endorse the real Turin report");
    }

    #[test]
    fn turin_vcek_endorsement_rejects_wrong_chip_prefix_and_fmc() {
        let report = turin_report();
        let vcek = include_bytes!("../tests/fixtures/snp/turin-vcek.der");
        let (ark, ask) = turin_ca_der();

        let mut wrong_chip = report;
        wrong_chip.chip_id[0] ^= 0xff;
        let err = check_snp_endorsement_der(&ark, &ask, vcek, &wrong_chip)
            .expect_err("Turin VCEK must not endorse another chip");
        assert!(matches!(err, VerifyError::Policy { .. }), "{err}");

        let mut wrong_fmc = report;
        wrong_fmc.reported_tcb.fmc = Some(2);
        let err = check_snp_endorsement_der(&ark, &ask, vcek, &wrong_fmc)
            .expect_err("Turin VCEK must match the report FMC SVN");
        assert!(matches!(err, VerifyError::Policy { .. }), "{err}");
    }

    #[test]
    fn real_genoa_vcek_endorsement_keeps_working() {
        let report = genoa_router_report();
        let vcek = include_bytes!("../tests/fixtures/snp/near-tinfoil-router-vcek.der");
        let chain = CaChain::from_pem(builtin::genoa::ARK, builtin::genoa::ASK).unwrap();
        check_snp_endorsement_der(
            &chain.ark.to_der().unwrap(),
            &chain.ask.to_der().unwrap(),
            vcek,
            &report,
        )
        .expect("real Genoa VCEK must keep endorsing the real Genoa report");
    }

    #[test]
    fn retry_after_seconds_header_is_honored() {
        assert_eq!(parse_retry_after_seconds("7"), Some(Duration::from_secs(7)));
    }

    fn turin_policy() -> SnpPolicy {
        SnpPolicy {
            require_tsme: true,
            ..SnpPolicy::default()
        }
    }

    fn turin_report_with_tsme_on() -> AttestationReport {
        let mut report = turin_report();
        report.plat_info = <sev::firmware::guest::PlatformInfo as From<u64>>::from(
            u64::from(report.plat_info) | 0b10,
        );
        report
    }

    #[test]
    fn turin_report_with_tsme_off_fails_platform_tsme_disabled() {
        let report = turin_report();
        assert!(!report.plat_info.tsme_enabled());
        assert_eq!(
            (report.cpuid_fam_id, report.cpuid_mod_id, report.cpuid_step),
            (Some(0x1a), Some(0x02), Some(1))
        );
        let err = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::NotApplicable,
        )
        .expect_err("TSME off must fail for Turin exactly as on main");
        assert_eq!(
            err.to_string(),
            "Policy check failed: Platform TSME disabled"
        );
    }

    /// From the real `amd-turin-prod` policy in platform-endorsements.json, platform-v0.1.15.
    fn turin_prod_platform_info() -> EndorsedPlatformInfo {
        EndorsedPlatformInfo {
            tsme_enabled: Some(false),
            ecc_enabled: Some(true),
            alias_check_complete: Some(true),
            iommu_write_safe: Some(true),
            ..EndorsedPlatformInfo::default()
        }
    }

    fn endorsements_for(
        report: &AttestationReport,
        policy_name: &str,
        platform_info: EndorsedPlatformInfo,
    ) -> VerifiedPlatformEndorsements {
        VerifiedPlatformEndorsements {
            tag: "platform-v0.1.15".to_string(),
            machines: HashMap::from([(hex::encode(report.chip_id), policy_name.to_string())]),
            policies: HashMap::from([(policy_name.to_string(), platform_info)]),
            minimum_tcbs: HashMap::new(),
        }
    }

    #[test]
    fn turin_report_endorsed_tsme_off_policy_passes_platform_check() {
        let report = turin_report();
        let endorsements = endorsements_for(&report, "amd-turin-prod", turin_prod_platform_info());
        let appraisal = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::Verified(Arc::new(endorsements)),
        )
        .expect("a report matching its endorsed platform policy must not fail");
        assert_eq!(appraisal.out_of_date, None);
        assert_eq!(appraisal.endorsed_policy.as_deref(), Some("amd-turin-prod"));
    }

    #[test]
    fn turin_report_endorsed_tsme_on_policy_fails_platform_check() {
        let report = turin_report();
        let mut expected = turin_prod_platform_info();
        expected.tsme_enabled = Some(true);
        let endorsements = endorsements_for(&report, "amd-turin-prod-tsme", expected);
        let err = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::Verified(Arc::new(endorsements)),
        )
        .expect_err("endorsed tsme_enabled=true must reject a TSME-off report");
        assert!(matches!(err, VerifyError::Policy { .. }), "{err}");
        assert!(err.to_string().contains("tsme_enabled"), "{err}");
    }

    #[test]
    fn turin_report_endorsed_policy_fails_on_any_platform_info_bit() {
        let report = turin_report();
        let mut expected = turin_prod_platform_info();
        expected.iommu_write_safe = Some(false);
        let endorsements = endorsements_for(&report, "amd-turin-prod", expected);
        let err = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::Verified(Arc::new(endorsements)),
        )
        .expect_err("a differing non-TSME bit must reject");
        assert!(matches!(err, VerifyError::Policy { .. }), "{err}");
        assert!(err.to_string().contains("iommu_write_safe"), "{err}");
    }

    #[test]
    fn turin_report_endorsed_policy_without_tsme_bit_keeps_require_tsme() {
        let report = turin_report();
        let mut expected = turin_prod_platform_info();
        expected.tsme_enabled = None;
        let endorsements = endorsements_for(&report, "amd-turin-prod", expected);
        let err = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::Verified(Arc::new(endorsements)),
        )
        .expect_err("a TSME-silent endorsed policy falls back to require_tsme");
        assert!(matches!(err, VerifyError::Policy { .. }), "{err}");
        assert_eq!(
            err.to_string(),
            "Policy check failed: Platform TSME disabled"
        );
    }

    #[test]
    fn turin_report_chip_not_endorsed_keeps_require_tsme() {
        let report = turin_report();
        let mut endorsements =
            endorsements_for(&report, "amd-turin-prod", turin_prod_platform_info());
        endorsements.machines.clear();
        let err = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::Verified(Arc::new(endorsements)),
        )
        .expect_err("an unlisted chip falls back to require_tsme");
        assert!(matches!(err, VerifyError::Policy { .. }), "{err}");
        assert!(err.to_string().contains("TSME"), "{err}");
    }

    #[test]
    fn turin_report_endorsement_unavailable_tsme_off_is_not_proven() {
        let report = turin_report();
        let appraisal = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::Unavailable {
                reason: "the endorsement artifact could not be fetched or verified".to_string(),
            },
        )
        .expect("an unavailable endorsement is never a policy rejection");
        let reason = appraisal
            .not_proven
            .expect("TSME off with no endorsement verdict is not proven");
        assert!(
            reason.contains("platform endorsement unavailable"),
            "{reason}"
        );
    }

    #[test]
    fn turin_report_endorsement_unavailable_tsme_on_passes() {
        let report = turin_report_with_tsme_on();
        check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::Unavailable {
                reason: "the endorsement artifact could not be fetched or verified".to_string(),
            },
        )
        .expect("TSME on passes regardless of the endorsement artifact");
    }

    fn recorded_predicate() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/snp/platform-endorsements-predicate.json"
        ))
        .expect("recorded predicate fixture must parse")
    }

    fn endorsements_listing(
        predicate: &serde_json::Value,
        report: &AttestationReport,
        policy_name: &str,
    ) -> PlatformEndorsement {
        let mut endorsements =
            VerifiedPlatformEndorsements::from_signed_predicate(predicate, "platform-v0.1.15")
                .expect("predicate must deserialize");
        endorsements
            .machines
            .insert(hex::encode(report.chip_id), policy_name.to_string());
        PlatformEndorsement::Verified(Arc::new(endorsements))
    }

    fn appraise_turin(
        report: &AttestationReport,
        predicate: &serde_json::Value,
    ) -> SnpTcbAppraisal {
        check_snp_policy(
            report,
            &turin_policy(),
            Some(Generation::Turin),
            endorsements_listing(predicate, report, "amd-turin-prod"),
        )
        .expect("a report matching its endorsed platform policy is not rejected")
    }

    #[test]
    fn turin_tcb_at_or_above_endorsed_minimum_is_credited_with_endorsed_basis() {
        let predicate = recorded_predicate();
        let mut at_minimum = turin_report();
        for tcb in [
            &mut at_minimum.current_tcb,
            &mut at_minimum.reported_tcb,
            &mut at_minimum.committed_tcb,
            &mut at_minimum.launch_tcb,
        ] {
            *tcb = sev::firmware::host::TcbVersion {
                fmc: Some(1),
                bootloader: Some(1),
                tee: 1,
                snp: 4,
                microcode: Some(82),
            };
        }
        for report in [turin_report(), at_minimum] {
            let appraisal = appraise_turin(&report, &predicate);
            assert_eq!(appraisal.not_proven, None);
            assert_eq!(appraisal.out_of_date, None);
            let basis = appraisal
                .endorsed_minimum
                .expect("credited on the endorsed minimum");
            assert!(basis.contains("Tinfoil-endorsed minimum"), "{basis}");
            assert!(basis.contains("not AMD-published"), "{basis}");
            assert!(basis.contains("amd-turin-prod"), "{basis}");
            assert!(basis.contains("platform-v0.1.15"), "{basis}");
        }
    }

    #[test]
    fn turin_tcb_component_below_endorsed_minimum_is_not_credited() {
        let predicate = recorded_predicate();
        type Lower = fn(&mut sev::firmware::host::TcbVersion);
        let lowerings: [(&str, Lower); 6] = [
            ("fmc", |tcb| tcb.fmc = Some(0)),
            ("fmc", |tcb| tcb.fmc = None),
            ("bl", |tcb| tcb.bootloader = Some(0)),
            ("tee", |tcb| tcb.tee = 0),
            ("snp", |tcb| tcb.snp = 3),
            ("ucode", |tcb| tcb.microcode = Some(0x51)),
        ];
        for (component, lower) in lowerings {
            for which in ["current", "reported", "committed", "launch"] {
                let mut report = turin_report();
                lower(match which {
                    "current" => &mut report.current_tcb,
                    "reported" => &mut report.reported_tcb,
                    "committed" => &mut report.committed_tcb,
                    _ => &mut report.launch_tcb,
                });
                let appraisal = appraise_turin(&report, &predicate);
                assert_eq!(appraisal.endorsed_minimum, None, "{which} {component}");
                let reason = appraisal
                    .out_of_date
                    .unwrap_or_else(|| panic!("{which} {component} below must be out of date"));
                assert!(reason.contains("Tinfoil-endorsed minimum"), "{reason}");
                assert!(
                    reason.contains(which) && reason.contains(component),
                    "{reason}"
                );
                assert!(!reason.contains(';'), "{reason}");
            }
        }
    }

    #[test]
    fn turin_tcb_without_usable_endorsed_minimum_stays_not_proven() {
        let report = turin_report();
        let today = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::Verified(Arc::new(endorsements_for(
                &report,
                "amd-turin-prod",
                turin_prod_platform_info(),
            ))),
        )
        .expect("matches the endorsed platform policy");
        assert!(today.not_proven.is_some());

        type JsonEdit = fn(&mut serde_json::Value);
        let edits: [(&str, JsonEdit); 7] = [
            ("minimum_tcb absent", |snp| {
                snp.as_object_mut().unwrap().remove("minimum_tcb");
            }),
            ("minimum_tcb null", |snp| {
                snp["minimum_tcb"] = serde_json::Value::Null
            }),
            ("minimum_tcb not an object", |snp| {
                snp["minimum_tcb"] = "1.2.3".into()
            }),
            ("component missing", |snp| {
                snp["minimum_tcb"]
                    .as_object_mut()
                    .unwrap()
                    .remove("snp_spl");
            }),
            ("component out of range", |snp| {
                snp["minimum_tcb"]["ucode_spl"] = 300.into()
            }),
            ("unknown component", |snp| {
                snp["minimum_tcb"]["future_spl"] = 1.into()
            }),
            ("no FMC minimum on Turin", |snp| {
                snp["minimum_tcb"]
                    .as_object_mut()
                    .unwrap()
                    .remove("fmc_spl");
            }),
        ];
        for (case, edit) in edits {
            let mut predicate = recorded_predicate();
            edit(&mut predicate["policies"]["amd-turin-prod"]["sev_snp"]);
            assert_eq!(appraise_turin(&report, &predicate), today, "{case}");
        }

        let mut predicate = recorded_predicate();
        predicate["policies"]["amd-turin-prod"]["sev_snp"]["minimum_launch_tcb"] = "x".into();
        assert_eq!(appraise_turin(&report, &predicate), today);

        let unlisted = turin_report_with_tsme_on();
        let endorsements = VerifiedPlatformEndorsements::from_signed_predicate(
            &recorded_predicate(),
            "platform-v0.1.15",
        )
        .expect("predicate must deserialize");
        let appraisal = check_snp_policy(
            &unlisted,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::Verified(Arc::new(endorsements)),
        )
        .expect("TSME on passes the local rule");
        assert_eq!(appraisal.endorsed_minimum, None);
        assert!(appraisal.not_proven.is_some());
    }

    #[test]
    fn endorsed_minimum_never_overrides_amd_minimum() {
        let mut predicate = recorded_predicate();
        for key in ["minimum_tcb", "minimum_launch_tcb"] {
            predicate["policies"]["amd-turin-prod"]["sev_snp"][key]["ucode_spl"] = 0x40.into();
        }
        let mut turin = turin_report();
        for tcb in [
            &mut turin.current_tcb,
            &mut turin.reported_tcb,
            &mut turin.committed_tcb,
            &mut turin.launch_tcb,
        ] {
            tcb.microcode = Some(0x50);
        }
        let appraisal = appraise_turin(&turin, &predicate);
        assert_eq!(appraisal.endorsed_minimum, None);
        let reason = appraisal
            .out_of_date
            .expect("below AMD-SB-3027 for Turin C1");
        assert!(reason.contains("AMD-SB-3027"), "{reason}");
        assert!(!reason.contains("Tinfoil"), "{reason}");

        let genoa = |report: &AttestationReport| {
            check_snp_policy(
                report,
                &SnpPolicy::default(),
                Some(Generation::Genoa),
                endorsements_listing(&recorded_predicate(), report, "amd-genoa-dev"),
            )
            .expect("matches the endorsed Genoa platform policy")
        };
        let without_endorsed_minimum = |report: &AttestationReport| {
            let mut predicate = recorded_predicate();
            let snp = predicate["policies"]["amd-genoa-dev"]["sev_snp"]
                .as_object_mut()
                .unwrap();
            snp.remove("minimum_tcb");
            snp.remove("minimum_launch_tcb");
            check_snp_policy(
                report,
                &SnpPolicy::default(),
                Some(Generation::Genoa),
                endorsements_listing(&predicate, report, "amd-genoa-dev"),
            )
            .expect("matches the endorsed Genoa platform policy")
        };

        let mut behind = genoa_router_report();
        for tcb in [&mut behind.current_tcb, &mut behind.reported_tcb] {
            tcb.snp = 0x17;
            tcb.microcode = Some(0x54);
        }
        let appraisal = genoa(&behind);
        assert!(
            appraisal.out_of_date.as_deref().is_some_and(
                |reason| reason.contains("AMD-SB-3027 (Low) requires microcode >= 0x56")
            ),
            "{appraisal:?}"
        );

        let mut unlisted_variant = genoa_router_report();
        unlisted_variant.cpuid_step = Some(3);
        assert!(genoa(&unlisted_variant).not_proven.is_some());

        for report in [genoa_router_report(), behind, unlisted_variant] {
            assert_eq!(genoa(&report), without_endorsed_minimum(&report));
        }
    }

    fn baseline_component<'a>(
        baseline: &'a AmdBaseline,
        set: &str,
        component: AmdBaselineComponentKind,
    ) -> &'a AmdBaselineComponent {
        let components = match set {
            "current" => &baseline.tcbs.current,
            "reported" => &baseline.tcbs.reported,
            "committed" => &baseline.tcbs.committed,
            "launch" => &baseline.tcbs.launch,
            _ => unreachable!("unknown TCB set {set}"),
        };
        components
            .iter()
            .find(|entry| entry.component == component)
            .unwrap_or_else(|| panic!("{component:?} is in the {set} TCB"))
    }

    fn unmet_of(component: &AmdBaselineComponent) -> Vec<(&str, u8)> {
        component
            .unmet_bulletins
            .iter()
            .map(|unmet| (unmet.bulletin.as_str(), unmet.value))
            .collect()
    }

    #[test]
    fn turin_fixture_amd_baseline_is_behind_while_the_gate_stays_credited() {
        let report = turin_report();
        let predicate = recorded_predicate();
        let appraisal = appraise_turin(&report, &predicate);
        assert!(appraisal.endorsed_minimum.is_some(), "gate credited");
        assert_eq!(appraisal.out_of_date, None);

        let baseline = amd_baseline(&report, &turin_policy(), Generation::Turin);
        assert_eq!(baseline.verdict, AmdBaselineVerdict::Behind);
        assert_eq!(baseline.generation, "Turin");
        assert_eq!(baseline.variant.as_deref(), Some("Turin C1"));
        assert_eq!(
            baseline.summary,
            "behind AMD latest: snp 5 < 8 (AMD-SB-3059)"
        );

        let snp = baseline_component(&baseline, "current", AmdBaselineComponentKind::Snp);
        assert_eq!((snp.actual, snp.reference), (5, Some(8)));
        assert_eq!(snp.source.as_deref(), Some("AMD-SB-3059"));
        assert_eq!(snp.verdict, AmdBaselineComponentVerdict::Below);
        assert_eq!(
            unmet_of(snp),
            vec![
                ("AMD-SB-3059", 8),
                ("AMD-SB-3038", 7),
                ("AMD-SB-3037", 6),
                ("AMD-SB-3054", 6),
            ]
        );

        let microcode =
            baseline_component(&baseline, "current", AmdBaselineComponentKind::Microcode);
        assert_eq!((microcode.actual, microcode.reference), (97, Some(81)));
        assert_eq!(microcode.source.as_deref(), Some("AMD-SB-3027"));
        assert_eq!(microcode.verdict, AmdBaselineComponentVerdict::AtOrAbove);
        assert_eq!(unmet_of(microcode), Vec::new());

        for kind in [
            AmdBaselineComponentKind::Bootloader,
            AmdBaselineComponentKind::Tee,
            AmdBaselineComponentKind::Fmc,
        ] {
            let component = baseline_component(&baseline, "current", kind);
            assert_eq!(component.reference, None, "{kind:?}");
            assert_eq!(component.source, None, "{kind:?}");
            assert_eq!(
                component.verdict,
                AmdBaselineComponentVerdict::Unknown,
                "{kind:?}"
            );
            assert_eq!(unmet_of(component), Vec::new(), "{kind:?}");
        }
    }

    #[test]
    fn amd_baseline_appraises_every_tcb_set_independently() {
        let mut report = turin_report();
        report.launch_tcb = sev::firmware::host::TcbVersion {
            fmc: Some(0),
            bootloader: Some(0),
            tee: 0,
            snp: 0,
            microcode: Some(0x51),
        };
        let baseline = amd_baseline(&report, &turin_policy(), Generation::Turin);

        let sets = [
            &baseline.tcbs.current,
            &baseline.tcbs.reported,
            &baseline.tcbs.committed,
            &baseline.tcbs.launch,
        ];
        assert!(
            sets.iter().all(|set| set.len() == 5),
            "four sets, five components each"
        );

        let launch_snp = baseline_component(&baseline, "launch", AmdBaselineComponentKind::Snp);
        assert_eq!(launch_snp.actual, 0);
        assert_eq!(launch_snp.verdict, AmdBaselineComponentVerdict::Below);
        assert_eq!(
            unmet_of(launch_snp),
            vec![
                ("AMD-SB-3059", 8),
                ("AMD-SB-3038", 7),
                ("AMD-SB-3037", 6),
                ("AMD-SB-3054", 6),
                ("AMD-SB-3058", 5),
            ]
        );
        let launch_microcode =
            baseline_component(&baseline, "launch", AmdBaselineComponentKind::Microcode);
        assert_eq!(launch_microcode.actual, 81);
        assert_eq!(
            launch_microcode.verdict,
            AmdBaselineComponentVerdict::AtOrAbove
        );

        let current_snp = baseline_component(&baseline, "current", AmdBaselineComponentKind::Snp);
        assert_eq!(current_snp.actual, 5);
        assert_eq!(unmet_of(current_snp).len(), 4);
        let committed = baseline_component(&baseline, "committed", AmdBaselineComponentKind::Snp);
        assert_eq!(committed.actual, 5);
    }

    #[test]
    fn amd_baseline_verdict_is_behind_when_only_the_launch_tcb_is_behind() {
        let mut report = turin_report();
        let latest = sev::firmware::host::TcbVersion {
            fmc: Some(1),
            bootloader: Some(3),
            tee: 2,
            snp: 8,
            microcode: Some(0x61),
        };
        report.current_tcb = latest;
        report.reported_tcb = latest;
        report.committed_tcb = latest;
        report.launch_tcb = sev::firmware::host::TcbVersion { snp: 5, ..latest };
        let baseline = amd_baseline(&report, &turin_policy(), Generation::Turin);
        assert_eq!(baseline.verdict, AmdBaselineVerdict::Behind);
        assert_eq!(
            baseline.summary,
            "behind AMD latest: launch TCB snp 5 < 8 (AMD-SB-3059)"
        );
        assert!(baseline
            .tcbs
            .current
            .iter()
            .all(|component| component.verdict != AmdBaselineComponentVerdict::Below));
    }

    #[test]
    fn amd_baseline_verdicts_current_unknown_and_without_cpuid() {
        let mut report = turin_report();
        for tcb in [
            &mut report.current_tcb,
            &mut report.reported_tcb,
            &mut report.committed_tcb,
            &mut report.launch_tcb,
        ] {
            *tcb = sev::firmware::host::TcbVersion {
                fmc: Some(1),
                bootloader: Some(3),
                tee: 2,
                snp: 8,
                microcode: Some(0x61),
            };
        }
        let baseline = amd_baseline(&report, &turin_policy(), Generation::Turin);
        assert_eq!(baseline.verdict, AmdBaselineVerdict::Current);
        assert_eq!(
            baseline.summary,
            "at or above AMD latest for every published component \
             (bl/tee/fmc: AMD publishes no value)"
        );
        let snp = baseline_component(&baseline, "current", AmdBaselineComponentKind::Snp);
        assert_eq!(snp.verdict, AmdBaselineComponentVerdict::AtOrAbove);
        assert_eq!(unmet_of(snp), Vec::new());

        let mut no_reference = turin_report();
        no_reference.cpuid_mod_id = Some(0x04);
        let mut no_levels = turin_policy();
        no_levels.published_snp_levels = Vec::new();
        let baseline = amd_baseline(&no_reference, &no_levels, Generation::Turin);
        assert_eq!(baseline.verdict, AmdBaselineVerdict::Unknown);
        assert_eq!(baseline.summary, "no AMD-published reference for this CPU");
        assert_eq!(baseline.variant, None);
        assert!(baseline
            .tcbs
            .current
            .iter()
            .all(|component| component.verdict == AmdBaselineComponentVerdict::Unknown));

        let tcb = sev::firmware::host::TcbVersion {
            fmc: None,
            bootloader: Some(10),
            tee: 0,
            snp: 27,
            microcode: Some(88),
        };
        let legacy = AttestationReport {
            version: 2,
            plat_info: <sev::firmware::guest::PlatformInfo as From<u64>>::from(2),
            current_tcb: tcb,
            reported_tcb: tcb,
            ..AttestationReport::default()
        };
        let baseline = amd_baseline(&legacy, &turin_policy(), Generation::Genoa);
        assert_eq!(baseline.generation, "Genoa");
        assert_eq!(baseline.variant, None);
        let microcode =
            baseline_component(&baseline, "current", AmdBaselineComponentKind::Microcode);
        assert_eq!(microcode.reference, None);
        assert_eq!(microcode.verdict, AmdBaselineComponentVerdict::Unknown);
        let snp = baseline_component(&baseline, "current", AmdBaselineComponentKind::Snp);
        assert_eq!(snp.reference, Some(30));
        assert_eq!(snp.source.as_deref(), Some("AMD-SB-3059"));
    }

    #[test]
    fn genoa_router_report_amd_baseline_uses_variant_table_references() {
        let report = genoa_router_report();
        let baseline = amd_baseline(&report, &turin_policy(), Generation::Genoa);
        assert_eq!(baseline.verdict, AmdBaselineVerdict::Behind);
        assert_eq!(baseline.variant.as_deref(), Some("Genoa B1"));
        assert_eq!(
            baseline.summary,
            "behind AMD latest: snp 27 < 30 (AMD-SB-3059)"
        );

        let snp = baseline_component(&baseline, "current", AmdBaselineComponentKind::Snp);
        assert_eq!((snp.actual, snp.reference), (27, Some(30)));
        assert_eq!(
            unmet_of(snp),
            vec![
                ("AMD-SB-3059", 30),
                ("AMD-SB-3037", 29),
                ("AMD-SB-3038", 29)
            ]
        );

        let microcode =
            baseline_component(&baseline, "current", AmdBaselineComponentKind::Microcode);
        assert_eq!((microcode.actual, microcode.reference), (88, Some(86)));
        assert_eq!(microcode.source.as_deref(), Some("AMD-SB-3027"));
        assert_eq!(microcode.verdict, AmdBaselineComponentVerdict::AtOrAbove);
        assert_eq!(unmet_of(microcode), Vec::new());

        assert_eq!(baseline.tcbs.current.len(), 4);
        assert!(
            baseline
                .tcbs
                .current
                .iter()
                .all(|component| component.component != AmdBaselineComponentKind::Fmc),
            "a pre-Turin report carries no fmc component"
        );
        for kind in [
            AmdBaselineComponentKind::Bootloader,
            AmdBaselineComponentKind::Tee,
        ] {
            assert_eq!(
                baseline_component(&baseline, "current", kind).verdict,
                AmdBaselineComponentVerdict::Unknown
            );
        }

        let mut behind = genoa_router_report();
        for tcb in [&mut behind.current_tcb, &mut behind.reported_tcb] {
            tcb.snp = 0x17;
            tcb.microcode = Some(0x54);
        }
        let appraisal = check_snp_policy(
            &behind,
            &turin_policy(),
            Some(Generation::Genoa),
            PlatformEndorsement::NotApplicable,
        )
        .expect("a platform behind AMD's level is not a policy rejection");
        assert!(appraisal
            .out_of_date
            .as_deref()
            .is_some_and(|reason| reason.contains("AMD-SB-3027")));
    }

    #[test]
    fn snp_result_serializes_amd_baseline_and_omits_it_when_absent() {
        let baseline = amd_baseline(&turin_report(), &turin_policy(), Generation::Turin);
        let mut result = SnpVerificationResult {
            amd_baseline: Some(baseline),
            ..SnpVerificationResult::default()
        };
        let json = serde_json::to_value(&result).expect("result serializes");
        let stored = &json["amd_baseline"];
        assert_eq!(stored["verdict"], serde_json::json!("behind"));
        assert_eq!(stored["generation"], serde_json::json!("Turin"));
        assert_eq!(stored["variant"], serde_json::json!("Turin C1"));
        for key in ["summary", "reference_note", "tcbs"] {
            assert!(stored.as_object().unwrap().contains_key(key), "{key}");
        }
        for set in ["current", "reported", "committed", "launch"] {
            assert!(
                stored["tcbs"].as_object().unwrap().contains_key(set),
                "{set}"
            );
        }
        for key in [
            "component",
            "actual",
            "reference",
            "source",
            "verdict",
            "unmet_bulletins",
        ] {
            assert!(
                stored["tcbs"]["current"][0]
                    .as_object()
                    .unwrap()
                    .contains_key(key),
                "{key}"
            );
        }
        assert_eq!(
            stored["tcbs"]["current"][1]["component"],
            serde_json::json!("tee")
        );
        assert_eq!(
            stored["tcbs"]["current"][2]["verdict"],
            serde_json::json!("below")
        );
        assert_eq!(
            stored["tcbs"]["current"][2]["unmet_bulletins"][0],
            serde_json::json!({"bulletin": "AMD-SB-3059", "value": 8})
        );

        result.amd_baseline = None;
        let json = serde_json::to_value(&result).expect("result serializes");
        assert!(json.as_object().unwrap().get("amd_baseline").is_none());
    }

    #[test]
    fn turin_fixture_amd_baseline_json_is_printed_for_the_contract() {
        let baseline = amd_baseline(&turin_report(), &turin_policy(), Generation::Turin);
        println!(
            "amd_baseline for the fixture Turin report:\n{}",
            serde_json::to_string_pretty(&baseline).expect("baseline serializes")
        );
    }

    #[test]
    fn platform_endorsements_predicate_parses_machines_and_policies() {
        let predicate: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/snp/platform-endorsements-predicate.json"
        ))
        .expect("recorded predicate fixture must parse");
        let endorsements =
            VerifiedPlatformEndorsements::from_signed_predicate(&predicate, "platform-v0.1.15")
                .expect("real predicate shape must deserialize");
        assert_eq!(endorsements.tag, "platform-v0.1.15");
        assert_eq!(endorsements.machine_count(), 4);

        let (name, info) = endorsements
            .expected_platform_info(
                "2a24dc0d1fa8665f0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            )
            .expect("recorded Turin chip is listed");
        assert_eq!(name, "amd-turin-prod");
        assert_eq!(info.tsme_enabled, Some(false));
        assert_eq!(info.iommu_write_safe, Some(true));

        let (name, info) = endorsements
            .expected_platform_info(
                "1af1aa6c1f56037a05849a59b8815cf909583f9ba9ef2f053218c437f33ba183e4e415b039b37f8205250ad15f8b88a0a3add9f4c081c0779a48ed2214378e44",
            )
            .expect("recorded Genoa chip is listed");
        assert_eq!(name, "amd-genoa-prod");
        assert_eq!(info.tsme_enabled, Some(true));

        let (name, info) = endorsements
            .expected_platform_info(
                "cfdce31f5c40fc4e6eef803f6b5ed77e88b22603a91337bacab58446ab05fb8ef7bb5221611dced98dfa01d1eac114ca9a7952c262705977a36d81b0a53f856e",
            )
            .expect("recorded Genoa dev chip is listed");
        assert_eq!(name, "amd-genoa-dev");
        assert_eq!(info.tsme_enabled, Some(true));
        assert_eq!(
            info.iommu_write_safe, None,
            "the signed Genoa policy does not list iommu_write_safe"
        );

        assert!(
            endorsements
                .expected_platform_info(&"ff".repeat(64))
                .is_none(),
            "an unlisted chip resolves to nothing"
        );
    }

    #[test]
    fn genoa_router_report_passes_against_recorded_genoa_platform_info() {
        let report = genoa_router_report();
        let endorsements = endorsements_for(
            &report,
            "amd-genoa-dev",
            EndorsedPlatformInfo {
                smt_enabled: Some(false),
                tsme_enabled: Some(true),
                ecc_enabled: Some(true),
                rapl_disabled: Some(false),
                ciphertext_hiding_dram: Some(false),
                alias_check_complete: Some(true),
                ..EndorsedPlatformInfo::default()
            },
        );
        let appraisal = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Genoa),
            PlatformEndorsement::Verified(Arc::new(endorsements)),
        )
        .expect("the recorded Genoa endorsement must accept the recorded Genoa report");
        assert_eq!(appraisal.endorsed_policy.as_deref(), Some("amd-genoa-dev"));
    }

    #[test]
    fn genoa_router_report_unlisted_platform_bit_is_not_compared() {
        let mut report = genoa_router_report();
        report.plat_info = <sev::firmware::guest::PlatformInfo as From<u64>>::from(
            u64::from(report.plat_info) | (1 << 6),
        );
        assert!((u64::from(report.plat_info) >> 6) & 1 == 1);
        let endorsements = endorsements_for(
            &report,
            "amd-genoa-dev",
            EndorsedPlatformInfo {
                smt_enabled: Some(false),
                tsme_enabled: Some(true),
                ecc_enabled: Some(true),
                rapl_disabled: Some(false),
                ciphertext_hiding_dram: Some(false),
                alias_check_complete: Some(true),
                ..EndorsedPlatformInfo::default()
            },
        );
        check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Genoa),
            PlatformEndorsement::Verified(Arc::new(endorsements)),
        )
        .expect("a bit the policy does not list must not reject the report");
    }

    #[test]
    fn turin_report_with_tsme_on_and_minimum_ucode_is_not_proven_not_failed() {
        let report = turin_report_with_tsme_on();
        assert!(report.plat_info.tsme_enabled());
        let appraisal = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::NotApplicable,
        )
        .expect("Turin report at the published microcode minimum must not fail");
        assert_eq!(appraisal.out_of_date, None);
        let reason = appraisal
            .not_proven
            .expect("Turin TCB is not fully provable");
        assert!(
            reason.contains(
                "no Turin bootloader/TEE/SNP/FMC minimum is enforced \
                 (AMD-SB-3034 values withdrawn 2026-09-24",
            ),
            "{reason}"
        );
        assert!(reason.ends_with("TCB not proven"), "{reason}");
    }

    #[test]
    fn turin_microcode_below_the_published_minimum_is_out_of_date_not_rejected() {
        let mut report = turin_report_with_tsme_on();
        report.current_tcb.microcode = Some(0x50);
        report.reported_tcb.microcode = Some(0x50);
        let reason = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::NotApplicable,
        )
        .expect("a stale microcode is not a policy rejection")
        .out_of_date
        .expect("microcode 0x50 is below the Turin C1 minimum");
        assert!(
            reason.contains("Current TCB below minimum: bl=3 tee=2 snp=5 ucode=80"),
            "{reason}"
        );
        assert!(
            reason.contains("Turin C1 microcode minimum 0x51 per AMD-SB-3027"),
            "{reason}"
        );

        let mut report = turin_report_with_tsme_on();
        report.reported_tcb.microcode = Some(0x50);
        let reason = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::NotApplicable,
        )
        .expect("a stale reported microcode is not a policy rejection")
        .out_of_date
        .expect("a reported TCB below the minimum is out of date");
        assert!(reason.contains("Reported TCB below minimum"), "{reason}");

        let mut report = turin_report();
        report.current_tcb.microcode = Some(0x50);
        let err = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::NotApplicable,
        )
        .expect_err("TSME off is a policy rejection");
        assert!(err.to_string().contains("Platform TSME disabled"), "{err}");
    }

    #[test]
    fn turin_dense_b0_uses_its_own_published_microcode_minimum() {
        let mut report = turin_report_with_tsme_on();
        report.cpuid_mod_id = Some(0x10);
        report.current_tcb.microcode = Some(0x4E);
        report.reported_tcb.microcode = Some(0x4E);
        let appraisal = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::NotApplicable,
        )
        .expect("Dense B0 at its published minimum must not fail");
        assert_eq!(appraisal.out_of_date, None);
        assert!(appraisal
            .not_proven
            .expect("Turin TCB is not fully provable")
            .contains("no Turin bootloader/TEE/SNP/FMC minimum is enforced"));

        report.current_tcb.microcode = Some(0x4D);
        let reason = check_snp_policy(
            &report,
            &turin_policy(),
            Some(Generation::Turin),
            PlatformEndorsement::NotApplicable,
        )
        .expect("a stale microcode is not a policy rejection")
        .out_of_date
        .expect("microcode 0x4D is below the Turin Dense B0 minimum");
        assert!(
            reason.contains("Turin Dense B0 microcode minimum 0x4e per AMD-SB-3027"),
            "{reason}"
        );
    }

    #[test]
    fn turin_unknown_variant_and_unknown_generation_are_not_proven_not_failed() {
        let not_proven = |report: &AttestationReport, generation: Option<Generation>| {
            let appraisal = check_snp_policy(
                report,
                &turin_policy(),
                generation,
                PlatformEndorsement::NotApplicable,
            )
            .expect("an unpublished variant must not fail");
            assert_eq!(appraisal.out_of_date, None);
            appraisal.not_proven.expect("TCB is not fully provable")
        };

        let mut report = turin_report_with_tsme_on();
        report.cpuid_mod_id = Some(0x04);
        let reason = not_proven(&report, Some(Generation::Turin));
        assert!(
            reason
                .contains("Turin microcode minimum unknown for family=0x1a model=0x04 stepping=1"),
            "{reason}"
        );

        let mut report = turin_report_with_tsme_on();
        report.cpuid_mod_id = Some(0x02);
        report.cpuid_step = Some(2);
        let reason = not_proven(&report, Some(Generation::Turin));
        assert!(reason.contains("microcode minimum unknown"), "{reason}");

        let reason = not_proven(&turin_report_with_tsme_on(), None);
        assert!(
            reason.contains("does not identify its AMD CPU generation"),
            "{reason}"
        );
    }

    #[test]
    fn milan_and_genoa_use_the_amd_published_variant_table() {
        let policy = SnpPolicy::default();
        let set_tcb = |report: &mut AttestationReport, snp: u8, microcode: u8| {
            for tcb in [&mut report.current_tcb, &mut report.reported_tcb] {
                tcb.snp = snp;
                tcb.microcode = Some(microcode);
            }
        };

        let report = genoa_router_report();
        assert_eq!(
            (report.cpuid_fam_id, report.cpuid_mod_id, report.cpuid_step),
            (Some(0x19), Some(0x11), Some(1))
        );
        assert_eq!(
            check_snp_policy(
                &report,
                &policy,
                Some(Generation::Genoa),
                PlatformEndorsement::NotApplicable
            )
            .expect("the Genoa fixture meets every published minimum"),
            SnpTcbAppraisal::default(),
            "a variant at AMD's published level carries no out-of-date or not-proven reason"
        );

        let mut behind = genoa_router_report();
        set_tcb(&mut behind, 0x17, 0x54);
        let reason = check_snp_policy(
            &behind,
            &policy,
            Some(Generation::Genoa),
            PlatformEndorsement::NotApplicable,
        )
        .expect("a platform behind AMD's level is not a policy rejection")
        .out_of_date
        .expect("microcode 0x54 is below AMD-SB-3027 for Genoa B1");
        assert!(
            reason.starts_with("Genoa B1 platform TCB is below"),
            "{reason}"
        );
        assert!(
            reason.contains("AMD-SB-3027 (Low) requires microcode >= 0x56"),
            "{reason}"
        );
        assert!(
            !reason.contains("AMD-SB-3019"),
            "the EntrySign level is met and must not be named: {reason}"
        );
        assert!(
            reason.contains("current TCB reports snp=0x17 microcode=0x54"),
            "{reason}"
        );

        let mut pre_entrysign = genoa_router_report();
        set_tcb(&mut pre_entrysign, 0x15, 0x48);
        let reason = check_snp_policy(
            &pre_entrysign,
            &policy,
            Some(Generation::Genoa),
            PlatformEndorsement::NotApplicable,
        )
        .expect("a platform behind AMD's level is not a policy rejection")
        .out_of_date
        .expect("below AMD-SB-3019");
        assert!(
            reason.contains("AMD-SB-3019 (High) requires snp >= 0x17 and microcode >= 0x54"),
            "{reason}"
        );
        assert!(
            reason.contains("AMD-SB-3027 (Low) requires microcode >= 0x56"),
            "{reason}"
        );
        assert!(
            !reason.contains(';'),
            "reasons are joined with \"; \" in the published error, so one reason \
             must not contain a semicolon: {reason}"
        );

        let mut reported_below = genoa_router_report();
        reported_below.reported_tcb.microcode = Some(0x54);
        let reason = check_snp_policy(
            &reported_below,
            &policy,
            Some(Generation::Genoa),
            PlatformEndorsement::NotApplicable,
        )
        .expect("a platform behind AMD's level is not a policy rejection")
        .out_of_date
        .expect("a reported TCB below the minimum is out of date");
        assert!(reason.contains("reported TCB reports"), "{reason}");

        for (model, stepping, snp, microcode) in [
            (0x11u8, 2u8, 0x17u8, 0x51u8),
            (0xA0, 2, 0x17, 0x1B),
            (0x01, 2, 0x18, 0x47),
            (0x01, 1, 0x18, 0xDE),
        ] {
            let mut variant = genoa_router_report();
            variant.cpuid_mod_id = Some(model);
            variant.cpuid_step = Some(stepping);
            set_tcb(&mut variant, snp, microcode);
            let generation = if model == 0x01 {
                Generation::Milan
            } else {
                Generation::Genoa
            };
            assert_eq!(
                check_snp_policy(
                    &variant,
                    &policy,
                    Some(generation),
                    PlatformEndorsement::NotApplicable
                )
                .expect("a fully patched variant is not rejected"),
                SnpTcbAppraisal::default(),
                "model {model:#04x} stepping {stepping} at AMD's published level"
            );
        }

        let mut unknown = genoa_router_report();
        unknown.cpuid_step = Some(3);
        let appraisal = check_snp_policy(
            &unknown,
            &policy,
            Some(Generation::Genoa),
            PlatformEndorsement::NotApplicable,
        )
        .expect("an unlisted variant must not fail");
        assert_eq!(appraisal.out_of_date, None);
        assert!(appraisal.not_proven.expect("not proven").contains(
            "No AMD-published TCB minimum is configured for CPUID family=0x19 model=0x11 \
             stepping=3"
        ));

        let tcb = sev::firmware::host::TcbVersion {
            bootloader: Some(10),
            tee: 0,
            snp: 27,
            microcode: Some(88),
            fmc: None,
        };
        let legacy = AttestationReport {
            version: 2,
            plat_info: <sev::firmware::guest::PlatformInfo as From<u64>>::from(2),
            current_tcb: tcb,
            reported_tcb: tcb,
            ..AttestationReport::default()
        };
        let appraisal = check_snp_policy(
            &legacy,
            &policy,
            Some(Generation::Genoa),
            PlatformEndorsement::NotApplicable,
        )
        .expect("a report without CPUID fields must not fail");
        assert_eq!(appraisal.out_of_date, None);
        assert!(appraisal
            .not_proven
            .expect("not proven")
            .contains("family=absent model=absent stepping=absent"));

        let mut no_tsme = genoa_router_report();
        no_tsme.plat_info = <sev::firmware::guest::PlatformInfo as From<u64>>::from(0);
        check_snp_policy(
            &no_tsme,
            &policy,
            Some(Generation::Genoa),
            PlatformEndorsement::NotApplicable,
        )
        .expect("TSME off passes the default policy");
        let strict = SnpPolicy {
            require_tsme: true,
            ..SnpPolicy::default()
        };
        let err = check_snp_policy(
            &no_tsme,
            &strict,
            Some(Generation::Genoa),
            PlatformEndorsement::NotApplicable,
        )
        .expect_err("require_tsme rejects TSME off");
        assert!(err.to_string().contains("Platform TSME disabled"), "{err}");
    }

    const TEST_KEY_A_PEM: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWX/hXXiA39B8c/CC\n",
        "ZwtxAJn0O3JPNCtazZOI9V/BEI2hRANCAAR1/WnMrMukkiTxEgQhCfHU9l8gs7iE\n",
        "+Y7Lc70PPwH18KzqiaLl3Dp/6jHBm0xt2vX+CYya/wE7wXZC2Yfl5GHS\n",
        "-----END PRIVATE KEY-----\n"
    );
    const TEST_KEY_B_PEM: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgyOtMZJ+zYqnRQUdS\n",
        "kYkXPuSwu0XhUddOO/OJVWRvyDuhRANCAATbRzIG6Mw167YKBsN/60X6iB3YL9E9\n",
        "NSmSj98acgooRGkZA16c1aFlkomzY9hCqRdvBQZrYGvJfqut3o6zDrBc\n",
        "-----END PRIVATE KEY-----\n"
    );

    fn test_dn(cn: &str) -> rcgen::DistinguishedName {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, cn);
        dn
    }

    fn ca_params(cn: &str, serial: u64) -> rcgen::CertificateParams {
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("valid CA parameters");
        params.distinguished_name = test_dn(cn);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2050, 1, 1);
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial as u8]));
        params
    }

    fn leaf_params(
        cn: &str,
        serial: u64,
        hwid: &[u8; 64],
        spl: [u8; 4],
    ) -> rcgen::CertificateParams {
        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("valid VCEK parameters");
        params.distinguished_name = test_dn(cn);
        params.is_ca = rcgen::IsCa::NoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2050, 1, 1);
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial as u8]));
        let mut hwid_ext = vec![0x04, 0x40];
        hwid_ext.extend_from_slice(hwid);
        params
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 3704, 1, 4],
                hwid_ext,
            ));
        for (suffix, value) in [(1u64, spl[0]), (2, spl[1]), (3, spl[2]), (8, spl[3])] {
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 3704, 1, 3, suffix],
                    vec![0x02, 0x01, value],
                ));
        }
        params
    }

    struct SyntheticChain {
        ark: rcgen::Certificate,
        ask: rcgen::Certificate,
        vcek: rcgen::Certificate,
    }

    fn synthetic_chain(spl: [u8; 4], chip_id: &[u8; 64]) -> SyntheticChain {
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let ark = ca_params("AMD ARK test", 1).self_signed(&key).unwrap();
        let ask = ca_params("AMD ASK test", 2)
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(ark.der(), &key).unwrap(),
            )
            .unwrap();
        let vcek = leaf_params("AMD VCEK test", 3, chip_id, spl)
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(ask.der(), &key).unwrap(),
            )
            .unwrap();
        SyntheticChain { ark, ask, vcek }
    }

    fn test_report(
        chip_id: &[u8; 64],
        reported_tcb: [u8; 4],
        current_tcb: [u8; 4],
    ) -> AttestationReport {
        let mut report = AttestationReport {
            version: 2,
            chip_id: *chip_id,
            ..AttestationReport::default()
        };
        report.current_tcb.bootloader = Some(current_tcb[0]);
        report.current_tcb.tee = current_tcb[1];
        report.current_tcb.snp = current_tcb[2];
        report.current_tcb.microcode = Some(current_tcb[3]);
        report.reported_tcb.bootloader = Some(reported_tcb[0]);
        report.reported_tcb.tee = reported_tcb[1];
        report.reported_tcb.snp = reported_tcb[2];
        report.reported_tcb.microcode = Some(reported_tcb[3]);
        report
    }

    fn synthetic_crl(
        issuer: &rcgen::Certificate,
        issuer_key: &rcgen::KeyPair,
        revoked: &[u8],
        this_update: (i32, u8, u8),
        next_update: (i32, u8, u8),
    ) -> Vec<u8> {
        let this_update = rcgen::date_time_ymd(this_update.0, this_update.1, this_update.2);
        let next_update = rcgen::date_time_ymd(next_update.0, next_update.1, next_update.2);
        let revoked_certs = revoked
            .iter()
            .map(|serial| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from_slice(&[*serial]),
                revocation_time: this_update,
                reason_code: None,
                invalidity_date: None,
            })
            .collect();
        rcgen::CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: rcgen::SerialNumber::from_slice(&[1u8]),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&rcgen::Issuer::from_ca_cert_der(issuer.der(), issuer_key).unwrap())
        .unwrap()
        .der()
        .to_vec()
    }

    #[test]
    fn endorsement_valid_synthetic_chain_passes_cert_checks() {
        let chain_chip = [0xabu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &chain_chip);
        let report = test_report(&chain_chip, [1, 2, 3, 4], [1, 2, 3, 4]);
        check_snp_endorsement_der(chain.ark.der(), chain.ask.der(), chain.vcek.der(), &report)
            .unwrap();
    }

    #[test]
    fn endorsement_expired_or_future_vcek_is_rejected() {
        let chip_id = [0xabu8; 64];
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let ark = ca_params("AMD ARK test", 1).self_signed(&key).unwrap();
        let ask = ca_params("AMD ASK test", 2)
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(ark.der(), &key).unwrap(),
            )
            .unwrap();
        let report = test_report(&chip_id, [1, 2, 3, 4], [1, 2, 3, 4]);

        let mut expired = leaf_params("AMD VCEK test", 3, &chip_id, [1, 2, 3, 4]);
        expired.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let vcek = expired
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(ask.der(), &key).unwrap(),
            )
            .unwrap();
        let err = check_snp_endorsement_der(ark.der(), ask.der(), vcek.der(), &report)
            .expect_err("expired VCEK must be rejected");
        assert!(matches!(err, VerifyError::Certificate { .. }));

        let mut future = leaf_params("AMD VCEK test", 3, &chip_id, [1, 2, 3, 4]);
        future.not_before = rcgen::date_time_ymd(2030, 1, 1);
        future.not_after = rcgen::date_time_ymd(2060, 1, 1);
        let vcek = future
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(ask.der(), &key).unwrap(),
            )
            .unwrap();
        let err = check_snp_endorsement_der(ark.der(), ask.der(), vcek.der(), &report)
            .expect_err("future VCEK must be rejected");
        assert!(matches!(err, VerifyError::Certificate { .. }));
    }

    #[test]
    fn endorsement_wrong_hwid_is_rejected() {
        let vcek_chip = [0xabu8; 64];
        let report_chip = [0xcdu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &vcek_chip);
        let report = test_report(&report_chip, [1, 2, 3, 4], [1, 2, 3, 4]);
        let err =
            check_snp_endorsement_der(chain.ark.der(), chain.ask.der(), chain.vcek.der(), &report)
                .expect_err("VCEK HWID mismatch must be rejected");
        assert!(matches!(err, VerifyError::Policy { .. }));
    }

    #[test]
    fn endorsement_cert_spl_mismatch_with_report_is_rejected() {
        let chip_id = [0xabu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &chip_id);
        let report = test_report(&chip_id, [9, 9, 9, 9], [9, 9, 9, 9]);
        let err =
            check_snp_endorsement_der(chain.ark.der(), chain.ask.der(), chain.vcek.der(), &report)
                .expect_err("SPL/report mismatch must be rejected");
        assert!(matches!(err, VerifyError::Policy { .. }));
    }

    #[test]
    fn endorsement_cert_tcb_above_current_is_rejected() {
        let chip_id = [0xabu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &chip_id);
        let report = test_report(&chip_id, [1, 2, 3, 4], [1, 2, 3, 3]);
        let err =
            check_snp_endorsement_der(chain.ark.der(), chain.ask.der(), chain.vcek.der(), &report)
                .expect_err("cert TCB above current must be rejected");
        assert!(matches!(err, VerifyError::Policy { .. }));
    }

    #[test]
    fn endorsement_issuer_chain_break_is_rejected() {
        let chip_id = [0xabu8; 64];
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let ark = ca_params("AMD ARK test", 1).self_signed(&key).unwrap();
        let ask = ca_params("AMD ASK test", 2)
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(ark.der(), &key).unwrap(),
            )
            .unwrap();
        let rogue_ca = ca_params("Rogue CA", 9).self_signed(&key).unwrap();
        let vcek = leaf_params("AMD VCEK test", 3, &chip_id, [1, 2, 3, 4])
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(rogue_ca.der(), &key).unwrap(),
            )
            .unwrap();
        let report = test_report(&chip_id, [1, 2, 3, 4], [1, 2, 3, 4]);
        let err = check_snp_endorsement_der(ark.der(), ask.der(), vcek.der(), &report)
            .expect_err("issuer chain break must be rejected");
        assert!(matches!(err, VerifyError::Certificate { .. }));
    }

    #[test]
    fn endorsement_ark_without_ca_flag_is_rejected() {
        let chip_id = [0xabu8; 64];
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let mut ark_params = leaf_params("AMD ARK test", 1, &chip_id, [1, 2, 3, 4]);
        ark_params
            .key_usages
            .push(rcgen::KeyUsagePurpose::KeyCertSign);
        let ark = ark_params.self_signed(&key).unwrap();
        let ask = ca_params("AMD ASK test", 2)
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(ark.der(), &key).unwrap(),
            )
            .unwrap();
        let vcek = leaf_params("AMD VCEK test", 3, &chip_id, [1, 2, 3, 4])
            .signed_by(
                &key,
                &rcgen::Issuer::from_ca_cert_der(ask.der(), &key).unwrap(),
            )
            .unwrap();
        let report = test_report(&chip_id, [1, 2, 3, 4], [1, 2, 3, 4]);
        let err = check_snp_endorsement_der(ark.der(), ask.der(), vcek.der(), &report)
            .expect_err("non-CA ARK must be rejected");
        assert!(matches!(err, VerifyError::Certificate { .. }));
    }

    #[test]
    fn crl_empty_valid_list_passes() {
        let chip_id = [0xabu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &chip_id);
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let crl = synthetic_crl(&chain.ark, &key, &[], (2020, 1, 1), (2099, 1, 1));
        check_amd_crl_der(&crl, chain.ark.der(), chain.ask.der(), chain.vcek.der())
            .expect("fresh empty CRL must pass");
    }

    #[test]
    fn crl_revoked_chain_cert_is_rejected() {
        let chip_id = [0xabu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &chip_id);
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let crl = synthetic_crl(&chain.ark, &key, &[2], (2020, 1, 1), (2099, 1, 1));
        let err = check_amd_crl_der(&crl, chain.ark.der(), chain.ask.der(), chain.vcek.der())
            .expect_err("revoked ASK must be rejected");
        assert!(matches!(err, VerifyError::Certificate { .. }));
    }

    #[test]
    fn crl_stale_next_update_is_collateral_not_trust_failure() {
        let chip_id = [0xabu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &chip_id);
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let crl = synthetic_crl(&chain.ark, &key, &[], (2019, 1, 1), (2021, 1, 1));
        let err = check_amd_crl_der(&crl, chain.ark.der(), chain.ask.der(), chain.vcek.der())
            .expect_err("stale CRL must be rejected");
        assert!(matches!(err, VerifyError::Collateral { .. }));
    }

    #[test]
    fn crl_signed_by_wrong_key_is_rejected() {
        let chip_id = [0xabu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &chip_id);
        let key_b = rcgen::KeyPair::from_pem(TEST_KEY_B_PEM).unwrap();
        let impostor = ca_params("AMD ARK test", 8).self_signed(&key_b).unwrap();
        let crl = synthetic_crl(&impostor, &key_b, &[], (2020, 1, 1), (2099, 1, 1));
        let err = check_amd_crl_der(&crl, chain.ark.der(), chain.ask.der(), chain.vcek.der())
            .expect_err("CRL signed by the wrong key must be rejected");
        assert!(matches!(err, VerifyError::Certificate { .. }));
    }

    #[test]
    fn crl_unparseable_blob_is_rejected() {
        let chip_id = [0xabu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &chip_id);
        let err = check_amd_crl_der(
            b"not a crl",
            chain.ark.der(),
            chain.ask.der(),
            chain.vcek.der(),
        )
        .expect_err("unparseable CRL must be rejected");
        assert!(matches!(err, VerifyError::Certificate { .. }));
    }

    #[test]
    fn crl_wrong_issuer_is_rejected() {
        let chip_id = [0xabu8; 64];
        let chain = synthetic_chain([1, 2, 3, 4], &chip_id);
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let other_ark = ca_params("Different ARK", 7).self_signed(&key).unwrap();
        let crl = synthetic_crl(&other_ark, &key, &[], (2020, 1, 1), (2099, 1, 1));
        let err = check_amd_crl_der(&crl, chain.ark.der(), chain.ask.der(), chain.vcek.der())
            .expect_err("wrong CRL issuer must be rejected");
        assert!(matches!(err, VerifyError::Certificate { .. }));
    }

    #[test]
    fn crl_future_this_update_is_not_current_collateral() {
        let chain = synthetic_chain([1, 2, 3, 4], &[0xab; 64]);
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let crl = synthetic_crl(&chain.ark, &key, &[], (2080, 1, 1), (2099, 1, 1));
        assert!(matches!(
            check_amd_crl_der(&crl, chain.ark.der(), chain.ask.der(), chain.vcek.der()),
            Err(VerifyError::Collateral { .. })
        ));
    }

    #[test]
    fn ark_crl_cannot_revoke_another_issuers_vcek_by_serial_collision() {
        let chain = synthetic_chain([1, 2, 3, 4], &[0xab; 64]);
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let crl = synthetic_crl(&chain.ark, &key, &[3], (2020, 1, 1), (2099, 1, 1));
        check_amd_crl_der(&crl, chain.ark.der(), chain.ask.der(), chain.vcek.der()).unwrap();
    }

    #[test]
    fn endorsement_ca_usage_and_path_length_are_enforced() {
        let key = rcgen::KeyPair::from_pem(TEST_KEY_A_PEM).unwrap();
        let chip = [0xab; 64];
        let report = test_report(&chip, [1, 2, 3, 4], [1, 2, 3, 4]);
        for invalid in ["ark-usage", "ask-usage", "ark-path-length"] {
            let mut ark_params = ca_params("AMD ARK test", 1);
            let mut ask_params = ca_params("AMD ASK test", 2);
            if invalid == "ark-usage" {
                ark_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            }
            if invalid == "ask-usage" {
                ask_params.key_usages = vec![rcgen::KeyUsagePurpose::CrlSign];
            }
            if invalid == "ark-path-length" {
                ark_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
            }
            let ark = ark_params.self_signed(&key).unwrap();
            let ask = ask_params
                .signed_by(
                    &key,
                    &rcgen::Issuer::from_ca_cert_der(ark.der(), &key).unwrap(),
                )
                .unwrap();
            let leaf = leaf_params("AMD VCEK test", 3, &chip, [1, 2, 3, 4])
                .signed_by(
                    &key,
                    &rcgen::Issuer::from_ca_cert_der(ask.der(), &key).unwrap(),
                )
                .unwrap();
            assert!(
                matches!(
                    check_snp_endorsement_der(ark.der(), ask.der(), leaf.der(), &report),
                    Err(VerifyError::Certificate { .. })
                ),
                "{invalid} must not be accepted"
            );
        }
    }

    mod differential {
        use super::*;
        use attestation_core::snp as core_snp;
        use ring::rand::SystemRandom;
        use ring::signature::{
            EcdsaKeyPair, RsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING, RSA_PSS_SHA384,
        };
        use x509_cert::der::Decode;

        fn der_len(length: usize) -> Vec<u8> {
            if length < 0x80 {
                return vec![length as u8];
            }
            let bytes = length.to_be_bytes();
            let first = bytes.iter().position(|byte| *byte != 0).unwrap();
            let significant = &bytes[first..];
            let mut out = vec![0x80 | significant.len() as u8];
            out.extend_from_slice(significant);
            out
        }

        fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            out.extend(der_len(content.len()));
            out.extend_from_slice(content);
            out
        }

        fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
            let content = parts.concat();
            der_tlv(0x30, &content)
        }

        fn der_oid(content: &[u8]) -> Vec<u8> {
            der_tlv(0x06, content)
        }

        fn rsassa_pss_sha384_algorithm() -> Vec<u8> {
            let sha384 = der_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]);
            let null = der_tlv(0x05, &[]);
            let hash_algorithm = der_sequence(&[&sha384, &null]);
            let hash_wrapper = der_tlv(0xa0, &hash_algorithm);
            let mgf1 = der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08]);
            let mgf_hash = der_sequence(&[&sha384, &null]);
            let mgf = der_sequence(&[&mgf1, &mgf_hash]);
            let mgf_wrapper = der_tlv(0xa1, &mgf);
            let salt_length = der_tlv(0x02, &[0x30]);
            let salt_wrapper = der_tlv(0xa2, &salt_length);
            let params = der_sequence(&[&hash_wrapper, &mgf_wrapper, &salt_wrapper]);
            let pss = der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]);
            der_sequence(&[&pss, &params])
        }

        fn read_tlv(der: &[u8], pos: usize) -> (u8, usize, usize) {
            let tag = der[pos];
            let mut cursor = pos + 1;
            let first = der[cursor];
            cursor += 1;
            let length = if first & 0x80 == 0 {
                first as usize
            } else {
                let count = (first & 0x7f) as usize;
                let mut length = 0usize;
                for byte in &der[cursor..cursor + count] {
                    length = length * 256 + *byte as usize;
                }
                cursor += count;
                length
            };
            (tag, cursor, cursor + length)
        }

        fn split_signed_der(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let (tag, content_start, content_end) = read_tlv(der, 0);
            assert_eq!(tag, 0x30, "signed object must be a DER sequence");
            assert_eq!(
                content_end,
                der.len(),
                "signed object must not have trailing bytes"
            );
            let mut fields = Vec::new();
            let mut pos = content_start;
            for _ in 0..3 {
                let (_, _, end) = read_tlv(der, pos);
                fields.push(der[pos..end].to_vec());
                pos = end;
            }
            assert_eq!(
                pos, content_end,
                "signed object must have exactly three fields"
            );
            (fields.remove(0), fields.remove(1))
        }

        fn resign_as_rsa_pss_sha384(signed_der: &[u8], key: &RsaKeyPair) -> Vec<u8> {
            let (tbs, _signature_bit_string) = split_signed_der(signed_der);
            let rng = SystemRandom::new();
            let mut signature = vec![0u8; key.public().modulus_len()];
            key.sign(&RSA_PSS_SHA384, &rng, &tbs, &mut signature)
                .expect("test RSA key must sign");
            let mut bit_string_content = vec![0u8];
            bit_string_content.extend_from_slice(&signature);
            let bit_string = der_tlv(0x03, &bit_string_content);
            let algorithm = rsassa_pss_sha384_algorithm();
            der_sequence(&[&tbs, &algorithm, &bit_string])
        }

        struct TestRsaKey {
            rcgen: rcgen::KeyPair,
            ring: RsaKeyPair,
        }

        fn test_rsa_key() -> TestRsaKey {
            let rcgen =
                rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA384, rcgen::RsaKeySize::_2048)
                    .expect("aws-lc must generate an RSA test key");
            let ring = RsaKeyPair::from_pkcs8(&rcgen.serialize_der())
                .or_else(|_| RsaKeyPair::from_der(&rcgen.serialize_der()))
                .expect("generated RSA test key must parse");
            TestRsaKey { rcgen, ring }
        }

        fn test_dn(cn: &str) -> rcgen::DistinguishedName {
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(rcgen::DnType::CommonName, cn);
            dn
        }

        fn ca_params(cn: &str, serial: u64) -> rcgen::CertificateParams {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.distinguished_name = test_dn(cn);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::DigitalSignature,
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2050, 1, 1);
            params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial as u8]));
            params
        }

        fn leaf_params(
            cn: &str,
            serial: u64,
            hwid: &[u8; 64],
            spl: [u8; 4],
        ) -> rcgen::CertificateParams {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.distinguished_name = test_dn(cn);
            params.is_ca = rcgen::IsCa::NoCa;
            params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2050, 1, 1);
            params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial as u8]));
            let mut hwid_ext = vec![0x04, 0x40];
            hwid_ext.extend_from_slice(hwid);
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 3704, 1, 4],
                    hwid_ext,
                ));
            for (suffix, value) in [(1u64, spl[0]), (2, spl[1]), (3, spl[2]), (8, spl[3])] {
                params
                    .custom_extensions
                    .push(rcgen::CustomExtension::from_oid_content(
                        &[1, 3, 6, 1, 4, 1, 3704, 1, 3, suffix],
                        vec![0x02, 0x01, value],
                    ));
            }
            params
        }

        struct SyntheticChain {
            ark: rcgen::Certificate,
            ask: rcgen::Certificate,
            ark_key: TestRsaKey,
            ask_key: TestRsaKey,
            ark_der: Vec<u8>,
            ask_der: Vec<u8>,
            vcek_der: Vec<u8>,
            report_key: EcdsaKeyPair,
        }

        fn synthetic_chain(spl: [u8; 4], chip_id: &[u8; 64]) -> SyntheticChain {
            let ark_key = test_rsa_key();
            let ask_key = test_rsa_key();
            let ark = ca_params("AMD ARK test", 1)
                .self_signed(&ark_key.rcgen)
                .unwrap();
            let ark_der = resign_as_rsa_pss_sha384(ark.der().as_ref(), &ark_key.ring);
            // `ark` is still the right rcgen issuer object: the re-signed DER carries the same TBS.
            let ask = ca_params("AMD ASK test", 2)
                .signed_by(
                    &ask_key.rcgen,
                    &rcgen::Issuer::from_ca_cert_der(ark.der(), &ark_key.rcgen).unwrap(),
                )
                .unwrap();
            let ask_der = resign_as_rsa_pss_sha384(ask.der().as_ref(), &ark_key.ring);

            let rng = SystemRandom::new();
            let vcek_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let report_key = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P384_SHA384_FIXED_SIGNING,
                &vcek_key.serialize_der(),
                &rng,
            )
            .expect("P-384 test key must parse");
            let vcek = leaf_params("AMD VCEK test", 3, chip_id, spl)
                .signed_by(
                    &vcek_key,
                    &rcgen::Issuer::from_ca_cert_der(ask.der(), &ask_key.rcgen).unwrap(),
                )
                .unwrap();
            let vcek_der = resign_as_rsa_pss_sha384(vcek.der().as_ref(), &ask_key.ring);

            SyntheticChain {
                ark,
                ask,
                ark_key,
                ask_key,
                ark_der,
                ask_der,
                vcek_der,
                report_key,
            }
        }

        fn synthetic_crl(
            issuer: &rcgen::Certificate,
            issuer_key: &TestRsaKey,
            revoked: &[u8],
            this_update: (i32, u8, u8),
            next_update: (i32, u8, u8),
        ) -> Vec<u8> {
            let this_update = rcgen::date_time_ymd(this_update.0, this_update.1, this_update.2);
            let next_update = rcgen::date_time_ymd(next_update.0, next_update.1, next_update.2);
            let revoked_certs = revoked
                .iter()
                .map(|serial| rcgen::RevokedCertParams {
                    serial_number: rcgen::SerialNumber::from_slice(&[*serial]),
                    revocation_time: this_update,
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect();
            let crl = rcgen::CertificateRevocationListParams {
                this_update,
                next_update,
                crl_number: rcgen::SerialNumber::from_slice(&[1u8]),
                issuing_distribution_point: None,
                revoked_certs,
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            }
            .signed_by(&rcgen::Issuer::from_ca_cert_der(issuer.der(), &issuer_key.rcgen).unwrap())
            .unwrap();
            resign_as_rsa_pss_sha384(crl.der().as_ref(), &issuer_key.ring)
        }

        const CRL_NOW_MS: u64 = 1_796_510_000_000;

        fn check_crl(chain: &SyntheticChain, crl_der: &[u8]) -> core_snp::Result<(u64, u64)> {
            check_crl_at(chain, crl_der, CRL_NOW_MS)
        }

        fn check_crl_at(
            chain: &SyntheticChain,
            crl_der: &[u8],
            now_epoch_ms: u64,
        ) -> core_snp::Result<(u64, u64)> {
            let crl = x509_cert::crl::CertificateList::from_der(crl_der).map_err(|err| {
                attestation_core::Error::InvalidCertificate(format!(
                    "AMD KDS CRL is not a DER CRL: {err}"
                ))
            })?;
            let ark = x509_cert::Certificate::from_der(&chain.ark_der).unwrap();
            let ask = x509_cert::Certificate::from_der(&chain.ask_der).unwrap();
            let serials = [
                ark.tbs_certificate().serial_number().as_bytes().to_vec(),
                ask.tbs_certificate().serial_number().as_bytes().to_vec(),
            ];
            let serial_refs: Vec<&[u8]> = serials.iter().map(Vec::as_slice).collect();
            core_snp::verify_amd_crl(&crl, &ark, &serial_refs, now_epoch_ms)
        }

        fn write_tcb(report: &mut [u8], start: usize, tcb: [u8; 4]) {
            report[start] = tcb[0];
            report[start + 1] = tcb[1];
            report[start + 6] = tcb[2];
            report[start + 7] = tcb[3];
        }

        fn signed_test_report(
            chain: &SyntheticChain,
            chip_id: &[u8; 64],
            reported_tcb: [u8; 4],
            current_tcb: [u8; 4],
        ) -> Vec<u8> {
            signed_test_report_with_key(&chain.report_key, chip_id, reported_tcb, current_tcb)
        }

        fn signed_test_report_with_key(
            report_key: &EcdsaKeyPair,
            chip_id: &[u8; 64],
            reported_tcb: [u8; 4],
            current_tcb: [u8; 4],
        ) -> Vec<u8> {
            let mut report = vec![0u8; core_snp::REPORT_BYTES];
            report[..4].copy_from_slice(&2u32.to_le_bytes());
            report[52..56].copy_from_slice(&1u32.to_le_bytes());
            report[core_snp::CHIP_ID].copy_from_slice(chip_id);
            write_tcb(&mut report, core_snp::REPORTED_TCB.start, reported_tcb);
            write_tcb(&mut report, core_snp::CURRENT_TCB.start, current_tcb);
            write_tcb(&mut report, core_snp::COMMITTED_TCB.start, current_tcb);
            write_tcb(&mut report, core_snp::LAUNCH_TCB.start, current_tcb);

            let rng = SystemRandom::new();
            let signature = report_key
                .sign(&rng, &report[..672])
                .expect("report signing must work");
            assert_eq!(signature.as_ref().len(), 96);
            let mut r = signature.as_ref()[..48].to_vec();
            let mut s = signature.as_ref()[48..].to_vec();
            r.reverse();
            s.reverse();
            report[672..720].copy_from_slice(&r);
            report[744..792].copy_from_slice(&s);
            report
        }

        fn pem_ca_der(ark_pem: &[u8], ask_pem: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let chain = CaChain::from_pem(ark_pem, ask_pem).unwrap();
            (chain.ark.to_der().unwrap(), chain.ask.to_der().unwrap())
        }

        fn genoa_ca_der() -> (Vec<u8>, Vec<u8>) {
            pem_ca_der(builtin::genoa::ARK, builtin::genoa::ASK)
        }

        fn turin_ca_der() -> (Vec<u8>, Vec<u8>) {
            pem_ca_der(builtin::turin::ARK, builtin::turin::ASK)
        }

        fn monitor_chain_outcome(
            report_bytes: &[u8],
            vcek_der: &[u8],
            ark_der: &[u8],
            ask_der: &[u8],
        ) -> Result<(), VerifyError> {
            let report = parse_report(report_bytes)?;
            let ark = Certificate::from_der(ark_der).map_err(|e| VerifyError::Certificate {
                reason: format!("ARK parse failed: {e}"),
            })?;
            let ask = Certificate::from_der(ask_der).map_err(|e| VerifyError::Certificate {
                reason: format!("ASK parse failed: {e}"),
            })?;
            let ca = CaChain { ark, ask };
            verify_snp_signature(&ca, &report, vcek_der)?;
            check_snp_endorsement_der(ark_der, ask_der, vcek_der, &report)
        }

        fn shared_chain_outcome(
            report_bytes: &[u8],
            vcek_der: &[u8],
            ark_der: &[u8],
            ask_der: &[u8],
            generation: core_snp::SnpGeneration,
        ) -> Result<(), attestation_core::Error> {
            let evidence = core_snp::parse(report_bytes)?;
            core_snp::authenticate_with_chain(
                &evidence,
                &core_snp::ChainAuthenticateInput {
                    ark_der,
                    ask_der,
                    vcek_der,
                    generation,
                    expected_report_data_sha256: None,
                    now_epoch_ms: 1_796_510_000_000,
                },
            )
            .map(|_| ())
        }

        fn shared_crl_outcome(
            chain: &SyntheticChain,
            crl_der: &[u8],
        ) -> Result<(), attestation_core::Error> {
            check_crl(chain, crl_der).map(|_| ())
        }

        fn monitor_crl_outcome(chain: &SyntheticChain, crl_der: &[u8]) -> Result<(), VerifyError> {
            check_amd_crl_der(crl_der, &chain.ark_der, &chain.ask_der, &chain.vcek_der).map(|_| ())
        }

        fn monitor_tcb_outcome(report_bytes: &[u8], generation: Generation) -> String {
            let report = parse_report(report_bytes).unwrap();
            let policy = SnpPolicy::default();
            let appraisal = match generation {
                Generation::Turin => check_turin_tcb(&report, &policy),
                Generation::Milan | Generation::Genoa => check_variant_tcb(&report, &policy),
                Generation::Venice => unreachable!(),
            };
            format!(
                "not_proven={:?}; out_of_date={:?}",
                appraisal.not_proven, appraisal.out_of_date
            )
        }

        fn shared_tcb_outcome(report_bytes: &[u8], generation: core_snp::SnpGeneration) -> String {
            let appraisal = core_snp::appraise_monitor_tcb_report(report_bytes, Some(generation));
            format!(
                "not_proven={:?}; out_of_date={:?}",
                appraisal.not_proven, appraisal.out_of_date
            )
        }

        fn outcome<T, E: std::fmt::Display>(result: Result<T, E>) -> String {
            match result {
                Ok(_) => "Ok".to_string(),
                Err(err) => format!("Err: {err}"),
            }
        }

        fn synthetic_expired_vcek(
            chain: &SyntheticChain,
            chip_id: &[u8; 64],
        ) -> (Vec<u8>, EcdsaKeyPair) {
            let rng = SystemRandom::new();
            let vcek_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let report_key = EcdsaKeyPair::from_pkcs8(
                &ECDSA_P384_SHA384_FIXED_SIGNING,
                &vcek_key.serialize_der(),
                &rng,
            )
            .unwrap();
            let mut params = leaf_params("AMD VCEK test", 3, chip_id, [1, 2, 3, 4]);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
            let cert = params
                .signed_by(
                    &vcek_key,
                    &rcgen::Issuer::from_ca_cert_der(chain.ask.der(), &chain.ask_key.rcgen)
                        .unwrap(),
                )
                .unwrap();
            (
                resign_as_rsa_pss_sha384(cert.der().as_ref(), &chain.ask_key.ring),
                report_key,
            )
        }

        fn synthetic_chain_valid_report(chain: &SyntheticChain, chip_id: &[u8; 64]) -> Vec<u8> {
            signed_test_report(chain, chip_id, [1, 2, 3, 4], [1, 2, 3, 4])
        }

        #[test]
        fn snp_monitor_shared_differential_table() {
            let genoa_report =
                include_bytes!("../tests/fixtures/snp/near-tinfoil-router-report.bin").to_vec();
            let genoa_vcek =
                include_bytes!("../tests/fixtures/snp/near-tinfoil-router-vcek.der").to_vec();
            let turin_report_bytes =
                include_bytes!("../tests/fixtures/snp/turin-report.bin").to_vec();
            let turin_vcek = include_bytes!("../tests/fixtures/snp/turin-vcek.der").to_vec();
            let (genoa_ark, genoa_ask) = genoa_ca_der();
            let (turin_ark, turin_ask) = turin_ca_der();

            let mut rows: Vec<(String, String, String)> = Vec::new();
            fn chain_row(
                rows: &mut Vec<(String, String, String)>,
                name: &str,
                report: &[u8],
                vcek: &[u8],
                ark: &[u8],
                ask: &[u8],
                generation: core_snp::SnpGeneration,
            ) {
                rows.push((
                    name.to_string(),
                    outcome(monitor_chain_outcome(report, vcek, ark, ask)),
                    outcome(shared_chain_outcome(report, vcek, ark, ask, generation)),
                ));
            }

            chain_row(
                &mut rows,
                "fixture near-tinfoil-router chain",
                &genoa_report,
                &genoa_vcek,
                &genoa_ark,
                &genoa_ask,
                core_snp::SnpGeneration::Genoa,
            );
            chain_row(
                &mut rows,
                "fixture turin chain",
                &turin_report_bytes,
                &turin_vcek,
                &turin_ark,
                &turin_ask,
                core_snp::SnpGeneration::Turin,
            );

            rows.push((
                "fixture near-tinfoil-router TCB appraisal".into(),
                monitor_tcb_outcome(&genoa_report, Generation::Genoa),
                shared_tcb_outcome(&genoa_report, core_snp::SnpGeneration::Genoa),
            ));
            rows.push((
                "fixture turin TCB appraisal".into(),
                monitor_tcb_outcome(&turin_report_bytes, Generation::Turin),
                shared_tcb_outcome(&turin_report_bytes, core_snp::SnpGeneration::Turin),
            ));

            let chip = [0xabu8; 64];
            let chain = synthetic_chain([1, 2, 3, 4], &chip);
            let valid_report = synthetic_chain_valid_report(&chain, &chip);
            chain_row(
                &mut rows,
                "synthetic valid chain",
                &valid_report,
                &chain.vcek_der,
                &chain.ark_der,
                &chain.ask_der,
                core_snp::SnpGeneration::Genoa,
            );

            let empty_crl =
                synthetic_crl(&chain.ark, &chain.ark_key, &[], (2020, 1, 1), (2099, 1, 1));
            rows.push((
                "synthetic empty valid CRL".into(),
                outcome(monitor_crl_outcome(&chain, &empty_crl)),
                outcome(shared_crl_outcome(&chain, &empty_crl)),
            ));
            let stale_crl =
                synthetic_crl(&chain.ark, &chain.ark_key, &[], (2019, 1, 1), (2021, 1, 1));
            rows.push((
                "stale CRL".into(),
                outcome(monitor_crl_outcome(&chain, &stale_crl)),
                outcome(shared_crl_outcome(&chain, &stale_crl)),
            ));
            let other_key = test_rsa_key();
            let other_ark = ca_params("Different ARK", 7)
                .self_signed(&other_key.rcgen)
                .unwrap();
            let wrong_issuer_crl =
                synthetic_crl(&other_ark, &other_key, &[], (2020, 1, 1), (2099, 1, 1));
            rows.push((
                "CRL wrong issuer".into(),
                outcome(monitor_crl_outcome(&chain, &wrong_issuer_crl)),
                outcome(shared_crl_outcome(&chain, &wrong_issuer_crl)),
            ));
            let wrong_key = test_rsa_key();
            let impostor = ca_params("AMD ARK test", 8)
                .self_signed(&wrong_key.rcgen)
                .unwrap();
            let bad_sig_crl = synthetic_crl(&impostor, &wrong_key, &[], (2020, 1, 1), (2099, 1, 1));
            rows.push((
                "CRL bad signature".into(),
                outcome(monitor_crl_outcome(&chain, &bad_sig_crl)),
                outcome(shared_crl_outcome(&chain, &bad_sig_crl)),
            ));
            let revoked_crl =
                synthetic_crl(&chain.ark, &chain.ark_key, &[2], (2020, 1, 1), (2099, 1, 1));
            rows.push((
                "CRL revoked ASK serial".into(),
                outcome(monitor_crl_outcome(&chain, &revoked_crl)),
                outcome(shared_crl_outcome(&chain, &revoked_crl)),
            ));

            let (expired_vcek, expired_report_key) = synthetic_expired_vcek(&chain, &chip);
            let expired_report =
                signed_test_report_with_key(&expired_report_key, &chip, [1, 2, 3, 4], [1, 2, 3, 4]);
            chain_row(
                &mut rows,
                "expired VCEK certificate",
                &expired_report,
                &expired_vcek,
                &chain.ark_der,
                &chain.ask_der,
                core_snp::SnpGeneration::Genoa,
            );

            chain_row(
                &mut rows,
                "wrong generation input for turin fixture",
                &turin_report_bytes,
                &turin_vcek,
                &turin_ark,
                &turin_ask,
                core_snp::SnpGeneration::Genoa,
            );

            let mut tampered = genoa_report.clone();
            tampered[144] ^= 1;
            chain_row(
                &mut rows,
                "tampered report measurement",
                &tampered,
                &genoa_vcek,
                &genoa_ark,
                &genoa_ask,
                core_snp::SnpGeneration::Genoa,
            );

            let low_current_report = signed_test_report(&chain, &chip, [1, 2, 3, 4], [1, 2, 3, 3]);
            chain_row(
                &mut rows,
                "certificate TCB above current TCB",
                &low_current_report,
                &chain.vcek_der,
                &chain.ark_der,
                &chain.ask_der,
                core_snp::SnpGeneration::Genoa,
            );

            let mut actual = String::from("input | monitor outcome | shared outcome | same?\n");
            for (input, monitor, shared) in &rows {
                actual.push_str(&format!(
                    "{input} | {monitor} | {shared} | {}\n",
                    if monitor == shared { "yes" } else { "no" }
                ));
            }
            println!("\n{actual}");
            let expected = include_str!("../tests/snp_differential_expected.txt");
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn parse_report_rejects_truncated_and_oversized_bytes() {
        let report = include_bytes!("../tests/fixtures/snp/near-tinfoil-router-report.bin");
        parse_report(report).expect("fixture SNP report must parse");
        assert!(parse_report(&[]).is_err());
        assert!(parse_report(&report[..report.len() - 1]).is_err());
        let mut oversized = report.to_vec();
        oversized.push(0);
        assert!(parse_report(&oversized).is_err());
    }
}
