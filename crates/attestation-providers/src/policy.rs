//! Verification policy — minimum thresholds for TDX, SNP, and NVIDIA.

use serde::{Deserialize, Serialize};

pub const POLICY_VERSION: &str = "2026-12-22.1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub version: String,
    /// Credit a router-served model's workload and source provenance through the attested router.
    pub credit_router_admission: bool,
    pub tdx: TdxPolicy,
    pub snp: SnpPolicy,
    #[serde(default)]
    pub confidentialai: ConfidentialAiPolicy,
    #[serde(default)]
    pub image_provenance: ImageProvenancePolicy,
    #[serde(default)]
    pub chutes: ChutesPolicy,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: POLICY_VERSION.to_string(),
            credit_router_admission: true,
            tdx: TdxPolicy::default(),
            snp: SnpPolicy::default(),
            confidentialai: ConfidentialAiPolicy::default(),
            image_provenance: ImageProvenancePolicy::default(),
            chutes: ChutesPolicy::default(),
        }
    }
}

/// Reviewed Chutes VM images that name the pod a quote was taken for. An older image signs any
/// 32-byte value a Chutes validator key holder sends from outside the VM, and can be asked to sign
/// one laid out like a 1.6.0 value, so the version comes from the signed measurements only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChutesPolicy {
    #[serde(default = "default_chutes_workload_vm_images")]
    pub workload_vm_images: Vec<ChutesVmImage>,
}

/// RTMR0 is left out: it varies with the host's hardware layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChutesVmImage {
    pub version: String,
    pub mr_td: String,
    pub rtmr1: String,
    pub rtmr2: String,
    pub rtmr3: String,
}

impl ChutesPolicy {
    pub fn workload_vm_image(
        &self,
        tdx: &crate::tdx::TdxVerificationResult,
    ) -> Option<&ChutesVmImage> {
        self.workload_vm_images.iter().find(|image| {
            image.mr_td.eq_ignore_ascii_case(&tdx.mr_td)
                && image.rtmr1.eq_ignore_ascii_case(&tdx.rtmr1)
                && image.rtmr2.eq_ignore_ascii_case(&tdx.rtmr2)
                && image.rtmr3.eq_ignore_ascii_case(&tdx.rtmr3)
        })
    }
}

fn default_chutes_workload_vm_images() -> Vec<ChutesVmImage> {
    let image = |version: &str, rtmr2: &str, rtmr3: &str| {
        ChutesVmImage {
        version: version.to_string(),
        mr_td: "261ce538b435e2d0e85fc97e254bc99154c507b7a8e13d59b69f8532384f1d0bfaadfddf3fccc6e0a411203840bbee8d".to_string(),
        rtmr1: "d715721abacf639b21cdbebc48eec7872b0969938c40d542c005a964aa8ed4a1efa7ed88326413c2158a45758ec30c54".to_string(),
        rtmr2: rtmr2.to_string(),
        rtmr3: rtmr3.to_string(),
    }
    };
    vec![
        image(
            "1.6.0",
            "bf258939c66258bd1f3174da42ca6fe306fa392864da1f95ab3f0efa444b2f3e28b253e5f5edcce3026104e458929431",
            "6656c2baad6ae4191f0cd49449da57c9eb1dd1247a7b2c405b6a749cd05bc90fd8ed2fd64e6d7c591cc8011582101431",
        ),
        image(
            "1.6.1",
            "2ffd2cb173ce25b71f940eafc0eff4bfd7dbc9ec9a97b4e5bfa804b2261977afad8857d94eecf7f2d6589d6d7349b8e9",
            "5d0daee83876c6e9028ae83e47c2941d23591c6f9d8c2ea7a4f5fe2b47e76cfd7275edce9b7de53cb3c21bef0913b7d7",
        ),
    ]
}

impl Default for ChutesPolicy {
    fn default() -> Self {
        Self {
            workload_vm_images: default_chutes_workload_vm_images(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfidentialAiPolicy {
    pub route_host: String,
    pub route_workload: String,
    /// Other workloads in the same gateway role; the provider swaps `gateway` and `gateway-b` (blue/green).
    #[serde(default = "default_route_workload_aliases")]
    pub route_workload_aliases: Vec<String>,
}

fn default_route_workload_aliases() -> Vec<String> {
    vec!["gateway-a".to_string(), "gateway-b".to_string()]
}

impl Default for ConfidentialAiPolicy {
    fn default() -> Self {
        Self {
            route_host: "api.confidential.ai".to_string(),
            route_workload: "gateway".to_string(),
            route_workload_aliases: default_route_workload_aliases(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageProvenanceRule {
    pub image_repository: String,
    pub github_repository: String,
    /// A single `*` is a wildcard for part of the workflow file name.
    pub workflow: String,
    pub git_ref: String,
    /// Set when a reusable workflow called by `workflow` signs: the statement records the
    /// caller, but the certificate and `builder.id` name this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_workflow: Option<String>,
}

impl ImageProvenanceRule {
    pub(crate) fn identity_for_statement(&self, workflow_path: &str) -> Option<String> {
        let pattern = self.workflow.as_str();
        let matches = match pattern.split_once('*') {
            None => pattern == workflow_path,
            Some((head, tail)) => {
                // The wildcard must match file-name characters only: a path carrying `@` or
                // `/` would otherwise pin a ref of its own choosing instead of `git_ref`.
                workflow_path
                    .strip_prefix(head)
                    .and_then(|rest| rest.strip_suffix(tail))
                    .is_some_and(|segment| {
                        !segment.is_empty()
                            && segment.chars().all(|c| {
                                c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-'
                            })
                    })
            }
        };
        matches.then(|| {
            let signer = self.signer_workflow.as_deref().unwrap_or(workflow_path);
            format!(
                "https://github.com/{}/{signer}@{}",
                self.github_repository, self.git_ref
            )
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewedImageDigest {
    pub image: String,
    pub digest: String,
    pub reviewed_by: String,
    pub added_on: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageProvenancePolicy {
    #[serde(default = "default_image_provenance_rules")]
    pub attestation_rules: Vec<ImageProvenanceRule>,
    #[serde(default = "default_compose_files_repository")]
    pub compose_files_repository: String,
    #[serde(default = "default_reviewed_image_digests")]
    pub reviewed_digests: Vec<ReviewedImageDigest>,
}

fn default_image_provenance_rules() -> Vec<ImageProvenanceRule> {
    vec![
        ImageProvenanceRule {
            image_repository: "nearaidev/compose-manager".to_string(),
            github_repository: "nearai/compose-manager".to_string(),
            workflow: ".github/workflows/build.yml".to_string(),
            git_ref: "refs/heads/master".to_string(),
            signer_workflow: None,
        },
        ImageProvenanceRule {
            image_repository: "nearaidev/compose-manager-launcher".to_string(),
            github_repository: "nearai/compose-manager".to_string(),
            workflow: ".github/workflows/build.yml".to_string(),
            git_ref: "refs/heads/master".to_string(),
            signer_workflow: None,
        },
        ImageProvenanceRule {
            image_repository: "nearaidev/compose-manager-otelcol".to_string(),
            github_repository: "nearai/compose-manager".to_string(),
            workflow: ".github/workflows/build.yml".to_string(),
            git_ref: "refs/heads/master".to_string(),
            signer_workflow: None,
        },
        ImageProvenanceRule {
            image_repository: "nearaidev/vllm-proxy-rs".to_string(),
            github_repository: "nearai/inference-proxy".to_string(),
            workflow: ".github/workflows/build.yml".to_string(),
            git_ref: "refs/heads/main".to_string(),
            signer_workflow: None,
        },
        ImageProvenanceRule {
            image_repository: "nearaidev/vllm".to_string(),
            github_repository: "nearai/cvm-compose-files".to_string(),
            workflow: ".github/workflows/publish-*.yaml".to_string(),
            git_ref: "refs/heads/main".to_string(),
            signer_workflow: None,
        },
        ImageProvenanceRule {
            image_repository: "nearaidev/sglang".to_string(),
            github_repository: "nearai/cvm-compose-files".to_string(),
            workflow: ".github/workflows/publish-*.yaml".to_string(),
            git_ref: "refs/heads/main".to_string(),
            signer_workflow: None,
        },
        ImageProvenanceRule {
            image_repository: "astral-sh/uv".to_string(),
            github_repository: "astral-sh/uv".to_string(),
            workflow: ".github/workflows/release.yml".to_string(),
            git_ref: "refs/heads/main".to_string(),
            signer_workflow: Some(".github/workflows/build-docker.yml".to_string()),
        },
    ]
}

fn default_compose_files_repository() -> String {
    "nearai/cvm-compose-files".to_string()
}

fn default_reviewed_image_digests() -> Vec<ReviewedImageDigest> {
    Vec::new()
}

impl ImageProvenancePolicy {
    pub fn attestation_rule_for(&self, repository: &str) -> Option<&ImageProvenanceRule> {
        self.attestation_rules
            .iter()
            .find(|rule| rule.image_repository == repository)
    }

    pub fn reviewed_digest_for(
        &self,
        repository: &str,
        digest: &str,
    ) -> Option<&ReviewedImageDigest> {
        let digest = digest.trim_start_matches("sha256:").to_ascii_lowercase();
        self.reviewed_digests.iter().find(|entry| {
            entry.image == repository
                && entry
                    .digest
                    .trim_start_matches("sha256:")
                    .eq_ignore_ascii_case(&digest)
        })
    }
}

impl Default for ImageProvenancePolicy {
    fn default() -> Self {
        Self {
            attestation_rules: default_image_provenance_rules(),
            compose_files_repository: default_compose_files_repository(),
            reviewed_digests: default_reviewed_image_digests(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TdxPolicy {
    pub minimum_tee_tcb_svn: String,
    pub accepted_mr_seams: Vec<String>,
    /// In report byte order. DEBUG is always forbidden.
    #[serde(default = "default_tdattributes_allowed")]
    pub tdattributes_allowed: [u8; 8],
    /// The default requires SEPT_VE_DISABLE (bit 28).
    #[serde(default = "default_tdattributes_required")]
    pub tdattributes_required: [u8; 8],
    /// A mask in report byte order: any subset of these bits passes.
    #[serde(default = "default_xfam_allowed")]
    pub xfam_allowed: [u8; 8],
}

fn default_tdattributes_allowed() -> [u8; 8] {
    [0, 0, 0, 16, 0, 0, 0, 0]
}
fn default_tdattributes_required() -> [u8; 8] {
    [0, 0, 0, 0x10, 0, 0, 0, 0]
}
fn default_xfam_allowed() -> [u8; 8] {
    [231, 2, 6, 0, 0, 0, 0, 0]
}

impl Default for TdxPolicy {
    fn default() -> Self {
        Self {
            minimum_tee_tcb_svn: "03010200000000000000000000000000".to_string(),
            // Empty on purpose: Intel QVL authenticates the TDX module, and MRSEAM values
            // merely seen in the wild are not a trustworthy allowlist.
            accepted_mr_seams: Vec::new(),
            tdattributes_allowed: default_tdattributes_allowed(),
            tdattributes_required: default_tdattributes_required(),
            xfam_allowed: default_xfam_allowed(),
        }
    }
}

impl TdxPolicy {
    pub fn minimum_tee_tcb_svn_bytes(&self) -> Result<[u8; 16], hex::FromHexError> {
        let bytes = hex::decode(&self.minimum_tee_tcb_svn)?;
        let mut arr = [0u8; 16];
        if bytes.len() != 16 {
            return hex::decode("xy").map(|_| arr);
        }
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }
}

fn default_true() -> bool {
    true
}

pub const TURIN_TCB_SOURCE_URL: &str =
    "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3027.html";

/// Turin (CPUID family 0x1A) numbers its TCB SVNs separately, so it has its own minimums.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TurinTcbPolicy {
    pub c1_minimum_microcode: u8,
    pub dense_b0_minimum_microcode: u8,
    pub source: String,
}

impl Default for TurinTcbPolicy {
    fn default() -> Self {
        Self {
            c1_minimum_microcode: 0x51,
            dense_b0_minimum_microcode: 0x4E,
            source: format!(
                "{TURIN_TCB_SOURCE_URL} (rev 2026-02-27, TCB Value for Attestation: \
                 Turin C1 TCB[MICROCODE] >= 0x51, Turin Dense B0 >= 0x4E); \
                 no Turin bootloader/TEE/SNP/FMC minimum is enforced \
                 (AMD-SB-3034 values withdrawn 2026-09-24)"
            ),
        }
    }
}

pub const SNP_VARIANT_TCB_SOURCE_URLS: [&str; 2] = [
    "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3019.html",
    "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3027.html",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnpBulletinMinimum {
    pub bulletin: String,
    pub severity: String,
    pub snp: Option<u8>,
    pub microcode: Option<u8>,
}

/// TCB SVNs are numbered per product and microcode revisions per stepping, so one floor
/// cannot serve every CPU variant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnpVariantTcb {
    pub variant: String,
    pub family: u8,
    pub model: u8,
    pub stepping: u8,
    pub minimums: Vec<SnpBulletinMinimum>,
}

fn default_snp_variants() -> Vec<SnpVariantTcb> {
    [
        ("Milan B1", 0x01, 1, 0x18, 0xDB, 0xDE),
        ("Milan-X B2", 0x01, 2, 0x18, 0x44, 0x47),
        ("Genoa B1", 0x11, 1, 0x17, 0x54, 0x56),
        ("Genoa-X B2", 0x11, 2, 0x17, 0x4F, 0x51),
        ("Bergamo/Siena A2", 0xA0, 2, 0x17, 0x19, 0x1B),
    ]
    .into_iter()
    .map(
        |(variant, model, stepping, sb3019_snp, sb3019_microcode, sb3027_microcode)| {
            SnpVariantTcb {
                variant: variant.to_string(),
                family: 0x19,
                model,
                stepping,
                minimums: vec![
                    SnpBulletinMinimum {
                        bulletin: "AMD-SB-3019".to_string(),
                        severity: "High".to_string(),
                        snp: Some(sb3019_snp),
                        microcode: Some(sb3019_microcode),
                    },
                    SnpBulletinMinimum {
                        bulletin: "AMD-SB-3027".to_string(),
                        severity: "Low".to_string(),
                        snp: None,
                        microcode: Some(sb3027_microcode),
                    },
                ],
            }
        },
    )
    .collect()
}

fn default_snp_variant_sources() -> Vec<String> {
    SNP_VARIANT_TCB_SOURCE_URLS
        .iter()
        .map(|url| url.to_string())
        .collect()
}

fn default_snp_not_yet_enforced() -> String {
    "AMD-SB-3037, AMD-SB-3038, AMD-SB-3054, AMD-SB-3058 and AMD-SB-3059 \
     (revised 2026-11-10) publish higher TCB[SNP] values (Milan 0x1E/0x1F, \
     Genoa 0x1D/0x1E, Turin 0x05/0x06/0x07/0x08). They are recorded here and \
     not enforced by this policy version."
        .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishedSnpLevel {
    pub generation: String,
    pub bulletin: String,
    pub snp: u8,
    pub url: String,
}

/// Read from the AMD bulletin pages on 2026-12-06. Informational: never an enforced minimum.
fn default_published_snp_levels() -> Vec<PublishedSnpLevel> {
    [
        ("Milan", "3037", 0x1E),
        ("Milan", "3038", 0x1E),
        ("Milan", "3054", 0x1E),
        ("Milan", "3059", 0x1F),
        ("Genoa", "3037", 0x1D),
        ("Genoa", "3038", 0x1D),
        ("Genoa", "3059", 0x1E),
        ("Turin", "3058", 0x05),
        ("Turin", "3037", 0x06),
        ("Turin", "3054", 0x06),
        ("Turin", "3038", 0x07),
        ("Turin", "3059", 0x08),
    ]
    .into_iter()
    .map(|(generation, number, snp)| PublishedSnpLevel {
        generation: generation.to_string(),
        bulletin: format!("AMD-SB-{number}"),
        snp,
        url: format!(
            "https://www.amd.com/en/resources/product-security/bulletin/amd-sb-{number}.html"
        ),
    })
    .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnpPolicy {
    #[serde(default = "default_snp_variants")]
    pub variants: Vec<SnpVariantTcb>,
    #[serde(default = "default_snp_variant_sources")]
    pub variant_sources: Vec<String>,
    #[serde(default = "default_snp_not_yet_enforced")]
    pub not_yet_enforced: String,
    #[serde(default = "default_published_snp_levels")]
    pub published_snp_levels: Vec<PublishedSnpLevel>,
    #[serde(default = "default_turin_tcb")]
    pub turin: TurinTcbPolicy,
    pub require_smt_disabled: bool,
    #[serde(default)]
    pub require_tsme: bool,
    #[serde(default = "default_true")]
    pub tinfoil_platform_endorsements: bool,
}

fn default_turin_tcb() -> TurinTcbPolicy {
    TurinTcbPolicy::default()
}

impl Default for SnpPolicy {
    fn default() -> Self {
        Self {
            variants: default_snp_variants(),
            variant_sources: default_snp_variant_sources(),
            not_yet_enforced: default_snp_not_yet_enforced(),
            published_snp_levels: default_published_snp_levels(),
            turin: TurinTcbPolicy::default(),
            require_smt_disabled: false,
            require_tsme: false,
            tinfoil_platform_endorsements: true,
        }
    }
}

impl SnpPolicy {
    pub fn variant_for(&self, family: u8, model: u8, stepping: u8) -> Option<&SnpVariantTcb> {
        self.variants.iter().find(|entry| {
            entry.family == family && entry.model == model && entry.stepping == stepping
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialized_policy_documents_the_turin_tcb_table_with_its_source() {
        let policy = SnpPolicy::default();
        assert_eq!(policy.turin.c1_minimum_microcode, 0x51);
        assert_eq!(policy.turin.dense_b0_minimum_microcode, 0x4E);

        let json = serde_json::to_string(&Policy::default()).expect("policy serializes");
        assert!(json.contains(TURIN_TCB_SOURCE_URL), "{json}");
        assert!(json.contains("\"c1_minimum_microcode\":81"), "{json}");
        assert!(json.contains("\"dense_b0_minimum_microcode\":78"), "{json}");
        assert!(
            json.contains("AMD-SB-3034 values withdrawn 2026-09-24"),
            "{json}"
        );

        let legacy = serde_json::json!({
            "minimum_bootloader": 7,
            "minimum_tee": 0,
            "minimum_snp": 14,
            "minimum_microcode": 72,
            "require_smt_disabled": false,
            "require_tsme": true
        });
        let parsed: SnpPolicy =
            serde_json::from_value(legacy).expect("pre-table policy JSON still deserializes");
        assert_eq!(parsed.turin, TurinTcbPolicy::default());
        assert_eq!(parsed.variants, SnpPolicy::default().variants);
        assert_eq!(
            parsed.published_snp_levels,
            SnpPolicy::default().published_snp_levels
        );
    }

    #[test]
    fn published_snp_levels_table_carries_each_bulletin_value_and_source() {
        let policy = SnpPolicy::default();
        let value = |generation: &str, bulletin: &str| {
            policy
                .published_snp_levels
                .iter()
                .find(|level| level.generation == generation && level.bulletin == bulletin)
                .map(|level| (level.snp, level.url.as_str()))
        };
        for (generation, number, snp) in [
            ("Milan", "AMD-SB-3037", 0x1E),
            ("Milan", "AMD-SB-3038", 0x1E),
            ("Milan", "AMD-SB-3054", 0x1E),
            ("Milan", "AMD-SB-3059", 0x1F),
            ("Genoa", "AMD-SB-3037", 0x1D),
            ("Genoa", "AMD-SB-3038", 0x1D),
            ("Genoa", "AMD-SB-3059", 0x1E),
            ("Turin", "AMD-SB-3058", 0x05),
            ("Turin", "AMD-SB-3037", 0x06),
            ("Turin", "AMD-SB-3054", 0x06),
            ("Turin", "AMD-SB-3038", 0x07),
            ("Turin", "AMD-SB-3059", 0x08),
        ] {
            let (published, url) = value(generation, number)
                .unwrap_or_else(|| panic!("{number} {generation} is in the table"));
            assert_eq!(published, snp, "{number} {generation}");
            assert_eq!(
                url,
                format!(
                    "https://www.amd.com/en/resources/product-security/bulletin/{}.html",
                    number.to_ascii_lowercase()
                )
            );
        }
        assert_eq!(policy.published_snp_levels.len(), 12);
    }

    #[test]
    fn variant_table_carries_per_bulletin_minimums_and_unenforced_values() {
        let policy = SnpPolicy::default();
        let genoa = policy
            .variant_for(0x19, 0x11, 1)
            .expect("Genoa B1 is in the table");
        assert_eq!(genoa.variant, "Genoa B1");
        assert_eq!(
            genoa
                .minimums
                .iter()
                .map(|minimum| (
                    minimum.bulletin.as_str(),
                    minimum.severity.as_str(),
                    minimum.snp,
                    minimum.microcode
                ))
                .collect::<Vec<_>>(),
            vec![
                ("AMD-SB-3019", "High", Some(0x17), Some(0x54)),
                ("AMD-SB-3027", "Low", None, Some(0x56)),
            ]
        );
        assert_eq!(
            policy.variant_for(0x19, 0x11, 2).unwrap().minimums[1].microcode,
            Some(0x51)
        );
        assert_eq!(
            policy.variant_for(0x19, 0xA0, 2).unwrap().minimums[1].microcode,
            Some(0x1B)
        );
        assert!(policy.variant_for(0x19, 0x11, 3).is_none());
        assert!(policy.variant_for(0x1A, 0x02, 1).is_none());

        let json = serde_json::to_string(&Policy::default()).expect("policy serializes");
        for source in SNP_VARIANT_TCB_SOURCE_URLS {
            assert!(json.contains(source), "{json}");
        }
        assert!(json.contains("AMD-SB-3037"), "{json}");
        assert!(
            json.contains("not enforced by this policy version"),
            "{json}"
        );
    }

    #[test]
    fn image_provenance_table_matches_rules_and_reviewed_digests() {
        let policy = ImageProvenancePolicy::default();
        let rule = policy
            .attestation_rule_for("nearaidev/compose-manager")
            .expect("compose-manager is attested");
        assert_eq!(rule.github_repository, "nearai/compose-manager");
        assert_eq!(rule.workflow, ".github/workflows/build.yml");
        assert_eq!(rule.git_ref, "refs/heads/master");
        assert!(policy
            .attestation_rule_for("nearaidev/compose-manager-launcher")
            .is_some());
        assert!(policy
            .attestation_rule_for("nearaidev/compose-manager-otelcol")
            .is_some());
        for uncovered in [
            "certbot/dns-cloudflare",
            "otel/opentelemetry-collector-contrib",
            "alpine",
            "nearaidev/compose-manager2",
            "nearaidev/vllm-proxy-rs2",
        ] {
            assert!(
                policy.attestation_rule_for(uncovered).is_none(),
                "{uncovered} has no attestation rule"
            );
        }
        assert_eq!(
            policy
                .attestation_rule_for("nearaidev/vllm-proxy-rs")
                .map(|rule| rule.github_repository.as_str()),
            Some("nearai/inference-proxy"),
            "the proxy accepts only inference-proxy bundles"
        );

        assert!(policy.reviewed_digests.is_empty());

        let reviewed = ImageProvenancePolicy {
            reviewed_digests: vec![ReviewedImageDigest {
                image: "certbot/dns-cloudflare".to_string(),
                digest: format!("sha256:{}", "ab".repeat(32)),
                reviewed_by: "example-reviewer".to_string(),
                added_on: "2026-11-26".to_string(),
            }],
            ..ImageProvenancePolicy::default()
        };
        assert!(reviewed
            .reviewed_digest_for("certbot/dns-cloudflare", &"ab".repeat(32))
            .is_some());
        assert!(reviewed
            .reviewed_digest_for("certbot/dns-cloudflare", &"00".repeat(32))
            .is_none());
        assert!(reviewed
            .reviewed_digest_for("certbot/other", &"ab".repeat(32))
            .is_none());
    }

    #[test]
    fn wildcard_workflow_segment_rejects_ref_and_path_smuggling() {
        let policy = ImageProvenancePolicy::default();
        let rule = policy
            .attestation_rule_for("nearaidev/vllm")
            .expect("the vllm rule anchors publish-*");
        assert_eq!(rule.workflow, ".github/workflows/publish-*.yaml");

        assert_eq!(
            rule.identity_for_statement(
                ".github/workflows/publish-vllm-v0.34.0-pd-router-r2.yaml"
            ),
            Some(
                "https://github.com/nearai/cvm-compose-files/.github/workflows/publish-vllm-v0.34.0-pd-router-r2.yaml@refs/heads/main"
                    .to_string()
            )
        );
        for path in [
            ".github/workflows/publish-a.yaml@refs/heads/x.yaml",
            ".github/workflows/publish-a/b.yaml",
            ".github/workflows/publish-.yaml",
            ".github/workflows/publish-a.yaml/extra",
            ".github/workflows/publish-a y.yaml",
            ".github/workflows/publish-a.yaml.bak",
        ] {
            assert!(
                rule.identity_for_statement(path).is_none(),
                "{path} must not instantiate the pinned identity"
            );
        }
    }

    #[test]
    fn credit_router_admission_is_policy_data() {
        assert!(Policy::default().credit_router_admission);
        let json = serde_json::to_string(&Policy::default()).expect("policy serializes");
        assert!(json.contains("\"credit_router_admission\":true"), "{json}");
    }
}
