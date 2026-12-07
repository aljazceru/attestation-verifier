//! The provider roster compiled into this binary.

pub struct ProviderInfo {
    pub slug: &'static str,
    pub name: &'static str,
    pub summary: &'static str,
    pub env_vars: &'static [&'static str],
    pub model_checks: bool,
}

pub const GLOBAL_ENV_VARS: &[&str] = &[
    "ATTESTATION_DB_PATH",
    "ATTESTATION_CHECK_TIMEOUT_SECS",
    "PCCS_URL",
];

pub const PROVIDERS: &[ProviderInfo] = &[
    ProviderInfo {
        slug: "tinfoil",
        name: "Tinfoil",
        summary: "Router enclave plus catalog-driven model checks: TDX/SNP quote, TLS key binding, signed release measurement, and backend enclave disclosure via the inference API.",
        env_vars: &["TINFOIL_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "TINFOIL_BILLABLE_PROBES"],
        model_checks: true,
    },
    ProviderInfo {
        slug: "venice",
        name: "Venice.ai",
        summary: "Catalog-driven TEE model checks over the dstack/ACI attestation report (e2ee-* models).",
        env_vars: &[],
        model_checks: true,
    },
    ProviderInfo {
        slug: "near",
        name: "NEAR AI",
        summary: "Catalog-driven TEE model checks over cloud-api.near.ai attestation reports (nearai and attested-3p models).",
        env_vars: &["NEAR_API_KEY"],
        model_checks: true,
    },
    ProviderInfo {
        slug: "redpill",
        name: "Redpill",
        summary: "Catalog-driven TEE model checks over api.redpill.ai attestation reports (phala/ models).",
        env_vars: &[],
        model_checks: true,
    },
    ProviderInfo {
        slug: "chutes",
        name: "Chutes",
        summary: "TEE evidence checks: Intel TDX quote verification and report_data binding for discovered chute models, plus a health-style API check.",
        env_vars: &["CHUTES_API_KEY", "CHUTES_VERIFY_CONCURRENCY"],
        model_checks: true,
    },
    ProviderInfo {
        slug: "maple",
        name: "Maple",
        summary: "AWS Nitro Enclave attestation with ECDH key exchange on enclave.trymaple.ai.",
        env_vars: &[],
        model_checks: false,
    },
    ProviderInfo {
        slug: "privatemode",
        name: "Privatemode",
        summary: "Independent SDK-era attestation (SNP quote, AMD chain, manifest/policy binding, mesh-CA channel) plus discovered model checks.",
        env_vars: &["PRIVATEMODE_API_KEY", "PRIVATEMODE_RECORD_ATTEST"],
        model_checks: true,
    },
    ProviderInfo {
        slug: "nanogpt",
        name: "NanoGPT",
        summary: "Catalog-driven TEE model checks over api.nano-gpt.com, including relayed Chutes evidence.",
        env_vars: &["NANOGPT_API_KEY", "CHUTES_API_KEY"],
        model_checks: true,
    },
    ProviderInfo {
        slug: "ppq",
        name: "PPQ.AI",
        summary: "Catalog-driven model checks verifying PPQ's Tinfoil router bundle (SNP quote, enclave certificate binding, signed release measurement) for private/ models.",
        env_vars: &["GITHUB_TOKEN", "GH_TOKEN"],
        model_checks: true,
    },
    ProviderInfo {
        slug: "confidentialai",
        name: "Confidential AI",
        summary: "c8s attest-lb front-door receipt: TDX quote, nonce transcript binding, TLS leaf, mesh identity, route digest and signed release pins.",
        env_vars: &[],
        model_checks: false,
    },
    ProviderInfo {
        slug: "prem",
        name: "Prem",
        summary: "Prem gateway evidence: published TDX invariants plus per-model CPU/GPU nonce-bound quotes. Model list comes from --models-file.",
        env_vars: &["PREM_API_KEY"],
        model_checks: true,
    },
];

pub fn provider_info(slug: &str) -> Option<&'static ProviderInfo> {
    PROVIDERS.iter().find(|provider| provider.slug == slug)
}

pub fn known_slugs() -> std::collections::BTreeSet<String> {
    PROVIDERS
        .iter()
        .map(|provider| provider.slug.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_slugs_are_unique_and_cover_every_check_type() {
        let mut slugs = std::collections::BTreeSet::new();
        for provider in PROVIDERS {
            assert!(slugs.insert(provider.slug), "duplicate slug {}", provider.slug);
            assert!(!provider.name.is_empty());
            assert!(!provider.summary.is_empty());
        }
        for slug in [
            "tinfoil", "venice", "near", "redpill", "chutes", "maple", "privatemode",
            "nanogpt", "ppq", "confidentialai", "prem",
        ] {
            assert!(provider_info(slug).is_some(), "missing provider {slug}");
        }
    }
}
