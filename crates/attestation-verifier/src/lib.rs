//! Zero-trust TEE attestation verifier for confidential inference providers.

pub mod providers;
pub mod runner;
pub mod storage;

pub use attestation_providers::{
    aci, c8s, chutes, error, evidence, ghattest, maple, nanogpt, nvidia, policy, ppq, prem,
    privatemode_sdk, registry, snp, tdx, tinfoil, tinfoil_v3, tls, venice,
};
pub use attestation_providers::{Policy, VerifyError};
