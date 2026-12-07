//! Zero-trust TEE attestation verifier for confidential inference providers.

pub mod providers;
pub mod runner;
pub mod storage;

pub use attestation_providers::{
    aci, c8s, error, evidence, ghattest, maple, nanogpt, nvidia, policy, ppq, prem,
    privatemode_sdk, registry, snp, tdx, tinfoil, tls, venice,
};
pub use attestation_providers::{Policy, VerifyError};
