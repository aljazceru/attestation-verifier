//! Offline checks of attestation evidence for the monitor and SDKs: no network, clock or files.
//! `authenticate` errors on evidence that is not genuine; `appraise` returns findings for policy.

pub mod aci;
pub mod chutes;
pub mod dstack;
pub mod nvidia;
pub mod ppq;
pub mod redpill;
pub mod sigstore;
pub mod snp;
pub mod snp_coordinator;
pub mod snp_launch_digest;
pub mod tdx;
pub mod tinfoil;
pub mod tinfoil_config;

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidEvidence(String),
    InvalidCertificate(String),
    CertificateRevoked(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvidence(message)
            | Self::InvalidCertificate(message)
            | Self::CertificateRevoked(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::InvalidEvidence(message.into())
}

pub(crate) fn invalid_certificate(message: impl Into<String>) -> Error {
    Error::InvalidCertificate(message.into())
}
