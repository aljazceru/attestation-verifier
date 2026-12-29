//! Error types for attestation verification.

use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum VerifyError {
    #[error("{source}")]
    HardwareAppraisal { source: Box<VerifyError> },

    #[error("TDX quote verification failed: {reason}")]
    TdxQuote { reason: String },

    #[error("AMD SEV-SNP verification failed: {reason}")]
    SnpReport { reason: String },

    #[error("NVIDIA NRAS verification failed: {reason}")]
    NvidiaJwt { reason: String },

    #[error("TLS certificate binding failed: {reason}")]
    TlsBinding { reason: String },

    #[error("Policy check failed: {reason}")]
    Policy { reason: String },

    #[error("Policy check failed: {reason}")]
    PolicyRejected {
        reason: String,
        evidence: Box<RejectedEvidence>,
    },

    #[error("Nonce mismatch (possible replay): expected {expected}, got {actual}")]
    NonceMismatch { expected: String, actual: String },

    #[error("Network error: {reason}")]
    Network { reason: String },

    #[error("Collateral fetch failed: {reason}")]
    Collateral { reason: String },

    #[error("Certificate parsing failed: {reason}")]
    Certificate { reason: String },

    #[error("Evidence incomplete: {reason}")]
    EvidenceIncomplete { reason: String },

    #[error("Decoding failed: {reason}")]
    Decode { reason: String },

    #[error("Compose hash mismatch: expected {expected}, got {actual}")]
    ComposeHash { expected: String, actual: String },

    #[error("Attested manifest does not match the CDN manifest: {reason}")]
    ManifestMismatch { reason: String },
}

#[derive(Debug, Clone)]
pub enum RejectedEvidence {
    Tdx(crate::tdx::TdxVerificationResult),
    Snp(crate::snp::SnpVerificationResult),
}

impl VerifyError {
    pub fn hardware_appraisal(self) -> Self {
        if self.is_transient() {
            self
        } else {
            Self::HardwareAppraisal {
                source: Box::new(self),
            }
        }
    }

    pub fn rejected_evidence(&self) -> Option<&RejectedEvidence> {
        match self {
            Self::HardwareAppraisal { source } => source.rejected_evidence(),
            Self::PolicyRejected { evidence, .. } => Some(evidence),
            _ => None,
        }
    }

    pub fn is_transient(&self) -> bool {
        if let Self::HardwareAppraisal { source } = self {
            return source.is_transient();
        }
        matches!(
            self,
            VerifyError::Network { .. } | VerifyError::Collateral { .. }
        )
    }
}
