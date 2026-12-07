//! Provider evidence fetching and verification for confidential inference providers.

pub mod aci;
pub mod c8s;
pub mod error;
pub mod evidence;
pub mod ghattest;
pub mod maple;
pub mod nanogpt;
pub mod nvidia;
pub mod policy;
pub mod ppq;
pub mod prem;
pub mod privatemode_sdk;
pub mod registry;
pub mod snp;
pub mod tdx;
pub mod tinfoil;
pub mod tls;
pub mod venice;

pub use error::VerifyError;
pub use policy::Policy;
