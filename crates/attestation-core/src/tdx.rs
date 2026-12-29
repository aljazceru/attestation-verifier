//! Intel TDX (DCAP) quotes, checked offline.
//! The caller compares `report_data` to its nonce and supplies the collateral.

use dcap_qvl::{
    quote::{Quote, Report, TDReport10},
    tcb_info::TcbStatus,
    QuoteCollateralV3,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Anything under 48 bytes is the quote header alone or less.
pub const MIN_QUOTE_BYTES: usize = 48;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("TDX DCAP quote verification failed: {0}")]
    NotGenuine(String),
    #[error("TDX DCAP quote verification panicked")]
    Panicked,
    #[error("TDX quote parse failed: {0}")]
    Malformed(String),
    #[error("TDX verifier received an SGX quote")]
    SgxQuote,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdReportFacts {
    pub seam_attributes: [u8; 8],
    #[serde(with = "wide_array")]
    pub mr_owner: [u8; 48],
    #[serde(with = "wide_array")]
    pub mr_owner_config: [u8; 48],
    pub tee_tcb_svn: [u8; 16],
    #[serde(with = "wide_array")]
    pub mr_seam: [u8; 48],
    #[serde(with = "wide_array")]
    pub mr_signer_seam: [u8; 48],
    pub td_attributes: [u8; 8],
    pub xfam: [u8; 8],
    #[serde(with = "wide_array")]
    pub mr_td: [u8; 48],
    #[serde(with = "wide_array")]
    pub mr_config_id: [u8; 48],
    #[serde(with = "wide_array")]
    pub report_data: [u8; 64],
    #[serde(with = "wide_array")]
    pub rtmr0: [u8; 48],
    #[serde(with = "wide_array")]
    pub rtmr1: [u8; 48],
    #[serde(with = "wide_array")]
    pub rtmr2: [u8; 48],
    #[serde(with = "wide_array")]
    pub rtmr3: [u8; 48],
}

mod wide_array {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer, const N: usize>(
        value: &[u8; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<[u8; N], D::Error> {
        let bytes: Vec<u8> = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("wrong byte-array length"))
    }
}

impl From<&TDReport10> for TdReportFacts {
    fn from(td: &TDReport10) -> Self {
        Self {
            seam_attributes: td.seam_attributes,
            mr_owner: td.mr_owner,
            mr_owner_config: td.mr_owner_config,
            tee_tcb_svn: td.tee_tcb_svn,
            mr_seam: td.mr_seam,
            mr_signer_seam: td.mr_signer_seam,
            td_attributes: td.td_attributes,
            xfam: td.xfam,
            mr_td: td.mr_td,
            mr_config_id: td.mr_config_id,
            report_data: td.report_data,
            rtmr0: td.rt_mr0,
            rtmr1: td.rt_mr1,
            rtmr2: td.rt_mr2,
            rtmr3: td.rt_mr3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbFacts {
    pub status: String,
    pub advisory_ids: Vec<String>,
    pub platform_status: TcbStatus,
    pub qe_status: TcbStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxFacts {
    pub report: TdReportFacts,
    pub tcb: TcbFacts,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdxPolicy {
    pub minimum_tee_tcb_svn: [u8; 16],
    pub accepted_mr_seams: Vec<String>,
    pub tdattributes_required: [u8; 8],
    pub tdattributes_allowed: [u8; 8],
    pub xfam_allowed: [u8; 8],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    TcbNotUpToDate { status: String },
    Advisories { advisory_ids: Vec<String> },
    TcbComponentNotUpToDate { platform: TcbStatus, qe: TcbStatus },
    TcbSvnBelowMinimum { tee_tcb_svn: [u8; 16] },
    MrSeamNotAllowlisted { mr_seam: [u8; 48] },
    TdAttributeDebugSet,
    TdAttributeRequiredMissing { bit: u8 },
    TdAttributeDisallowed { bit: u8 },
    XfamDisallowed { bit: u8 },
}
impl Finding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::TcbNotUpToDate { .. } => "tdx-tcb-not-up-to-date",
            Self::Advisories { .. } => "tdx-advisories-open",
            Self::TcbComponentNotUpToDate { .. } => "tdx-tcb-component-not-up-to-date",
            Self::TcbSvnBelowMinimum { .. } => "tdx-tcb-svn-below-minimum",
            Self::MrSeamNotAllowlisted { .. } => "tdx-mrseam-not-allowlisted",
            Self::TdAttributeDebugSet => "tdx-debug-attribute-set",
            Self::TdAttributeRequiredMissing { .. } => "tdx-td-attribute-required-missing",
            Self::TdAttributeDisallowed { .. } => "tdx-td-attribute-disallowed",
            Self::XfamDisallowed { .. } => "tdx-xfam-disallowed",
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TcbNotUpToDate { status } => write!(f, "TCB status is not UpToDate: {status}"),
            Self::Advisories { advisory_ids } => {
                write!(f, "Intel advisories are open: {advisory_ids:?}")
            }
            Self::TcbComponentNotUpToDate { platform, qe } => {
                write!(
                    f,
                    "TCB component status is not UpToDate: platform={platform}, qe={qe}"
                )
            }
            Self::TcbSvnBelowMinimum { tee_tcb_svn } => {
                write!(f, "TCB SVN below minimum: {}", hex(tee_tcb_svn))
            }
            Self::MrSeamNotAllowlisted { mr_seam } => {
                write!(f, "MRSEAM not in allowlist: {}", hex(mr_seam))
            }
            Self::TdAttributeDebugSet => write!(f, "TDATTRIBUTES DEBUG bit 0 is set"),
            Self::TdAttributeRequiredMissing { bit } => {
                write!(f, "TDATTRIBUTES required bit {bit} is not set")
            }
            Self::TdAttributeDisallowed { bit } => {
                write!(f, "TDATTRIBUTES bit {bit} is not allowed")
            }
            Self::XfamDisallowed { bit } => write!(f, "XFAM bit {bit} is not allowed"),
        }
    }
}

/// Parses only: nothing here shows the quote is genuine.
pub fn parse(quote_bytes: &[u8]) -> Result<TdReportFacts, Error> {
    let quote = Quote::parse(quote_bytes).map_err(|err| Error::Malformed(err.to_string()))?;
    let td = match &quote.report {
        Report::TD10(td) => td,
        Report::TD15(td) => &td.base,
        // The 1.5ex extension fields are signed but not appraised.
        Report::TD15Ex(td) => &td.base.base,
        Report::SgxEnclave(_) => return Err(Error::SgxQuote),
    };
    Ok(td.into())
}

pub fn authenticate(
    quote_bytes: &[u8],
    collateral: &QuoteCollateralV3,
    now: u64,
) -> Result<TdxFacts, Error> {
    catch_unwind(AssertUnwindSafe(|| {
        let verified = dcap_qvl::verify::verify(quote_bytes, collateral, now)
            .map_err(|err| Error::NotGenuine(err.to_string()))?;
        Ok(TdxFacts {
            report: parse(quote_bytes)?,
            tcb: TcbFacts {
                status: verified.status,
                advisory_ids: verified.advisory_ids,
                platform_status: verified.platform_status.status,
                qe_status: verified.qe_status.status,
            },
        })
    }))
    .map_err(|_| Error::Panicked)?
}

pub fn appraise(facts: &TdxFacts, policy: &TdxPolicy) -> Vec<Finding> {
    let mut findings = appraise_tcb(&facts.tcb);
    findings.extend(appraise_report(&facts.report, policy));
    findings
}

pub fn appraise_tcb(tcb: &TcbFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    if tcb.status != "UpToDate" {
        findings.push(Finding::TcbNotUpToDate {
            status: tcb.status.clone(),
        });
    }
    if tcb.platform_status != TcbStatus::UpToDate || tcb.qe_status != TcbStatus::UpToDate {
        findings.push(Finding::TcbComponentNotUpToDate {
            platform: tcb.platform_status,
            qe: tcb.qe_status,
        });
    }
    if !tcb.advisory_ids.is_empty() {
        findings.push(Finding::Advisories {
            advisory_ids: tcb.advisory_ids.clone(),
        });
    }
    findings
}

pub fn appraise_report(report: &TdReportFacts, policy: &TdxPolicy) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !report
        .tee_tcb_svn
        .iter()
        .zip(policy.minimum_tee_tcb_svn)
        .all(|(a, m)| *a >= m)
    {
        findings.push(Finding::TcbSvnBelowMinimum {
            tee_tcb_svn: report.tee_tcb_svn,
        });
    }
    if !policy.accepted_mr_seams.is_empty()
        && !policy.accepted_mr_seams.contains(&hex(&report.mr_seam))
    {
        findings.push(Finding::MrSeamNotAllowlisted {
            mr_seam: report.mr_seam,
        });
    }
    if report.td_attributes[0] & 1 != 0 {
        findings.push(Finding::TdAttributeDebugSet);
    }
    findings.extend(
        unset_bits(&policy.tdattributes_required, &report.td_attributes)
            .map(|bit| Finding::TdAttributeRequiredMissing { bit }),
    );
    findings.extend(
        unset_bits(&report.td_attributes, &policy.tdattributes_allowed)
            // Bit 0 is DEBUG, reported above whatever an operator mask allows.
            .skip_while(|bit| *bit == 0)
            .map(|bit| Finding::TdAttributeDisallowed { bit }),
    );
    findings.extend(
        unset_bits(&report.xfam, &policy.xfam_allowed).map(|bit| Finding::XfamDisallowed { bit }),
    );
    findings
}

fn unset_bits<'a>(set: &'a [u8; 8], cleared: &'a [u8; 8]) -> impl Iterator<Item = u8> + 'a {
    (0u8..64).filter(move |bit| {
        let flag = 1 << (bit % 8);
        set[(bit / 8) as usize] & flag != 0 && cleared[(bit / 8) as usize] & flag == 0
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
