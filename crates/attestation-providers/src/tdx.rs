//! Intel TDX/DCAP quote verification via dcap-qvl.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{RejectedEvidence, VerifyError};
use crate::policy::TdxPolicy;

const MIN_QUOTE_LEN: usize = 48;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct TdxVerificationResult {
    pub seam_attributes: String,
    pub mr_owner: String,
    pub mr_owner_config: String,
    pub tee_tcb_svn: String,
    pub mr_seam: String,
    pub mr_signer_seam: String,
    pub td_attributes: String,
    pub xfam: String,
    pub mr_td: String,
    pub mr_config_id: String,
    pub report_data: String,
    pub rtmr0: String,
    pub rtmr1: String,
    pub rtmr2: String,
    pub rtmr3: String,
    pub tcb_level: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcb_out_of_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_rejection: Option<String>,
}

pub fn decode_quote(s: &str) -> Result<Vec<u8>, VerifyError> {
    let decoded = if let Ok(bytes) = hex::decode(s) {
        bytes
    } else {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        STANDARD.decode(s).map_err(|_| VerifyError::Decode {
            reason: "Quote is neither valid hex nor base64".to_string(),
        })?
    };

    if decoded.len() < MIN_QUOTE_LEN {
        return Err(VerifyError::Decode {
            reason: format!(
                "Quote too short: {} bytes (minimum {})",
                decoded.len(),
                MIN_QUOTE_LEN
            ),
        });
    }

    Ok(decoded)
}

fn collateral_endpoint() -> String {
    collateral_endpoint_with_override(std::env::var("PCCS_URL").ok())
}

fn collateral_endpoint_with_override(url: Option<String>) -> String {
    match url {
        Some(url) if !url.trim().is_empty() => url.trim().to_string(),
        Some(_) | None => "https://api.trustedservices.intel.com".to_string(),
    }
}

/// Returns `Ok` with `tcb_out_of_date` set when Intel reports the platform as out of date.
pub async fn verify_tdx_quote(
    quote_bytes: &[u8],
    expected_nonce: Option<&[u8; 32]>,
    backend_id: &str,
    policy: &TdxPolicy,
) -> Result<TdxVerificationResult, VerifyError> {
    crate::evidence::record_bytes(
        "tdx-quote",
        "application/vnd.intel.tdx.quote",
        None,
        quote_bytes,
        std::collections::BTreeMap::from([("backend_id".to_string(), backend_id.to_string())]),
    );
    if quote_bytes.len() < MIN_QUOTE_LEN {
        return Err(VerifyError::TdxQuote {
            reason: format!("Quote too short: {} bytes", quote_bytes.len()),
        });
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let collateral_url = collateral_endpoint();
    log::info!(
        "[tdx] Fetching collateral from {} for {}",
        collateral_url,
        backend_id
    );
    let collateral_client = dcap_qvl::collateral::CollateralClient::with_default_http(
        &collateral_url,
    )
    .map_err(|e| VerifyError::Collateral {
        reason: format!("Collateral client setup failed: {}", e),
    })?;
    let collateral =
        collateral_client
            .fetch(quote_bytes)
            .await
            .map_err(|e| VerifyError::Collateral {
                reason: format!("Collateral fetch from {} failed: {}", collateral_url, e),
            })?;
    if let Ok(collateral_json) = serde_json::to_vec(&collateral) {
        crate::evidence::record_bytes(
            "intel-dcap-collateral",
            "application/json",
            Some(&collateral_url),
            &collateral_json,
            std::collections::BTreeMap::from([("backend_id".to_string(), backend_id.to_string())]),
        );
    }

    log::info!(
        "[tdx] Running cryptographic verification for {}",
        backend_id
    );
    let verified = dcap_qvl::verify::verify(quote_bytes, &collateral, now_secs).map_err(|e| {
        VerifyError::TdxQuote {
            reason: format!("Quote verification failed: {}", e),
        }
    })?;

    let quote = dcap_qvl::quote::Quote::parse(quote_bytes).map_err(|e| VerifyError::TdxQuote {
        reason: format!("Quote parse failed: {}", e),
    })?;

    let td = td_report_base(&quote.report)?;
    let (
        report_data,
        tee_tcb_svn,
        mr_seam,
        td_attributes,
        xfam,
        mr_td,
        mr_config_id,
        rtmr0,
        rtmr1,
        rtmr2,
        rtmr3,
    ) = (
        &td.report_data[..],
        &td.tee_tcb_svn,
        &td.mr_seam,
        &td.td_attributes,
        &td.xfam,
        &td.mr_td,
        &td.mr_config_id,
        &td.rt_mr0,
        &td.rt_mr1,
        &td.rt_mr2,
        &td.rt_mr3,
    );

    if let Some(expected) = expected_nonce {
        let nonce_in_report = &report_data[..32.min(report_data.len())];
        if nonce_in_report != expected.as_slice() {
            return Err(VerifyError::NonceMismatch {
                expected: hex::encode(expected),
                actual: hex::encode(nonce_in_report),
            });
        }
    }

    let mut result = TdxVerificationResult {
        seam_attributes: hex::encode(td.seam_attributes),
        mr_owner: hex::encode(td.mr_owner),
        mr_owner_config: hex::encode(td.mr_owner_config),
        tee_tcb_svn: hex::encode(tee_tcb_svn),
        mr_seam: hex::encode(mr_seam),
        mr_signer_seam: hex::encode(td.mr_signer_seam),
        td_attributes: hex::encode(td_attributes),
        xfam: hex::encode(xfam),
        mr_td: hex::encode(mr_td),
        mr_config_id: hex::encode(mr_config_id),
        report_data: hex::encode(&report_data[..64.min(report_data.len())]),
        rtmr0: hex::encode(rtmr0),
        rtmr1: hex::encode(rtmr1),
        rtmr2: hex::encode(rtmr2),
        rtmr3: hex::encode(rtmr3),
        tcb_level: format!(
            "status={}, advisories={:?}",
            verified.status, verified.advisory_ids
        ),
        tcb_out_of_date: None,
        policy_rejection: None,
    };

    let appraisal =
        classify_tdx_qvl_status(&verified.status, &verified.advisory_ids).and_then(|out_of_date| {
            check_tdx_policy(tee_tcb_svn, mr_seam, td_attributes, xfam, policy)?;
            Ok(out_of_date)
        });
    match appraisal {
        Ok(out_of_date) => {
            result.tcb_out_of_date = out_of_date;
            Ok(result)
        }
        Err(VerifyError::Policy { reason }) => {
            result.policy_rejection = Some(reason.clone());
            Err(VerifyError::PolicyRejected {
                reason,
                evidence: Box::new(RejectedEvidence::Tdx(result)),
            })
        }
        Err(other) => Err(other),
    }
}

pub(crate) fn td_report_base(
    report: &dcap_qvl::quote::Report,
) -> Result<&dcap_qvl::quote::TDReport10, VerifyError> {
    match report {
        dcap_qvl::quote::Report::TD10(td) => Ok(td),
        dcap_qvl::quote::Report::TD15(td) => Ok(&td.base),
        dcap_qvl::quote::Report::TD15Ex(td) if td.vmid == 0 => Ok(&td.base.base),
        dcap_qvl::quote::Report::TD15Ex(td) => Err(VerifyError::TdxQuote {
            reason: format!(
                "TDX 1.5ex report for partitioned TD VM {} not supported",
                td.vmid
            ),
        }),
        dcap_qvl::quote::Report::SgxEnclave(_) => Err(VerifyError::TdxQuote {
            reason: "SGX enclave reports not supported".to_string(),
        }),
    }
}

fn classify_tdx_qvl_status(
    status: &str,
    advisory_ids: &[String],
) -> Result<Option<String>, VerifyError> {
    if status == "UpToDate" {
        if !advisory_ids.is_empty() {
            return Err(VerifyError::Policy {
                reason: format!("TDX QVL returned advisories: {:?}", advisory_ids),
            });
        }
        return Ok(None);
    }
    if status.starts_with("OutOfDate") {
        let advisories = if advisory_ids.is_empty() {
            "none listed".to_string()
        } else {
            advisory_ids.join(", ")
        };
        return Ok(Some(format!(
            "Intel reports TCB status {status}: the platform is behind Intel's current TCB \
             level (open advisories: {advisories})"
        )));
    }
    Err(VerifyError::Policy {
        reason: format!(
            "TDX QVL status is not UpToDate: status={}, advisories={:?}",
            status, advisory_ids
        ),
    })
}

fn check_tdx_policy(
    tee_tcb_svn: &[u8; 16],
    mr_seam: &[u8; 48],
    td_attributes: &[u8; 8],
    xfam: &[u8; 8],
    policy: &TdxPolicy,
) -> Result<(), VerifyError> {
    let minimum_svn = policy
        .minimum_tee_tcb_svn_bytes()
        .map_err(|e| VerifyError::Policy {
            reason: format!("Invalid policy SVN hex: {}", e),
        })?;
    if !tee_tcb_svn
        .iter()
        .zip(minimum_svn.iter())
        .all(|(actual, minimum)| actual >= minimum)
    {
        return Err(VerifyError::Policy {
            reason: format!("TCB SVN below minimum: {}", hex::encode(tee_tcb_svn)),
        });
    }

    let mr_seam_hex = hex::encode(mr_seam);
    if !policy.accepted_mr_seams.is_empty() && !policy.accepted_mr_seams.contains(&mr_seam_hex) {
        return Err(VerifyError::Policy {
            reason: format!("MRSEAM not in allowlist: {}", mr_seam_hex),
        });
    }

    // DEBUG cannot be authorized even by a permissive operator mask.
    if td_attributes[0] & 1 != 0 {
        return Err(VerifyError::Policy {
            reason: "TDATTRIBUTES DEBUG bit 0 must be clear".into(),
        });
    }
    check_required_td_attributes(td_attributes, &policy.tdattributes_required)?;
    for (name, actual, allowed) in [
        ("TDATTRIBUTES", td_attributes, &policy.tdattributes_allowed),
        ("XFAM", xfam, &policy.xfam_allowed),
    ] {
        for (byte, (actual_byte, allowed_byte)) in actual.iter().zip(allowed).enumerate() {
            let outside = *actual_byte & !*allowed_byte;
            if outside != 0 {
                return Err(VerifyError::Policy {
                    reason: format!(
                        "{name} disallowed bit {}: allowed {}, got {}",
                        byte * 8 + outside.trailing_zeros() as usize,
                        hex::encode(allowed),
                        hex::encode(actual)
                    ),
                });
            }
        }
    }

    Ok(())
}

pub(crate) fn check_required_td_attributes(
    actual: &[u8; 8],
    required: &[u8; 8],
) -> Result<(), VerifyError> {
    for (byte, (actual, required)) in actual.iter().zip(required).enumerate() {
        let missing = *required & !*actual;
        if missing != 0 {
            let bit = byte * 8 + missing.trailing_zeros() as usize;
            let name = if bit == 28 { " (SEPT_VE_DISABLE)" } else { "" };
            return Err(VerifyError::Policy {
                reason: format!("TDATTRIBUTES required bit {bit}{name} missing"),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collateral_endpoint_defaults_to_intel_pcs() {
        assert_eq!(
            collateral_endpoint_with_override(None),
            "https://api.trustedservices.intel.com"
        );
    }

    #[test]
    fn collateral_endpoint_can_be_overridden() {
        assert_eq!(
            collateral_endpoint_with_override(Some("https://pccs.phala.network".to_string())),
            "https://pccs.phala.network"
        );
    }

    /// 48-byte header, 6-byte body header, `body`, then the auth data of the recorded v4 quote.
    fn quote_v5(body_type: u16, body: &[u8]) -> Vec<u8> {
        let recorded = include_bytes!("../tests/fixtures/prem/legacy/tdx-quote.bin");
        let mut quote = vec![0u8; 48];
        quote[0..2].copy_from_slice(&5u16.to_le_bytes());
        // TEE type 0x81 is TDX; body types 2, 3 and 4 are TD 1.0, 1.5 and 1.5ex.
        quote[4..8].copy_from_slice(&0x81u32.to_le_bytes());
        quote.extend_from_slice(&body_type.to_le_bytes());
        quote.extend_from_slice(&(body.len() as u32).to_le_bytes());
        quote.extend_from_slice(body);
        quote.extend_from_slice(&recorded[48 + 584..]);
        quote
    }

    #[test]
    fn td_report_base_reads_every_td_body_and_refuses_a_partitioned_td_vm() {
        for (body_type, len) in [(2u16, 584usize), (3, 648)] {
            let parsed =
                dcap_qvl::quote::Quote::parse(&quote_v5(body_type, &vec![0u8; len])).unwrap();
            td_report_base(&parsed.report).expect("TD 1.0 and TD 1.5 bodies are read");
        }

        // TD 1.5ex (885 bytes) is the 648-byte TD 1.5 report followed by the 1-byte VM index.
        let mut body = [0u8; 885];
        let parsed = dcap_qvl::quote::Quote::parse(&quote_v5(4, &body)).unwrap();
        assert_eq!(
            td_report_base(&parsed.report).unwrap().report_data,
            [0u8; 64]
        );

        for vmid in [1u8, 2, 3] {
            body[648] = vmid;
            let parsed = dcap_qvl::quote::Quote::parse(&quote_v5(4, &body)).unwrap();
            let err = td_report_base(&parsed.report).expect_err("a partitioned TD VM report");
            let expected = format!("TDX 1.5ex report for partitioned TD VM {vmid} not supported");
            assert!(
                matches!(&err, VerifyError::TdxQuote { reason } if reason == &expected),
                "{err}"
            );
        }
    }

    #[test]
    fn tdx_qvl_out_of_date_is_its_own_outcome_with_the_open_advisories() {
        let advisories = vec!["INTEL-SA-00000".to_string()];
        for status in ["OutOfDate", "OutOfDateConfigurationNeeded"] {
            let reason = classify_tdx_qvl_status(status, &advisories)
                .expect("an out-of-date platform is not a rejected quote")
                .expect("out of date must carry a reason");
            assert!(reason.contains(status), "{reason}");
            assert!(reason.contains("INTEL-SA-00000"), "{reason}");
        }
        assert_eq!(classify_tdx_qvl_status("UpToDate", &[]).unwrap(), None);
    }

    #[test]
    fn tdx_qvl_statuses_the_newer_library_can_return_are_pinned() {
        for status in ["TDRelaunchAdvised", "TDRelaunchAdvisedConfigurationNeeded"] {
            let err = classify_tdx_qvl_status(status, &[]).unwrap_err();
            assert!(
                matches!(err, VerifyError::Policy { .. }),
                "{status}: expected a policy rejection, got {err:?}"
            );
            assert!(err.to_string().contains(status), "{err}");
        }
        assert!(matches!(
            classify_tdx_qvl_status("OutOfDateConfigurationNeeded", &[]),
            Ok(Some(_))
        ));
    }

    #[test]
    fn tdx_qvl_status_rejects_other_statuses_and_up_to_date_with_advisories() {
        let advisories = vec!["INTEL-SA-00000".to_string()];
        for status in ["SWHardeningNeeded", "ConfigurationNeeded", "Revoked"] {
            let err = classify_tdx_qvl_status(status, &advisories).unwrap_err();
            assert!(err.to_string().contains("not UpToDate"), "{err}");
        }
        let err = classify_tdx_qvl_status("UpToDate", &advisories).unwrap_err();
        assert!(err.to_string().contains("advisories"));
    }

    #[test]
    fn recorded_tdx_obeys_configurable_masks_and_never_allows_debug() {
        let quote = dcap_qvl::quote::Quote::parse(include_bytes!(
            "../tests/fixtures/prem/legacy/tdx-quote.bin"
        ))
        .unwrap();
        let td = match &quote.report {
            dcap_qvl::quote::Report::TD10(td) => td,
            dcap_qvl::quote::Report::TD15(td) => &td.base,
            _ => panic!("recorded TDX quote"),
        };
        let mut policy = TdxPolicy::default();
        let mut legacy = serde_json::to_value(&policy).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("tdattributes_required");
        policy = serde_json::from_value(legacy).unwrap();
        let error =
            check_tdx_policy(&td.tee_tcb_svn, &td.mr_seam, &[0; 8], &[0; 8], &policy).unwrap_err();
        assert!(error
            .to_string()
            .contains("TDATTRIBUTES required bit 28 (SEPT_VE_DISABLE) missing"));
        assert!(check_tdx_policy(
            &td.tee_tcb_svn,
            &td.mr_seam,
            &td.td_attributes,
            &td.xfam,
            &policy
        )
        .is_ok());
        assert!(check_tdx_policy(
            &td.tee_tcb_svn,
            &td.mr_seam,
            &td.td_attributes,
            &[0; 8],
            &policy
        )
        .is_ok());
        let mut stricter = policy.clone();
        stricter.tdattributes_required[7] |= 0x80;
        let error = check_tdx_policy(
            &td.tee_tcb_svn,
            &td.mr_seam,
            &td.td_attributes,
            &td.xfam,
            &stricter,
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("TDATTRIBUTES required bit 63 missing"));
        let mut xfam = td.xfam;
        xfam[7] |= 0x80;
        let error = check_tdx_policy(
            &td.tee_tcb_svn,
            &td.mr_seam,
            &td.td_attributes,
            &xfam,
            &policy,
        )
        .unwrap_err();
        assert!(error.to_string().contains("XFAM disallowed bit 63"));
        policy.xfam_allowed[7] |= 0x80;
        assert!(check_tdx_policy(
            &td.tee_tcb_svn,
            &td.mr_seam,
            &td.td_attributes,
            &xfam,
            &policy
        )
        .is_ok());
        let mut attributes = td.td_attributes;
        attributes[0] |= 1;
        policy.tdattributes_allowed[0] |= 1;
        let error = check_tdx_policy(&td.tee_tcb_svn, &td.mr_seam, &attributes, &xfam, &policy)
            .unwrap_err();
        assert!(error.to_string().contains("DEBUG bit 0"));
    }

    #[test]
    fn empty_mrseam_allowlist_defers_to_verified_qvl_policy() {
        let mut policy = TdxPolicy::default();
        policy.accepted_mr_seams.clear();

        assert!(check_tdx_policy(
            &hex::decode("03010200000000000000000000000000")
                .unwrap()
                .try_into()
                .unwrap(),
            &[0x42; 48],
            &policy.tdattributes_allowed,
            &policy.xfam_allowed,
            &policy,
        )
        .is_ok());
    }

    #[test]
    fn decode_quote_rejects_truncated_and_non_quote_inputs() {
        assert!(decode_quote("").is_err());
        assert!(decode_quote("%%%").is_err());
        assert!(decode_quote("00").is_err());
        assert!(decode_quote(&"ab".repeat(20)).is_err());
        let recorded = include_bytes!("../tests/fixtures/prem/legacy/tdx-quote.bin");
        assert!(decode_quote(&hex::encode(recorded)).is_ok());
        assert!(decode_quote(&hex::encode(&recorded[..16])).is_err());
    }
}
