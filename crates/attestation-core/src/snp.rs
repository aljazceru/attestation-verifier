//! Offline AMD SEV-SNP report parsing, authentication, and appraisal.
//! Policy posture and TCB freshness are findings from `appraise`, never authentication errors.

use base64::Engine;
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P384_SHA384_FIXED, RSA_PSS_2048_8192_SHA384,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

pub type Result<T> = std::result::Result<T, crate::Error>;

pub const REPORT_BYTES: usize = 1184;
const SIGNED_LEN: usize = 672;
pub const CHIP_ID: std::ops::Range<usize> = 416..480;
pub const REPORT_DATA: std::ops::Range<usize> = 80..144;
pub const MEASUREMENT: std::ops::Range<usize> = 144..192;
pub const HOST_DATA: std::ops::Range<usize> = 192..224;
pub const REPORTED_TCB: std::ops::Range<usize> = 384..392;
pub const CURRENT_TCB: std::ops::Range<usize> = 56..64;
pub const COMMITTED_TCB: std::ops::Range<usize> = 480..488;
pub const LAUNCH_TCB: std::ops::Range<usize> = 496..504;
pub const POLICY_OFFSET: usize = 8;
pub const PLATFORM_INFO_OFFSET: usize = 64;
pub const CPUID_FAMILY_OFFSET: usize = 392;

pub const GENOA_ASK_DER_B64: &str = concat!(
    "MIIGiTCCBDigAwIBAgIDAgACMEYGCSqGSIb3DQEBCjA5oA8wDQYJYIZIAWUDBAICBQChHDAa",
    "BgkqhkiG9w0BAQgwDQYJYIZIAWUDBAICBQCiAwIBMKMDAgEBMHsxFDASBgNVBAsMC0VuZ2lu",
    "ZWVyaW5nMQswCQYDVQQGEwJVUzEUMBIGA1UEBwwLU2FudGEgQ2xhcmExCzAJBgNVBAgMAkNB",
    "MR8wHQYDVQQKDBZBZHZhbmNlZCBNaWNybyBEZXZpY2VzMRIwEAYDVQQDDAlBUkstR2Vub2Ew",
    "HhcNMjIxMDMxMTMzMzQ4WhcNNDcxMDMxMTMzMzQ4WjB7MRQwEgYDVQQLDAtFbmdpbmVlcmlu",
    "ZzELMAkGA1UEBhMCVVMxFDASBgNVBAcMC1NhbnRhIENsYXJhMQswCQYDVQQIDAJDQTEfMB0G",
    "A1UECgwWQWR2YW5jZWQgTWljcm8gRGV2aWNlczESMBAGA1UEAwwJU0VWLUdlbm9hMIICIjAN",
    "BgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAoHJhvk4Fwwkwb03AMfLySXJSXmEaCZMTRbLg",
    "Paj4oEzaD9tGfxCSw/nsCAiXHQaWUt++bnbjJO05TKT5d+Cdrz4/fiRBpbhf0xzvh11O+wJT",
    "BPj3uCzDm48vEZ8l5SXMO4wd/QqwsrejFERPD/Hdfv1mGCMW7ac0ug8trDzqGe+l+p8NMjp/",
    "EqBDY2vd8hLaVLmS+XjAqlYVNRksh9aTzSYL19/cTrBDmqQ2y8k23zNl2lW6q/BtQOpWGVs3",
    "EWvBHb/Qnf3f3S9+lC4H2jdDy9yn7kqyTWq4WCBnE4qhYJRokulYtzMZM1Ilk4Z6RPkOTR1M",
    "J4gdFtj7lKmrkSuOoJYmqhJIsQJ854lAbJybgU7zyzWAwu3uaslkYKUEAQf2ja5Hyl3IBqOz",
    "pqY31SpKzbl8NXveZybRMklwfe4iDLI25T9ku9CVetDYifCbdGeuHdTwZBBemW4NE57L7iEV",
    "8+zz8nxng8OMX//4pXntWqmQbEAnBLv2ToTgd1H2zYRthyDLc3V119/+FnTW17LK6bKzTCgE",
    "nCHQEcAt0hDQLLF799+2lZTxxfBEoduAZax6IjgAMCi6e1ZfKPJSkdvb2m3BwfP8bniG7+AE",
    "Jv1WOEmnBJc1pVQCttbJUodbi07Vfen5JRUqAvSM3ObWQOzSAGzsGnpIigwFpW6m9F7uYVUC",
    "AwEAAaOBozCBoDAdBgNVHQ4EFgQUssZ7pDW7HJVkHAmgQf/F3EmGFVowHwYDVR0jBBgwFoAU",
    "n135/g3Y81rQMxol74EpT74xqFswEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMC",
    "AQQwOgYDVR0fBDMwMTAvoC2gK4YpaHR0cHM6Ly9rZHNpbnRmLmFtZC5jb20vdmNlay92MS9H",
    "ZW5vYS9jcmwwRgYJKoZIhvcNAQEKMDmgDzANBglghkgBZQMEAgIFAKEcMBoGCSqGSIb3DQEB",
    "CDANBglghkgBZQMEAgIFAKIDAgEwowMCAQEDggIBAIgu3V2tQJOo0/6GvNmwLXbLDrsLKXqH",
    "UqdGyOZUpPHM3ujTaex1G+8bEgBswwBa+wNvl1SQqRqy2x2QwP+i//BcWr3lMrUxci4G7/P8",
    "hZBV821nrAUZtbvfqla5MrRH9AKJXWW/pmtd10czqCHkzdLQNZNjt2dnZHMQAMtGs1AtynRE",
    "HNwEBiH2KAt7gUc/sKWnSCipztKE76puN/XXbSx+Ws+VPiFw6CBAeI9dqnEiQ1tpEgqtWEtc",
    "Km7Ggb1XH6oWbISoowvc00/ADWfNom0xl6v2C6RIWYgUoZ2f7PCyV3Dtbu/fQfyyZvmtVLA4",
    "gB2Ehc6Omjy21Y55WY9IweHlKENMPEUVtRqOvRVI0ml9Wbalf049joCu2j33XPqwp3Irzevm",
    "PBDGpR2Stdm3K66a/g/BSY7Wc9/VeykP3RXlxY1TMMJ8F1lpg6Tmu+c+vow7cliyqOoayAnR",
    "71U8+rWrL3HRHheSVX8GPYOaDNBTt831Z027vDWv3811vMoxYxhuTRaokvNWCSzmJ2EWrPYH",
    "cHOtkjSFKN7ot0Rc70fIRZEYc2rb3ywLSicEq3JQCnnz6iCZ1tMfplzcrJ2LnW2F1C8yRV+o",
    "kylyORlsaxOLKYOWjaDTSFaq1NIwodHp7X9fOG48uRuJWS8GmifD969sC4Ut2FJFoklceBVU",
    "NCHR"
);
pub const GENOA_ARK_DER_B64: &str = concat!(
    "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",
    "0zf1c1salVuGFk2w/wMz1R1BHg=="
);
// SHA-256 of the AMD Genoa ARK DER in AMD's published cert_chain.
pub const GENOA_ARK_SHA256: &str =
    "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1";

fn invalid(message: impl Into<String>) -> crate::Error {
    crate::Error::InvalidEvidence(message.into())
}

fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

pub fn certificate_validity_epoch_millis(cert_der: &[u8]) -> Result<(u64, u64)> {
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let validity = cert.tbs_certificate().validity();
    Ok((
        validity
            .not_before
            .to_unix_duration()
            .as_secs()
            .saturating_mul(1_000),
        validity
            .not_after
            .to_unix_duration()
            .as_secs()
            .saturating_mul(1_000),
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnpEvidence {
    pub report: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EndorsedPlatformInfo {
    pub smt_enabled: Option<bool>,
    pub tsme_enabled: Option<bool>,
    pub ecc_enabled: Option<bool>,
    pub rapl_disabled: Option<bool>,
    pub ciphertext_hiding_dram: Option<bool>,
    pub alias_check_complete: Option<bool>,
    /// PLATFORM_INFO bit 6 (CVE-2023-20585 hardware fix).
    pub iommu_write_safe: Option<bool>,
}

/// Unknown components are refused so a component this code does not compare is never read as met.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndorsedTcb {
    pub fmc_spl: Option<u8>,
    pub bl_spl: u8,
    pub tee_spl: u8,
    pub snp_spl: u8,
    pub ucode_spl: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct EndorsedMinimums {
    pub tcb: EndorsedTcb,
    pub launch_tcb: Option<EndorsedTcb>,
}

impl EndorsedMinimums {
    /// A malformed minimum yields `None` and must not invalidate the artifact's PLATFORM_INFO.
    fn from_signed(
        minimum_tcb: Option<serde_json::Value>,
        minimum_launch_tcb: Option<serde_json::Value>,
    ) -> Option<Self> {
        let tcb = serde_json::from_value(minimum_tcb?).ok()?;
        let launch_tcb = match minimum_launch_tcb {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(serde_json::from_value(value).ok()?),
        };
        Some(Self { tcb, launch_tcb })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PlatformEndorsements {
    pub tag: String,
    pub machines: std::collections::BTreeMap<String, String>,
    pub policies: std::collections::BTreeMap<String, EndorsedPlatformInfo>,
    /// Only policies whose signed minimums parsed cleanly.
    pub minimum_tcbs: std::collections::BTreeMap<String, EndorsedMinimums>,
}

#[derive(serde::Deserialize)]
struct EndorsementPredicate {
    machines: std::collections::BTreeMap<String, String>,
    policies: std::collections::BTreeMap<String, EndorsementPolicy>,
}
#[derive(serde::Deserialize)]
struct EndorsementPolicy {
    sev_snp: Option<EndorsementSevSnp>,
}
#[derive(serde::Deserialize)]
struct EndorsementSevSnp {
    platform_info: EndorsedPlatformInfo,
    #[serde(default)]
    minimum_tcb: Option<serde_json::Value>,
    #[serde(default)]
    minimum_launch_tcb: Option<serde_json::Value>,
}

/// The caller must already have verified the signed artifact.
pub fn parse_platform_endorsements_predicate(
    predicate: &[u8],
    tag: impl Into<String>,
) -> Result<PlatformEndorsements> {
    let parsed: EndorsementPredicate = serde_json::from_slice(predicate)
        .map_err(|err| invalid(format!("invalid platform endorsements predicate: {err}")))?;
    let mut policies = std::collections::BTreeMap::new();
    let mut minimum_tcbs = std::collections::BTreeMap::new();
    for (name, policy) in parsed.policies {
        let Some(sev_snp) = policy.sev_snp else {
            continue;
        };
        if let Some(minimums) =
            EndorsedMinimums::from_signed(sev_snp.minimum_tcb, sev_snp.minimum_launch_tcb)
        {
            minimum_tcbs.insert(name.clone(), minimums);
        }
        policies.insert(name, sev_snp.platform_info);
    }
    Ok(PlatformEndorsements {
        tag: tag.into(),
        machines: parsed.machines,
        policies,
        minimum_tcbs,
    })
}

impl PlatformEndorsements {
    pub fn machine_count(&self) -> usize {
        self.machines.len()
    }
    pub fn expected_platform_info(
        &self,
        chip_id_hex: &str,
    ) -> Option<(&str, &EndorsedPlatformInfo)> {
        let policy = self.machines.get(chip_id_hex)?;
        self.policies
            .get(policy)
            .map(|info| (policy.as_str(), info))
    }
}

pub fn endorsed_platform_info_mismatches(
    platform_info: u64,
    expected: &EndorsedPlatformInfo,
) -> Vec<String> {
    let bit = |n: u64| ((platform_info >> n) & 1) == 1;
    [
        ("smt_enabled", bit(0), expected.smt_enabled),
        ("tsme_enabled", bit(1), expected.tsme_enabled),
        ("ecc_enabled", bit(2), expected.ecc_enabled),
        ("rapl_disabled", bit(3), expected.rapl_disabled),
        (
            "ciphertext_hiding_dram",
            bit(4),
            expected.ciphertext_hiding_dram,
        ),
        (
            "alias_check_complete",
            bit(5),
            expected.alias_check_complete,
        ),
        ("iommu_write_safe", bit(6), expected.iommu_write_safe),
    ]
    .into_iter()
    .filter(|(_, _, expected)| expected.is_some())
    .filter(|(_, reported, expected)| Some(*reported) != *expected)
    .map(|(bit, reported, expected)| {
        format!(
            "{bit}: policy {} vs reported {reported}",
            expected.unwrap_or(false)
        )
    })
    .collect()
}

fn ensure_report_bytes(report: &[u8]) -> Result<()> {
    if report.len() != REPORT_BYTES {
        return Err(invalid(format!(
            "SEV-SNP report must be {REPORT_BYTES} bytes"
        )));
    }
    Ok(())
}

pub fn parse(bytes: &[u8]) -> Result<SnpEvidence> {
    ensure_report_bytes(bytes)?;
    Ok(SnpEvidence {
        report: bytes.to_vec(),
    })
}

#[derive(Clone, Copy, Debug)]
pub struct SnpAuthenticateInput<'a> {
    pub vcek_der: &'a [u8],
    /// `None` skips the REPORT_DATA check, for formats that bind context another way.
    pub expected_report_data_sha256: Option<&'a [u8; 32]>,
    pub now_epoch_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SnpFacts {
    pub report: Vec<u8>,
    pub report_version: u32,
    pub measurement_hex: String,
    pub chip_id_hex: String,
    pub report_data_hex: String,
    pub host_data_hex: String,
    pub guest_policy: u64,
    pub platform_info: u64,
    pub current_tcb: Vec<u8>,
    pub reported_tcb: Vec<u8>,
    pub committed_tcb: Vec<u8>,
    pub launch_tcb: Vec<u8>,
    pub cpuid_family: Option<u8>,
    pub cpuid_model: Option<u8>,
    pub cpuid_stepping: Option<u8>,
    pub vcek_not_before_epoch_ms: u64,
    pub vcek_expires_at_epoch_ms: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct ChainAuthenticateInput<'a> {
    pub ark_der: &'a [u8],
    pub ask_der: &'a [u8],
    pub vcek_der: &'a [u8],
    pub generation: SnpGeneration,
    pub expected_report_data_sha256: Option<&'a [u8; 32]>,
    pub now_epoch_ms: u64,
}

fn cert_extension<'a>(cert: &'a x509_cert::Certificate, oid: &str) -> Option<&'a [u8]> {
    cert.tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .find(|ext| ext.extn_id.to_string() == oid)
        .map(|ext| ext.extn_value.as_bytes())
}

fn cert_basic_constraints(cert: &x509_cert::Certificate) -> Option<BasicConstraints> {
    cert_extension(cert, "2.5.29.19").and_then(|value| BasicConstraints::from_der(value).ok())
}

fn cert_key_usage(cert: &x509_cert::Certificate) -> Option<KeyUsage> {
    cert_extension(cert, "2.5.29.15").and_then(|value| KeyUsage::from_der(value).ok())
}

fn parse_spl_extension(value: &[u8]) -> Option<u8> {
    (value.len() == 3 && value[0] == 0x02 && value[1] == 0x01).then_some(value[2])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChainTcb {
    fmc: Option<u8>,
    bootloader: u8,
    tee: u8,
    snp: u8,
    microcode: u8,
}

fn report_chain_tcb(generation: SnpGeneration, bytes: &[u8]) -> ChainTcb {
    if generation == SnpGeneration::Turin {
        ChainTcb {
            fmc: Some(bytes[0]),
            bootloader: bytes[1],
            tee: bytes[2],
            snp: bytes[3],
            microcode: bytes[7],
        }
    } else {
        ChainTcb {
            fmc: None,
            bootloader: bytes[0],
            tee: bytes[1],
            snp: bytes[6],
            microcode: bytes[7],
        }
    }
}

fn chain_tcb_le(a: &ChainTcb, b: &ChainTcb) -> bool {
    a.fmc <= b.fmc
        && a.bootloader <= b.bootloader
        && a.tee <= b.tee
        && a.snp <= b.snp
        && a.microcode <= b.microcode
}

fn vcek_chain_tcb(vcek: &x509_cert::Certificate) -> Result<ChainTcb> {
    let ext = |suffix: &str| -> Option<u8> {
        cert_extension(vcek, &format!("1.3.6.1.4.1.3704.1.3.{suffix}"))
            .and_then(parse_spl_extension)
    };
    let required = |suffix: &str, name: &str| -> Result<u8> {
        ext(suffix).ok_or_else(|| {
            crate::Error::InvalidCertificate(format!("VCEK {name} extension missing or malformed"))
        })
    };
    Ok(ChainTcb {
        fmc: ext("9"),
        bootloader: required("1", "bootloader SPL")?,
        tee: required("2", "TEE SPL")?,
        snp: required("3", "SNP SPL")?,
        microcode: required("8", "microcode SPL")?,
    })
}

fn vcek_chain_hwid(vcek: &x509_cert::Certificate) -> Result<Vec<u8>> {
    let value = cert_extension(vcek, "1.3.6.1.4.1.3704.1.4")
        .ok_or_else(|| crate::Error::InvalidCertificate("VCEK HWID extension missing".into()))?;
    if (value.len() == 66 && value[..2] == [0x04, 0x40])
        || (value.len() == 10 && value[..2] == [0x04, 0x08])
    {
        Ok(value[2..].to_vec())
    } else if value.len() == 64 || value.len() == 8 {
        Ok(value.to_vec())
    } else {
        Err(crate::Error::InvalidCertificate(
            "VCEK HWID extension is malformed".into(),
        ))
    }
}

fn ensure_cert_window_der(name: &str, der: &[u8], now_epoch_ms: u64) -> Result<()> {
    let (not_before, not_after) = certificate_validity_epoch_millis(der)?;
    if now_epoch_ms < not_before || now_epoch_ms > not_after {
        return Err(crate::Error::InvalidCertificate(format!(
            "{name} is outside its validity window"
        )));
    }
    Ok(())
}

pub fn authenticate_with_chain(
    evidence: &SnpEvidence,
    input: &ChainAuthenticateInput<'_>,
) -> Result<SnpFacts> {
    let report = evidence.report.as_slice();
    ensure_report_bytes(report)?;
    let report_version = validate_report_version(report)?;
    if le_u32(report, 52)? != 1 {
        return Err(invalid("unsupported SEV-SNP report signature algorithm"));
    }
    verify_report_reserved_fields(report, report_version)?;
    ensure_cert_window_der("ARK", input.ark_der, input.now_epoch_ms)?;
    ensure_cert_window_der("ASK", input.ask_der, input.now_epoch_ms)?;
    ensure_cert_window_der("VCEK", input.vcek_der, input.now_epoch_ms)?;
    let ark = x509_cert::Certificate::from_der(input.ark_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let ask = x509_cert::Certificate::from_der(input.ask_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let vcek = x509_cert::Certificate::from_der(input.vcek_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;

    for (name, cert) in [("ARK", &ark), ("ASK", &ask)] {
        let constraints = cert_basic_constraints(cert).ok_or_else(|| {
            crate::Error::InvalidCertificate(format!("{name} basic constraints are missing"))
        })?;
        if !constraints.ca {
            return Err(crate::Error::InvalidCertificate(format!(
                "{name} is not a CA certificate"
            )));
        }
        if name == "ARK"
            && constraints
                .path_len_constraint
                .is_some_and(|limit| limit < 1)
        {
            return Err(crate::Error::InvalidCertificate(
                "ARK path length excludes the ASK".into(),
            ));
        }
        if cert_key_usage(cert).is_some_and(|usage| !usage.key_cert_sign()) {
            return Err(crate::Error::InvalidCertificate(format!(
                "{name} cannot sign certificates"
            )));
        }
    }
    if cert_basic_constraints(&vcek).is_some_and(|constraints| constraints.ca) {
        return Err(crate::Error::InvalidCertificate(
            "VCEK must be a leaf certificate".into(),
        ));
    }
    if cert_key_usage(&vcek).is_some_and(|usage| !usage.digital_signature()) {
        return Err(crate::Error::InvalidCertificate(
            "VCEK cannot sign reports".into(),
        ));
    }
    if ark.tbs_certificate().subject() != ark.tbs_certificate().issuer()
        || ask.tbs_certificate().issuer() != ark.tbs_certificate().subject()
        || vcek.tbs_certificate().issuer() != ask.tbs_certificate().subject()
    {
        return Err(crate::Error::InvalidCertificate(
            "VCEK does not chain to the pinned generation ARK".into(),
        ));
    }
    verify_rsa_pss_certificate_signature(&ark, &ark)?;
    verify_rsa_pss_certificate_signature(&ask, &ark)?;
    verify_rsa_pss_certificate_signature(&vcek, &ask)?;
    verify_report_signature(report, &vcek)?;

    let hwid = vcek_chain_hwid(&vcek)?;
    if hwid[..] != report[CHIP_ID.start..CHIP_ID.start + hwid.len()] {
        return Err(invalid("report chip_id does not match VCEK HWID extension"));
    }
    let cert_tcb = vcek_chain_tcb(&vcek)?;
    let reported = report_chain_tcb(input.generation, &report[REPORTED_TCB]);
    let current = report_chain_tcb(input.generation, &report[CURRENT_TCB]);
    if cert_tcb != reported {
        return Err(invalid("reported TCB does not match VCEK cert TCB"));
    }
    if !chain_tcb_le(&cert_tcb, &current) {
        return Err(invalid("VCEK cert TCB exceeds current TCB"));
    }
    if let Some(expected) = input.expected_report_data_sha256 {
        if report[REPORT_DATA.start..REPORT_DATA.start + 32] != expected[..] {
            return Err(invalid("SEV-SNP report_data binding mismatch"));
        }
    }

    let (vcek_not_before_ms, expires_at_epoch_ms) =
        certificate_validity_epoch_millis(input.vcek_der)?;
    Ok(SnpFacts {
        report: report.to_vec(),
        report_version,
        measurement_hex: hex(&report[MEASUREMENT]),
        chip_id_hex: hex(&report[CHIP_ID]),
        report_data_hex: hex(&report[REPORT_DATA]),
        host_data_hex: hex(&report[HOST_DATA]),
        guest_policy: u64::from_le_bytes(report[8..16].try_into().unwrap()),
        platform_info: u64::from_le_bytes(report[64..72].try_into().unwrap()),
        current_tcb: report[CURRENT_TCB].to_vec(),
        reported_tcb: report[REPORTED_TCB].to_vec(),
        committed_tcb: report[COMMITTED_TCB].to_vec(),
        launch_tcb: report[LAUNCH_TCB].to_vec(),
        cpuid_family: (report_version >= 3).then_some(report[392]),
        cpuid_model: (report_version >= 3).then_some(report[393]),
        cpuid_stepping: (report_version >= 3).then_some(report[394]),
        vcek_not_before_epoch_ms: vcek_not_before_ms,
        vcek_expires_at_epoch_ms: expires_at_epoch_ms,
    })
}

pub fn authenticate(evidence: &SnpEvidence, input: &SnpAuthenticateInput<'_>) -> Result<SnpFacts> {
    let report = evidence.report.as_slice();
    ensure_report_bytes(report)?;
    let report_version = validate_report_version(report)?;
    if le_u32(report, 52)? != 1 {
        return Err(invalid("unsupported SEV-SNP report signature algorithm"));
    }
    verify_report_reserved_fields(report, report_version)?;
    let cert = x509_cert::Certificate::from_der(input.vcek_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    verify_genoa_certificate_chain(&cert)?;
    verify_report_signature(report, &cert)?;
    verify_amd_vcek_extensions(&cert, &report[CHIP_ID], &report[REPORTED_TCB])?;

    if let Some(expected) = input.expected_report_data_sha256 {
        if report[REPORT_DATA.start..REPORT_DATA.start + 32] != expected[..] {
            return Err(invalid(
                "SEV-SNP report_data does not bind the live TLS SPKI",
            ));
        }
    }

    let (vcek_not_before_ms, expires_at_epoch_ms) =
        certificate_validity_epoch_millis(input.vcek_der)?;
    ensure_vcek_validity(vcek_not_before_ms, expires_at_epoch_ms, input.now_epoch_ms)?;

    Ok(SnpFacts {
        report: report.to_vec(),
        report_version,
        measurement_hex: hex(&report[MEASUREMENT]),
        chip_id_hex: hex(&report[CHIP_ID]),
        report_data_hex: hex(&report[REPORT_DATA]),
        host_data_hex: hex(&report[HOST_DATA]),
        guest_policy: u64::from_le_bytes(report[8..16].try_into().unwrap()),
        platform_info: u64::from_le_bytes(report[64..72].try_into().unwrap()),
        current_tcb: report[CURRENT_TCB].to_vec(),
        reported_tcb: report[REPORTED_TCB].to_vec(),
        committed_tcb: report[COMMITTED_TCB].to_vec(),
        launch_tcb: report[LAUNCH_TCB].to_vec(),
        cpuid_family: (report_version >= 3).then(|| report[CPUID_FAMILY_OFFSET]),
        cpuid_model: (report_version >= 3).then(|| report[CPUID_FAMILY_OFFSET + 1]),
        cpuid_stepping: (report_version >= 3).then(|| report[CPUID_FAMILY_OFFSET + 2]),
        vcek_not_before_epoch_ms: vcek_not_before_ms,
        vcek_expires_at_epoch_ms: expires_at_epoch_ms,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnpPolicy {
    pub tinfoil_baseline: bool,
    pub require_debug_disabled: bool,
    pub require_migration_agent_disabled: bool,
    pub require_smt_disabled: bool,
    pub require_tsme: bool,
}

impl SnpPolicy {
    pub fn tinfoil() -> Self {
        Self {
            tinfoil_baseline: true,
            require_debug_disabled: false,
            require_migration_agent_disabled: false,
            require_smt_disabled: false,
            require_tsme: false,
        }
    }

    pub fn monitor(require_smt_disabled: bool, require_tsme: bool) -> Self {
        Self {
            tinfoil_baseline: false,
            require_debug_disabled: true,
            require_migration_agent_disabled: true,
            require_smt_disabled,
            require_tsme,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnpFinding {
    TinfoilGuestPolicy,
    PlatformReservedOrTio,
    TcbReservedSpl,
    CurrentTcbDiffersCommitted,
    CurrentTcbBelowReported,
    TcbBelowTinfoilMinimum,
    AmdBulletinTcb { message: String },
    FirmwareBelowMinimum,
    FirmwareMismatch,
    GuestPolicyAllowsDebug,
    GuestPolicyAllowsMigrationAgent,
    SmtEnabled,
    TsmeDisabled,
    TcbNotProven { reason: String },
    TcbOutOfDate { reason: String },
}

impl SnpFinding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::TinfoilGuestPolicy => "tinfoil-guest-policy",
            Self::PlatformReservedOrTio => "platform-reserved-or-tio",
            Self::TcbReservedSpl => "tcb-reserved-spl",
            Self::CurrentTcbDiffersCommitted => "current-tcb-differs-committed",
            Self::CurrentTcbBelowReported => "current-tcb-below-reported",
            Self::TcbBelowTinfoilMinimum => "tcb-below-tinfoil-minimum",
            Self::AmdBulletinTcb { .. } => "amd-bulletin-tcb",
            Self::FirmwareBelowMinimum => "firmware-below-minimum",
            Self::FirmwareMismatch => "firmware-mismatch",
            Self::GuestPolicyAllowsDebug => "guest-policy-allows-debug",
            Self::GuestPolicyAllowsMigrationAgent => "guest-policy-allows-migration-agent",
            Self::SmtEnabled => "smt-enabled",
            Self::TsmeDisabled => "tsme-disabled",
            Self::TcbNotProven { .. } => "tcb-not-proven",
            Self::TcbOutOfDate { .. } => "tcb-out-of-date",
        }
    }
}

impl fmt::Display for SnpFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TinfoilGuestPolicy => {
                f.write_str("SEV-SNP guest policy does not meet Tinfoil requirements")
            }
            Self::PlatformReservedOrTio => {
                f.write_str("SEV-SNP platform has reserved or TIO bits set")
            }
            Self::TcbReservedSpl => f.write_str("SEV-SNP TCB has non-zero reserved SPL bytes"),
            Self::CurrentTcbDiffersCommitted => {
                f.write_str("SEV-SNP report CURRENT_TCB differs from COMMITTED_TCB")
            }
            Self::CurrentTcbBelowReported => {
                f.write_str("SEV-SNP CURRENT_TCB is below the reported TCB")
            }
            Self::TcbBelowTinfoilMinimum => {
                f.write_str("SEV-SNP reported or launch TCB is below the Tinfoil minimum")
            }
            Self::AmdBulletinTcb { message }
            | Self::TcbNotProven { reason: message }
            | Self::TcbOutOfDate { reason: message } => f.write_str(message),
            Self::FirmwareBelowMinimum => {
                f.write_str("SEV-SNP firmware version is below 1.55 build 21")
            }
            Self::FirmwareMismatch => {
                f.write_str("SEV-SNP current firmware differs from committed firmware")
            }
            Self::GuestPolicyAllowsDebug => f.write_str("SNP guest policy allows debug mode"),
            Self::GuestPolicyAllowsMigrationAgent => {
                f.write_str("SNP guest policy allows migration agents")
            }
            Self::SmtEnabled => f.write_str("SNP policy requires SMT to be disabled"),
            Self::TsmeDisabled => f.write_str("Platform TSME disabled"),
        }
    }
}

pub fn appraise(facts: &SnpFacts, policy: &SnpPolicy) -> Vec<SnpFinding> {
    appraise_report(&facts.report, policy)
}

/// Does not authenticate `report`.
pub fn appraise_report(report: &[u8], policy: &SnpPolicy) -> Vec<SnpFinding> {
    let mut findings = Vec::new();
    if report.len() != REPORT_BYTES {
        return findings;
    }
    let guest_policy = u64::from_le_bytes(report[8..16].try_into().unwrap());
    let platform = u64::from_le_bytes(report[64..72].try_into().unwrap());

    if policy.tinfoil_baseline {
        if guest_policy & (1 << 16) == 0
            || guest_policy & (1 << 17) == 0
            || guest_policy & (1 << 18) != 0
            || guest_policy & (1 << 19) != 0
            || guest_policy & (1 << 20) != 0
            || guest_policy >> 26 != 0
        {
            findings.push(SnpFinding::TinfoilGuestPolicy);
        }
        if platform & (3 << 6) != 0 || platform >> 8 != 0 {
            findings.push(SnpFinding::PlatformReservedOrTio);
        }
        let reported_tcb = &report[REPORTED_TCB];
        let current_tcb = &report[CURRENT_TCB];
        let committed_tcb = &report[COMMITTED_TCB];
        let launch_tcb = &report[LAUNCH_TCB];
        if [reported_tcb, current_tcb, committed_tcb, launch_tcb]
            .iter()
            .any(|tcb| tcb[2..6].iter().any(|byte| *byte != 0))
        {
            findings.push(SnpFinding::TcbReservedSpl);
        }
        if current_tcb != committed_tcb {
            findings.push(SnpFinding::CurrentTcbDiffersCommitted);
        }
        if !tcb_at_least(current_tcb, reported_tcb) {
            findings.push(SnpFinding::CurrentTcbBelowReported);
        }
        if [reported_tcb, launch_tcb]
            .iter()
            .any(|tcb| tcb[0] < 7 || tcb[6] < 14 || tcb[7] < 72)
        {
            findings.push(SnpFinding::TcbBelowTinfoilMinimum);
        }
        if let Err(err) = verify_amd_bulletin_tcb(report, reported_tcb, current_tcb) {
            findings.push(SnpFinding::AmdBulletinTcb {
                message: err.to_string(),
            });
        }
        if report[490] < 1 || (report[490] == 1 && report[489] < 55) || report[488] < 21 {
            findings.push(SnpFinding::FirmwareBelowMinimum);
        }
        if report[488..491] != report[492..495] {
            findings.push(SnpFinding::FirmwareMismatch);
        }
    }

    if policy.require_debug_disabled && guest_policy & (1 << 19) != 0 {
        findings.push(SnpFinding::GuestPolicyAllowsDebug);
    }
    if policy.require_migration_agent_disabled && guest_policy & (1 << 18) != 0 {
        findings.push(SnpFinding::GuestPolicyAllowsMigrationAgent);
    }
    if policy.require_smt_disabled && (guest_policy & (1 << 16) != 0 || platform & 1 != 0) {
        findings.push(SnpFinding::SmtEnabled);
    }
    if policy.require_tsme && platform & (1 << 1) == 0 {
        findings.push(SnpFinding::TsmeDisabled);
    }
    findings
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnpGeneration {
    Milan,
    Genoa,
    Turin,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MonitorTcbAppraisal {
    pub not_proven: Option<String>,
    pub out_of_date: Option<String>,
}

#[derive(Clone, Debug)]
struct MonitorVariantMinimum {
    variant: &'static str,
    family: u8,
    model: u8,
    stepping: u8,
    sb3019_snp: u8,
    sb3019_microcode: u8,
    sb3027_microcode: u8,
}

const MONITOR_VARIANT_MINIMUMS: [MonitorVariantMinimum; 5] = [
    MonitorVariantMinimum {
        variant: "Milan B1",
        family: 0x19,
        model: 0x01,
        stepping: 1,
        sb3019_snp: 0x18,
        sb3019_microcode: 0xDB,
        sb3027_microcode: 0xDE,
    },
    MonitorVariantMinimum {
        variant: "Milan-X B2",
        family: 0x19,
        model: 0x01,
        stepping: 2,
        sb3019_snp: 0x18,
        sb3019_microcode: 0x44,
        sb3027_microcode: 0x47,
    },
    MonitorVariantMinimum {
        variant: "Genoa B1",
        family: 0x19,
        model: 0x11,
        stepping: 1,
        sb3019_snp: 0x17,
        sb3019_microcode: 0x54,
        sb3027_microcode: 0x56,
    },
    MonitorVariantMinimum {
        variant: "Genoa-X B2",
        family: 0x19,
        model: 0x11,
        stepping: 2,
        sb3019_snp: 0x17,
        sb3019_microcode: 0x4F,
        sb3027_microcode: 0x51,
    },
    MonitorVariantMinimum {
        variant: "Bergamo/Siena A2",
        family: 0x19,
        model: 0xA0,
        stepping: 2,
        sb3019_snp: 0x17,
        sb3019_microcode: 0x19,
        sb3027_microcode: 0x1B,
    },
];

fn monitor_tcb_parts(tcb: &[u8]) -> (u8, u8, u8, u8) {
    // bootloader, TEE, SNP, microcode in the SNP ABI TCB layout.
    (tcb[0], tcb[1], tcb[6], tcb[7])
}

fn report_cpuid(report: &[u8]) -> (Option<u8>, Option<u8>, Option<u8>) {
    if report.len() > CPUID_FAMILY_OFFSET + 2 && le_u32(report, 0).unwrap_or(0) >= 3 {
        (
            Some(report[CPUID_FAMILY_OFFSET]),
            Some(report[CPUID_FAMILY_OFFSET + 1]),
            Some(report[CPUID_FAMILY_OFFSET + 2]),
        )
    } else {
        (None, None, None)
    }
}

fn monitor_not_proven_cpuid(report: &[u8]) -> String {
    let (family, model, stepping) = report_cpuid(report);
    let field = |value: Option<u8>, hexed: bool| match value {
        Some(value) if hexed => format!("{value:#04x}"),
        Some(value) => value.to_string(),
        None => "absent".to_string(),
    };
    format!(
        "No AMD-published TCB minimum is configured for CPUID family={} model={} stepping={}; TCB not proven",
        field(family, true),
        field(model, true),
        field(stepping, false),
    )
}

fn monitor_variant_appraisal(report: &[u8]) -> MonitorTcbAppraisal {
    let (family, model, stepping) = report_cpuid(report);
    let entry = match (family, model, stepping) {
        (Some(family), Some(model), Some(stepping)) => {
            MONITOR_VARIANT_MINIMUMS.iter().find(|entry| {
                entry.family == family && entry.model == model && entry.stepping == stepping
            })
        }
        _ => None,
    };
    let Some(entry) = entry else {
        return MonitorTcbAppraisal {
            not_proven: Some(monitor_not_proven_cpuid(report)),
            out_of_date: None,
        };
    };
    let mut out_of_date = None;
    for (label, range) in [("current", CURRENT_TCB), ("reported", REPORTED_TCB)] {
        let tcb = &report[range];
        let (bl, tee, snp, microcode) = monitor_tcb_parts(tcb);
        let mut unmet = Vec::new();
        if snp < entry.sb3019_snp && microcode < entry.sb3019_microcode {
            unmet.push(format!(
                "AMD-SB-3019 (High) requires snp >= {:#04x} and microcode >= {:#04x}",
                entry.sb3019_snp, entry.sb3019_microcode
            ));
        } else if snp < entry.sb3019_snp {
            unmet.push(format!(
                "AMD-SB-3019 (High) requires snp >= {:#04x}",
                entry.sb3019_snp
            ));
        } else if microcode < entry.sb3019_microcode {
            unmet.push(format!(
                "AMD-SB-3019 (High) requires microcode >= {:#04x}",
                entry.sb3019_microcode
            ));
        }
        if microcode < entry.sb3027_microcode {
            unmet.push(format!(
                "AMD-SB-3027 (Low) requires microcode >= {:#04x}",
                entry.sb3027_microcode
            ));
        }
        if !unmet.is_empty() {
            out_of_date = Some(format!(
                "{} platform TCB is below the AMD-published minimum: {} ({label} TCB reports snp={:#04x} microcode={:#04x}, bl={} tee={})",
                entry.variant,
                unmet.join(", "),
                snp,
                microcode,
                bl,
                tee,
            ));
            break;
        }
    }
    MonitorTcbAppraisal {
        not_proven: None,
        out_of_date,
    }
}

fn turin_not_proven(report: &[u8], microcode_unknown: bool) -> String {
    let (family, model, stepping) = report_cpuid(report);
    let mut reason = String::new();
    if microcode_unknown {
        reason.push_str(&format!(
            "Turin microcode minimum unknown for family={:#04x} model={:#04x} stepping={} (AMD-SB-3027 publishes Turin C1 and Turin Dense B0 values only); ",
            family.unwrap_or(0),
            model.unwrap_or(0),
            stepping.map(|step| step.to_string()).unwrap_or_else(|| "absent".into()),
        ));
    }
    reason.push_str(
        "no Turin bootloader/TEE/SNP/FMC minimum is enforced (AMD-SB-3034 values withdrawn 2026-09-24; AMD's 2026 SNP firmware values are not adopted by this policy yet); TCB not proven",
    );
    reason
}

fn turin_appraisal(report: &[u8]) -> MonitorTcbAppraisal {
    let (_, model, stepping) = report_cpuid(report);
    let minimum = match (model, stepping) {
        (Some(0x02), Some(1)) => Some((0x51_u8, "Turin C1")),
        (Some(0x10) | Some(0x11), _) => Some((0x4E_u8, "Turin Dense B0")),
        _ => None,
    };
    let Some((minimum, variant)) = minimum else {
        return MonitorTcbAppraisal {
            not_proven: Some(turin_not_proven(report, true)),
            out_of_date: None,
        };
    };
    let mut out_of_date = None;
    for (label, range) in [("Current", CURRENT_TCB), ("Reported", REPORTED_TCB)] {
        let tcb = report_chain_tcb(SnpGeneration::Turin, &report[range]);
        if tcb.microcode < minimum {
            out_of_date = Some(format!(
                "{label} TCB below minimum: bl={} tee={} snp={} ucode={} ({variant} microcode minimum {minimum:#04x} per AMD-SB-3027, rated Low by AMD)",
                tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode,
            ));
            break;
        }
    }
    MonitorTcbAppraisal {
        not_proven: Some(turin_not_proven(report, false)),
        out_of_date,
    }
}

pub fn appraise_monitor_tcb_report(
    report: &[u8],
    generation: Option<SnpGeneration>,
) -> MonitorTcbAppraisal {
    if report.len() != REPORT_BYTES {
        return MonitorTcbAppraisal {
            not_proven: Some("malformed SNP report length; TCB not proven".into()),
            out_of_date: None,
        };
    }
    match generation {
        Some(SnpGeneration::Milan | SnpGeneration::Genoa) => monitor_variant_appraisal(report),
        Some(SnpGeneration::Turin) => turin_appraisal(report),
        None => MonitorTcbAppraisal {
            not_proven: Some(
                "SNP report does not identify its AMD CPU generation; no per-generation TCB minimum could be applied; TCB not proven".into(),
            ),
            out_of_date: None,
        },
    }
}

pub fn appraise_monitor_tcb(
    facts: &SnpFacts,
    generation: Option<SnpGeneration>,
) -> MonitorTcbAppraisal {
    appraise_monitor_tcb_report(&facts.report, generation)
}

pub fn verify_report_policy(report: &[u8]) -> Result<u64> {
    if let Some(finding) = appraise_report(report, &SnpPolicy::tinfoil())
        .into_iter()
        .next()
    {
        return Err(invalid(finding.to_string()));
    }
    Ok(u64::from_le_bytes(
        report[64..72]
            .try_into()
            .map_err(|_| invalid("truncated SEV-SNP report"))?,
    ))
}

/// The caller must already have checked that `report` is `REPORT_BYTES` long.
pub fn verify_report_signature(report: &[u8], vcek: &x509_cert::Certificate) -> Result<()> {
    let spki = vcek.tbs_certificate().subject_public_key_info();
    let public_key = spki.subject_public_key.as_bytes().ok_or_else(|| {
        crate::Error::InvalidCertificate("VCEK public key is not octet-aligned".into())
    })?;
    let signature = report_signature(report)?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key)
        .verify(&report[..SIGNED_LEN], &signature)
        .map_err(|_| invalid("SEV-SNP report signature is invalid"))
}

pub fn ensure_vcek_validity(not_before_ms: u64, not_after_ms: u64, now_ms: u64) -> Result<()> {
    if now_ms < not_before_ms || now_ms >= not_after_ms {
        return Err(crate::Error::InvalidCertificate(
            "Genoa VCEK is outside its validity period".into(),
        ));
    }
    Ok(())
}

pub fn validate_report_version(report: &[u8]) -> Result<u32> {
    let version = le_u32(report, 0)?;
    if !(2..=5).contains(&version) {
        return Err(invalid(format!(
            "unsupported SEV-SNP report version {version}"
        )));
    }
    Ok(version)
}

pub fn verify_report_reserved_fields(report: &[u8], version: u32) -> Result<()> {
    ensure_report_bytes(report)?;
    let reserved_ranges = if version == 2 {
        [
            76..80,
            392..416,
            491..492,
            495..496,
            520..672,
            816..REPORT_BYTES,
        ]
    } else {
        [
            76..80,
            395..416,
            491..492,
            495..496,
            520..672,
            816..REPORT_BYTES,
        ]
    };
    for range in reserved_ranges {
        if report[range].iter().any(|byte| *byte != 0) {
            return Err(invalid("SEV-SNP report has non-zero reserved bytes"));
        }
    }
    if report[720..744].iter().any(|byte| *byte != 0)
        || report[792..816].iter().any(|byte| *byte != 0)
    {
        return Err(invalid("SEV-SNP P-384 signature has non-zero padding"));
    }
    let signer = le_u32(report, 72)?;
    if signer & !1 != 0 {
        return Err(invalid(
            "SEV-SNP report is not signed by a VCEK or has reserved signer bits",
        ));
    }
    Ok(())
}
struct AmdBulletinTcbMinimum {
    variant: &'static str,
    model: u8,
    stepping: u8,
    snp: u8,
    microcode: u8,
}

const AMD_CPUID_FAMILY_ZEN4: u8 = 0x19;
const AMD_SB_3019_SNP_SPL: u8 = 0x17;
/// AMD-SB-3019 minimums for the variants the pinned Genoa chain covers. A v2 report carries no
/// CPUID and is held to the highest value of any entry, so raising one moves the v2 floor too.
const AMD_SB_3019_MINIMUMS: [AmdBulletinTcbMinimum; 3] = [
    AmdBulletinTcbMinimum {
        variant: "Genoa B1",
        model: 0x11,
        stepping: 1,
        snp: AMD_SB_3019_SNP_SPL,
        microcode: 0x54,
    },
    AmdBulletinTcbMinimum {
        variant: "Genoa-X B2",
        model: 0x11,
        stepping: 2,
        snp: AMD_SB_3019_SNP_SPL,
        microcode: 0x4F,
    },
    AmdBulletinTcbMinimum {
        variant: "Bergamo/Siena A2",
        model: 0xA0,
        stepping: 2,
        snp: AMD_SB_3019_SNP_SPL,
        microcode: 0x19,
    },
];

/// A variant without a published minimum is rejected, not given a guessed one.
pub fn verify_amd_bulletin_tcb(
    report: &[u8],
    reported_tcb: &[u8],
    current_tcb: &[u8],
) -> Result<()> {
    let version = le_u32(report, 0)?;
    let (variant, snp, microcode) = if version >= 3 {
        let (family, model, stepping) = (report[392], report[393], report[394]);
        let minimum = AMD_SB_3019_MINIMUMS
            .iter()
            .find(|minimum| {
                family == AMD_CPUID_FAMILY_ZEN4
                    && minimum.model == model
                    && minimum.stepping == stepping
            })
            .ok_or_else(|| {
                invalid(format!(
                    "SEV-SNP report names CPUID family={family:#04x} model={model:#04x} \
                     stepping={stepping}, which has no AMD-published TCB minimum configured"
                ))
            })?;
        (minimum.variant, minimum.snp, minimum.microcode)
    } else {
        // An empty table has no floor to offer, so nothing passes.
        let highest = |field: fn(&AmdBulletinTcbMinimum) -> u8| {
            AMD_SB_3019_MINIMUMS
                .iter()
                .map(field)
                .max()
                .ok_or_else(|| invalid("no AMD-published TCB minimum is configured"))
        };
        (
            "a CPUID-less report",
            highest(|minimum| minimum.snp)?,
            highest(|minimum| minimum.microcode)?,
        )
    };
    for (label, tcb) in [("reported", reported_tcb), ("current", current_tcb)] {
        if tcb[6] < snp || tcb[7] < microcode {
            return Err(invalid(format!(
                "SEV-SNP {label} TCB is below the AMD-SB-3019 minimum for {variant} \
                 (snp={:#04x} microcode={:#04x})",
                tcb[6], tcb[7]
            )));
        }
    }
    Ok(())
}

pub fn tcb_at_least(candidate: &[u8], minimum: &[u8]) -> bool {
    [0, 1, 6, 7]
        .into_iter()
        .all(|index| candidate[index] >= minimum[index])
}

pub fn verify_amd_vcek_extensions(
    cert: &x509_cert::Certificate,
    hwid: &[u8],
    tcb: &[u8],
) -> Result<()> {
    let extensions = cert
        .tbs_certificate()
        .extensions()
        .ok_or_else(|| crate::Error::InvalidCertificate("VCEK has no AMD KDS extensions".into()))?;
    let mut found_hwid = false;
    let mut found_tcb = [false; 4];
    for ext in extensions {
        let oid = ext.extn_id.to_string();
        let value = ext.extn_value.as_bytes();
        match oid.as_str() {
            "1.3.6.1.4.1.3704.1.4" => {
                let decoded = if value.len() == 64 {
                    value
                } else if value.len() == 66 && value[..2] == [0x04, 0x40] {
                    &value[2..]
                } else {
                    return Err(crate::Error::InvalidCertificate(
                        "invalid AMD HWID extension".into(),
                    ));
                };
                if found_hwid || decoded != hwid {
                    return Err(invalid("VCEK AMD HWID extension does not match the report"));
                }
                found_hwid = true;
            }
            "1.3.6.1.4.1.3704.1.3.1" => {
                check_tcb_ext(value, tcb, &mut found_tcb[0], 0, "boot loader")?
            }
            "1.3.6.1.4.1.3704.1.3.2" => check_tcb_ext(value, tcb, &mut found_tcb[1], 1, "TEE")?,
            "1.3.6.1.4.1.3704.1.3.3" => check_tcb_ext(value, tcb, &mut found_tcb[2], 6, "SNP")?,
            "1.3.6.1.4.1.3704.1.3.8" => {
                check_tcb_ext(value, tcb, &mut found_tcb[3], 7, "microcode")?
            }
            _ => {}
        }
    }
    if !found_hwid || found_tcb.iter().any(|found| !found) {
        return Err(crate::Error::InvalidCertificate(
            "VCEK is missing required AMD HWID/TCB extensions".into(),
        ));
    }
    Ok(())
}

fn check_tcb_ext(
    value: &[u8],
    tcb: &[u8],
    found: &mut bool,
    index: usize,
    part: &str,
) -> Result<()> {
    let number = match value {
        [0x02, 0x01, value] => *value,
        [0x02, 0x02, 0, value] => *value,
        _ => {
            return Err(crate::Error::InvalidCertificate(format!(
                "invalid AMD {part} TCB extension"
            )))
        }
    };
    if *found || number != tcb[index] {
        return Err(invalid(format!(
            "VCEK AMD {part} TCB extension does not match the report"
        )));
    }
    *found = true;
    Ok(())
}

fn report_signature(report: &[u8]) -> Result<Vec<u8>> {
    ensure_report_bytes(report)?;
    let mut signature = Vec::with_capacity(96);
    for range in [672..744, 744..816] {
        let limb = &report[range];
        let mut raw = limb[..48].to_vec();
        raw.reverse();
        signature.extend(raw);
    }
    Ok(signature)
}

pub fn decode_hex_32(value: &str) -> Result<Vec<u8>> {
    if value.len() != 64 {
        return Err(invalid("TLS SPKI SHA-256 digest must be 32 bytes"));
    }
    (0..64)
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&value[i..i + 2], 16)
                .map_err(|_| invalid("TLS SPKI digest is not hexadecimal"))
        })
        .collect()
}

pub fn le_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or_else(|| invalid("truncated SEV-SNP report"))?
            .try_into()
            .unwrap(),
    ))
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

fn pinned_genoa_authorities() -> Result<(x509_cert::Certificate, x509_cert::Certificate, Vec<u8>)> {
    let ask_der = base64::engine::general_purpose::STANDARD
        .decode(GENOA_ASK_DER_B64)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let ark_der = base64::engine::general_purpose::STANDARD
        .decode(GENOA_ARK_DER_B64)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let ask = x509_cert::Certificate::from_der(&ask_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let ark = x509_cert::Certificate::from_der(&ark_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    Ok((ask, ark, ark_der))
}

pub fn verify_genoa_certificate_chain(vcek: &x509_cert::Certificate) -> Result<()> {
    let (ask, ark, ark_der) = pinned_genoa_authorities()?;
    verify_genoa_chain_certs(vcek, &ask, &ark, &ark_der)
}

/// AMD publishes no per-VCEK revocation list: this ARK-issued CRL covers only the ASK and ARK.
pub fn verify_genoa_crl_at(crl_der: &[u8], now_epoch_ms: u64) -> Result<u64> {
    verify_genoa_crl_window_at(crl_der, now_epoch_ms).map(|(_, next_update_ms)| next_update_ms)
}

/// `thisUpdate` orders two CRLs: a cache must not replace a list with one issued earlier.
pub fn verify_genoa_crl_window_at(crl_der: &[u8], now_epoch_ms: u64) -> Result<(u64, u64)> {
    let (ask, ark, ark_der) = pinned_genoa_authorities()?;
    if sha256_digest(&ark_der) != format!("sha256:{GENOA_ARK_SHA256}") {
        return Err(crate::Error::InvalidCertificate(
            "AMD Genoa ARK does not match its pin".into(),
        ));
    }
    let crl = x509_cert::crl::CertificateList::from_der(crl_der).map_err(|err| {
        crate::Error::InvalidCertificate(format!("AMD KDS CRL is not a DER CRL: {err}"))
    })?;
    let authority_serials = [
        ask.tbs_certificate().serial_number().as_bytes(),
        ark.tbs_certificate().serial_number().as_bytes(),
    ];
    verify_amd_crl(&crl, &ark, &authority_serials, now_epoch_ms)
}

pub fn verify_amd_crl(
    crl: &x509_cert::crl::CertificateList,
    ark: &x509_cert::Certificate,
    authority_serials: &[&[u8]],
    now_epoch_ms: u64,
) -> Result<(u64, u64)> {
    let tbs = &crl.tbs_cert_list;
    if &tbs.issuer != ark.tbs_certificate().subject() {
        return Err(crate::Error::InvalidCertificate(
            "AMD KDS CRL is not issued by the pinned AMD Genoa ARK".into(),
        ));
    }
    if crl.signature_algorithm.oid.to_string() != RSASSA_PSS_OID {
        return Err(crate::Error::InvalidCertificate(
            "AMD KDS CRL is not RSASSA-PSS".into(),
        ));
    }
    let tbs_der = tbs
        .to_der()
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let signature = crl.signature.as_bytes().ok_or_else(|| {
        crate::Error::InvalidCertificate("AMD KDS CRL signature is not octet-aligned".into())
    })?;
    verify_rsa_pss_signature(ark, &tbs_der, signature)
        .map_err(|_| crate::Error::InvalidCertificate("AMD KDS CRL signature is invalid".into()))?;
    // Checked before the validity window: an authentic revocation holds on an early or stale list.
    let revoked = tbs.revoked_certificates.as_deref().unwrap_or_default();
    if revoked
        .iter()
        .any(|entry| authority_serials.contains(&entry.serial_number.as_bytes()))
    {
        return Err(crate::Error::CertificateRevoked(
            "AMD KDS CRL revokes a certificate in the pinned Genoa chain".into(),
        ));
    }
    let millis =
        |time: &x509_cert::time::Time| time.to_unix_duration().as_secs().saturating_mul(1_000);
    let this_update_ms = millis(&tbs.this_update);
    let next_update_ms = tbs.next_update.as_ref().map(millis).ok_or_else(|| {
        crate::Error::InvalidCertificate("AMD KDS CRL carries no nextUpdate".into())
    })?;
    if now_epoch_ms < this_update_ms || now_epoch_ms >= next_update_ms {
        return Err(crate::Error::InvalidCertificate(
            "AMD KDS CRL is outside its validity period".into(),
        ));
    }
    Ok((this_update_ms, next_update_ms))
}

/// `Ok(false)` means the blob is not a current CRL issued by `ark` and was ignored.
pub fn check_embedded_crl(
    blob: &[u8],
    ark: &x509_cert::Certificate,
    chain: &[&x509_cert::Certificate],
    now_epoch_ms: u64,
) -> Result<bool> {
    let Ok(crl) = x509_cert::crl::CertificateList::from_der(blob) else {
        return Ok(false);
    };
    let tbs = &crl.tbs_cert_list;
    let millis =
        |time: &x509_cert::time::Time| time.to_unix_duration().as_secs().saturating_mul(1_000);
    let this_update_ms = millis(&tbs.this_update);
    let Some(next_update) = &tbs.next_update else {
        return Ok(false);
    };
    let next_update_ms = millis(next_update);
    if now_epoch_ms < this_update_ms || now_epoch_ms >= next_update_ms {
        return Ok(false);
    }
    if &tbs.issuer != ark.tbs_certificate().subject() {
        return Ok(false);
    }
    if crl.signature_algorithm.oid.to_string() != RSASSA_PSS_OID {
        return Err(crate::Error::InvalidCertificate(
            "embedded CRL is not RSASSA-PSS".into(),
        ));
    }
    let tbs_der = tbs
        .to_der()
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let signature = crl.signature.as_bytes().ok_or_else(|| {
        crate::Error::InvalidCertificate("embedded CRL signature is not octet-aligned".into())
    })?;
    verify_rsa_pss_signature(ark, &tbs_der, signature).map_err(|_| {
        crate::Error::InvalidCertificate("embedded CRL signature is invalid".into())
    })?;
    let revoked = tbs.revoked_certificates.as_deref().unwrap_or_default();
    for cert in chain {
        if *cert.tbs_certificate().issuer() == tbs.issuer
            && revoked
                .iter()
                .any(|entry| entry.serial_number == *cert.tbs_certificate().serial_number())
        {
            return Err(crate::Error::CertificateRevoked(
                "embedded CRL revokes a certificate in the attestation chain".into(),
            ));
        }
    }
    Ok(true)
}

pub fn verify_genoa_chain_certs(
    vcek: &x509_cert::Certificate,
    ask: &x509_cert::Certificate,
    ark: &x509_cert::Certificate,
    ark_der: &[u8],
) -> Result<()> {
    if sha256_digest(ark_der) != format!("sha256:{GENOA_ARK_SHA256}")
        || ark.tbs_certificate().subject() != ark.tbs_certificate().issuer()
        || ask.tbs_certificate().issuer() != ark.tbs_certificate().subject()
        || vcek.tbs_certificate().issuer() != ask.tbs_certificate().subject()
    {
        return Err(crate::Error::InvalidCertificate(
            "VCEK does not chain to the pinned AMD Genoa ARK".into(),
        ));
    }
    verify_rsa_pss_certificate_signature(ark, ark)?;
    verify_rsa_pss_certificate_signature(ask, ark)?;
    verify_rsa_pss_certificate_signature(vcek, ask)
}

const RSASSA_PSS_OID: &str = "1.2.840.113549.1.1.10";

pub fn verify_rsa_pss_certificate_signature(
    certificate: &x509_cert::Certificate,
    issuer: &x509_cert::Certificate,
) -> Result<()> {
    if certificate.signature_algorithm().oid.to_string() != RSASSA_PSS_OID {
        return Err(crate::Error::InvalidCertificate(
            "AMD certificate is not RSASSA-PSS".into(),
        ));
    }
    let tbs_der = certificate
        .tbs_certificate()
        .to_der()
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let signature = certificate.signature().as_bytes().ok_or_else(|| {
        crate::Error::InvalidCertificate("AMD certificate signature is not octet-aligned".into())
    })?;
    verify_rsa_pss_signature(issuer, &tbs_der, signature)
}

pub fn verify_rsa_pss_signature(
    issuer: &x509_cert::Certificate,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let key = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| {
            crate::Error::InvalidCertificate("AMD RSA key is not octet-aligned".into())
        })?;
    let (modulus, exponent) = parse_rsa_public_key(key)?;
    RsaPublicKeyComponents {
        n: modulus,
        e: exponent,
    }
    .verify(&RSA_PSS_2048_8192_SHA384, message, signature)
    .map_err(|_| crate::Error::InvalidCertificate("AMD certificate signature is invalid".into()))
}

pub fn parse_rsa_public_key(der: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut pos = 0;
    let sequence = der_value(der, &mut pos, 0x30)?;
    if pos != der.len() {
        return Err(crate::Error::InvalidCertificate(
            "malformed RSA public key".into(),
        ));
    }
    let mut inner = 0;
    let mut modulus = der_value(sequence, &mut inner, 0x02)?;
    let exponent = der_value(sequence, &mut inner, 0x02)?;
    if inner != sequence.len() || modulus.is_empty() || exponent.is_empty() {
        return Err(crate::Error::InvalidCertificate(
            "malformed RSA public key".into(),
        ));
    }
    if modulus[0] == 0 {
        modulus = &modulus[1..];
    }
    Ok((modulus, exponent))
}

pub fn der_value<'a>(der: &'a [u8], pos: &mut usize, tag: u8) -> Result<&'a [u8]> {
    if der.get(*pos) != Some(&tag) {
        return Err(crate::Error::InvalidCertificate(
            "malformed DER certificate key".into(),
        ));
    }
    *pos += 1;
    let first = *der
        .get(*pos)
        .ok_or_else(|| crate::Error::InvalidCertificate("truncated DER length".into()))?;
    *pos += 1;
    let length = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || der.len().saturating_sub(*pos) < count {
            return Err(crate::Error::InvalidCertificate(
                "invalid DER length".into(),
            ));
        }
        let mut length = 0_usize;
        for byte in &der[*pos..*pos + count] {
            length = length
                .checked_mul(256)
                .and_then(|n| n.checked_add(*byte as usize))
                .ok_or_else(|| crate::Error::InvalidCertificate("DER length overflow".into()))?;
        }
        *pos += count;
        length
    };
    let end = (*pos)
        .checked_add(length)
        .ok_or_else(|| crate::Error::InvalidCertificate("DER length overflow".into()))?;
    let value = der
        .get(*pos..end)
        .ok_or_else(|| crate::Error::InvalidCertificate("truncated DER value".into()))?;
    *pos = end;
    Ok(value)
}
