//! Wire types for Prem's unified `GET /attestation/attest` response
//! (`CvmReport`), plus exact AMD SEV-SNP raw-report reconstruction for the
//! shared `crate::snp` verifier.
use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sev::Generation;

use crate::error::VerifyError;

use super::bind::PodManifest;

const SNP_REPORT_LEN: usize = 1184;

#[derive(Debug, Clone, Deserialize)]
pub struct CvmReport {
    pub manifest: PodManifest,
    pub cpu: CpuReport,
    pub gpu: GpuReport,
}

#[derive(Debug, Clone, Deserialize)]
pub enum CpuReport {
    Sev(Box<SevQuote>),
    /// Kept as the exact base64 wire string: the GPU nonce binding hashes it as serialized.
    Tdx(String),
    /// Accepted at parse time so the verifier reports an explicit unsupported-module failure.
    Azr(Value),
}

impl CpuReport {
    pub fn module_name(&self) -> &'static str {
        match self {
            Self::Sev(_) => "sev",
            Self::Tdx(_) => "tdx",
            Self::Azr(_) => "azure",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub enum GpuReport {
    Absent,
    Nvidia(String),
}

impl GpuReport {
    pub fn module_name(&self) -> &'static str {
        match self {
            Self::Absent => "none",
            Self::Nvidia(_) => "nvidia",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SevQuote {
    pub cpu_fam_id: u8,
    pub cpu_mod_id: u8,
    pub report: SevReportJson,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SevReportJson {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub family_id: [u8; 16],
    pub image_id: [u8; 16],
    pub vmpl: u32,
    pub sig_algo: u32,
    pub current_tcb: TcbJson,
    pub plat_info: u64,
    pub key_info: u32,
    #[serde(deserialize_with = "deserialize_byte_array")]
    pub report_data: [u8; 64],
    #[serde(deserialize_with = "deserialize_byte_array")]
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    #[serde(deserialize_with = "deserialize_byte_array")]
    pub id_key_digest: [u8; 48],
    #[serde(deserialize_with = "deserialize_byte_array")]
    pub author_key_digest: [u8; 48],
    pub report_id: [u8; 32],
    pub report_id_ma: [u8; 32],
    pub reported_tcb: TcbJson,
    pub cpuid_fam_id: Option<u8>,
    pub cpuid_mod_id: Option<u8>,
    pub cpuid_step: Option<u8>,
    #[serde(deserialize_with = "deserialize_byte_array")]
    pub chip_id: [u8; 64],
    pub committed_tcb: TcbJson,
    pub current: VersionJson,
    pub committed: VersionJson,
    pub launch_tcb: TcbJson,
    pub launch_mit_vector: Option<u64>,
    pub current_mit_vector: Option<u64>,
    pub signature: SignatureJson,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcbJson {
    pub fmc: Option<u8>,
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionJson {
    pub major: u8,
    pub minor: u8,
    pub build: u8,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureJson {
    #[serde(deserialize_with = "deserialize_byte_array")]
    pub r: [u8; 72],
    #[serde(deserialize_with = "deserialize_byte_array")]
    pub s: [u8; 72],
}

fn deserialize_byte_array<'de, D, const N: usize>(deserializer: D) -> Result<[u8; N], D::Error>
where
    D: Deserializer<'de>,
{
    let bytes = Vec::<u8>::deserialize(deserializer)?;
    bytes.try_into().map_err(|vec: Vec<u8>| {
        serde::de::Error::invalid_length(vec.len(), &format!("array of {N} bytes").as_str())
    })
}

pub fn decode_tdx_quote(quote_base64: &str) -> Result<Vec<u8>, VerifyError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(quote_base64)
        .map_err(|e| VerifyError::Decode {
            reason: format!("Prem TDX quote is not valid base64: {e}"),
        })?;
    if bytes.len() < 48 {
        return Err(VerifyError::Decode {
            reason: format!("Prem TDX quote too short: {} bytes", bytes.len()),
        });
    }
    Ok(bytes)
}

fn encode_tcb(tcb: &TcbJson, generation: Generation, field: &str) -> Result<[u8; 8], VerifyError> {
    match generation {
        Generation::Milan | Generation::Genoa => {
            if tcb.fmc.is_some() {
                return Err(VerifyError::SnpReport {
                    reason: format!("SNP {field} carries unexpected FMC for Milan/Genoa"),
                });
            }
            Ok([tcb.bootloader, tcb.tee, 0, 0, 0, 0, tcb.snp, tcb.microcode])
        }
        Generation::Turin => {
            let fmc = tcb.fmc.ok_or_else(|| VerifyError::SnpReport {
                reason: format!("SNP {field} missing required FMC byte for Turin"),
            })?;
            Ok([
                fmc,
                tcb.bootloader,
                tcb.tee,
                tcb.snp,
                0,
                0,
                0,
                tcb.microcode,
            ])
        }
        Generation::Venice => Err(VerifyError::SnpReport {
            reason: format!("SNP {field}: AMD Venice reports are not supported"),
        }),
    }
}

pub fn reconstruct_raw_snp_report(quote: &SevQuote) -> Result<[u8; SNP_REPORT_LEN], VerifyError> {
    let r = &quote.report;
    if !matches!(r.version, 2..=5) {
        return Err(VerifyError::SnpReport {
            reason: format!(
                "Unsupported SNP report version {} for raw reconstruction",
                r.version
            ),
        });
    }

    let generation = match r.version {
        2 => {
            if r.cpuid_fam_id.is_some() || r.cpuid_mod_id.is_some() || r.cpuid_step.is_some() {
                return Err(VerifyError::SnpReport {
                    reason: "SNP v2 report must not populate CPUID fields".into(),
                });
            }
            Generation::identify_cpu(quote.cpu_fam_id, quote.cpu_mod_id).map_err(|e| {
                VerifyError::SnpReport {
                    reason: format!(
                        "Unknown AMD CPU generation ({}, {}): {e}",
                        quote.cpu_fam_id, quote.cpu_mod_id
                    ),
                }
            })?
        }
        _ => {
            let fam = r.cpuid_fam_id.ok_or_else(|| VerifyError::SnpReport {
                reason: format!("SNP v{} report missing cpuid_fam_id", r.version),
            })?;
            let model = r.cpuid_mod_id.ok_or_else(|| VerifyError::SnpReport {
                reason: format!("SNP v{} report missing cpuid_mod_id", r.version),
            })?;
            let _step = r.cpuid_step.ok_or_else(|| VerifyError::SnpReport {
                reason: format!("SNP v{} report missing cpuid_step", r.version),
            })?;
            if fam != quote.cpu_fam_id || model != quote.cpu_mod_id {
                return Err(VerifyError::SnpReport {
                    reason: format!(
                        "SNP envelope CPUID ({}, {}) disagrees with report CPUID ({fam}, {model})",
                        quote.cpu_fam_id, quote.cpu_mod_id
                    ),
                });
            }
            Generation::identify_cpu(fam, model).map_err(|e| VerifyError::SnpReport {
                reason: format!("Unknown AMD CPU generation ({fam}, {model}): {e}"),
            })?
        }
    };

    if r.version < 5 && (r.launch_mit_vector.is_some() || r.current_mit_vector.is_some()) {
        return Err(VerifyError::SnpReport {
            reason: format!(
                "SNP v{} report must not populate mitigation vectors",
                r.version
            ),
        });
    }
    if r.version >= 5 && (r.launch_mit_vector.is_none() || r.current_mit_vector.is_none()) {
        return Err(VerifyError::SnpReport {
            reason: format!("SNP v{} report missing mitigation vectors", r.version),
        });
    }

    let mut raw = [0u8; SNP_REPORT_LEN];
    raw[0x000..0x004].copy_from_slice(&r.version.to_le_bytes());
    raw[0x004..0x008].copy_from_slice(&r.guest_svn.to_le_bytes());
    raw[0x008..0x010].copy_from_slice(&r.policy.to_le_bytes());
    raw[0x010..0x020].copy_from_slice(&r.family_id);
    raw[0x020..0x030].copy_from_slice(&r.image_id);
    raw[0x030..0x034].copy_from_slice(&r.vmpl.to_le_bytes());
    raw[0x034..0x038].copy_from_slice(&r.sig_algo.to_le_bytes());
    raw[0x038..0x040].copy_from_slice(&encode_tcb(&r.current_tcb, generation, "current_tcb")?);
    raw[0x040..0x048].copy_from_slice(&r.plat_info.to_le_bytes());
    raw[0x048..0x04C].copy_from_slice(&r.key_info.to_le_bytes());
    raw[0x050..0x090].copy_from_slice(&r.report_data);
    raw[0x090..0x0C0].copy_from_slice(&r.measurement);
    raw[0x0C0..0x0E0].copy_from_slice(&r.host_data);
    raw[0x0E0..0x110].copy_from_slice(&r.id_key_digest);
    raw[0x110..0x140].copy_from_slice(&r.author_key_digest);
    raw[0x140..0x160].copy_from_slice(&r.report_id);
    raw[0x160..0x180].copy_from_slice(&r.report_id_ma);
    raw[0x180..0x188].copy_from_slice(&encode_tcb(&r.reported_tcb, generation, "reported_tcb")?);
    if r.version >= 3 {
        raw[0x188] = r.cpuid_fam_id.unwrap();
        raw[0x189] = r.cpuid_mod_id.unwrap();
        raw[0x18A] = r.cpuid_step.unwrap();
    }
    raw[0x1A0..0x1E0].copy_from_slice(&r.chip_id);
    raw[0x1E0..0x1E8].copy_from_slice(&encode_tcb(&r.committed_tcb, generation, "committed_tcb")?);
    raw[0x1E8..0x1EB].copy_from_slice(&[r.current.build, r.current.minor, r.current.major]);
    raw[0x1EC..0x1EF].copy_from_slice(&[r.committed.build, r.committed.minor, r.committed.major]);
    raw[0x1F0..0x1F8].copy_from_slice(&encode_tcb(&r.launch_tcb, generation, "launch_tcb")?);
    if r.version >= 5 {
        raw[0x1F8..0x200].copy_from_slice(&r.launch_mit_vector.unwrap().to_le_bytes());
        raw[0x200..0x208].copy_from_slice(&r.current_mit_vector.unwrap().to_le_bytes());
    }
    raw[0x2A0..0x2E8].copy_from_slice(&r.signature.r);
    raw[0x2E8..0x330].copy_from_slice(&r.signature.s);

    let parsed = crate::snp::parse_report(&raw)?;
    verify_round_trip(r, &parsed)?;
    Ok(raw)
}

fn tcb_matches(json: &TcbJson, parsed: &sev::firmware::host::TcbVersion) -> bool {
    json.fmc == parsed.fmc
        && Some(json.bootloader) == parsed.bootloader
        && json.tee == parsed.tee
        && json.snp == parsed.snp
        && Some(json.microcode) == parsed.microcode
}

fn version_matches(json: &VersionJson, parsed: &sev::firmware::guest::Version) -> bool {
    json.major == parsed.major && json.minor == parsed.minor && json.build == parsed.build
}

fn verify_round_trip(
    r: &SevReportJson,
    parsed: &sev::firmware::guest::AttestationReport,
) -> Result<(), VerifyError> {
    let matches = parsed.version == r.version
        && parsed.guest_svn == r.guest_svn
        && u64::from(parsed.policy) == r.policy
        && parsed.family_id == r.family_id
        && parsed.image_id == r.image_id
        && parsed.vmpl == r.vmpl
        && parsed.sig_algo == r.sig_algo
        && tcb_matches(&r.current_tcb, &parsed.current_tcb)
        && u64::from(parsed.plat_info) == r.plat_info
        && u32::from(parsed.key_info) == r.key_info
        && parsed.report_data == r.report_data
        && parsed.measurement == r.measurement
        && parsed.host_data == r.host_data
        && parsed.id_key_digest == r.id_key_digest
        && parsed.author_key_digest == r.author_key_digest
        && parsed.report_id == r.report_id
        && parsed.report_id_ma == r.report_id_ma
        && tcb_matches(&r.reported_tcb, &parsed.reported_tcb)
        && parsed.cpuid_fam_id == r.cpuid_fam_id
        && parsed.cpuid_mod_id == r.cpuid_mod_id
        && parsed.cpuid_step == r.cpuid_step
        && parsed.chip_id == r.chip_id
        && tcb_matches(&r.committed_tcb, &parsed.committed_tcb)
        && version_matches(&r.current, &parsed.current)
        && version_matches(&r.committed, &parsed.committed)
        && tcb_matches(&r.launch_tcb, &parsed.launch_tcb)
        && parsed.launch_mit_vector == r.launch_mit_vector
        && parsed.current_mit_vector == r.current_mit_vector
        && parsed.signature.r() == &r.signature.r
        && parsed.signature.s() == &r.signature.s;
    if !matches {
        return Err(VerifyError::SnpReport {
            reason:
                "Reconstructed raw SNP report did not round-trip identically to Prem JSON fields"
                    .into(),
        });
    }
    Ok(())
}
