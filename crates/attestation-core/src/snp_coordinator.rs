//! Privatemode coordinator attestation verifier.
//! No network access: fetching the document and pinning the manifest are the caller's job.

use crate::snp::{
    ensure_vcek_validity, hex, le_u32, tcb_at_least, validate_report_version,
    verify_amd_vcek_extensions, verify_genoa_certificate_chain, verify_report_reserved_fields,
    verify_report_signature, CHIP_ID, GENOA_ARK_DER_B64, GENOA_ASK_DER_B64, MEASUREMENT,
    REPORTED_TCB, REPORT_BYTES, REPORT_DATA,
};
pub type Result<T> = std::result::Result<T, crate::Error>;
use crate::snp_launch_digest;
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{name::GeneralName, BasicConstraints, ExtendedKeyUsage, SubjectAltName};

/// Document type of a raw SEV-SNP report; the TDX sibling `[1, 3, 9901, 2, 2]` is refused.
pub const OID_RAW_SNP_REPORT: [u64; 5] = [1, 3, 9901, 2, 1];

// Caps so a hostile coordinator cannot force unbounded allocation; a real document is ~2 MB.
pub const MAX_DOCUMENT_BYTES: usize = 64 << 20;
pub const MAX_RAW_ATTESTATION_BYTES: usize = 64 << 10;
pub const MAX_MANIFESTS: usize = 64;
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;
pub const MAX_POLICIES: usize = 256;
pub const MAX_CA_PEM_BYTES: usize = 64 << 10;
pub const MAX_SNP_REFERENCE_VALUES: usize = 64;
pub const MAX_ALLOWED_CHIP_IDS: usize = 4096;
pub const NONCE_LEN: usize = 32;

// Offsets into the 1184-byte SNP ABI report.
pub const POLICY_OFFSET: usize = 0x08;
pub const VMPL_OFFSET: usize = 0x30;
pub const SIGNATURE_ALGO_OFFSET: usize = 0x34;
pub const CURRENT_TCB: std::ops::Range<usize> = 0x38..0x40;
pub const PLATFORM_INFO_OFFSET: usize = 0x40;
pub const HOST_DATA: std::ops::Range<usize> = 0xC0..0xE0;
pub const CPUID_FAMILY_OFFSET: usize = 0x188;
pub const COMMITTED_TCB: std::ops::Range<usize> = 0x1E0..0x1E8;
// Firmware versions are three bytes each: build, minor, major.
pub const CURRENT_VERSION_OFFSET: usize = 0x1E8;
pub const COMMITTED_VERSION_OFFSET: usize = 0x1EC;
pub const LAUNCH_TCB: std::ops::Range<usize> = 0x1F0..0x1F8;
pub const LAUNCH_MIT_VECTOR_OFFSET: usize = 0x1F8;
pub const CURRENT_MIT_VECTOR_OFFSET: usize = 0x200;
pub const SIGNATURE_OFFSET: usize = 0x2A0;

#[derive(Clone, Debug)]
pub struct CoordinatorEvidence {
    pub attestation: ParsedAttestation,
    pub manifests: Vec<Vec<u8>>,
    pub policy_blobs: Vec<Vec<u8>>,
    pub root_ca_pem: Vec<u8>,
    pub mesh_ca_pem: Vec<u8>,
}

pub fn parse(bytes: &[u8]) -> Result<CoordinatorEvidence> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(invalid(
            "Privatemode attestation document exceeds the size limit",
        ));
    }
    let document: AttestationDocument = serde_json::from_slice(bytes).map_err(|err| {
        invalid(format!(
            "Privatemode attestation document is not the expected JSON: {err}"
        ))
    })?;
    if document.attestation_type != OID_RAW_SNP_REPORT {
        return Err(invalid(format!(
            "unsupported Privatemode attestation_type {:?}; only raw SEV-SNP is verified",
            document.attestation_type
        )));
    }
    if document.manifests.len() > MAX_MANIFESTS {
        return Err(invalid(
            "Privatemode attestation carries too many manifests",
        ));
    }
    if document.policies.len() > MAX_POLICIES {
        return Err(invalid("Privatemode attestation carries too many policies"));
    }
    let raw_attestation = decode_base64(
        "raw_attestation_doc",
        &document.raw_attestation_doc,
        MAX_RAW_ATTESTATION_BYTES,
    )?;
    let attestation = parse_attestation(&raw_attestation)?;
    let manifests = document
        .manifests
        .iter()
        .map(|manifest| decode_base64("manifests[]", manifest, MAX_MANIFEST_BYTES))
        .collect::<Result<Vec<_>>>()?;
    if manifests.is_empty() {
        return Err(invalid("Privatemode attestation carries no manifests"));
    }
    let policy_blobs = document
        .policies
        .iter()
        .map(|policy| decode_base64("policies[]", policy, MAX_DOCUMENT_BYTES))
        .collect::<Result<Vec<_>>>()?;
    let root_ca_pem = decode_base64("root_ca", &document.root_ca, MAX_CA_PEM_BYTES)?;
    let mesh_ca_pem = decode_base64("mesh_ca", &document.mesh_ca, MAX_CA_PEM_BYTES)?;
    Ok(CoordinatorEvidence {
        attestation,
        manifests,
        policy_blobs,
        root_ca_pem,
        mesh_ca_pem,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct CoordinatorAuthenticateInput<'a> {
    pub nonce: &'a [u8],
    pub now_epoch_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CoordinatorFacts {
    pub report: Vec<u8>,
    pub measurement_hex: String,
    pub chip_id_hex: String,
    pub host_data_hex: String,
    pub manifests: Vec<Vec<u8>>,
    pub active_manifest: Vec<u8>,
    pub active_manifest_sha256: String,
    pub manifest_history_len: usize,
    pub manifest_policy_roles: BTreeMap<String, Option<String>>,
    pub snp_reference_values: Vec<SnpReferenceValue>,
    pub active_policy_sha256s: BTreeSet<String>,
    pub history_policy_sha256s: BTreeSet<String>,
    pub policies: BTreeMap<String, Vec<u8>>,
    pub root_ca_pem: Vec<u8>,
    pub root_ca_sha256: String,
    pub mesh_ca_pem: Vec<u8>,
    pub mesh_ca_sha256: String,
    pub all_policies_in_history: bool,
    pub host_data_served_policy: bool,
    pub vcek_expires_at_epoch_ms: u64,
    pub now_epoch_ms: u64,
    pub vcek_der: Vec<u8>,
    pub ask_der: Vec<u8>,
    pub ark_der: Vec<u8>,
    pub extras_crl_blobs: Vec<Vec<u8>>,
}

/// A report-data mismatch and a revoking CRL are hard errors here, never appraisal findings.
pub fn authenticate(
    evidence: &CoordinatorEvidence,
    input: &CoordinatorAuthenticateInput<'_>,
) -> Result<CoordinatorFacts> {
    if input.nonce.len() != NONCE_LEN {
        return Err(invalid(format!(
            "Privatemode attestation nonce must be {NONCE_LEN} bytes"
        )));
    }
    let report = evidence.attestation.report.as_slice();
    let vcek_expires_at_epoch_ms = verify_hardware(&evidence.attestation, input.now_epoch_ms)?;

    let active_manifest = evidence
        .manifests
        .last()
        .ok_or_else(|| invalid("Privatemode attestation carries no manifests"))?;
    let active_manifest_sha256 = hex(&sha256(active_manifest));
    let manifest: Manifest = serde_json::from_slice(active_manifest)
        .map_err(|err| invalid(format!("Privatemode manifest is malformed: {err}")))?;

    ensure_pem_certificate("root_ca", &evidence.root_ca_pem)?;
    ensure_pem_certificate("mesh_ca", &evidence.mesh_ca_pem)?;
    let root_ca_sha256 = sha256(&evidence.root_ca_pem);
    let mesh_ca_sha256 = sha256(&evidence.mesh_ca_pem);
    let expected_report_data = expected_report_data(
        input.nonce,
        &transition_digest(&evidence.manifests),
        &root_ca_sha256,
        &mesh_ca_sha256,
    );
    if report[REPORT_DATA] != expected_report_data {
        return Err(invalid(
            "SEV-SNP report_data binding mismatch: SEV-SNP report_data does not bind the nonce, manifest history and coordinator CAs",
        ));
    }
    let chain_ders = [
        evidence.attestation.ark_der.as_slice(),
        evidence.attestation.ask_der.as_slice(),
        evidence.attestation.vcek_der.as_slice(),
    ];
    ensure_embedded_crls_do_not_revoke_chain(
        &evidence.attestation.extras_crl_blobs,
        &evidence.attestation.ark_der,
        &chain_ders,
        input.now_epoch_ms,
    )?;

    let active_policy_sha256s: BTreeSet<String> = manifest
        .policies
        .keys()
        .map(|key| key.to_ascii_lowercase())
        .collect();
    let history_policy_sha256s = history_policy_keys(&evidence.manifests)?;
    let mut policies = BTreeMap::new();
    let mut all_policies_in_history = true;
    for blob in &evidence.policy_blobs {
        let digest = hex(&sha256(blob));
        if !history_policy_sha256s.contains(&digest) {
            all_policies_in_history = false;
        }
        policies.insert(digest, blob.clone());
    }
    let host_data_hex = hex(&report[HOST_DATA]);
    let host_data_served_policy = policies.contains_key(&host_data_hex);
    let manifest_policy_roles = manifest
        .policies
        .iter()
        .map(|(digest, policy)| (digest.to_ascii_lowercase(), policy.role.clone()))
        .collect();

    Ok(CoordinatorFacts {
        report: report.to_vec(),
        measurement_hex: hex(&report[MEASUREMENT]),
        chip_id_hex: hex(&report[CHIP_ID]),
        host_data_hex,
        manifests: evidence.manifests.clone(),
        active_manifest: active_manifest.clone(),
        active_manifest_sha256,
        manifest_history_len: evidence.manifests.len(),
        manifest_policy_roles,
        snp_reference_values: manifest.reference_values.snp,
        active_policy_sha256s,
        history_policy_sha256s,
        policies,
        root_ca_pem: evidence.root_ca_pem.clone(),
        root_ca_sha256: hex(&root_ca_sha256),
        mesh_ca_pem: evidence.mesh_ca_pem.clone(),
        mesh_ca_sha256: hex(&mesh_ca_sha256),
        all_policies_in_history,
        host_data_served_policy,
        vcek_expires_at_epoch_ms,
        now_epoch_ms: input.now_epoch_ms,
        vcek_der: evidence.attestation.vcek_der.clone(),
        ask_der: evidence.attestation.ask_der.clone(),
        ark_der: evidence.attestation.ark_der.clone(),
        extras_crl_blobs: evidence.attestation.extras_crl_blobs.clone(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoordinatorPolicy {
    pub expected_manifest_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoordinatorFinding {
    InvalidExpectedManifestDigest,
    AmdBulletinTcb { message: String },
    GuestPolicyAllowsDebug,
    GuestPolicyAllowsMigrationAgent,
    ActiveManifestDigestMismatch,
    NoGenoaReferenceValues,
    TooManySnpReferenceValues,
    ExactReferenceValueNotSatisfied { index: usize, reason: String },
    ExpandedReferenceValueNotSatisfied { index: usize, reason: String },
    HostDataNotCoordinatorPolicy,
    NoPolicies,
    PolicyNotInManifestHistory,
    HostDataNotServedPolicy,
    EmbeddedCrlInvalid { message: String },
    PolicyOutsideActiveManifest { digest: String },
}

impl CoordinatorFinding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidExpectedManifestDigest => "invalid-expected-manifest-digest",
            Self::AmdBulletinTcb { .. } => "amd-bulletin-tcb",
            Self::GuestPolicyAllowsDebug => "guest-policy-allows-debug",
            Self::GuestPolicyAllowsMigrationAgent => "guest-policy-allows-migration-agent",
            Self::ActiveManifestDigestMismatch => "active-manifest-digest-mismatch",
            Self::NoGenoaReferenceValues => "no-genoa-reference-values",
            Self::TooManySnpReferenceValues => "too-many-snp-reference-values",
            Self::ExactReferenceValueNotSatisfied { .. } => "exact-reference-value-not-satisfied",
            Self::ExpandedReferenceValueNotSatisfied { .. } => {
                "expanded-reference-value-not-satisfied"
            }
            Self::HostDataNotCoordinatorPolicy => "host-data-not-coordinator-policy",
            Self::NoPolicies => "no-policies",
            Self::PolicyNotInManifestHistory => "policy-not-in-manifest-history",
            Self::HostDataNotServedPolicy => "host-data-not-served-policy",
            Self::EmbeddedCrlInvalid { .. } => "embedded-crl-invalid",
            Self::PolicyOutsideActiveManifest { .. } => "policy-outside-active-manifest",
        }
    }
}

impl std::fmt::Display for CoordinatorFinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidExpectedManifestDigest => {
                f.write_str("expected manifest digest must be 64 hexadecimal characters")
            }
            Self::AmdBulletinTcb { message } => f.write_str(message),
            Self::GuestPolicyAllowsDebug => f.write_str("SEV-SNP guest policy allows debug mode"),
            Self::GuestPolicyAllowsMigrationAgent => {
                f.write_str("SEV-SNP guest policy allows a migration agent")
            }
            Self::ActiveManifestDigestMismatch => f.write_str(
                "Privatemode active manifest does not match the pinned manifest digest",
            ),
            Self::NoGenoaReferenceValues => {
                f.write_str("Privatemode manifest has no SNP reference values for Genoa")
            }
            Self::TooManySnpReferenceValues => {
                f.write_str("Privatemode manifest has too many SNP reference values")
            }
            Self::ExactReferenceValueNotSatisfied { index, reason }
            | Self::ExpandedReferenceValueNotSatisfied { index, reason } => write!(
                f,
                "Privatemode manifest SNP reference value {index} is not satisfied: {reason}"
            ),
            Self::HostDataNotCoordinatorPolicy => {
                f.write_str("SEV-SNP host_data is not the manifest's coordinator policy")
            }
            Self::NoPolicies => f.write_str("Privatemode attestation carries no policies"),
            Self::PolicyNotInManifestHistory => f.write_str(
                "a Privatemode policy document does not hash to a Policies key of any manifest in the history",
            ),
            Self::HostDataNotServedPolicy => f.write_str(
                "SEV-SNP host_data does not match any served Privatemode policy document",
            ),
            Self::EmbeddedCrlInvalid { message } => f.write_str(message),
            Self::PolicyOutsideActiveManifest { .. } => f.write_str(
                "a policy blob does not hash to any active manifest Policies key",
            ),
        }
    }
}

pub fn appraise(facts: &CoordinatorFacts, policy: &CoordinatorPolicy) -> Vec<CoordinatorFinding> {
    let mut findings = Vec::new();
    let expected = policy
        .expected_manifest_sha256
        .strip_prefix("sha256:")
        .unwrap_or(&policy.expected_manifest_sha256);
    let expected_valid =
        expected.len() == 64 && expected.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !expected_valid {
        findings.push(CoordinatorFinding::InvalidExpectedManifestDigest);
    }

    let guest_policy = le_u64(&facts.report, POLICY_OFFSET);
    if guest_policy & (1 << 19) != 0 {
        findings.push(CoordinatorFinding::GuestPolicyAllowsDebug);
    }
    if guest_policy & (1 << 18) != 0 {
        findings.push(CoordinatorFinding::GuestPolicyAllowsMigrationAgent);
    }
    if let Err(err) = crate::snp::verify_amd_bulletin_tcb(
        &facts.report,
        &facts.report[REPORTED_TCB],
        &facts.report[CURRENT_TCB],
    ) {
        findings.push(CoordinatorFinding::AmdBulletinTcb {
            message: err.to_string(),
        });
    }

    if expected_valid && facts.active_manifest_sha256 != expected.to_ascii_lowercase() {
        findings.push(CoordinatorFinding::ActiveManifestDigestMismatch);
    }

    if facts.snp_reference_values.len() > MAX_SNP_REFERENCE_VALUES {
        findings.push(CoordinatorFinding::TooManySnpReferenceValues);
    } else {
        let exact = reference_value_failures(&facts.report, &facts.snp_reference_values, false);
        if exact.genoa_entries == 0 {
            findings.push(CoordinatorFinding::NoGenoaReferenceValues);
        } else if exact.satisfied.is_none() {
            if let Some((index, reason)) = exact.failures.first() {
                findings.push(CoordinatorFinding::ExactReferenceValueNotSatisfied {
                    index: *index,
                    reason: reason.clone(),
                });
            }
        }
        let expanded = reference_value_failures(&facts.report, &facts.snp_reference_values, true);
        if expanded.genoa_entries != 0 && expanded.satisfied.is_none() {
            if let Some((index, reason)) = expanded.failures.first() {
                findings.push(CoordinatorFinding::ExpandedReferenceValueNotSatisfied {
                    index: *index,
                    reason: reason.clone(),
                });
            }
        }
    }

    let launched_as_coordinator = facts
        .manifest_policy_roles
        .get(&facts.host_data_hex)
        .is_some_and(|role| role.as_deref() == Some("coordinator"));
    if !launched_as_coordinator {
        findings.push(CoordinatorFinding::HostDataNotCoordinatorPolicy);
    }
    if facts.policies.is_empty() {
        findings.push(CoordinatorFinding::NoPolicies);
    }
    if !facts.all_policies_in_history {
        findings.push(CoordinatorFinding::PolicyNotInManifestHistory);
    }
    if !facts.host_data_served_policy {
        findings.push(CoordinatorFinding::HostDataNotServedPolicy);
    }
    // A revocation is already a hard error in `authenticate`; only a bad current CRL is a finding.
    if let (Ok(ark), Ok(ask), Ok(vcek)) = (
        x509_cert::Certificate::from_der(&facts.ark_der),
        x509_cert::Certificate::from_der(&facts.ask_der),
        x509_cert::Certificate::from_der(&facts.vcek_der),
    ) {
        let chain = [&ark, &ask, &vcek];
        for blob in &facts.extras_crl_blobs {
            match crate::snp::check_embedded_crl(blob, &ark, &chain, facts.now_epoch_ms) {
                Ok(_) => {}
                Err(crate::Error::CertificateRevoked(_)) => {}
                Err(err) => findings.push(CoordinatorFinding::EmbeddedCrlInvalid {
                    message: err.to_string(),
                }),
            }
        }
    }
    for digest in facts.policies.keys() {
        if !facts.active_policy_sha256s.contains(digest) {
            findings.push(CoordinatorFinding::PolicyOutsideActiveManifest {
                digest: digest.clone(),
            });
        }
    }
    findings
}

#[derive(Deserialize)]
struct AttestationDocument {
    raw_attestation_doc: String,
    attestation_type: Vec<u64>,
    manifests: Vec<String>,
    #[serde(default)]
    policies: Vec<String>,
    root_ca: String,
    mesh_ca: String,
}

pub enum WireValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

pub type WireFields<'a> = Vec<(u64, WireValue<'a>)>;

pub fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value: u64 = 0;
    for shift in (0..64).step_by(7) {
        let byte = *data
            .get(*pos)
            .ok_or_else(|| invalid("truncated protobuf varint"))?;
        *pos += 1;
        // The tenth byte may only contribute the top bit of a u64.
        if shift == 63 && byte > 1 {
            break;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(invalid("protobuf varint overflows u64"))
}

fn skip<'a>(data: &'a [u8], pos: &mut usize, len: usize, what: &str) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| invalid(format!("truncated protobuf {what}")))?;
    let bytes = data
        .get(*pos..end)
        .ok_or_else(|| invalid(format!("truncated protobuf {what}")))?;
    *pos = end;
    Ok(bytes)
}

pub fn wire_fields(data: &[u8]) -> Result<WireFields<'_>> {
    let mut fields = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let number = tag >> 3;
        if number == 0 {
            return Err(invalid("protobuf field number 0 is invalid"));
        }
        let value = match tag & 7 {
            0 => WireValue::Varint(read_varint(data, &mut pos)?),
            1 => {
                skip(data, &mut pos, 8, "fixed64")?;
                WireValue::Fixed
            }
            2 => {
                let len = usize::try_from(read_varint(data, &mut pos)?)
                    .map_err(|_| invalid("protobuf length exceeds supported range"))?;
                WireValue::Bytes(skip(data, &mut pos, len, "length-delimited field")?)
            }
            5 => {
                skip(data, &mut pos, 4, "fixed32")?;
                WireValue::Fixed
            }
            other => {
                return Err(invalid(format!("unsupported protobuf wire type {other}")));
            }
        };
        fields.push((number, value));
    }
    Ok(fields)
}

/// Repeats are refused: protobuf lets a later occurrence override an earlier one, and signed
/// evidence must not depend on which one a decoder picks.
fn singular<'f, 'a>(
    fields: &'f [(u64, WireValue<'a>)],
    number: u64,
    name: &str,
) -> Result<Option<&'f WireValue<'a>>> {
    let mut matches = fields.iter().filter(|(n, _)| *n == number);
    let first = matches.next();
    if matches.next().is_some() {
        return Err(invalid(format!("protobuf field {name} is repeated")));
    }
    Ok(first.map(|(_, value)| value))
}

/// A proto3 scalar; absent on the wire when zero.
fn varint_field(fields: &[(u64, WireValue<'_>)], number: u64, name: &str) -> Result<u64> {
    match singular(fields, number, name)? {
        None => Ok(0),
        Some(WireValue::Varint(value)) => Ok(*value),
        Some(_) => Err(invalid(format!("protobuf field {name} is not a varint"))),
    }
}

fn bytes_field<'a>(fields: &[(u64, WireValue<'a>)], number: u64, name: &str) -> Result<&'a [u8]> {
    match singular(fields, number, name)? {
        Some(WireValue::Bytes(bytes)) => Ok(bytes),
        Some(_) => Err(invalid(format!("protobuf field {name} is not bytes"))),
        None => Err(invalid(format!("protobuf field {name} is missing"))),
    }
}

// The protobuf-to-ABI layout follows go-sev-guest `abi.ReportToAbiBytes`.

#[derive(Clone, Debug)]
pub struct ParsedAttestation {
    pub report: Vec<u8>,
    pub vcek_der: Vec<u8>,
    pub ask_der: Vec<u8>,
    pub ark_der: Vec<u8>,
    pub extras_crl_blobs: Vec<Vec<u8>>,
}

pub fn parse_attestation(raw: &[u8]) -> Result<ParsedAttestation> {
    let fields = wire_fields(raw)?;
    let report = rebuild_report(bytes_field(&fields, 1, "sevsnp.Attestation.report")?)?;
    let chain = wire_fields(bytes_field(
        &fields,
        2,
        "sevsnp.Attestation.certificate_chain",
    )?)?;
    // `extras` (field 7) is a map<string, bytes>: each entry is a {1: key, 2: value} submessage.
    let mut extras_crl_blobs = Vec::new();
    for (number, value) in &chain {
        if *number != 7 {
            continue;
        }
        let WireValue::Bytes(entry) = value else {
            continue;
        };
        if let Ok(entry_fields) = wire_fields(entry) {
            if let Ok(blob) = bytes_field(&entry_fields, 2, "certificate_chain.extras[].value") {
                extras_crl_blobs.push(blob.to_vec());
            }
        }
    }
    Ok(ParsedAttestation {
        report,
        vcek_der: bytes_field(&chain, 1, "certificate_chain.vcek_cert")?.to_vec(),
        ask_der: bytes_field(&chain, 2, "certificate_chain.ask_cert")?.to_vec(),
        ark_der: bytes_field(&chain, 3, "certificate_chain.ark_cert")?.to_vec(),
        extras_crl_blobs,
    })
}

pub fn rebuild_report(message: &[u8]) -> Result<Vec<u8>> {
    let fields = wire_fields(message)?;
    let mut report = vec![0_u8; REPORT_BYTES];

    let put_bytes = |report: &mut [u8], number: u64, name: &str, offset: usize, len: usize| {
        let bytes = bytes_field(&fields, number, name)?;
        if bytes.len() != len {
            return Err(invalid(format!(
                "sevsnp.Report {name} is {} bytes, expected {len}",
                bytes.len()
            )));
        }
        report[offset..offset + len].copy_from_slice(bytes);
        Ok(())
    };
    let put_u64 = |report: &mut [u8], number: u64, name: &str, offset: usize| {
        let value = varint_field(&fields, number, name)?;
        report[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        Ok::<_, crate::Error>(())
    };
    let put_u32 = |report: &mut [u8], number: u64, name: &str, offset: usize| {
        let value = u32::try_from(varint_field(&fields, number, name)?)
            .map_err(|_| invalid(format!("sevsnp.Report {name} does not fit in 32 bits")))?;
        report[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        Ok::<_, crate::Error>(())
    };
    let put_u8 = |report: &mut [u8], number: u64, name: &str, offset: usize| {
        report[offset] = u8::try_from(varint_field(&fields, number, name)?)
            .map_err(|_| invalid(format!("sevsnp.Report {name} does not fit in a byte")))?;
        Ok::<_, crate::Error>(())
    };

    put_u32(&mut report, 1, "version", 0x00)?;
    put_u32(&mut report, 2, "guest_svn", 0x04)?;
    put_u64(&mut report, 3, "policy", POLICY_OFFSET)?;
    put_bytes(&mut report, 4, "family_id", 0x10, 16)?;
    put_bytes(&mut report, 5, "image_id", 0x20, 16)?;
    put_u32(&mut report, 6, "vmpl", VMPL_OFFSET)?;
    put_u32(&mut report, 7, "signature_algo", SIGNATURE_ALGO_OFFSET)?;
    put_u64(&mut report, 8, "current_tcb", CURRENT_TCB.start)?;
    put_u64(&mut report, 9, "platform_info", PLATFORM_INFO_OFFSET)?;
    put_u32(&mut report, 10, "signer_info", 0x48)?;
    put_bytes(&mut report, 11, "report_data", REPORT_DATA.start, 64)?;
    put_bytes(&mut report, 12, "measurement", MEASUREMENT.start, 48)?;
    put_bytes(&mut report, 13, "host_data", HOST_DATA.start, 32)?;
    put_bytes(&mut report, 14, "id_key_digest", 0xE0, 48)?;
    put_bytes(&mut report, 15, "author_key_digest", 0x110, 48)?;
    put_bytes(&mut report, 16, "report_id", 0x140, 32)?;
    put_bytes(&mut report, 17, "report_id_ma", 0x160, 32)?;
    put_u64(&mut report, 18, "reported_tcb", REPORTED_TCB.start)?;
    // The protobuf stores family/model/stepping as a CPUID Fn0000_0001 EAX value.
    let cpuid_eax = u32::try_from(varint_field(&fields, 29, "cpuid1eax_fms")?)
        .map_err(|_| invalid("sevsnp.Report cpuid1eax_fms does not fit in 32 bits"))?;
    if le_u32(&report, 0)? >= 3 {
        let extended_family = (cpuid_eax >> 20) & 0xff;
        let family = (cpuid_eax >> 8) & 0xf;
        let extended_model = (cpuid_eax >> 16) & 0xf;
        let model = (cpuid_eax >> 4) & 0xf;
        // Byte-wide wrapping addition, as go-sev-guest computes it.
        report[CPUID_FAMILY_OFFSET] = (extended_family + family) as u8;
        report[CPUID_FAMILY_OFFSET + 1] = ((extended_model << 4) | model) as u8;
        report[CPUID_FAMILY_OFFSET + 2] = (cpuid_eax & 0xf) as u8;
    }
    put_bytes(&mut report, 19, "chip_id", CHIP_ID.start, 64)?;
    put_u64(&mut report, 20, "committed_tcb", COMMITTED_TCB.start)?;
    put_u8(&mut report, 21, "current_build", 0x1E8)?;
    put_u8(&mut report, 22, "current_minor", 0x1E9)?;
    put_u8(&mut report, 23, "current_major", 0x1EA)?;
    put_u8(&mut report, 24, "committed_build", 0x1EC)?;
    put_u8(&mut report, 25, "committed_minor", 0x1ED)?;
    put_u8(&mut report, 26, "committed_major", 0x1EE)?;
    put_u64(&mut report, 27, "launch_tcb", LAUNCH_TCB.start)?;
    put_u64(
        &mut report,
        30,
        "launch_mit_vector",
        LAUNCH_MIT_VECTOR_OFFSET,
    )?;
    put_u64(
        &mut report,
        31,
        "current_mit_vector",
        CURRENT_MIT_VECTOR_OFFSET,
    )?;
    put_bytes(
        &mut report,
        28,
        "signature",
        SIGNATURE_OFFSET,
        REPORT_BYTES - SIGNATURE_OFFSET,
    )?;
    Ok(report)
}

fn verify_hardware(attestation: &ParsedAttestation, now_epoch_ms: u64) -> Result<u64> {
    let report = attestation.report.as_slice();

    // A self-contained chain proves nothing unless its root is AMD's: the embedded ARK and ASK
    // must be the pinned certificates exactly.
    let pinned_ark = decode_pinned(GENOA_ARK_DER_B64)?;
    let pinned_ask = decode_pinned(GENOA_ASK_DER_B64)?;
    if attestation.ark_der != pinned_ark || attestation.ask_der != pinned_ask {
        return Err(crate::Error::InvalidCertificate(
            "embedded AMD ARK/ASK are not the pinned AMD Genoa certificates".into(),
        ));
    }
    let vcek = x509_cert::Certificate::from_der(&attestation.vcek_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    verify_genoa_certificate_chain(&vcek)?;

    let report_version = validate_report_version(report)?;
    if le_u32(report, SIGNATURE_ALGO_OFFSET)? != 1 {
        return Err(invalid("unsupported SEV-SNP report signature algorithm"));
    }
    verify_report_reserved_fields(report, report_version)?;
    verify_report_signature(report, &vcek)?;
    verify_amd_vcek_extensions(&vcek, &report[CHIP_ID], &report[REPORTED_TCB])?;
    ensure_genoa_cpuid(report, report_version)?;
    ensure_well_formed_report(report)?;

    let (vcek_not_before_ms, vcek_not_after_ms) =
        crate::snp::certificate_validity_epoch_millis(&attestation.vcek_der)?;
    ensure_vcek_validity(vcek_not_before_ms, vcek_not_after_ms, now_epoch_ms)?;
    for (name, der) in [("ASK", &pinned_ask), ("ARK", &pinned_ark)] {
        let (not_before_ms, not_after_ms) = crate::snp::certificate_validity_epoch_millis(der)?;
        if now_epoch_ms < not_before_ms || now_epoch_ms >= not_after_ms {
            return Err(crate::Error::InvalidCertificate(format!(
                "pinned AMD Genoa {name} is outside its validity period"
            )));
        }
    }
    Ok(vcek_not_after_ms)
}

fn decode_pinned(der_b64: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(der_b64)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))
}

/// Only the Genoa chain is pinned, so a report naming another generation is inconsistent with
/// its signer. A v2 report carries no CPUID and is treated as Genoa.
pub fn ensure_genoa_cpuid(report: &[u8], report_version: u32) -> Result<()> {
    if report_version < 3 {
        return Ok(());
    }
    let family = report[CPUID_FAMILY_OFFSET];
    let model = report[CPUID_FAMILY_OFFSET + 1];
    if family != 0x19 || !matches!(model, 0x10..=0x1F | 0xA0..=0xAF) {
        return Err(invalid(format!(
            "SEV-SNP report CPUID family {family:#x} model {model:#x} is not AMD Genoa"
        )));
    }
    Ok(())
}

/// Debug and migration-agent guests are refused whatever a provider-published manifest allows.
pub fn ensure_baseline_guest_policy(policy: u64) -> Result<()> {
    if policy & (1 << 19) != 0 {
        return Err(invalid("SEV-SNP guest policy allows debug mode"));
    }
    if policy & (1 << 18) != 0 {
        return Err(invalid("SEV-SNP guest policy allows a migration agent"));
    }
    Ok(())
}

/// go-sev-guest's structural checks. Only AMD firmware could break them: defence in depth.
pub fn ensure_well_formed_report(report: &[u8]) -> Result<()> {
    let policy = le_u64(report, POLICY_OFFSET);
    if policy & (1 << 17) == 0 {
        return Err(invalid("SEV-SNP guest policy reserved bit 17 is not set"));
    }
    if policy >> 26 != 0 {
        return Err(invalid("SEV-SNP guest policy has reserved bits set"));
    }
    if le_u64(report, PLATFORM_INFO_OFFSET) >> 8 != 0 {
        return Err(invalid("SEV-SNP platform info has reserved bits set"));
    }
    let current_tcb = &report[CURRENT_TCB];
    let committed_tcb = &report[COMMITTED_TCB];
    for tcb in [
        &report[REPORTED_TCB],
        current_tcb,
        committed_tcb,
        &report[LAUNCH_TCB],
    ] {
        if tcb[2..6].iter().any(|byte| *byte != 0) {
            return Err(invalid("SEV-SNP TCB has non-zero reserved SPL bytes"));
        }
    }
    if !tcb_at_least(current_tcb, committed_tcb) {
        return Err(invalid("SEV-SNP committed TCB is ahead of the current TCB"));
    }
    let version = |offset: usize| (report[offset + 2], report[offset + 1], report[offset]);
    if version(COMMITTED_VERSION_OFFSET) > version(CURRENT_VERSION_OFFSET) {
        return Err(invalid(
            "SEV-SNP committed firmware version is ahead of the current version",
        ));
    }
    Ok(())
}

/// A verified revocation of the signing chain is a hard error, not a policy finding.
fn ensure_embedded_crls_do_not_revoke_chain(
    crl_blobs: &[Vec<u8>],
    ark_der: &[u8],
    chain_ders: &[&[u8]],
    now_epoch_ms: u64,
) -> Result<()> {
    if let (Ok(ark), Ok(chain)) = (
        x509_cert::Certificate::from_der(ark_der),
        chain_ders
            .iter()
            .map(|der| x509_cert::Certificate::from_der(der))
            .collect::<std::result::Result<Vec<_>, _>>(),
    ) {
        let chain: Vec<&x509_cert::Certificate> = chain.iter().collect();
        for blob in crl_blobs {
            if let Err(crate::Error::CertificateRevoked(message)) =
                crate::snp::check_embedded_crl(blob, &ark, &chain, now_epoch_ms)
            {
                return Err(crate::Error::CertificateRevoked(message));
            }
        }
    }
    Ok(())
}

pub fn transition_digest(manifests: &[Vec<u8>]) -> [u8; 32] {
    let mut transition = [0_u8; 32];
    for manifest in manifests {
        let mut hasher = Sha256::new();
        hasher.update(sha256(manifest));
        hasher.update(transition);
        transition = hasher.finalize().into();
    }
    transition
}

pub fn expected_report_data(
    nonce: &[u8],
    transition: &[u8; 32],
    root_ca_sha256: &[u8; 32],
    mesh_ca_sha256: &[u8; 32],
) -> [u8; 64] {
    let mut hasher = Sha256::new();
    hasher.update(nonce);
    hasher.update(transition);
    hasher.update(root_ca_sha256);
    hasher.update(mesh_ca_sha256);
    let mut report_data = [0_u8; 64];
    report_data[..32].copy_from_slice(&hasher.finalize());
    report_data
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct Manifest {
    #[serde(rename = "Policies", default)]
    policies: BTreeMap<String, ManifestPolicy>,
    #[serde(rename = "ReferenceValues", default)]
    reference_values: ReferenceValues,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct ManifestPolicy {
    #[serde(rename = "Role", default)]
    pub role: Option<String>,
    #[serde(rename = "WorkloadSecretID", default)]
    pub workload_secret_id: Option<String>,
    #[serde(rename = "SANs", default)]
    pub sans: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct ReferenceValues {
    #[serde(default)]
    snp: Vec<SnpReferenceValue>,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct SnpReferenceValue {
    #[serde(rename = "ProductName")]
    pub product_name: String,
    #[serde(rename = "TrustedMeasurement")]
    pub trusted_measurement: String,
    #[serde(rename = "APEIP", default)]
    pub ap_eip: String,
    #[serde(rename = "MinimumTCB")]
    pub minimum_tcb: MinimumTcb,
    #[serde(rename = "GuestPolicy", default)]
    pub guest_policy: GuestPolicy,
    #[serde(rename = "PlatformInfo", default)]
    pub platform_info: PlatformInfo,
    #[serde(rename = "MinimumMitigationVector", default)]
    pub minimum_mitigation_vector: u64,
    #[serde(rename = "AllowedChipIDs", default)]
    pub allowed_chip_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct MinimumTcb {
    #[serde(rename = "BootloaderVersion")]
    bootloader: u8,
    #[serde(rename = "TEEVersion")]
    tee: u8,
    #[serde(rename = "SNPVersion")]
    snp: u8,
    #[serde(rename = "MicrocodeVersion")]
    microcode: u8,
}

#[derive(Clone, Debug, Default, Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct GuestPolicy {
    #[serde(rename = "ABIMinor", default)]
    abi_minor: u8,
    #[serde(rename = "ABIMajor", default)]
    abi_major: u8,
    #[serde(rename = "SMT", default)]
    smt: bool,
    #[serde(rename = "MigrateMA", default)]
    migrate_ma: bool,
    #[serde(rename = "Debug", default)]
    debug: bool,
    #[serde(rename = "SingleSocket", default)]
    single_socket: bool,
    #[serde(rename = "CXLAllowed", default)]
    cxl_allowed: bool,
    #[serde(rename = "MemAES256XTS", default)]
    mem_aes256_xts: bool,
    #[serde(rename = "RAPLDis", default)]
    rapl_dis: bool,
    #[serde(rename = "CipherTextHidingDRAM", default)]
    cipher_text_hiding_dram: bool,
    #[serde(rename = "PageSwapDisable", default)]
    page_swap_disable: bool,
}

#[derive(Clone, Debug, Default, Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct PlatformInfo {
    #[serde(rename = "SMTEnabled", default)]
    smt_enabled: bool,
    #[serde(rename = "TSMEEnabled", default)]
    tsme_enabled: bool,
    #[serde(rename = "ECCEnabled", default)]
    ecc_enabled: bool,
    #[serde(rename = "RAPLDisabled", default)]
    rapl_disabled: bool,
    #[serde(rename = "CiphertextHidingDRAMEnabled", default)]
    ciphertext_hiding_dram_enabled: bool,
    #[serde(rename = "AliasCheckComplete", default)]
    alias_check_complete: bool,
    #[serde(rename = "TIOEnabled", default)]
    tio_enabled: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ReferenceValueOutcome {
    pub genoa_entries: usize,
    pub satisfied: Option<usize>,
    pub failures: Vec<(usize, String)>,
}

fn measurement_for_rule(
    report: &[u8],
    entry: &SnpReferenceValue,
    expanded: bool,
) -> std::result::Result<(), String> {
    if expanded {
        if measurement_matches_reference_entry(&report[MEASUREMENT], entry) {
            Ok(())
        } else {
            Err("launch measurement does not equal TrustedMeasurement".into())
        }
    } else if !entry
        .trusted_measurement
        .eq_ignore_ascii_case(&hex(&report[MEASUREMENT]))
    {
        Err("launch measurement does not equal TrustedMeasurement".into())
    } else {
        Ok(())
    }
}

pub fn check_reference_value_with_rule(
    report: &[u8],
    entry: &SnpReferenceValue,
    expanded_measurement: bool,
) -> std::result::Result<(), String> {
    check_reference_value_prefix(report, entry)?;
    measurement_for_rule(report, entry, expanded_measurement)
}

fn check_reference_value_prefix(
    report: &[u8],
    entry: &SnpReferenceValue,
) -> std::result::Result<(), String> {
    if entry.allowed_chip_ids.len() > MAX_ALLOWED_CHIP_IDS {
        return Err("AllowedChipIDs has too many entries".into());
    }
    let chip_id = hex(&report[CHIP_ID]);
    if !entry
        .allowed_chip_ids
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&chip_id))
    {
        return Err("report chip id is not in AllowedChipIDs".into());
    }
    let minimum = [
        entry.minimum_tcb.bootloader,
        entry.minimum_tcb.tee,
        0,
        0,
        0,
        0,
        entry.minimum_tcb.snp,
        entry.minimum_tcb.microcode,
    ];
    let reported = &report[REPORTED_TCB];
    let current = &report[CURRENT_TCB];
    if !tcb_at_least(current, &report[COMMITTED_TCB]) {
        return Err("committed TCB exceeds current TCB".into());
    }
    if !tcb_at_least(&report[LAUNCH_TCB], &minimum) {
        return Err("launch TCB is below MinimumTCB".into());
    }
    if !tcb_at_least(current, reported) {
        return Err("reported TCB exceeds current TCB".into());
    }
    if !tcb_at_least(reported, &minimum) {
        return Err("reported TCB is below MinimumTCB".into());
    }
    check_guest_policy(le_u64(report, POLICY_OFFSET), &entry.guest_policy)?;
    check_platform_info(le_u64(report, PLATFORM_INFO_OFFSET), &entry.platform_info)?;
    let vmpl = u32::from_le_bytes(report[VMPL_OFFSET..VMPL_OFFSET + 4].try_into().unwrap());
    if vmpl != 0 {
        return Err(format!("report VMPL {vmpl} is not 0"));
    }
    let minimum_mitigations = entry.minimum_mitigation_vector;
    if le_u64(report, LAUNCH_MIT_VECTOR_OFFSET) & minimum_mitigations != minimum_mitigations
        || le_u64(report, CURRENT_MIT_VECTOR_OFFSET) & minimum_mitigations != minimum_mitigations
    {
        return Err("mitigation vectors are below MinimumMitigationVector".into());
    }
    Ok(())
}

pub fn reference_value_failures(
    report: &[u8],
    entries: &[SnpReferenceValue],
    expanded_measurement: bool,
) -> ReferenceValueOutcome {
    let mut outcome = ReferenceValueOutcome::default();
    for (index, entry) in entries.iter().enumerate() {
        if !entry.product_name.eq_ignore_ascii_case("Genoa") {
            continue;
        }
        outcome.genoa_entries += 1;
        match check_reference_value_with_rule(report, entry, expanded_measurement) {
            Ok(()) => {
                outcome.satisfied = outcome.satisfied.or(Some(index));
            }
            Err(reason) => outcome.failures.push((index, reason)),
        }
    }
    outcome
}

pub const MAX_VCPU_EXPANSION: usize = 220;

/// CPUID signature of the first silicon of each product line the manifest can name.
pub fn vcpu_sig_for_product(product: &str) -> Option<u32> {
    let (family, model, stepping) = match product {
        "Milan" => (25, 1, 1),
        "Genoa" => (25, 17, 0),
        "Turin" => (26, 2, 0),
        _ => return None,
    };
    Some(snp_launch_digest::cpuid_signature(family, model, stepping))
}

/// The manifest publishes the launch digest of a one-vCPU guest; every further vCPU adds one
/// application-processor VMSA page, so the reported value depends on the vCPU count.
pub fn measurement_matches_entry(
    measurement: &[u8; 48],
    seed_hex: &str,
    ap_eip_hex: &str,
    product: &str,
) -> bool {
    let Some(mut digest) = hex::decode(seed_hex)
        .ok()
        .and_then(|bytes| <[u8; 48]>::try_from(bytes).ok())
    else {
        return false;
    };
    if &digest == measurement {
        return true;
    }
    // The manifest writes the address as big-endian hex text: `0080b004` is 0x0080_b004.
    let ap_eip = hex::decode(ap_eip_hex)
        .ok()
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_be_bytes);
    let (Some(ap_eip), Some(vcpu_sig)) = (ap_eip, vcpu_sig_for_product(product)) else {
        return false;
    };
    // SEV features 0x1: SNP active, nothing else.
    let ap_page = snp_launch_digest::vmsa_page(ap_eip, 0x1, vcpu_sig);
    for _ in 2..=MAX_VCPU_EXPANSION {
        snp_launch_digest::extend_with_vmsa(&mut digest, &ap_page);
        if &digest == measurement {
            return true;
        }
    }
    false
}

fn measurement_matches_reference_entry(measurement: &[u8], entry: &SnpReferenceValue) -> bool {
    let Ok(measurement) = <&[u8; 48]>::try_from(measurement) else {
        return false;
    };
    measurement_matches_entry(
        measurement,
        &entry.trusted_measurement,
        &entry.ap_eip,
        &entry.product_name,
    )
}

/// One reference value must be satisfied in full: mixing a measurement from one entry with a
/// chip allowlist from another would endorse nothing.
pub fn verify_reference_values(report: &[u8], entries: &[SnpReferenceValue]) -> Result<()> {
    if entries.len() > MAX_SNP_REFERENCE_VALUES {
        return Err(invalid(
            "Privatemode manifest has too many SNP reference values",
        ));
    }
    let mut first_failure = None;
    for (index, entry) in entries.iter().enumerate() {
        // Only the Genoa chain is pinned, so only Genoa reference values can apply.
        if !entry.product_name.eq_ignore_ascii_case("Genoa") {
            continue;
        }
        match check_reference_value(report, entry) {
            Ok(()) => return Ok(()),
            Err(reason) => {
                first_failure.get_or_insert(format!(
                    "Privatemode manifest SNP reference value {index} is not satisfied: {reason}"
                ));
            }
        }
    }
    Err(invalid(first_failure.unwrap_or_else(|| {
        "Privatemode manifest has no SNP reference values for Genoa".into()
    })))
}

pub fn check_reference_value(
    report: &[u8],
    entry: &SnpReferenceValue,
) -> std::result::Result<(), String> {
    // Relay-attack guard: a manifest that omits the allowlist endorses no machine and must fail.
    if entry.allowed_chip_ids.len() > MAX_ALLOWED_CHIP_IDS {
        return Err("AllowedChipIDs has too many entries".into());
    }
    let chip_id = hex(&report[CHIP_ID]);
    if !entry
        .allowed_chip_ids
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&chip_id))
    {
        return Err("report chip id is not in AllowedChipIDs".into());
    }

    let minimum = [
        entry.minimum_tcb.bootloader,
        entry.minimum_tcb.tee,
        0,
        0,
        0,
        0,
        entry.minimum_tcb.snp,
        entry.minimum_tcb.microcode,
    ];
    let reported = &report[REPORTED_TCB];
    let current = &report[CURRENT_TCB];
    if !tcb_at_least(current, &report[COMMITTED_TCB]) {
        return Err("committed TCB exceeds current TCB".into());
    }
    if !tcb_at_least(&report[LAUNCH_TCB], &minimum) {
        return Err("launch TCB is below MinimumTCB".into());
    }
    if !tcb_at_least(current, reported) {
        return Err("reported TCB exceeds current TCB".into());
    }
    if !tcb_at_least(reported, &minimum) {
        return Err("reported TCB is below MinimumTCB".into());
    }

    check_guest_policy(le_u64(report, POLICY_OFFSET), &entry.guest_policy)?;
    check_platform_info(le_u64(report, PLATFORM_INFO_OFFSET), &entry.platform_info)?;

    let vmpl = u32::from_le_bytes(report[VMPL_OFFSET..VMPL_OFFSET + 4].try_into().unwrap());
    if vmpl != 0 {
        return Err(format!("report VMPL {vmpl} is not 0"));
    }
    let minimum_mitigations = entry.minimum_mitigation_vector;
    if le_u64(report, LAUNCH_MIT_VECTOR_OFFSET) & minimum_mitigations != minimum_mitigations
        || le_u64(report, CURRENT_MIT_VECTOR_OFFSET) & minimum_mitigations != minimum_mitigations
    {
        return Err("mitigation vectors are below MinimumMitigationVector".into());
    }

    if !entry
        .trusted_measurement
        .eq_ignore_ascii_case(&hex(&report[MEASUREMENT]))
    {
        return Err("launch measurement does not equal TrustedMeasurement".into());
    }
    Ok(())
}

pub fn check_guest_policy(policy: u64, required: &GuestPolicy) -> std::result::Result<(), String> {
    let bit = |n: u8| policy & (1_u64 << n) != 0;
    let abi_minor = policy as u8;
    let abi_major = (policy >> 8) as u8;
    let fail = |reason: &str| Err(format!("guest policy: {reason}"));
    if (abi_major, abi_minor) < (required.abi_major, required.abi_minor) {
        return fail("report ABI version is below the required version");
    }
    if !required.migrate_ma && bit(18) {
        return fail("unauthorized migration-agent capability");
    }
    if !required.debug && bit(19) {
        return fail("unauthorized debug capability");
    }
    if !required.smt && bit(16) {
        return fail("unauthorized SMT capability");
    }
    if required.single_socket && !bit(20) {
        return fail("required single-socket restriction is absent");
    }
    if !required.cxl_allowed && bit(21) {
        return fail("unauthorized CXL capability");
    }
    if required.mem_aes256_xts && !bit(22) {
        return fail("required AES-256-XTS memory encryption is absent");
    }
    if required.rapl_dis && !bit(23) {
        return fail("required RAPL disable is absent");
    }
    if required.cipher_text_hiding_dram && !bit(24) {
        return fail("required DRAM ciphertext hiding is absent");
    }
    if required.page_swap_disable && !bit(25) {
        return fail("required page-swap disable is absent");
    }
    Ok(())
}

pub fn check_platform_info(info: u64, required: &PlatformInfo) -> std::result::Result<(), String> {
    let bit = |n: u8| info & (1_u64 << n) != 0;
    let fail = |reason: &str| Err(format!("platform info: {reason}"));
    if bit(6) {
        return fail("reserved bit 6 is set");
    }
    if bit(0) && !required.smt_enabled {
        return fail("unauthorized SMT enabled");
    }
    if bit(1) && !required.tsme_enabled {
        return fail("unauthorized TSME enabled");
    }
    if !bit(2) && required.ecc_enabled {
        return fail("required ECC is not enabled");
    }
    if !bit(3) && required.rapl_disabled {
        return fail("required RAPL disable is not in effect");
    }
    if !bit(4) && required.ciphertext_hiding_dram_enabled {
        return fail("required DRAM ciphertext hiding is not enforced");
    }
    if !bit(5) && required.alias_check_complete {
        return fail("required memory alias check is not complete");
    }
    if bit(7) && !required.tio_enabled {
        return fail("unauthorized SEV-TIO enabled");
    }
    Ok(())
}

/// Only the keys are read, so a superseded manifest need not match the active manifest's schema.
pub fn history_policy_keys(manifests: &[Vec<u8>]) -> Result<BTreeSet<String>> {
    #[derive(Deserialize)]
    struct PolicyKeys {
        #[serde(rename = "Policies", default)]
        policies: BTreeMap<String, serde::de::IgnoredAny>,
    }
    let mut keys = BTreeSet::new();
    for manifest in manifests {
        let manifest: PolicyKeys = serde_json::from_slice(manifest).map_err(|err| {
            invalid(format!(
                "a Privatemode manifest in the history is malformed: {err}"
            ))
        })?;
        keys.extend(
            manifest
                .policies
                .into_keys()
                .map(|key| key.to_ascii_lowercase()),
        );
    }
    Ok(keys)
}

pub fn verify_policies(
    policy_blobs: Vec<Vec<u8>>,
    manifest_policy_keys: &BTreeSet<String>,
    host_data: &[u8],
) -> Result<BTreeMap<String, Vec<u8>>> {
    if policy_blobs.is_empty() {
        return Err(invalid("Privatemode attestation carries no policies"));
    }
    let host_data_hex = hex(host_data);
    let mut policies = BTreeMap::new();
    for blob in policy_blobs {
        let digest = hex(&sha256(&blob));
        if !manifest_policy_keys.contains(&digest) {
            return Err(invalid(
                "a Privatemode policy document does not hash to a Policies key of any manifest in the history",
            ));
        }
        policies.insert(digest, blob);
    }
    if !policies.contains_key(&host_data_hex) {
        return Err(invalid(
            "SEV-SNP host_data does not match any served Privatemode policy document",
        ));
    }
    Ok(policies)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretResponseEvidence {
    pub encapsulated_key: Vec<u8>,
    pub signature: Vec<u8>,
    pub mesh_cert_der: Vec<u8>,
}

#[derive(Deserialize)]
struct SecretResponseJson {
    #[serde(rename = "EncapsulatedKey")]
    encapsulated_key: String,
    #[serde(rename = "Signature")]
    signature: String,
    #[serde(rename = "MeshCert")]
    mesh_cert: String,
}

fn pem_single_der(pem: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(pem)
        .map_err(|err| invalid(format!("certificate PEM is not UTF-8: {err}")))?;
    let mut body = String::new();
    let mut in_block = false;
    let mut blocks = 0usize;
    for line in text.lines().map(str::trim) {
        if line == "-----BEGIN CERTIFICATE-----" {
            blocks += 1;
            in_block = true;
            continue;
        }
        if line == "-----END CERTIFICATE-----" {
            in_block = false;
            continue;
        }
        if in_block {
            body.push_str(line);
        }
    }
    if blocks != 1 || body.is_empty() {
        return Err(invalid("certificate is not a single PEM certificate"));
    }
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))
}

/// `MeshCert` is base64 DER on the observed wire; PEM inside that base64 is also accepted.
pub fn parse_secret_response(bytes: &[u8]) -> Result<SecretResponseEvidence> {
    let response: SecretResponseJson = serde_json::from_slice(bytes).map_err(|err| {
        invalid(format!(
            "Privatemode secret response is not the expected JSON: {err}"
        ))
    })?;
    let encapsulated_key = decode_base64(
        "EncapsulatedKey",
        &response.encapsulated_key,
        MAX_DOCUMENT_BYTES,
    )?;
    let signature = decode_base64("Signature", &response.signature, MAX_DOCUMENT_BYTES)?;
    let mesh_cert_blob = decode_base64("MeshCert", &response.mesh_cert, MAX_CA_PEM_BYTES)?;
    let mesh_cert_der = if mesh_cert_blob.starts_with(b"-----") {
        pem_single_der(&mesh_cert_blob)?
    } else {
        mesh_cert_blob
    };
    Ok(SecretResponseEvidence {
        encapsulated_key,
        signature,
        mesh_cert_der,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct SecretAuthenticateInput<'a> {
    pub client_public_key: &'a [u8],
    pub mesh_ca_pem: &'a [u8],
    pub manifest_bytes: &'a [u8],
    pub now_epoch_ms: u64,
}

/// Every field is true on `Ok`. A failed check is an `Err`, never a skippable `false`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SecretBindingFacts {
    pub mesh_cert_chain_verified: bool,
    pub mesh_cert_validity_ok: bool,
    pub mesh_cert_san_authorized: bool,
    pub handshake_signature_verified: bool,
}

fn certificate_extension<'a>(cert: &'a x509_cert::Certificate, oid: &str) -> Option<&'a [u8]> {
    cert.tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .find(|ext| ext.extn_id.to_string() == oid)
        .map(|ext| ext.extn_value.as_bytes())
}

fn verify_certificate_signature(
    child: &x509_cert::Certificate,
    issuer: &x509_cert::Certificate,
) -> bool {
    let Some(public_key) = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
    else {
        return false;
    };
    let Some(signature) = child.signature().as_bytes() else {
        return false;
    };
    let Ok(tbs) = child.tbs_certificate().to_der() else {
        return false;
    };
    let algorithm: &dyn ring::signature::VerificationAlgorithm = match child
        .signature_algorithm()
        .oid
        .to_string()
        .as_str()
    {
        // ecdsa-with-SHA256 / ecdsa-with-SHA384
        "1.2.840.10045.4.3.2" if public_key.len() > 65 => &ring::signature::ECDSA_P384_SHA256_ASN1,
        "1.2.840.10045.4.3.2" => &ring::signature::ECDSA_P256_SHA256_ASN1,
        "1.2.840.10045.4.3.3" if public_key.len() > 65 => &ring::signature::ECDSA_P384_SHA384_ASN1,
        "1.2.840.10045.4.3.3" => &ring::signature::ECDSA_P256_SHA384_ASN1,
        _ => return false,
    };
    ring::signature::UnparsedPublicKey::new(algorithm, public_key)
        .verify(&tbs, signature)
        .is_ok()
}

fn verify_p256_signature(public_key_sec1: &[u8], message: &[u8], signature_der: &[u8]) -> bool {
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_ASN1,
        public_key_sec1,
    )
    .verify(message, signature_der)
    .is_ok()
}

fn secret_service_sans(manifest_bytes: &[u8]) -> Result<Vec<String>> {
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)
        .map_err(|err| invalid(format!("Privatemode manifest is malformed: {err}")))?;
    Ok(manifest
        .policies
        .values()
        .find(|policy| {
            policy
                .workload_secret_id
                .as_deref()
                .and_then(|id| id.rsplit('/').next())
                == Some("secret-service")
        })
        .map(|policy| policy.sans.clone())
        .unwrap_or_default())
}

pub fn authenticate_secret_response(
    evidence: &SecretResponseEvidence,
    input: &SecretAuthenticateInput<'_>,
) -> Result<SecretBindingFacts> {
    let mesh_cert = x509_cert::Certificate::from_der(&evidence.mesh_cert_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;
    let mesh_ca_der = pem_single_der(input.mesh_ca_pem)?;
    let mesh_ca = x509_cert::Certificate::from_der(&mesh_ca_der)
        .map_err(|err| crate::Error::InvalidCertificate(err.to_string()))?;

    let chain_signature_ok = verify_certificate_signature(&mesh_cert, &mesh_ca);
    let ca_false = certificate_extension(&mesh_cert, "2.5.29.19")
        .and_then(|value| BasicConstraints::from_der(value).ok())
        .is_some_and(|constraints| !constraints.ca);
    let server_auth_eku = certificate_extension(&mesh_cert, "2.5.29.37")
        .and_then(|value| ExtendedKeyUsage::from_der(value).ok())
        .is_some_and(|eku| {
            eku.0
                .iter()
                .any(|oid| oid.to_string() == "1.3.6.1.5.5.7.3.1")
        });
    let mesh_cert_chain_verified = chain_signature_ok && ca_false && server_auth_eku;

    let (not_before, not_after) =
        crate::snp::certificate_validity_epoch_millis(&evidence.mesh_cert_der)?;
    let mesh_cert_validity_ok = input.now_epoch_ms >= not_before && input.now_epoch_ms <= not_after;

    let manifest_sans = secret_service_sans(input.manifest_bytes)?;
    let cert_sans: Vec<String> = certificate_extension(&mesh_cert, "2.5.29.17")
        .and_then(|value| SubjectAltName::from_der(value).ok())
        .map(|san| {
            san.0
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DnsName(dns) => Some(dns.to_string()),
                    GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let mesh_cert_san_authorized = !manifest_sans.is_empty()
        && !cert_sans.is_empty()
        && cert_sans.iter().all(|san| {
            manifest_sans.iter().any(|allowed| {
                allowed == "*"
                    || san == allowed
                    || (allowed.starts_with("*.") && san.ends_with(&allowed[1..]))
            })
        });

    let mut transcript =
        Vec::with_capacity(input.client_public_key.len() + evidence.encapsulated_key.len());
    transcript.extend_from_slice(input.client_public_key);
    transcript.extend_from_slice(&evidence.encapsulated_key);
    let handshake_signature_verified = mesh_cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .is_some_and(|public_key| {
            verify_p256_signature(public_key, &transcript, &evidence.signature)
        });

    if !mesh_cert_chain_verified {
        return Err(crate::Error::InvalidCertificate(
            "Privatemode mesh certificate is not issued by the attested mesh CA".into(),
        ));
    }
    if !mesh_cert_validity_ok {
        return Err(crate::Error::InvalidCertificate(
            "Privatemode mesh certificate is outside its validity window".into(),
        ));
    }
    if !mesh_cert_san_authorized {
        return Err(invalid(
            "Privatemode mesh certificate SAN is not authorized by the attested manifest",
        ));
    }
    if !handshake_signature_verified {
        return Err(invalid(
            "Privatemode secret-service handshake signature is invalid",
        ));
    }

    Ok(SecretBindingFacts {
        mesh_cert_chain_verified,
        mesh_cert_validity_ok,
        mesh_cert_san_authorized,
        handshake_signature_verified,
    })
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn le_u64(report: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(report[offset..offset + 8].try_into().unwrap())
}

pub fn decode_base64(field: &str, value: &str, max_decoded_len: usize) -> Result<Vec<u8>> {
    let value = value.trim();
    let too_large = || {
        invalid(format!(
            "Privatemode attestation field {field} exceeds the size limit"
        ))
    };
    // Bounds the allocation before decoding; the exact decoded length is checked afterwards.
    if value.len() > max_decoded_len.div_ceil(3).saturating_mul(4) {
        return Err(too_large());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|err| {
            invalid(format!(
                "Privatemode attestation field {field} is not base64: {err}"
            ))
        })?;
    if decoded.len() > max_decoded_len {
        return Err(too_large());
    }
    Ok(decoded)
}

/// The CA fields are bound into report_data as opaque bytes, so a coordinator could attest to
/// garbage: each must be exactly one PEM certificate.
pub fn ensure_pem_certificate(field: &str, pem: &[u8]) -> Result<()> {
    let not_pem = || {
        crate::Error::InvalidCertificate(format!(
            "Privatemode {field} is not a single PEM certificate"
        ))
    };
    let body = std::str::from_utf8(pem)
        .map_err(|_| not_pem())?
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|rest| rest.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or_else(not_pem)?;
    let body: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| not_pem())?;
    x509_cert::Certificate::from_der(&der)
        .map_err(|err| crate::Error::InvalidCertificate(format!("{field}: {err}")))?;
    Ok(())
}

pub fn normalize_sha256(value: &str) -> Result<String> {
    let digest = value.strip_prefix("sha256:").unwrap_or(value);
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid(
            "expected manifest digest must be 64 hexadecimal characters",
        ));
    }
    Ok(digest.to_ascii_lowercase())
}

fn invalid(message: impl Into<String>) -> crate::Error {
    crate::Error::InvalidEvidence(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW_MS: u64 = 1_796_515_200_000; // 2026-12-06T00:00:00Z

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/coordinator-test-ca/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn assert_revocation_decision(root: &str, leaf: &str, crl: &str, expect_revoked: bool) {
        let root = fixture(root);
        let leaf = fixture(leaf);
        let chain = [root.as_slice(), leaf.as_slice()];
        let result =
            ensure_embedded_crls_do_not_revoke_chain(&[fixture(crl)], &root, &chain, NOW_MS);
        if expect_revoked {
            assert!(
                matches!(result, Err(crate::Error::CertificateRevoked(_))),
                "expected CertificateRevoked, got {result:?}"
            );
        } else {
            assert!(result.is_ok(), "expected Ok, got {result:?}");
        }
    }

    #[test]
    fn coordinator_embedded_crl_revoking_test_leaf_is_hard_error() {
        assert_revocation_decision("root.crt.der", "leaf.crt.der", "revoking.crl.der", true);
    }

    #[test]
    fn coordinator_embedded_crl_for_unrelated_chain_is_not_revocation() {
        assert_revocation_decision("root2.crt.der", "leaf2.crt.der", "revoking.crl.der", false);
    }

    #[test]
    fn coordinator_stale_embedded_crl_is_not_revocation() {
        assert_revocation_decision("root.crt.der", "leaf.crt.der", "stale.crl.der", false);
    }
}
