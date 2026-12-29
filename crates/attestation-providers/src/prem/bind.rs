//! Prem unified-flow bindings (reticle 0.6.x `attestation-protocol`).
//! Every binding is `SHA-512(nonce || postcard(value))`, with the postcard encodings written out
//! exactly as the upstream Rust types serialize (field order = declaration order).
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::error::VerifyError;

use super::report::SevQuote;

/// The deployed flow omits `init_data`; later reticle 0.6.x revisions carry `init_data.gpus`.
/// Both shapes are accepted and encoded as received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodManifest {
    pub podvm_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_data: Option<InitData>,
    pub workload_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitData {
    pub gpus: u64,
}

pub(crate) fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn put_string(out: &mut Vec<u8>, value: &str) {
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn put_option(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        None => out.push(0x00),
        Some(value) => {
            out.push(0x01);
            put_varint(out, value);
        }
    }
}

pub fn manifest_postcard(manifest: &PodManifest) -> Vec<u8> {
    let mut out = Vec::new();
    put_string(&mut out, &manifest.podvm_version);
    if let Some(init_data) = &manifest.init_data {
        put_varint(&mut out, init_data.gpus);
    }
    put_string(&mut out, &manifest.workload_id);
    out
}

fn bind(nonce: &[u8; 64], value_postcard: &[u8]) -> [u8; 64] {
    let digest = Sha512::new()
        .chain_update(nonce)
        .chain_update(value_postcard)
        .finalize();
    digest
        .as_slice()
        .try_into()
        .expect("SHA-512 yields 64 bytes")
}

pub fn cpu_nonce(nonce: &[u8; 64], manifest: &PodManifest) -> [u8; 64] {
    bind(nonce, &manifest_postcard(manifest))
}

/// The upstream type re-encodes decoded bytes as base64 when serializing; the gateway's string
/// is canonical base64 and is hashed as received.
pub fn cpu_report_postcard_tdx(quote_base64: &str) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, 1);
    put_string(&mut out, quote_base64);
    out
}

fn put_tcb(out: &mut Vec<u8>, tcb: &super::report::TcbJson) {
    put_option(out, tcb.fmc.map(u64::from));
    put_varint(out, u64::from(tcb.bootloader));
    put_varint(out, u64::from(tcb.tee));
    put_varint(out, u64::from(tcb.snp));
    put_varint(out, u64::from(tcb.microcode));
}

fn put_version(out: &mut Vec<u8>, version: &super::report::VersionJson) {
    put_varint(out, u64::from(version.major));
    put_varint(out, u64::from(version.minor));
    put_varint(out, u64::from(version.build));
}

pub fn cpu_report_postcard_sev(quote: &SevQuote) -> Vec<u8> {
    let r = &quote.report;
    let mut out = Vec::new();
    put_varint(&mut out, 0);
    put_varint(&mut out, u64::from(quote.cpu_fam_id));
    put_varint(&mut out, u64::from(quote.cpu_mod_id));
    put_varint(&mut out, u64::from(r.version));
    put_varint(&mut out, u64::from(r.guest_svn));
    put_varint(&mut out, r.policy);
    out.extend_from_slice(&r.family_id);
    out.extend_from_slice(&r.image_id);
    put_varint(&mut out, u64::from(r.vmpl));
    put_varint(&mut out, u64::from(r.sig_algo));
    put_tcb(&mut out, &r.current_tcb);
    put_varint(&mut out, r.plat_info);
    put_varint(&mut out, u64::from(r.key_info));
    out.extend_from_slice(&r.report_data);
    out.extend_from_slice(&r.measurement);
    out.extend_from_slice(&r.host_data);
    out.extend_from_slice(&r.id_key_digest);
    out.extend_from_slice(&r.author_key_digest);
    out.extend_from_slice(&r.report_id);
    out.extend_from_slice(&r.report_id_ma);
    put_tcb(&mut out, &r.reported_tcb);
    put_option(&mut out, r.cpuid_fam_id.map(u64::from));
    put_option(&mut out, r.cpuid_mod_id.map(u64::from));
    put_option(&mut out, r.cpuid_step.map(u64::from));
    out.extend_from_slice(&r.chip_id);
    put_tcb(&mut out, &r.committed_tcb);
    put_version(&mut out, &r.current);
    put_version(&mut out, &r.committed);
    put_tcb(&mut out, &r.launch_tcb);
    put_option(&mut out, r.launch_mit_vector);
    put_option(&mut out, r.current_mit_vector);
    out.extend_from_slice(&r.signature.r);
    out.extend_from_slice(&r.signature.s);
    out
}

pub fn cpu_report_postcard(report: &super::report::CpuReport) -> Result<Vec<u8>, VerifyError> {
    match report {
        super::report::CpuReport::Tdx(quote) => Ok(cpu_report_postcard_tdx(quote)),
        super::report::CpuReport::Sev(quote) => Ok(cpu_report_postcard_sev(quote)),
        super::report::CpuReport::Azr(_) => Err(VerifyError::Policy {
            reason: "Prem returned an Azure (Azr) CPU report; no binding or appraisal exists"
                .into(),
        }),
    }
}

pub fn gpu_nonce(nonce: &[u8; 64], cpu_report_postcard: &[u8]) -> [u8; 32] {
    bind(nonce, cpu_report_postcard)[..32]
        .try_into()
        .expect("32 of 64 bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_follow_leb128() {
        let mut out = Vec::new();
        for value in [0u64, 1, 127, 128, 300, 16383, 16384, u32::MAX as u64] {
            put_varint(&mut out, value);
        }
        assert_eq!(
            out,
            [
                0x00, 0x01, 0x7f, 0x80, 0x01, 0xac, 0x02, 0xff, 0x7f, 0x80, 0x80, 0x01, 0xff, 0xff,
                0xff, 0xff, 0x0f
            ]
        );
        let mut text = Vec::new();
        put_string(&mut text, "v0.3.21");
        assert_eq!(text, [7, b'v', b'0', b'.', b'3', b'.', b'2', b'1']);
        let mut option = Vec::new();
        put_option(&mut option, None);
        put_option(&mut option, Some(200));
        assert_eq!(option, [0, 1, 0xc8, 0x01]);
    }

    #[test]
    fn manifest_postcard_matches_the_documented_field_order() {
        let live = PodManifest {
            podvm_version: "v0.3.21".into(),
            init_data: None,
            workload_id: "dsv41-flash-b200-hgx-8-768g".into(),
        };
        let mut expected = vec![7];
        expected.extend_from_slice(b"v0.3.21");
        expected.push(27);
        expected.extend_from_slice(b"dsv41-flash-b200-hgx-8-768g");
        assert_eq!(manifest_postcard(&live), expected);
        let with_init = PodManifest {
            init_data: Some(InitData { gpus: 8 }),
            ..live.clone()
        };
        let mut expected = vec![7];
        expected.extend_from_slice(b"v0.3.21");
        expected.push(8);
        expected.push(27);
        expected.extend_from_slice(b"dsv41-flash-b200-hgx-8-768g");
        assert_eq!(manifest_postcard(&with_init), expected);
        assert_ne!(cpu_nonce(&[1; 64], &live), cpu_nonce(&[1; 64], &with_init));
    }
}
