//! Chutes report-data binding, shared by the direct Chutes check and by providers that relay
//! Chutes evidence.

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::policy::ChutesPolicy;
use crate::tdx::TdxVerificationResult;

#[derive(Debug, Deserialize)]
pub struct ChutesE2eInstancesResponse {
    pub instances: Vec<ChutesE2eInstance>,
}

#[derive(Debug, Deserialize)]
pub struct ChutesE2eInstance {
    pub instance_id: String,
    pub e2e_pubkey: String,
    #[serde(default)]
    pub config_id: Option<String>,
}

/// What the quote binds besides the nonce and the E2E key. A proxy older than sek8s 1.6.0 returns
/// none of it; a newer one always returns the NVSwitch string (`[]` without NVSwitches).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ChutesQuoteBoundEvidence {
    #[serde(default)]
    pub workload: Option<ChutesWorkload>,
    #[serde(default)]
    pub gpu_evidence_raw: Option<String>,
    #[serde(default)]
    pub nvswitch_evidence_raw: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ChutesWorkload {
    pub image_digest: String,
    pub chute_id: String,
    pub config_id: String,
}

impl ChutesQuoteBoundEvidence {
    /// `None` when a sek8s 1.6.0 item lacks its GPU evidence string or has a malformed digest.
    pub fn expected_report_data(&self, nonce_hex: &str, e2e_pubkey: &str) -> Option<String> {
        let n: [u8; 32] = Sha256::digest(format!("{nonce_hex}{e2e_pubkey}").as_bytes()).into();
        let Some(nvswitch) = self.nvswitch_evidence_raw.as_deref() else {
            return Some(hex::encode(n));
        };
        let gpu = self.gpu_evidence_raw.as_deref()?;
        let workload = match &self.workload {
            Some(workload) => Some((
                chutes_image_digest_bytes(&workload.image_digest)?,
                workload.chute_id.as_str(),
                workload.config_id.as_str(),
            )),
            None => None,
        };
        Some(hex::encode(sek8s_report_data(
            &n,
            workload,
            &Sha256::digest(gpu.as_bytes()).into(),
            &Sha256::digest(nvswitch.as_bytes()).into(),
        )))
    }

    pub fn binds(&self, tdx: &TdxVerificationResult, nonce_hex: &str, e2e_pubkey: &str) -> bool {
        self.expected_report_data(nonce_hex, e2e_pubkey)
            .is_some_and(|expected| {
                tdx.report_data.get(..expected.len()) == Some(expected.as_str())
            })
    }

    /// Why a quote that covers an E2E key does not show that the key lives in the VM. A caller
    /// outside the VM can also get a quote, but a reviewed image then names no workload in it.
    pub fn channel_key_unproven(
        &self,
        tdx: &TdxVerificationResult,
        policy: &ChutesPolicy,
    ) -> Option<String> {
        // Without the NVSwitch string the older layout applies, which covers no workload.
        let workload = self
            .workload
            .as_ref()
            .filter(|_| self.nvswitch_evidence_raw.is_some());
        match (policy.workload_vm_image(tdx), workload) {
            (Some(_), Some(_)) => None,
            (Some(image), None) => Some(format!(
                "The quote covers the encryption key, but this VM (sek8s {}) named no workload for the request, so our check cannot show the key was created inside the VM.",
                image.version
            )),
            (None, _) => Some(
                "The quote covers the encryption key, but this VM image is not one we have reviewed as naming the workload that asked for the quote (sek8s 1.6.0 and later). Earlier versions also sign keys supplied from outside, so our check cannot show the key was created inside the VM."
                    .to_string(),
            ),
        }
    }
}

fn chutes_image_digest_bytes(image_digest: &str) -> Option<[u8; 32]> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(image_digest.strip_prefix("sha256:")?, &mut bytes).ok()?;
    Some(bytes)
}

/// sek8s 1.6.0 `report_data[0..32]`: `SHA256(n ‖ [digest ‖ SHA256(chute_id) ‖ SHA256(config_id) ‖]
/// SHA256(gpu_evidence) ‖ SHA256(nvswitch_evidence))`, with `n = SHA256(nonce_hex ‖ e2e_pubkey)`.
fn sek8s_report_data(
    n: &[u8; 32],
    workload: Option<([u8; 32], &str, &str)>,
    gpu_evidence_sha256: &[u8; 32],
    nvswitch_evidence_sha256: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(n);
    if let Some((digest, chute_id, config_id)) = workload {
        hasher.update(digest);
        hasher.update(Sha256::digest(chute_id.as_bytes()));
        hasher.update(Sha256::digest(config_id.as_bytes()));
    }
    hasher.update(gpu_evidence_sha256);
    hasher.update(nvswitch_evidence_sha256);
    hasher.finalize().into()
}

/// The nonce Chutes GPU evidence echoes, and all that a quote older than sek8s 1.6.0 binds.
pub fn chutes_expected_report_data(nonce_hex: &str, e2e_pubkey: &str) -> String {
    hex::encode(Sha256::digest(
        format!("{nonce_hex}{e2e_pubkey}").as_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From the quote of chute Amazon-FMR/Ergo-TEE, instance f753e15a, captured 2026-12-21.
    #[test]
    fn sek8s_workload_binding_matches_a_live_chutes_quote() {
        let hash = |digest: &str| -> [u8; 32] { hex::decode(digest).unwrap().try_into().unwrap() };
        let digest = chutes_image_digest_bytes(
            "sha256:6217b48edf06bd66183d5559313933d620716e050fba7d4886ef2e4c53903553",
        )
        .unwrap();
        let report_data = sek8s_report_data(
            &hash("132dc6550e181b738b2e3156dc00dc96a7236dd6799fbc28208423268c113a73"),
            Some((
                digest,
                "53acf3b1-e0a0-5a20-940e-a3972b14d68f",
                "b764f519-1e0a-45f4-b4a7-5e67cf134bdc",
            )),
            &hash("8fcffd6e813d62f2c8a12b111bd124b5ec487cf56e9785aac628104ddb193624"),
            &hash("43276289e21333598e162d883fcb9a9bff3da190cc725e06032687da043c9397"),
        );
        assert_eq!(
            hex::encode(report_data),
            "a255bc5913cf76e654796dc1e1c3baf8a5b5691f2bb4f0c30d9195b6fa3f1b73"
        );
    }

    #[test]
    fn evidence_item_binds_its_own_evidence_strings_and_workload() {
        let nonce = "33".repeat(32);
        let pubkey = "test-public-key";
        let bound: ChutesQuoteBoundEvidence = serde_json::from_value(serde_json::json!({
            "gpu_evidence_raw": "[{\"gpu\":1}]",
            "nvswitch_evidence_raw": "[]",
            "workload": {
                "image_digest": format!("sha256:{}", "ab".repeat(32)),
                "chute_id": "chute-1",
                "config_id": "config-1"
            }
        }))
        .unwrap();
        let n: [u8; 32] = Sha256::digest(format!("{nonce}{pubkey}").as_bytes()).into();
        let expected = hex::encode(sek8s_report_data(
            &n,
            Some(([0xab; 32], "chute-1", "config-1")),
            &Sha256::digest(b"[{\"gpu\":1}]").into(),
            &Sha256::digest(b"[]").into(),
        ));
        assert_eq!(
            bound.expected_report_data(&nonce, pubkey),
            Some(expected.clone())
        );

        let tdx = TdxVerificationResult {
            report_data: format!("{expected}{}", "00".repeat(32)),
            ..Default::default()
        };
        assert!(bound.binds(&tdx, &nonce, pubkey));
        assert!(!ChutesQuoteBoundEvidence::default().binds(&tdx, &nonce, pubkey));

        let mut other_config = bound.clone();
        other_config.workload.as_mut().unwrap().config_id = "config-2".to_string();
        assert!(!other_config.binds(&tdx, &nonce, pubkey));

        let mut no_gpu = bound.clone();
        no_gpu.gpu_evidence_raw = None;
        assert!(!no_gpu.binds(&tdx, &nonce, pubkey));

        let mut bad_digest = bound;
        bad_digest.workload.as_mut().unwrap().image_digest = "ab".repeat(32);
        assert!(!bad_digest.binds(&tdx, &nonce, pubkey));
    }
}
