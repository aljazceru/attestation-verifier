//! Offline RedPill ACI/dstack checks: event-log signatures, digest chain and replay to RTMR3.

use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};

use crate::dstack::{hex_decode, hex_encode, invalid, sha256_digest, Error, Result};

fn redpill_invalid(message: &str) -> Error {
    invalid(format!("RedPill ACI: {message}"))
}

pub fn jcs_digest(value: &Value) -> Result<String> {
    let bytes = serde_json_canonicalizer::to_vec(value)
        .map_err(|error| invalid(format!("RedPill ACI canonical JSON failed: {error}")))?;
    Ok(sha256_digest(&bytes))
}

pub fn verify_signature(value: &Value, public_key: &[u8], signature: &[u8]) -> Result<()> {
    let key = ed25519_compact::PublicKey::from_slice(public_key)
        .map_err(|_| redpill_invalid("invalid receipt key"))?;
    let signature = ed25519_compact::Signature::from_slice(signature)
        .map_err(|_| redpill_invalid("invalid receipt signature"))?;
    let bytes = serde_json_canonicalizer::to_vec(value)
        .map_err(|error| invalid(format!("RedPill ACI canonical JSON failed: {error}")))?;
    key.verify(bytes, &signature)
        .map_err(|_| redpill_invalid("receipt signature mismatch"))
}

fn field<'a>(value: &'a Value, path: &str) -> Result<&'a str> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .ok_or_else(|| redpill_invalid(&format!("missing {path}")))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DstackEventIdentity {
    pub identity: String,
    pub compose_hash: String,
    pub app_id: Option<String>,
    pub mr_kms: String,
    pub key_provider: String,
    pub replayed_rtmr3: String,
}

pub fn replay_event_log(event_log: &str, quoted_rtmr3: &str) -> Result<DstackEventIdentity> {
    let events: Vec<Value> = serde_json::from_str(event_log)?;
    let mut replay = [0u8; 48];
    let mut compose = None;
    let mut app_id = None;
    let mut mr_kms = None;
    let mut key_provider = None;
    for event in events {
        let imr = event
            .get("imr")
            .and_then(Value::as_u64)
            .ok_or_else(|| redpill_invalid("invalid event IMR"))?;
        if imr != 3 {
            continue;
        }
        let event_type = event
            .get("event_type")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| redpill_invalid("invalid event type"))?;
        let name = field(&event, "/event")?;
        let payload = hex_decode(field(&event, "/event_payload")?)
            .map_err(|_| redpill_invalid("invalid hex"))?;
        let mut hasher = Sha384::new();
        hasher.update(event_type.to_le_bytes());
        hasher.update(b":");
        hasher.update(name.as_bytes());
        hasher.update(b":");
        hasher.update(&payload);
        let digest = hasher.finalize();
        let supplied = field(&event, "/digest")?;
        if !supplied.is_empty()
            && hex_decode(supplied).map_err(|_| redpill_invalid("invalid hex"))?
                != digest.as_slice()
        {
            return Err(redpill_invalid("event digest mismatch"));
        }
        let mut extend = Sha384::new();
        extend.update(replay);
        extend.update(digest);
        replay.copy_from_slice(&extend.finalize());
        if event_type == 0x0800_0001 {
            let target = match name {
                "compose-hash" if payload.len() == 32 => Some(&mut compose),
                "app-id" if payload.len() == 20 => Some(&mut app_id),
                "mr-kms" if payload.len() == 32 => Some(&mut mr_kms),
                "key-provider" if !payload.is_empty() => Some(&mut key_provider),
                "compose-hash" | "app-id" | "mr-kms" | "key-provider" => {
                    return Err(redpill_invalid("invalid app identity event"));
                }
                _ => None,
            };
            if let Some(target) = target {
                if target.replace(hex_encode(&payload)).is_some() {
                    return Err(redpill_invalid("duplicate app identity event"));
                }
            }
        }
    }
    if hex_decode(quoted_rtmr3).map_err(|_| redpill_invalid("invalid hex"))? != replay {
        return Err(redpill_invalid("event log does not match quoted RTMR3"));
    }
    let compose_hash = compose.ok_or_else(|| redpill_invalid("missing compose-hash"))?;
    let mr_kms = mr_kms.ok_or_else(|| redpill_invalid("missing mr-kms"))?;
    let key_provider = key_provider.ok_or_else(|| redpill_invalid("missing key-provider"))?;
    let app = app_id.clone().unwrap_or_default();
    Ok(DstackEventIdentity {
        identity: format!(
            "compose:{compose_hash}:app:{app}:kms:{mr_kms}:key_provider:{key_provider}"
        ),
        compose_hash,
        app_id,
        mr_kms,
        key_provider,
        replayed_rtmr3: hex_encode(&replay),
    })
}

/// Check dstack MRCONFIGID layout v0/v1/v2/v3 exactly as the SDK does.
pub fn check_mr_config_id(mr_config_id: &str, compose_hash_hex: &str) -> Result<()> {
    let mr_config_id = mr_config_id.to_ascii_lowercase();
    if mr_config_id.len() != 96 || !mr_config_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(redpill_invalid("quote MRCONFIGID is not 48 bytes of hex"));
    }
    match &mr_config_id[..2] {
        "01" => {
            if mr_config_id != format!("01{compose_hash_hex}{}", "0".repeat(30)) {
                return Err(redpill_invalid(
                    "quote MRCONFIGID does not bind the replayed compose-hash",
                ));
            }
            Ok(())
        }
        "02" | "03" if mr_config_id[66..].bytes().all(|b| b == b'0') => Ok(()),
        "02" | "03" => Err(redpill_invalid(
            "quote MRCONFIGID has non-zero padding after its digest",
        )),
        "00" if mr_config_id.bytes().all(|b| b == b'0') => Ok(()),
        version => Err(redpill_invalid(&format!(
            "quote MRCONFIGID has unsupported dstack layout version 0x{version}"
        ))),
    }
}

pub fn app_compose_matches_replay(app_compose: &str, replayed_compose_hash: &str) -> bool {
    Sha256::digest(app_compose.as_bytes()).as_slice()
        == hex_decode(replayed_compose_hash)
            .ok()
            .as_deref()
            .unwrap_or(&[])
}
