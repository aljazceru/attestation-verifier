//! Offline dstack evidence parsing, normalization, and appraisal.
//! Quote authentication and all fetching stay with the caller.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_SAFE_JSON_INT: u64 = 9_007_199_254_740_991;
pub const DEFAULT_DSTACK_EVIDENCE_TTL_MILLIS: u64 = 5 * 60 * 1000;

#[derive(Debug)]
pub enum Error {
    Json(serde_json::Error),
    Yaml(String),
    InvalidEvidence(String),
    InvalidCertificate(String),
    NonCanonicalFloat,
    UnsafeInteger(u64),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Json(error) => write!(f, "json serialization failed: {error}"),
            Error::Yaml(error) => write!(f, "{error}"),
            Error::InvalidEvidence(message) => write!(f, "invalid evidence: {message}"),
            Error::InvalidCertificate(message) => write!(f, "invalid X.509 certificate: {message}"),
            Error::NonCanonicalFloat => {
                write!(f, "canonical JSON does not permit floating point numbers")
            }
            Error::UnsafeInteger(value) => write!(
                f,
                "JSON integer {value} exceeds the cross-language safe integer limit"
            ),
        }
    }
}

impl std::error::Error for Error {}
impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::InvalidEvidence(message.into())
}

pub fn sha256_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity("sha256:".len() + digest.len() * 2);
    out.push_str("sha256:");
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn hex_decode(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid hex"));
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|_| invalid("invalid hex"))?;
            u8::from_str_radix(text, 16).map_err(|_| invalid("invalid hex"))
        })
        .collect()
}

pub fn canonical_digest<T: Serialize>(value: &T) -> Result<String> {
    let json = canonical_json(value)?;
    Ok(sha256_digest(json.as_bytes()))
}

pub fn canonical_json<T: Serialize>(value: &T) -> Result<String> {
    let value = serde_json::to_value(value)?;
    let mut out = String::new();
    write_canonical_value(&value, &mut out)?;
    Ok(out)
}

fn write_canonical_value(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
        Value::Number(number) => write_canonical_number(number, out)?,
        Value::String(value) => out.push_str(&serde_json::to_string(value)?),
        Value::Array(values) => {
            out.push('[');
            for (idx, item) in values.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
            out.push('{');
            for (idx, (key, value)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key)?);
                out.push(':');
                write_canonical_value(value, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_canonical_number(number: &Number, out: &mut String) -> Result<()> {
    if let Some(value) = number.as_u64() {
        if value > MAX_SAFE_JSON_INT {
            return Err(Error::UnsafeInteger(value));
        }
        out.push_str(&value.to_string());
        return Ok(());
    }
    if let Some(value) = number.as_i64() {
        let abs = value.unsigned_abs();
        if abs > MAX_SAFE_JSON_INT {
            return Err(Error::UnsafeInteger(abs));
        }
        out.push_str(&value.to_string());
        return Ok(());
    }
    Err(Error::NonCanonicalFloat)
}

pub fn format_utc_timestamp_millis(epoch_millis: u64) -> String {
    let total_seconds = epoch_millis / 1_000;
    let millis = epoch_millis % 1_000;
    let days = (total_seconds / 86_400) as i64;
    let seconds_of_day = total_seconds % 86_400;
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    if millis == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
    }
}

pub fn parse_utc_timestamp_millis(timestamp: &str) -> Result<u64> {
    if !timestamp.is_ascii() {
        return Err(invalid(format!(
            "timestamp {timestamp} is not canonical UTC RFC3339"
        )));
    }
    let (main, millis) = match timestamp.len() {
        20 if timestamp.ends_with('Z') => (&timestamp[..19], 0_u64),
        24 if timestamp.ends_with('Z') && timestamp.as_bytes()[19] == b'.' => {
            let millis = parse_digits(&timestamp[20..23])?;
            (&timestamp[..19], millis)
        }
        _ => {
            return Err(invalid(format!(
                "timestamp {timestamp} is not canonical UTC RFC3339"
            )))
        }
    };
    if &main[4..5] != "-"
        || &main[7..8] != "-"
        || &main[10..11] != "T"
        || &main[13..14] != ":"
        || &main[16..17] != ":"
    {
        return Err(invalid(format!(
            "timestamp {timestamp} is not canonical UTC RFC3339"
        )));
    }
    let year = parse_digits(&main[0..4])? as i32;
    let month = parse_digits(&main[5..7])? as u32;
    let day = parse_digits(&main[8..10])? as u32;
    let hour = parse_digits(&main[11..13])? as u32;
    let minute = parse_digits(&main[14..16])? as u32;
    let second = parse_digits(&main[17..19])? as u32;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid(format!(
            "timestamp {timestamp} contains an out-of-range component"
        )));
    }
    Ok(days_from_civil(year, month, day) as u64 * 86_400_000
        + u64::from(hour) * 3_600_000
        + u64::from(minute) * 60_000
        + u64::from(second) * 1_000
        + millis)
}

fn parse_digits(value: &str) -> Result<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("timestamp contains non-digit component"));
    }
    value
        .parse::<u64>()
        .map_err(|_| invalid("timestamp component is out of range"))
}
fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}
fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = year - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = month as i32 + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day as i32 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    i64::from(era) * 146_097 + i64::from(day_of_era) - 719_468
}
fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year, month as u64, day as u64)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDigest {
    pub kind: String,
    pub name: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadImage {
    pub service: String,
    pub reference: String,
    pub digest: String,
}

impl WorkloadImage {
    pub fn is_digest_pinned(&self) -> bool {
        let Some(hex) = self.digest.strip_prefix("sha256:") else {
            return false;
        };
        let Some(repository) = self.reference.strip_suffix(&format!("@{}", self.digest)) else {
            return false;
        };
        !self.service.trim().is_empty()
            && !repository.trim().is_empty()
            && !repository.contains('$')
            && hex.len() == 64
            && !hex.bytes().all(|byte| byte == b'0')
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }
}

pub fn parse_dstack_workload_images(app_compose: &str) -> Result<Vec<WorkloadImage>> {
    let mut document: serde_yaml::Value = serde_yaml::from_str(app_compose)
        .map_err(|error| invalid(format!("dstack app_compose is not valid YAML: {error}")))?;
    resolve_compose_yaml(&mut document)?;
    let mut raw_images = Vec::new();
    if let serde_yaml::Value::Mapping(root) = &document {
        if let Some(compose_file) = root.get("docker_compose_file") {
            let compose_file = compose_file
                .as_str()
                .ok_or_else(|| invalid("dstack app_compose docker_compose_file is not a string"))?;
            let mut compose: serde_yaml::Value =
                serde_yaml::from_str(compose_file).map_err(|error| {
                    invalid(format!(
                        "dstack docker_compose_file is not valid YAML: {error}"
                    ))
                })?;
            resolve_compose_yaml(&mut compose)?;
            let services = compose
                .as_mapping()
                .filter(|compose| compose.contains_key("services"))
                .ok_or_else(|| invalid("dstack docker_compose_file has no services section"))?;
            collect_compose_service_images(services, &mut raw_images)?;
        } else if root.contains_key("services") {
            collect_compose_service_images(root, &mut raw_images)?;
        } else {
            collect_dstack_image_fields(&document, "root", &mut raw_images)?;
        }
    } else {
        collect_dstack_image_fields(&document, "root", &mut raw_images)?;
    }
    let mut images = raw_images
        .into_iter()
        .map(|(service, reference)| parse_digest_pinned_image(service, &reference))
        .collect::<Result<Vec<_>>>()?;
    images.sort();
    if images
        .windows(2)
        .any(|pair| pair[0].service == pair[1].service)
    {
        return Err(invalid("dstack compose repeats a workload image service"));
    }
    Ok(images)
}

fn resolve_compose_yaml(compose: &mut serde_yaml::Value) -> Result<()> {
    fn has_tag(value: &serde_yaml::Value) -> bool {
        match value {
            serde_yaml::Value::Tagged(_) => true,
            serde_yaml::Value::Mapping(mapping) => mapping
                .iter()
                .any(|(key, value)| has_tag(key) || has_tag(value)),
            serde_yaml::Value::Sequence(sequence) => sequence.iter().any(has_tag),
            _ => false,
        }
    }
    if has_tag(compose) {
        return Err(invalid(
            "dstack compose uses a YAML tag, so its keys cannot be read unambiguously",
        ));
    }
    compose.apply_merge().map_err(|error| {
        invalid(format!(
            "dstack compose has an invalid YAML merge key: {error}"
        ))
    })?;
    fn has_merge_key(value: &serde_yaml::Value) -> bool {
        match value {
            serde_yaml::Value::Mapping(mapping) => mapping
                .iter()
                .any(|(key, value)| key.as_str() == Some("<<") || has_merge_key(value)),
            serde_yaml::Value::Sequence(sequence) => sequence.iter().any(has_merge_key),
            _ => false,
        }
    }
    if has_merge_key(compose) {
        return Err(invalid(
            "dstack compose nests YAML merge keys, which cannot be resolved unambiguously",
        ));
    }
    Ok(())
}

fn collect_compose_service_images(
    compose: &serde_yaml::Mapping,
    images: &mut Vec<(String, String)>,
) -> Result<()> {
    if compose.contains_key("include") {
        return Err(invalid(
            "dstack compose uses include, so its services are not all in the measured document",
        ));
    }
    let services = compose
        .get("services")
        .and_then(serde_yaml::Value::as_mapping)
        .ok_or_else(|| invalid("dstack app_compose services is not a mapping"))?;
    for (service, config) in services {
        let service = service
            .as_str()
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| invalid("dstack compose has an invalid service name"))?;
        let config = config
            .as_mapping()
            .ok_or_else(|| invalid(format!("dstack compose service {service} is not a mapping")))?;
        if config.contains_key("extends") {
            return Err(invalid(format!("dstack compose service {service} uses extends, so its image is not fixed by the measured document")));
        }
        let image = config
            .get("image")
            .and_then(serde_yaml::Value::as_str)
            .ok_or_else(|| {
                invalid(format!(
                    "dstack compose service {service} has no digest-pinned image"
                ))
            })?;
        images.push((service.to_owned(), image.to_owned()));
    }
    Ok(())
}

fn collect_dstack_image_fields(
    value: &serde_yaml::Value,
    path: &str,
    images: &mut Vec<(String, String)>,
) -> Result<()> {
    match value {
        serde_yaml::Value::Mapping(mapping) => {
            for (key, value) in mapping {
                let key = key.as_str().unwrap_or("<non-string>");
                if key == "image" {
                    let image = value.as_str().ok_or_else(|| {
                        invalid(format!("dstack compose image at {path} is not a string"))
                    })?;
                    images.push((path.to_owned(), image.to_owned()));
                } else {
                    collect_dstack_image_fields(value, &format!("{path}.{key}"), images)?;
                }
            }
        }
        serde_yaml::Value::Sequence(sequence) => {
            for (index, value) in sequence.iter().enumerate() {
                collect_dstack_image_fields(value, &format!("{path}[{index}]"), images)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_digest_pinned_image(service: String, reference: &str) -> Result<WorkloadImage> {
    let reference = reference.trim();
    let (repository, digest_hex) = reference.rsplit_once("@sha256:").ok_or_else(|| {
        invalid(format!(
            "dstack compose service {service} image is not pinned by sha256 digest"
        ))
    })?;
    let digest = format!("sha256:{digest_hex}");
    let image = WorkloadImage {
        reference: format!("{repository}@{digest}"),
        service,
        digest,
    };
    if !image.is_digest_pinned() {
        return Err(invalid(format!(
            "dstack compose service {} has an invalid sha256 image digest",
            image.service
        )));
    }
    Ok(image)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TdxQuoteMeasurements {
    pub mr_td: String,
    pub rtmr0: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DstackTcbInfo {
    pub mrtd: String,
    pub rtmr0: String,
    pub app_compose: String,
    pub compose_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(
        serialize = "Cpu: Serialize, Gpu: Serialize",
        deserialize = "Cpu: Deserialize<'de>, Gpu: Deserialize<'de>"
    )
)]
pub struct EvidenceHardware<Cpu = String, Gpu = String> {
    pub cpu: Cpu,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<Gpu>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(
        serialize = "Channel: Serialize",
        deserialize = "Channel: Deserialize<'de>"
    )
)]
pub struct ChannelBindingEvidence<Channel = String> {
    pub kind: Channel,
    pub public_key_digest: String,
    pub request_bound: bool,
    pub response_bound: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    bound(
        serialize = "Cpu: Serialize, Gpu: Serialize, Channel: Serialize",
        deserialize = "Cpu: Deserialize<'de>, Gpu: Deserialize<'de>, Channel: Deserialize<'de>"
    )
)]
pub struct DstackEvidence<Cpu = String, Gpu = String, Channel = String> {
    pub schema: String,
    pub provider: String,
    pub route_id: String,
    pub evidence_family: String,
    pub tee_measurement: String,
    pub hardware: EvidenceHardware<Cpu, Gpu>,
    pub quote_measurements: TdxQuoteMeasurements,
    pub tcb_info: DstackTcbInfo,
    pub channel_binding: ChannelBindingEvidence<Channel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested_model: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workload_images: Vec<WorkloadImage>,
    pub workload_image_digest: String,
    pub model_artifacts: Vec<ArtifactDigest>,
    pub issued_at: String,
    pub expires_at: String,
    pub expires_at_epoch_ms: u64,
}

impl<Cpu, Gpu, Channel> DstackEvidence<Cpu, Gpu, Channel> {
    pub const SCHEMA: &'static str = "confidential-inference.dstack-evidence.v1";
}

pub fn parse<Cpu, Gpu, Channel>(bytes: &[u8]) -> Result<DstackEvidence<Cpu, Gpu, Channel>>
where
    Cpu: for<'de> Deserialize<'de>,
    Gpu: for<'de> Deserialize<'de>,
    Channel: for<'de> Deserialize<'de>,
{
    let evidence: DstackEvidence<Cpu, Gpu, Channel> = serde_json::from_slice(bytes)?;
    if evidence.schema != DstackEvidence::<Cpu, Gpu, Channel>::SCHEMA {
        return Err(invalid(format!("unsupported schema {}", evidence.schema)));
    }
    Ok(evidence)
}

#[derive(Clone, Debug)]
pub struct NormalizeContext<'a, Channel> {
    pub provider: &'a str,
    pub route_id: &'a str,
    pub evidence_family: &'a str,
    pub provider_model: &'a str,
    pub requested_model: &'a str,
    pub canonical_model: &'a str,
    pub channel_binding_kind: Channel,
}

pub fn normalize_provider_value<Cpu, Gpu, Channel>(
    value: &Value,
    context: &NormalizeContext<'_, Channel>,
    now_epoch_ms: u64,
    classify_cpu: impl Fn(&str) -> Cpu,
    gpu_if_present: impl Fn() -> Gpu,
) -> Result<DstackEvidence<Cpu, Gpu, Channel>>
where
    Channel: Clone,
{
    let nested = primary_model_attestation(value);
    let tcb_value = first_value(
        value,
        nested,
        &[
            &["tcb_info"][..],
            &["info", "tcb_info"][..],
            &["attestation", "info", "tcb_info"][..],
        ],
    )
    .ok_or_else(|| invalid("dstack evidence is missing tcb_info"))?;
    let compose_hash = first_string(
        value,
        nested,
        &[
            &["compose_hash"][..],
            &["info", "compose_hash"][..],
            &["attestation", "info", "compose_hash"][..],
        ],
    );
    let tcb_info = extract_tcb_info(tcb_value, compose_hash)?;
    let workload_images = parse_dstack_workload_images(&tcb_info.app_compose)?;
    let quote_measurements = extract_quote_measurements(value, nested)?.ok_or_else(|| {
        invalid("dstack evidence is missing quote-derived measurements or intel_quote")
    })?;
    let public_key_digest = extract_public_key_digest(value, nested)?
        .ok_or_else(|| invalid("dstack evidence is missing an attested E2EE public key"))?;
    let raw_model = first_string(
        value,
        nested,
        &[
            &["attested_model"][..],
            &["model"][..],
            &["model_name"][..],
            &["upstream_model"][..],
        ],
    );
    let attested_model = normalize_attested_model(context, raw_model.as_deref())?;
    let (issued_at, expires_at, expires_at_epoch_ms) = evidence_times(value, now_epoch_ms)?;
    let cpu_label = string_field(value, &["hardware", "cpu"])
        .or_else(|| string_field(value, &["tee_hardware"]))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let has_gpu = first_value(
        value,
        nested,
        &[
            &["nvidia_payload"][..],
            &["gpu_evidence"][..],
            &["nvidia"][..],
            &["hardware", "gpu"][..],
        ],
    )
    .is_some();

    Ok(DstackEvidence {
        schema: DstackEvidence::<Cpu, Gpu, Channel>::SCHEMA.into(),
        provider: context.provider.into(),
        route_id: context.route_id.into(),
        evidence_family: context.evidence_family.into(),
        tee_measurement: extract_tee_measurement(value)
            .unwrap_or_else(|| format!("tdx:mr_td:{}", quote_measurements.mr_td)),
        hardware: EvidenceHardware {
            cpu: classify_cpu(&cpu_label),
            gpu: has_gpu.then(gpu_if_present),
        },
        quote_measurements,
        tcb_info,
        channel_binding: ChannelBindingEvidence {
            kind: context.channel_binding_kind.clone(),
            public_key_digest,
            request_bound: bool_field(value, &["channel_binding", "request_bound"])
                .unwrap_or(false),
            response_bound: bool_field(value, &["channel_binding", "response_bound"])
                .unwrap_or(false),
        },
        attested_model,
        workload_image_digest: extract_workload_image_digest(value, tcb_value)
            .or_else(|| workload_images.first().map(|image| image.digest.clone()))
            .unwrap_or_default(),
        workload_images,
        model_artifacts: extract_model_artifacts(value, nested)?,
        issued_at,
        expires_at,
        expires_at_epoch_ms,
    })
}

fn extract_tcb_info(
    tcb_value: &Value,
    compose_hash_override: Option<String>,
) -> Result<DstackTcbInfo> {
    let app_compose = string_field(tcb_value, &["app_compose"])
        .ok_or_else(|| invalid("dstack tcb_info is missing app_compose"))?;
    let compose_hash = string_field(tcb_value, &["compose_hash"])
        .or(compose_hash_override)
        .ok_or_else(|| invalid("dstack tcb_info is missing compose_hash"))?;
    Ok(DstackTcbInfo {
        mrtd: string_field(tcb_value, &["mrtd"])
            .or_else(|| string_field(tcb_value, &["mr_td"]))
            .ok_or_else(|| invalid("dstack tcb_info is missing mrtd"))?,
        rtmr0: string_field(tcb_value, &["rtmr0"])
            .or_else(|| string_field(tcb_value, &["rt_mr0"]))
            .ok_or_else(|| invalid("dstack tcb_info is missing rtmr0"))?,
        app_compose,
        compose_hash,
    })
}

fn extract_quote_measurements(
    value: &Value,
    nested: Option<&Value>,
) -> Result<Option<TdxQuoteMeasurements>> {
    if let Some(measurements) = explicit_quote_measurements(value, nested) {
        return Ok(Some(measurements));
    }
    let Some(quote) = first_string(
        value,
        nested,
        &[
            &["intel_quote"][..],
            &["quote"][..],
            &["tdx_quote"][..],
            &["attestation", "intel_quote"][..],
        ],
    ) else {
        return Ok(None);
    };
    let quote_bytes = decode_quote_loose(&quote)
        .ok_or_else(|| invalid("dstack intel_quote is neither hex nor base64"))?;
    quote_measurements_from_tdx_quote(&quote_bytes).map(Some)
}

fn explicit_quote_measurements(
    value: &Value,
    nested: Option<&Value>,
) -> Option<TdxQuoteMeasurements> {
    let mr_td = first_string(
        value,
        nested,
        &[
            &["quote_measurements", "mr_td"][..],
            &["quote_measurements", "mrtd"][..],
            &["tdx", "mr_td"][..],
            &["measurements", "mr_td"][..],
            &["mr_td"][..],
        ],
    )?;
    let rtmr0 = first_string(
        value,
        nested,
        &[
            &["quote_measurements", "rtmr0"][..],
            &["quote_measurements", "rt_mr0"][..],
            &["tdx", "rtmr0"][..],
            &["tdx", "rt_mr0"][..],
            &["measurements", "rtmr0"][..],
            &["rtmr0"][..],
        ],
    )?;
    Some(TdxQuoteMeasurements { mr_td, rtmr0 })
}

pub fn quote_measurements_from_tdx_quote(quote_bytes: &[u8]) -> Result<TdxQuoteMeasurements> {
    // Field extraction only, not quote authentication: the caller verifies the quote.
    const QUOTE_V4_HEADER_LEN: usize = 48;
    const TD10_REPORT_LEN: usize = 584;
    const MR_TD_OFFSET: usize = 136;
    const RTMR0_OFFSET: usize = 328;
    if quote_bytes.len() < QUOTE_V4_HEADER_LEN + TD10_REPORT_LEN {
        return Err(invalid(
            "TDX quote parse failed: quote is shorter than a TD10 report",
        ));
    }
    if quote_bytes.len() < 8 || u32::from_le_bytes(quote_bytes[4..8].try_into().unwrap()) != 0x81 {
        return Err(invalid("dstack quote is not a TDX quote"));
    }
    let report = &quote_bytes[QUOTE_V4_HEADER_LEN..QUOTE_V4_HEADER_LEN + TD10_REPORT_LEN];
    Ok(TdxQuoteMeasurements {
        mr_td: hex_encode(&report[MR_TD_OFFSET..MR_TD_OFFSET + 48]),
        rtmr0: hex_encode(&report[RTMR0_OFFSET..RTMR0_OFFSET + 48]),
    })
}

pub fn decode_quote_loose(value: &str) -> Option<Vec<u8>> {
    hex_decode(value)
        .ok()
        .or_else(|| STANDARD.decode(value).ok())
}

fn extract_public_key_digest(value: &Value, nested: Option<&Value>) -> Result<Option<String>> {
    if let Some(digest) = first_string(
        value,
        nested,
        &[
            &["channel_binding", "public_key_digest"][..],
            &["e2ee_public_key_digest"][..],
            &["public_key_digest"][..],
            &["signing_public_key_digest"][..],
        ],
    ) {
        return Ok(Some(digest));
    }
    Ok(first_string(
        value,
        nested,
        &[
            &["signing_public_key"][..],
            &["e2e_pubkey"][..],
            &["e2e_public_key"][..],
            &["e2ee_public_key"][..],
            &["public_key"][..],
        ],
    )
    .map(|public_key| sha256_digest(public_key.as_bytes())))
}

fn normalize_attested_model<Channel>(
    context: &NormalizeContext<'_, Channel>,
    raw_model: Option<&str>,
) -> Result<Option<String>> {
    let Some(raw_model) = raw_model else {
        return Ok(None);
    };
    if raw_model == context.provider_model
        || raw_model == context.canonical_model
        || raw_model == context.requested_model
    {
        return Ok(Some(context.canonical_model.to_owned()));
    }
    Err(invalid(format!(
        "dstack evidence model {raw_model} does not match route provider model {}",
        context.provider_model
    )))
}

fn extract_tee_measurement(value: &Value) -> Option<String> {
    string_field(value, &["tee_measurement"])
        .or_else(|| string_field(value, &["measurement"]))
        .or_else(|| string_field(value, &["tdx", "tee_measurement"]))
}

fn extract_workload_image_digest(value: &Value, tcb_value: &Value) -> Option<String> {
    string_field(value, &["workload_image_digest"])
        .or_else(|| string_field(value, &["workload_image"]))
        .or_else(|| string_field(tcb_value, &["os_image_hash"]))
}

fn extract_model_artifacts(value: &Value, nested: Option<&Value>) -> Result<Vec<ArtifactDigest>> {
    if let Some(artifacts) = first_value(value, nested, &[&["model_artifacts"][..]]) {
        return serde_json::from_value(artifacts.clone()).map_err(Into::into);
    }
    if let Some(digest) = first_string(
        value,
        nested,
        &[
            &["model_artifact_digest"][..],
            &["weights_digest"][..],
            &["model_weights_digest"][..],
        ],
    ) {
        return Ok(vec![ArtifactDigest {
            kind: "weights".into(),
            name: first_string(value, nested, &[&["model"][..], &["model_name"][..]])
                .unwrap_or_else(|| "model".into()),
            digest,
        }]);
    }
    Ok(Vec::new())
}

fn evidence_times(value: &Value, now: u64) -> Result<(String, String, u64)> {
    let issued_at = string_field(value, &["issued_at"])
        .or_else(|| string_field(value, &["timestamp"]))
        .unwrap_or_else(|| format_utc_timestamp_millis(now));
    let issued_epoch = epoch_field(value, &["issued_at_epoch_ms"])
        .or_else(|| parse_utc_timestamp_millis(&issued_at).ok())
        .unwrap_or(now);
    let expires_epoch = epoch_field(value, &["expires_at_epoch_ms"])
        .or_else(|| {
            string_field(value, &["expires_at"])
                .and_then(|expires| parse_utc_timestamp_millis(&expires).ok())
        })
        .unwrap_or_else(|| issued_epoch.saturating_add(DEFAULT_DSTACK_EVIDENCE_TTL_MILLIS));
    let expires_at = string_field(value, &["expires_at"])
        .unwrap_or_else(|| format_utc_timestamp_millis(expires_epoch));
    Ok((issued_at, expires_at, expires_epoch))
}

fn primary_model_attestation(value: &Value) -> Option<&Value> {
    value_path(value, &["model_attestations"])
        .and_then(Value::as_array)
        .and_then(|entries| entries.first())
        .or_else(|| {
            value_path(value, &["all_attestations"])
                .and_then(Value::as_array)
                .and_then(|entries| entries.first())
        })
        .or_else(|| value_path(value, &["model_attestation"]))
        .or_else(|| value_path(value, &["attestation"]))
}
fn first_value<'a>(
    value: &'a Value,
    nested: Option<&'a Value>,
    paths: &[&[&str]],
) -> Option<&'a Value> {
    paths.iter().find_map(|path| {
        value_path(value, path).or_else(|| nested.and_then(|nested| value_path(nested, path)))
    })
}
fn first_string(value: &Value, nested: Option<&Value>, paths: &[&[&str]]) -> Option<String> {
    paths.iter().find_map(|path| {
        string_field(value, path).or_else(|| nested.and_then(|nested| string_field(nested, path)))
    })
}
fn value_path<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut current = value;
    for segment in path {
        current = current.get(*segment)?;
    }
    Some(current)
}
fn string_field(value: &Value, path: &[&str]) -> Option<String> {
    value_path(value, path)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned)
}
fn bool_field(value: &Value, path: &[&str]) -> Option<bool> {
    value_path(value, path).and_then(Value::as_bool)
}
fn epoch_field(value: &Value, path: &[&str]) -> Option<u64> {
    let value = value_path(value, path)?;
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|value| value.parse::<u64>().ok()))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcbComposeHashBinding {
    Verified,
    MissingBinding,
    MeasurementMismatch,
    ComposeHashMismatch,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxQuoteFacts {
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcbComposeFacts {
    pub measurements_present: bool,
    pub measurements_match_quote: Option<bool>,
    pub compose_sha256: Option<String>,
    pub compose_hash_matches_digest: Option<bool>,
    pub mr_config_id_valid_hex_48: Option<bool>,
    pub mr_config_id_binds_compose_v1: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    MissingTcbBinding,
    TcbMeasurementMismatch {
        claimed_mrtd: String,
        quote_mr_td: String,
        claimed_rtmr0: String,
        quote_rtmr0: String,
    },
    TcbComposeHashMismatch {
        claimed: String,
        computed: String,
    },
    TcbMrConfigIdInvalid,
    TcbMrConfigIdDoesNotBindCompose,
    ComposeHashMismatch {
        expected: String,
        computed: String,
    },
    ForbiddenAllowedEnv {
        name: String,
    },
    AllowedEnvsMalformed,
    DockerComposeMissing,
    DockerComposeNoServices,
    DockerComposeInvalid {
        reason: String,
    },
    PreLaunchScriptMalformed,
    PreLaunchProvisionsAuthorizedKeys {
        sources: Vec<String>,
    },
}

impl Finding {
    pub fn code(&self) -> &'static str {
        match self {
            Finding::MissingTcbBinding => "missing-tcb-binding",
            Finding::TcbMeasurementMismatch { .. } => "tcb-measurement-mismatch",
            Finding::TcbComposeHashMismatch { .. } => "tcb-compose-hash-mismatch",
            Finding::TcbMrConfigIdInvalid => "tcb-mr-config-id-invalid",
            Finding::TcbMrConfigIdDoesNotBindCompose => "tcb-mr-config-id-compose-mismatch",
            Finding::ComposeHashMismatch { .. } => "compose-hash-mismatch",
            Finding::ForbiddenAllowedEnv { .. } => "forbidden-allowed-env",
            Finding::AllowedEnvsMalformed => "allowed-envs-malformed",
            Finding::DockerComposeMissing => "docker-compose-missing",
            Finding::DockerComposeNoServices => "docker-compose-no-services",
            Finding::DockerComposeInvalid { .. } => "docker-compose-invalid",
            Finding::PreLaunchScriptMalformed => "pre-launch-script-malformed",
            Finding::PreLaunchProvisionsAuthorizedKeys { .. } => {
                "pre-launch-provisions-authorized-keys"
            }
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Finding::MissingTcbBinding => write!(f, "tcb_info is missing quote-binding measurements"),
            Finding::TcbMeasurementMismatch { claimed_mrtd, quote_mr_td, claimed_rtmr0, quote_rtmr0 } => write!(f, "tcb_info measurements do not match quote (mrtd {claimed_mrtd} vs {quote_mr_td}, rtmr0 {claimed_rtmr0} vs {quote_rtmr0})"),
            Finding::TcbComposeHashMismatch { claimed, computed } => write!(f, "compose_hash {claimed} does not match sha256(app_compose) {computed}"),
            Finding::TcbMrConfigIdInvalid => write!(f, "quote MRCONFIGID is not 48 bytes of hex"),
            Finding::TcbMrConfigIdDoesNotBindCompose => write!(f, "quote MRCONFIGID does not bind sha256(app_compose) in dstack layout v1"),
            Finding::ComposeHashMismatch { expected, computed } => write!(f, "app_compose hashes to {computed}, not authenticated compose hash {expected}"),
            Finding::ForbiddenAllowedEnv { name } => write!(f, "allowed_envs permits {name}"),
            Finding::AllowedEnvsMalformed => write!(f, "allowed_envs must be an array of strings"),
            Finding::DockerComposeMissing => write!(f, "docker_compose_file is missing"),
            Finding::DockerComposeNoServices => write!(f, "docker_compose_file declares no services"),
            Finding::DockerComposeInvalid { reason } => write!(f, "docker_compose_file: {reason}"),
            Finding::PreLaunchScriptMalformed => write!(f, "pre_launch_script must be a string"),
            Finding::PreLaunchProvisionsAuthorizedKeys { sources } => write!(f, "pre_launch_script provisions authorized_keys from {}", sources.join(", ")),
        }
    }
}

pub fn analyze_tcb_compose(
    tcb_info: Option<&DstackTcbInfo>,
    quote: Option<&TdxQuoteFacts>,
) -> TcbComposeFacts {
    let (Some(tcb), Some(quote)) = (tcb_info, quote) else {
        return TcbComposeFacts {
            measurements_present: false,
            measurements_match_quote: None,
            compose_sha256: None,
            compose_hash_matches_digest: None,
            mr_config_id_valid_hex_48: None,
            mr_config_id_binds_compose_v1: None,
        };
    };
    let measurements_present = !tcb.mrtd.is_empty() && !tcb.rtmr0.is_empty();
    if !measurements_present {
        return TcbComposeFacts {
            measurements_present,
            measurements_match_quote: None,
            compose_sha256: None,
            compose_hash_matches_digest: None,
            mr_config_id_valid_hex_48: None,
            mr_config_id_binds_compose_v1: None,
        };
    }
    let measurements_match = tcb.mrtd == quote.mr_td && tcb.rtmr0 == quote.rtmr0;
    let digest = Sha256::digest(tcb.app_compose.as_bytes());
    let computed = hex_encode(&digest);
    let mr_config_id = hex_decode(&quote.mr_config_id).ok();
    let valid_mr_config = mr_config_id.as_ref().is_some_and(|value| value.len() == 48);
    let binds = mr_config_id.as_ref().map(|value| {
        value.len() == 48
            && value[0] == 1
            && value[1..33] == digest[..]
            && value[33..].iter().all(|byte| *byte == 0)
    });
    TcbComposeFacts {
        measurements_present,
        measurements_match_quote: Some(measurements_match),
        compose_sha256: Some(computed.clone()),
        compose_hash_matches_digest: Some(computed == tcb.compose_hash),
        mr_config_id_valid_hex_48: Some(valid_mr_config),
        mr_config_id_binds_compose_v1: binds,
    }
}

pub fn appraise_tcb_compose(
    tcb_info: Option<&DstackTcbInfo>,
    quote: Option<&TdxQuoteFacts>,
    require_mr_config_id_v1: bool,
) -> (TcbComposeFacts, Vec<Finding>) {
    let facts = analyze_tcb_compose(tcb_info, quote);
    let mut findings = Vec::new();
    if !facts.measurements_present {
        findings.push(Finding::MissingTcbBinding);
        return (facts, findings);
    }
    if facts.measurements_match_quote == Some(false) {
        findings.push(Finding::TcbMeasurementMismatch {
            claimed_mrtd: tcb_info.map(|t| t.mrtd.clone()).unwrap_or_default(),
            quote_mr_td: quote.map(|q| q.mr_td.clone()).unwrap_or_default(),
            claimed_rtmr0: tcb_info.map(|t| t.rtmr0.clone()).unwrap_or_default(),
            quote_rtmr0: quote.map(|q| q.rtmr0.clone()).unwrap_or_default(),
        });
    }
    if facts.compose_hash_matches_digest == Some(false) {
        findings.push(Finding::TcbComposeHashMismatch {
            claimed: tcb_info.map(|t| t.compose_hash.clone()).unwrap_or_default(),
            computed: facts.compose_sha256.clone().unwrap_or_default(),
        });
    }
    if require_mr_config_id_v1 {
        if facts.mr_config_id_valid_hex_48 != Some(true) {
            findings.push(Finding::TcbMrConfigIdInvalid);
        } else if facts.mr_config_id_binds_compose_v1 != Some(true) {
            findings.push(Finding::TcbMrConfigIdDoesNotBindCompose);
        }
    }
    (facts, findings)
}

/// Deliberately does not inspect MRCONFIGID.
pub fn verify_dstack_tcb_compose_hash(
    tcb_info: Option<&DstackTcbInfo>,
    measurements: Option<&TdxQuoteMeasurements>,
) -> TcbComposeHashBinding {
    let Some(tcb_info) = tcb_info else {
        return TcbComposeHashBinding::MissingBinding;
    };
    let Some(measurements) = measurements else {
        return TcbComposeHashBinding::MissingBinding;
    };
    if tcb_info.mrtd.is_empty() || tcb_info.rtmr0.is_empty() {
        return TcbComposeHashBinding::MissingBinding;
    }
    if tcb_info.mrtd != measurements.mr_td || tcb_info.rtmr0 != measurements.rtmr0 {
        return TcbComposeHashBinding::MeasurementMismatch;
    }
    let computed = sha256_digest(tcb_info.app_compose.as_bytes());
    let computed = computed.trim_start_matches("sha256:");
    if computed == tcb_info.compose_hash {
        TcbComposeHashBinding::Verified
    } else {
        TcbComposeHashBinding::ComposeHashMismatch
    }
}

pub fn monitor_tcb_compose_hash_result(
    tcb_info: Option<&DstackTcbInfo>,
    quote: Option<&TdxQuoteFacts>,
) -> Option<bool> {
    let facts = analyze_tcb_compose(tcb_info, quote);
    if !facts.measurements_present {
        return None;
    }
    if facts.measurements_match_quote != Some(true) {
        return Some(false);
    }
    Some(
        facts.compose_hash_matches_digest == Some(true)
            && facts.mr_config_id_binds_compose_v1 == Some(true),
    )
}

pub fn tcb_info_from_monitor_json(tcb: &Value) -> Option<DstackTcbInfo> {
    Some(DstackTcbInfo {
        mrtd: tcb.get("mrtd")?.as_str()?.to_string(),
        rtmr0: tcb.get("rtmr0")?.as_str()?.to_string(),
        app_compose: tcb.get("app_compose")?.as_str()?.to_string(),
        compose_hash: tcb.get("compose_hash")?.as_str()?.to_string(),
    })
}

pub fn report_data_binding_checks(
    report_data: &str,
    signing_address: Option<&str>,
    expected_nonce: Option<&str>,
) -> (Option<bool>, Option<bool>) {
    let signer_match = signing_address.map(|addr| {
        let addr_hex = addr.trim_start_matches("0x").to_lowercase();
        report_data.len() >= addr_hex.len() && report_data[..addr_hex.len()] == addr_hex
    });
    let nonce_match = expected_nonce
        .filter(|expected| !expected.is_empty())
        .map(|expected| report_data.len() >= 128 && &report_data[64..128] == expected);
    (signer_match, nonce_match)
}

pub fn compose_manager_report_data_binds(
    report_data_hex: &str,
    actions_hash_hex: Option<&str>,
    expected_nonce: Option<&str>,
) -> Option<bool> {
    let actions_hash_hex = actions_hash_hex?;
    let expected_nonce = expected_nonce.filter(|n| !n.is_empty())?;
    let (Ok(report_data), Ok(actions_hash), Ok(nonce)) = (
        hex_decode(report_data_hex),
        hex_decode(actions_hash_hex),
        hex_decode(expected_nonce),
    ) else {
        return Some(false);
    };
    let mut expected = actions_hash;
    expected.extend_from_slice(&nonce);
    Some(report_data == expected)
}

pub fn same_td_measurements(model: &TdxQuoteFacts, compose_manager: &TdxQuoteFacts) -> bool {
    model.mr_td == compose_manager.mr_td
        && model.mr_config_id == compose_manager.mr_config_id
        && model.mr_owner == compose_manager.mr_owner
        && model.mr_owner_config == compose_manager.mr_owner_config
        && model.rtmr0 == compose_manager.rtmr0
        && model.rtmr1 == compose_manager.rtmr1
        && model.rtmr2 == compose_manager.rtmr2
        && model.rtmr3 == compose_manager.rtmr3
        && model.mr_seam == compose_manager.mr_seam
        && model.mr_signer_seam == compose_manager.mr_signer_seam
        && model.tee_tcb_svn == compose_manager.tee_tcb_svn
        && model.td_attributes == compose_manager.td_attributes
        && model.xfam == compose_manager.xfam
        && model.seam_attributes == compose_manager.seam_attributes
}

fn sorted_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), sorted_json(value)))
                .collect::<BTreeMap<_, _>>()
                .into_iter()
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(sorted_json).collect()),
        _ => value.clone(),
    }
}

fn contains_noncanonical_scalar(value: &Value) -> bool {
    match value {
        Value::String(text) => !text.is_ascii(),
        Value::Number(number) => !(number.is_i64() || number.is_u64()),
        Value::Array(items) => items.iter().any(contains_noncanonical_scalar),
        Value::Object(map) => map
            .iter()
            .any(|(key, value)| !key.is_ascii() || contains_noncanonical_scalar(value)),
        _ => false,
    }
}

/// `None` when a mismatch involves non-ASCII text or non-integer numbers: the provider's
/// Python encoding of those can differ from serde_json's.
pub fn compose_actions_hash_valid(actions: &Value, claimed_hash: &str) -> Option<bool> {
    let canonical = match serde_json::to_string(&sorted_json(actions)) {
        Ok(value) => value,
        Err(_) => return Some(false),
    };
    let computed = hex_encode(&Sha256::digest(canonical.as_bytes()));
    if computed == claimed_hash {
        return Some(true);
    }
    if contains_noncanonical_scalar(actions) {
        None
    } else {
        Some(false)
    }
}

pub fn verify_compose_hash(actions: Option<&Value>, actions_hash: Option<&str>) -> Option<bool> {
    compose_actions_hash_valid(actions?, actions_hash?)
}

pub fn clean_image_ref(image: &str) -> String {
    let before_comment = image.split('#').next().unwrap_or(image);
    let cleaned = before_comment
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'')
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'')
        .to_string();
    if let Some(default_image) = shell_parameter_default(&cleaned) {
        return clean_image_ref(default_image);
    }
    cleaned
}

fn shell_parameter_default(value: &str) -> Option<&str> {
    if !value.starts_with("${") || !value.ends_with('}') {
        return None;
    }
    let inner = &value[2..value.len() - 1];
    inner
        .split_once(":-")
        .or_else(|| inner.split_once('-'))
        .map(|(_, default)| default.trim())
        .filter(|default| !default.is_empty())
}

fn monitor_digest_pinned(image: &str) -> bool {
    let image = clean_image_ref(image);
    let Some((_, digest_hex)) = image.split_once("@sha256:") else {
        return false;
    };
    let digest_hex: String = digest_hex
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    digest_hex.len() == 64
}

pub fn compose_service_images(
    text: &str,
) -> std::result::Result<Vec<(String, Option<String>)>, String> {
    let document: serde_yaml::Value =
        serde_yaml::from_str(text).map_err(|e| format!("compose file does not parse: {e}"))?;
    let serde_yaml::Value::Mapping(top) = &document else {
        return Err("compose file has no services map".to_string());
    };
    if top
        .iter()
        .any(|(key, _)| matches!(key.as_str(), Some("include" | "extends")))
    {
        return Err("compose file delegates to another document (include/extends)".to_string());
    }
    let services = top
        .iter()
        .find(|(key, _)| key.as_str() == Some("services"))
        .and_then(|(_, value)| match value {
            serde_yaml::Value::Mapping(map) if !map.is_empty() => Some(map),
            _ => None,
        });
    let Some(services) = services else {
        return Err("compose file has no services map".to_string());
    };
    let mut parsed = Vec::with_capacity(services.len());
    let mut any_image_key = false;
    for (name, spec) in services {
        let declared = match spec {
            serde_yaml::Value::Mapping(map) => map
                .iter()
                .find(|(key, _)| key.as_str() == Some("image"))
                .and_then(|(_, value)| value.as_str()),
            _ => None,
        };
        any_image_key |= declared.is_some();
        let Some(name) = name.as_str() else {
            parsed.push((format!("non-string service key {name:?}"), None));
            continue;
        };
        let image = declared.and_then(|value| {
            let value = value.trim();
            if value.contains("${") {
                None
            } else {
                Some(clean_image_ref(value))
            }
        });
        parsed.push((name.to_string(), image));
    }
    if !any_image_key {
        return Err("compose file services declare no images".to_string());
    }
    Ok(parsed)
}

pub fn split_pinned_services(
    services: Vec<(String, Option<String>)>,
) -> (Vec<String>, Vec<String>) {
    let mut images = Vec::new();
    let mut unpinned = Vec::new();
    for (service, image) in services {
        match image {
            Some(image) if monitor_digest_pinned(&image) => images.push(image),
            _ => unpinned.push(service),
        }
    }
    (images, unpinned)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BaseComposeDetails {
    pub images: Vec<String>,
    pub unpinned_services: Vec<String>,
    pub parse_error: Option<String>,
}

pub fn base_compose_details(dcf: &str) -> BaseComposeDetails {
    match compose_service_images(dcf) {
        Ok(services) => {
            let (images, unpinned_services) = split_pinned_services(services);
            BaseComposeDetails {
                images,
                unpinned_services,
                parse_error: None,
            }
        }
        Err(parse_error) => {
            let mut images = Vec::new();
            for line in dcf.lines() {
                let line = line.trim();
                if let Some(idx) = line.find("image:") {
                    let rest = line[idx + 6..].trim();
                    let img = clean_image_ref(rest);
                    if !img.is_empty() {
                        images.push(img);
                    }
                }
            }
            BaseComposeDetails {
                images,
                unpinned_services: Vec::new(),
                parse_error: Some(parse_error),
            }
        }
    }
}

pub fn extract_tcb_details(
    tcb_info: Option<&Value>,
) -> (
    Option<BaseComposeDetails>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let Some(tcb) = tcb_info else {
        return (None, None, None, None);
    };
    let base_compose = tcb
        .get("app_compose")
        .and_then(|c| c.as_str())
        .and_then(|compose_json| {
            let compose: Value = serde_json::from_str(compose_json).ok()?;
            let dcf = compose.get("docker_compose_file")?.as_str()?;
            Some(base_compose_details(dcf))
        });
    let rtmr0 = tcb.get("rtmr0").and_then(Value::as_str).map(str::to_string);
    let mrtd = tcb.get("mrtd").and_then(Value::as_str).map(str::to_string);
    let os_image_hash = tcb
        .get("os_image_hash")
        .and_then(Value::as_str)
        .map(str::to_string);
    (base_compose, rtmr0, mrtd, os_image_hash)
}

pub fn verify_compose_file_bytes(
    bytes: &[u8],
    expected_sha256: &str,
) -> std::result::Result<(Vec<String>, Vec<String>), String> {
    let digest = hex_encode(&Sha256::digest(bytes));
    if digest != expected_sha256 {
        return Err(format!(
            "compose file bytes hash to {digest}, not the recorded {expected_sha256}"
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "compose file is not UTF-8".to_string())?;
    let services = compose_service_images(text)?;
    Ok(split_pinned_services(services))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedVersion {
    commit: String,
    file_sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct ServiceReplay {
    running: RecordedVersion,
    staged: Vec<RecordedVersion>,
}

#[derive(Debug, Default)]
struct FileReplay {
    default: Option<ServiceReplay>,
    services: BTreeMap<String, Option<ServiceReplay>>,
    staged: Vec<RecordedVersion>,
}

impl FileReplay {
    fn service_is_active(&self, service: &str) -> bool {
        match self.services.get(service) {
            Some(state) => state.is_some(),
            None => self.default.is_some(),
        }
    }
    fn has_active_service(&self) -> bool {
        self.default.is_some() || self.services.values().any(|s| s.is_some())
    }
    fn required_versions(&self) -> Vec<RecordedVersion> {
        let mut versions: Vec<RecordedVersion> = Vec::new();
        let push = |versions: &mut Vec<RecordedVersion>, v: &RecordedVersion| {
            if !versions.contains(v) {
                versions.push(v.clone());
            }
        };
        if let Some(default) = &self.default {
            push(&mut versions, &default.running);
            for staged in &default.staged {
                push(&mut versions, staged);
            }
        }
        for state in self.services.values().flatten() {
            push(&mut versions, &state.running);
            for staged in &state.staged {
                push(&mut versions, staged);
            }
        }
        for staged in &self.staged {
            push(&mut versions, staged);
        }
        versions
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActiveComposeFile {
    pub file: String,
    pub commit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    pub verified: bool,
    pub images: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unpinned_services: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComposeFilesReplay {
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<String>,
    pub files: Vec<ActiveComposeFile>,
}

pub fn replay_compose_actions(actions: Option<&Value>) -> ComposeFilesReplay {
    let mut files: BTreeMap<String, FileReplay> = BTreeMap::new();
    let mut file_order: Vec<String> = Vec::new();
    let mut incomplete_reason: Option<String> = None;

    for entry in actions.and_then(|a| a.as_array()).into_iter().flatten() {
        let action = entry.get("action").and_then(|a| a.as_str()).unwrap_or("");
        if matches!(action, "compose_manager_started" | "docker_restart") {
            continue;
        }
        let file = entry.get("file").and_then(|f| f.as_str());
        if !matches!(action, "compose_up" | "compose_stage" | "compose_down") {
            if incomplete_reason.is_none() {
                let what = if action.is_empty() {
                    "an unnamed action".to_string()
                } else {
                    format!("the {action} action")
                };
                incomplete_reason = Some(match file {
                    Some(file) => format!("the actions log is not a complete launch history: {what} for {file} cannot be replayed"),
                    None => format!("the actions log is not a complete launch history: {what} cannot be replayed"),
                });
            }
            continue;
        }
        let Some(file) = file else {
            if incomplete_reason.is_none() {
                incomplete_reason = Some(format!("the actions log is not a complete launch history: the {action} entry does not name a compose file"));
            }
            continue;
        };
        let services = match entry.get("services") {
            None => None,
            Some(Value::Array(list)) if !list.is_empty() && list.iter().all(|s| s.is_string()) => {
                Some(
                    list.iter()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect::<Vec<String>>(),
                )
            }
            Some(_) => {
                if incomplete_reason.is_none() {
                    incomplete_reason = Some(format!("the actions log is not a complete launch history for {file}: the {action} entry's services list is malformed"));
                }
                continue;
            }
        };
        let version = RecordedVersion {
            commit: entry
                .get("commit")
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .to_string(),
            file_sha256: entry
                .get("file_sha256")
                .and_then(|s| s.as_str())
                .map(str::to_string),
        };
        let state = files.entry(file.to_string()).or_insert_with(|| {
            file_order.push(file.to_string());
            FileReplay::default()
        });
        match action {
            "compose_up" => {
                let replay = ServiceReplay {
                    running: version,
                    staged: Vec::new(),
                };
                match services {
                    None => {
                        state.services.clear();
                        state.default = Some(replay);
                        state.staged.clear();
                    }
                    Some(names) => {
                        for name in names {
                            state.services.insert(name, Some(replay.clone()));
                        }
                    }
                }
            }
            "compose_stage" => match services {
                None => {
                    if state.has_active_service() {
                        state.staged.push(version);
                    }
                }
                Some(names) => {
                    for name in names {
                        if state.service_is_active(&name) {
                            if !state.services.contains_key(&name) {
                                let default = state.default.clone();
                                state.services.insert(name.clone(), default);
                            }
                            if let Some(Some(service)) = state.services.get_mut(&name) {
                                service.staged.push(version.clone());
                            }
                        }
                    }
                }
            },
            "compose_down" => match services {
                None => {
                    if state.has_active_service() {
                        state.default = None;
                        state.services.clear();
                        state.staged.clear();
                    } else if incomplete_reason.is_none() {
                        incomplete_reason = Some(format!(
                            "the actions log is not a complete launch history for {file}"
                        ));
                    }
                }
                Some(names) => {
                    for name in names {
                        if state.service_is_active(&name) {
                            state.services.insert(name, None);
                        } else if incomplete_reason.is_none() {
                            incomplete_reason = Some(format!(
                                "the actions log is not a complete launch history for {file}"
                            ));
                        }
                    }
                }
            },
            _ => unreachable!("non-compose action kinds return early"),
        }
    }

    let mut active_files = Vec::new();
    for file in &file_order {
        let state = &files[file];
        if !state.has_active_service() {
            continue;
        }
        for version in state.required_versions() {
            let reason = if version.file_sha256.is_none() {
                Some("compose file hash not recorded".to_string())
            } else {
                None
            };
            active_files.push(ActiveComposeFile {
                file: file.clone(),
                commit: version.commit,
                file_sha256: version.file_sha256,
                verified: false,
                images: Vec::new(),
                unpinned_services: Vec::new(),
                reason,
            });
        }
    }
    if incomplete_reason.is_none() && active_files.is_empty() {
        incomplete_reason =
            Some("no active compose file was identified from the actions log".to_string());
    }
    ComposeFilesReplay {
        complete: incomplete_reason.is_none(),
        incomplete_reason,
        files: active_files,
    }
}

pub const FORBIDDEN_ALLOWED_ENVS: &[&str] = &[
    "DSTACK_ROOT_PUBLIC_KEY",
    "DSTACK_AUTHORIZED_KEYS",
    "DSTACK_ROOT_PASSWORD",
];

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ComposeFacts {
    pub raw: String,
    pub document: Value,
    pub compose_hash: String,
    pub has_docker_compose_file: bool,
    pub workload_images: Vec<WorkloadImage>,
    pub workload_image_error: Option<String>,
    pub allowed_envs: Option<Value>,
    pub pre_launch_script: Option<Value>,
}

pub fn parse_app_compose(app_compose: &Value) -> Result<ComposeFacts> {
    let raw = app_compose
        .as_str()
        .ok_or_else(|| invalid("app_compose must be a JSON string"))?
        .to_owned();
    parse_app_compose_raw(&raw)
}

pub fn parse_app_compose_raw(raw: &str) -> Result<ComposeFacts> {
    let parsed: Value = serde_json::from_str(raw)?;
    if !parsed.is_object() {
        return Err(invalid("app_compose must be a JSON object"));
    }
    let compose_hash = sha256_digest(raw.as_bytes())
        .trim_start_matches("sha256:")
        .to_owned();
    let (images, error) = match parse_dstack_workload_images(raw) {
        Ok(images) => (images, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    Ok(ComposeFacts {
        raw: raw.to_owned(),
        has_docker_compose_file: parsed.get("docker_compose_file").is_some(),
        allowed_envs: parsed.get("allowed_envs").cloned(),
        pre_launch_script: parsed.get("pre_launch_script").cloned(),
        document: parsed,
        compose_hash,
        workload_images: images,
        workload_image_error: error,
    })
}

pub fn appraise_compose_policy(facts: &ComposeFacts, expected_compose_hash: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if facts.compose_hash != expected_compose_hash {
        findings.push(Finding::ComposeHashMismatch {
            expected: expected_compose_hash.to_owned(),
            computed: facts.compose_hash.clone(),
        });
    }
    if let Some(envs) = &facts.allowed_envs {
        match envs.as_array() {
            Some(values) => {
                for value in values {
                    match value.as_str() {
                        Some(name) if FORBIDDEN_ALLOWED_ENVS.contains(&name) => {
                            findings.push(Finding::ForbiddenAllowedEnv {
                                name: name.to_owned(),
                            });
                        }
                        Some(_) => {}
                        None => findings.push(Finding::AllowedEnvsMalformed),
                    }
                }
            }
            None => findings.push(Finding::AllowedEnvsMalformed),
        }
    }
    if let Some(error) = &facts.workload_image_error {
        findings.push(Finding::DockerComposeInvalid {
            reason: error.clone(),
        });
    } else if !facts.has_docker_compose_file {
        findings.push(Finding::DockerComposeMissing);
    } else if facts.workload_images.is_empty() {
        findings.push(Finding::DockerComposeNoServices);
    }

    match &facts.pre_launch_script {
        Some(value) if !value.is_string() => findings.push(Finding::PreLaunchScriptMalformed),
        _ => {}
    }
    let script = facts
        .pre_launch_script
        .as_ref()
        .and_then(Value::as_str)
        .unwrap_or("");
    let script_lc = script.to_ascii_lowercase();
    let touches_authorized_keys =
        script_lc.contains("authorized_keys") || script_lc.contains(".ssh/");
    if touches_authorized_keys {
        let mut reads = Vec::new();
        for name in FORBIDDEN_ALLOWED_ENVS {
            if script.contains(name) {
                reads.push((*name).to_string());
            }
        }
        if script_lc.contains("ssh_authorized_keys") {
            reads.push("ssh_authorized_keys".into());
        }
        if script_lc.contains("/dstack/user_config") {
            reads.push("/dstack/user_config".into());
        }
        if reads.is_empty() {
            reads.push("environment variables".into());
        }
        findings.push(Finding::PreLaunchProvisionsAuthorizedKeys { sources: reads });
    }
    findings
}

pub fn compose_policy_findings(
    app_compose: &Value,
    expected_compose_hash: &str,
) -> Result<Vec<Finding>> {
    let facts = parse_app_compose(app_compose)?;
    Ok(appraise_compose_policy(&facts, expected_compose_hash))
}

/// Fixture-analysis helper for tests, not evidence authentication.
pub fn app_compose_strings_in_json(value: &Value) -> BTreeSet<String> {
    fn walk(value: &Value, out: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                if let Some(raw) = map.get("app_compose").and_then(Value::as_str) {
                    out.insert(raw.to_string());
                }
                if let Some(raw) = map.get("docker_compose_file").and_then(Value::as_str) {
                    out.insert(serde_json::json!({"docker_compose_file": raw}).to_string());
                }
                for child in map.values() {
                    walk(child, out);
                }
            }
            Value::Array(items) => {
                for child in items {
                    walk(child, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk(value, &mut out);
    // tcb_info itself is sometimes a JSON-encoded string.
    fn walk_encoded(value: &Value, out: &mut BTreeSet<String>) {
        match value {
            Value::String(text) => {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    if parsed.get("app_compose").is_some()
                        || parsed.get("docker_compose_file").is_some()
                    {
                        walk(&parsed, out);
                    }
                }
            }
            Value::Object(map) => {
                for child in map.values() {
                    walk_encoded(child, out);
                }
            }
            Value::Array(items) => {
                for child in items {
                    walk_encoded(child, out);
                }
            }
            _ => {}
        }
    }
    walk_encoded(value, &mut out);
    out
}
