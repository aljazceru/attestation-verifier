//! The deployment configuration a signed Tinfoil release carries, and its appraisal.
//! No `authenticate` step: the bytes are authenticated by the Sigstore bundle that carries them.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_yaml::Value;

/// Variables that let a deployed router replace or bypass the model map in the measured image.
pub const ROUTER_OVERRIDE_VARIABLES: [&str; 2] = ["DEBUG", "INIT_CONFIG_URL"];
const CONFIG_HASH_ARGUMENT: &str = "tinfoil-config-hash=";
/// Keys that set what a container runs or grant it control of the CVM.
const CONTAINER_CONTROL_KEYS: [&str; 3] = ["command", "cvm_admin", "entrypoint"];
/// The size limit Tinfoil's own tooling places on a deployment config.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("deployment config exceeds {MAX_CONFIG_BYTES} bytes")]
    TooLarge,
    #[error("deployment config is not valid UTF-8")]
    NotUtf8,
    #[error("deployment config is not parseable YAML: {0}")]
    NotYaml(String),
    #[error("deployment config declares {0} more than once")]
    DuplicateField(String),
    #[error("deployment config healthcheck runs something other than a local HTTP probe")]
    Healthcheck,
    #[error("deployment config shim upstream-container is not a name")]
    UpstreamNotNamed,
    #[error("deployment config shim upstream-container names no single container")]
    UpstreamAmbiguous,
    #[error("deployment config has no container list")]
    NoContainerList,
    #[error("deployment config upstream container has no image")]
    UpstreamNoImage,
    #[error("deployment config upstream image is not pinned by digest")]
    ImageNotDigestPinned,
    #[error(
        "deployment config upstream container does not run a digest-pinned image of ghcr.io/{0}"
    )]
    ImageNotOfRepository(String),
    #[error("{0}")]
    UninterpretableEnv(String),
}

#[derive(Clone, Debug)]
pub struct DeploymentConfig {
    bytes: Vec<u8>,
    document: Value,
}

impl DeploymentConfig {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn document(&self) -> &Value {
        &self.document
    }
}

pub fn parse(bytes: &[u8]) -> Result<DeploymentConfig, Error> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(Error::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::NotUtf8)?;
    // The byte limit bounds the input, not the parsed document: YAML aliases expand while parsing.
    let document: Value = serde_yaml::from_str(text).map_err(|e| Error::NotYaml(e.to_string()))?;
    Ok(DeploymentConfig {
        bytes: bytes.to_vec(),
        document,
    })
}

pub fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    ConfigHashMismatch,
    NoConfigHash,
    DuplicateConfigHash,
    MergeKey,
    ControlKeys(Vec<String>),
    Healthcheck,
    MalformedEnv(String),
    RouterOverrides(Vec<String>),
    NoContainers,
    DuplicateField(String),
    NoContainerList,
    UpstreamNotNamed,
    UpstreamAmbiguous,
    UpstreamNoImage,
    ImageNotDigestPinned,
    ImageNotOfRepository(String),
    LaunchConfigMalformed,
    LaunchConfigMismatch,
    EnvGuardAbsent,
}

impl From<Error> for Finding {
    fn from(error: Error) -> Self {
        match error {
            Error::DuplicateField(name) => Self::DuplicateField(name),
            Error::NoContainerList => Self::NoContainerList,
            Error::Healthcheck => Self::Healthcheck,
            Error::UpstreamNotNamed => Self::UpstreamNotNamed,
            Error::UpstreamAmbiguous => Self::UpstreamAmbiguous,
            Error::UpstreamNoImage => Self::UpstreamNoImage,
            Error::ImageNotDigestPinned => Self::ImageNotDigestPinned,
            Error::ImageNotOfRepository(repository) => Self::ImageNotOfRepository(repository),
            Error::UninterpretableEnv(reason) => Self::MalformedEnv(reason),
            error => Self::MalformedEnv(error.to_string()),
        }
    }
}

impl Finding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ConfigHashMismatch => "config-hash-mismatch",
            Self::NoConfigHash => "no-config-hash",
            Self::DuplicateConfigHash => "duplicate-config-hash",
            Self::MergeKey => "yaml-merge-key",
            Self::ControlKeys(_) => "container-control-keys",
            Self::Healthcheck => "healthcheck-not-local-probe",
            Self::MalformedEnv(_) => "malformed-env",
            Self::RouterOverrides(_) => "router-override-variables",
            Self::NoContainers => "no-containers-section",
            Self::DuplicateField(_) => "duplicate-field",
            Self::NoContainerList => "no-container-list",
            Self::UpstreamNotNamed => "upstream-container-not-a-name",
            Self::UpstreamAmbiguous => "upstream-container-ambiguous",
            Self::UpstreamNoImage => "upstream-container-no-image",
            Self::ImageNotDigestPinned => "upstream-image-not-pinned",
            Self::ImageNotOfRepository(_) => "upstream-image-not-of-repository",
            Self::LaunchConfigMalformed => "launch-config-malformed",
            Self::LaunchConfigMismatch => "launch-config-mismatch",
            Self::EnvGuardAbsent => "deployment-config-absent",
        }
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let joined = |names: &[String]| names.join(", ");
        f.write_str(match self {
            Self::ConfigHashMismatch => {
                "deployment config does not match the command line's tinfoil-config-hash"
            }
            Self::NoConfigHash => "signed command line carries no tinfoil-config-hash",
            Self::DuplicateConfigHash => {
                "signed command line carries more than one tinfoil-config-hash"
            }
            Self::MergeKey => "deployment config uses a YAML merge key (<<)",
            Self::ControlKeys(keys) => return write!(f, "deployment config sets {}", joined(keys)),
            Self::Healthcheck => {
                "deployment config healthcheck runs something other than a local HTTP probe"
            }
            Self::MalformedEnv(reason) => return f.write_str(reason),
            Self::RouterOverrides(variables) => {
                return write!(f, "deployment config sets {}", joined(variables))
            }
            Self::NoContainers => "deployment config has no containers section",
            Self::DuplicateField(name) => {
                return write!(f, "deployment config declares {name} more than once")
            }
            Self::NoContainerList => "deployment config has no container list",
            Self::UpstreamNotNamed => "deployment config shim upstream-container is not a name",
            Self::UpstreamAmbiguous => {
                "deployment config shim upstream-container names no single container"
            }
            Self::UpstreamNoImage => "deployment config upstream container has no image",
            Self::ImageNotDigestPinned => "deployment config upstream image is not pinned by digest",
            Self::ImageNotOfRepository(repository) => return write!(
                f,
                "deployment config upstream container does not run a digest-pinned image of ghcr.io/{repository}"
            ),
            Self::LaunchConfigMalformed => {
                "enclave launch config field is missing or not a HOST_DATA / MRCONFIGID value"
            }
            Self::LaunchConfigMismatch => {
                "enclave launch config field is not the release's config hash"
            }
            Self::EnvGuardAbsent => "signed release carries no deployment config to guard",
        })
    }
}

pub fn appraise_deployment(config: &DeploymentConfig, cmdline: &str) -> Vec<Finding> {
    let digest = sha256(&config.bytes);
    let mut hashes = cmdline
        .split_ascii_whitespace()
        .filter_map(|argument| argument.strip_prefix(CONFIG_HASH_ARGUMENT));
    let mut findings = match (hashes.next(), hashes.next()) {
        (Some(expected), None) if expected.eq_ignore_ascii_case(&digest) => Vec::new(),
        (Some(_), None) => vec![Finding::ConfigHashMismatch],
        (None, _) => vec![Finding::NoConfigHash],
        (Some(_), Some(_)) => vec![Finding::DuplicateConfigHash],
    };
    // A merge key can supply any field where a lookup expects it, so nothing else can be read.
    if has_merge_key(&config.document) {
        findings.push(Finding::MergeKey);
        return findings;
    }
    let mut controls = Vec::new();
    collect_container_controls(&config.document, &mut controls);
    controls.sort_unstable();
    controls.dedup();
    if !controls.is_empty() {
        findings.push(Finding::ControlKeys(
            controls.into_iter().map(str::to_owned).collect(),
        ));
    }
    if let Err(error) = verify_healthchecks(&config.document) {
        findings.push(error.into());
    }
    let mut blocks = Vec::new();
    collect_variable_blocks(&config.document, &mut blocks);
    let mut names = Vec::new();
    let mut interpreted = true;
    for block in blocks {
        if let Err(error) = variable_names(block, &mut names) {
            findings.push(error.into());
            interpreted = false;
            break;
        }
    }
    if interpreted {
        let mut overrides: Vec<&str> = ROUTER_OVERRIDE_VARIABLES
            .into_iter()
            .filter(|variable| names.iter().any(|name| name == variable))
            .collect();
        overrides.sort_unstable();
        if !overrides.is_empty() {
            findings.push(Finding::RouterOverrides(
                overrides.into_iter().map(str::to_owned).collect(),
            ));
        }
    }
    match field(&config.document, "containers") {
        Err(error) => findings.push(error.into()),
        Ok(None) => findings.push(Finding::NoContainers),
        Ok(Some(_)) => {}
    }
    findings
}

pub fn appraise_upstream_image(config: &DeploymentConfig, repository: &str) -> Vec<Finding> {
    if has_merge_key(&config.document) {
        return vec![Finding::MergeKey];
    }
    check_upstream_image(&config.document, repository)
        .err()
        .map(|error| vec![error.into()])
        .unwrap_or_default()
}

fn has_merge_key(value: &Value) -> bool {
    match value {
        Value::Mapping(mapping) => mapping
            .iter()
            .any(|(key, item)| key.as_str() == Some("<<") || has_merge_key(item)),
        Value::Sequence(items) => items.iter().any(has_merge_key),
        Value::Tagged(tagged) => has_merge_key(&tagged.value),
        _ => false,
    }
}

/// Matches the key's scalar text whatever its tag, as Tinfoil's decoder does.
fn field<'a>(value: &'a Value, name: &str) -> Result<Option<&'a Value>, Error> {
    let Value::Mapping(mapping) = untagged(value) else {
        return Ok(None);
    };
    let mut matching = mapping
        .iter()
        .filter(|(key, _)| key.as_str() == Some(name))
        .map(|(_, item)| item);
    match (matching.next(), matching.next()) {
        (found, None) => Ok(found),
        _ => Err(Error::DuplicateField(name.into())),
    }
}

fn collect_container_controls(value: &Value, found: &mut Vec<&'static str>) {
    match value {
        Value::Mapping(mapping) => {
            for (key, item) in mapping {
                if matches!(key.as_str(), Some("env" | "secrets")) {
                    continue;
                }
                let control = CONTAINER_CONTROL_KEYS
                    .into_iter()
                    .find(|control| key.as_str() == Some(control));
                if let Some(control) = control {
                    let unset = match untagged(item) {
                        Value::Null => true,
                        Value::Bool(false) => control == "cvm_admin",
                        _ => false,
                    };
                    if !unset {
                        found.push(control);
                    }
                }
                collect_container_controls(item, found);
            }
        }
        Value::Sequence(items) => {
            for item in items {
                collect_container_controls(item, found);
            }
        }
        Value::Tagged(tagged) => collect_container_controls(&tagged.value, found),
        _ => {}
    }
}

const HEALTHCHECK_PROGRAMS: [&str; 2] = ["curl", "wget"];
const HEALTHCHECK_FLAGS: [&str; 8] = [
    "-q", "--quiet", "--spider", "-f", "--fail", "-s", "--silent", "-sf",
];
const HEALTHCHECK_URL_PREFIXES: [&str; 2] = ["http://localhost:", "http://127.0.0.1:"];

/// The runtime runs `healthcheck.test` in the container on a timer: allow only a local HTTP probe.
fn verify_healthchecks(value: &Value) -> Result<(), Error> {
    match value {
        Value::Mapping(mapping) => {
            for (key, item) in mapping {
                if matches!(key.as_str(), Some("env" | "secrets")) {
                    continue;
                }
                if key.as_str() == Some("healthcheck") {
                    verify_healthcheck(item)?;
                }
                verify_healthchecks(item)?;
            }
            Ok(())
        }
        Value::Sequence(items) => items.iter().try_for_each(verify_healthchecks),
        Value::Tagged(tagged) => verify_healthchecks(&tagged.value),
        _ => Ok(()),
    }
}

fn verify_healthcheck(healthcheck: &Value) -> Result<(), Error> {
    let test = match untagged(healthcheck) {
        Value::Null => return Ok(()),
        Value::Mapping(_) => match field(healthcheck, "test")?.map(untagged) {
            None | Some(Value::Null) => return Ok(()),
            Some(Value::Sequence(test)) => test,
            Some(_) => return Err(Error::Healthcheck),
        },
        _ => return Err(Error::Healthcheck),
    };
    let words = test
        .iter()
        .map(|word| match untagged(word) {
            Value::String(word) => Ok(word.as_str()),
            _ => Err(Error::Healthcheck),
        })
        .collect::<Result<Vec<_>, _>>()?;
    match words.as_slice() {
        ["NONE"] => Ok(()),
        ["CMD", program, arguments @ ..] if HEALTHCHECK_PROGRAMS.contains(program) => {
            let urls = arguments
                .iter()
                .filter(|argument| !HEALTHCHECK_FLAGS.contains(argument))
                .collect::<Vec<_>>();
            // A bare prefix match would accept `http://localhost:@other.example/`, where
            // `localhost:` is user info.
            let local = |url: &&&str| {
                HEALTHCHECK_URL_PREFIXES.iter().any(|prefix| {
                    url.strip_prefix(prefix).is_some_and(|rest| {
                        let (port, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
                        !port.is_empty()
                            && port.len() <= 5
                            && port.bytes().all(|byte| byte.is_ascii_digit())
                            && path
                                .bytes()
                                .all(|byte| byte.is_ascii_graphic() && byte != b'@')
                    })
                })
            };
            if urls.len() == 1 && urls.iter().all(local) {
                Ok(())
            } else {
                Err(Error::Healthcheck)
            }
        }
        _ => Err(Error::Healthcheck),
    }
}

fn check_upstream_image(document: &Value, repository: &str) -> Result<(), Error> {
    let containers = field(document, "containers")?
        .map(untagged)
        .and_then(Value::as_sequence)
        .filter(|containers| !containers.is_empty())
        .ok_or(Error::NoContainerList)?;
    let name = |container: &Value| -> Result<Option<String>, Error> {
        Ok(field(container, "name")?
            .and_then(Value::as_str)
            .map(str::to_owned))
    };
    // Tinfoil's shim forwards to `shim.upstream-container`, or to the first container when unset.
    let wanted = match field(document, "shim")? {
        Some(shim) => field(shim, "upstream-container")?.map(untagged),
        None => None,
    };
    let upstream = match wanted {
        None | Some(Value::Null) => &containers[0],
        Some(wanted) => {
            let wanted = wanted
                .as_str()
                .filter(|wanted| !wanted.is_empty())
                .ok_or(Error::UpstreamNotNamed)?;
            let mut matching = Vec::new();
            for container in containers {
                if name(container)?.as_deref() == Some(wanted) {
                    matching.push(container);
                }
            }
            match matching.as_slice() {
                [container] => *container,
                _ => return Err(Error::UpstreamAmbiguous),
            }
        }
    };
    let image = field(upstream, "image")?
        .and_then(Value::as_str)
        .ok_or(Error::UpstreamNoImage)?;
    let (reference, digest) = image
        .rsplit_once("@sha256:")
        .ok_or(Error::ImageNotDigestPinned)?;
    let digest_ok = digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    let path = reference.strip_prefix("ghcr.io/").unwrap_or_default();
    let repository_path = match path.rsplit_once(':') {
        Some((before, tag)) if !tag.contains('/') => before,
        _ => path,
    };
    if !digest_ok || repository.is_empty() || !repository_path.eq_ignore_ascii_case(repository) {
        return Err(Error::ImageNotOfRepository(repository.into()));
    }
    Ok(())
}

fn untagged(value: &Value) -> &Value {
    match value {
        Value::Tagged(tagged) => untagged(&tagged.value),
        other => other,
    }
}

/// A tagged node is descended into, so a tag cannot hide a block.
fn collect_variable_blocks<'a>(value: &'a Value, found: &mut Vec<&'a Value>) {
    match value {
        Value::Mapping(mapping) => {
            for (key, item) in mapping {
                if matches!(key.as_str(), Some("env" | "secrets")) {
                    found.push(item);
                }
                collect_variable_blocks(item, found);
            }
        }
        Value::Sequence(items) => {
            for item in items {
                collect_variable_blocks(item, found);
            }
        }
        Value::Tagged(tagged) => collect_variable_blocks(&tagged.value, found),
        _ => {}
    }
}

/// Unknown shapes are refused: "nothing found" is not "proven absent".
fn variable_names(block: &Value, names: &mut Vec<String>) -> Result<(), Error> {
    match block {
        Value::Null => Ok(()),
        Value::Tagged(tagged) => variable_names(&tagged.value, names),
        Value::Mapping(entries) => {
            for key in entries.keys() {
                names.push(variable_key(key)?);
            }
            Ok(())
        }
        Value::Sequence(items) => {
            for item in items {
                match item {
                    Value::String(text) => {
                        let name = text.split('=').next().unwrap_or_default().trim();
                        if name.is_empty() {
                            return Err(Error::UninterpretableEnv(
                                "deployment config env entry has no name".into(),
                            ));
                        }
                        names.push(name.to_owned());
                    }
                    Value::Mapping(entry) => names.push(sequence_entry_name(entry)?),
                    _ => {
                        return Err(Error::UninterpretableEnv(
                            "deployment config env entry is not a scalar or KEY: value map".into(),
                        ))
                    }
                }
            }
            Ok(())
        }
        _ => Err(Error::UninterpretableEnv(
            "deployment config env is not a list or map".into(),
        )),
    }
}

fn sequence_entry_name(entry: &serde_yaml::Mapping) -> Result<String, Error> {
    let name = entry.get("name");
    if entry.len() == 2 && entry.contains_key("value") {
        return match name.and_then(Value::as_str) {
            Some(name) if !name.is_empty() => Ok(name.to_owned()),
            _ => Err(Error::UninterpretableEnv(
                "deployment config env name/value entry has no string name".into(),
            )),
        };
    }
    if entry.len() != 1 || name.is_some() {
        return Err(Error::UninterpretableEnv(
            "deployment config env entry is neither KEY: value nor a name/value pair".into(),
        ));
    }
    variable_key(entry.keys().next().expect("entry has one key"))
}

fn variable_key(key: &Value) -> Result<String, Error> {
    match key.as_str() {
        Some(name) if !name.is_empty() => Ok(name.to_owned()),
        _ => Err(Error::UninterpretableEnv(
            "deployment config env key is not a non-empty string".into(),
        )),
    }
}

/// The monitor's weaker guard: only `env` and `secrets` are read, for the two router overrides.
pub fn appraise_env_guard(config: Option<&[u8]>) -> Vec<Finding> {
    let Some(bytes) = config else {
        return vec![Finding::EnvGuardAbsent];
    };
    let document = match parse(bytes) {
        Ok(config) => config.document,
        Err(error) => return vec![Finding::MalformedEnv(error.to_string())],
    };
    let mut blocks = Vec::new();
    collect_variable_blocks(&document, &mut blocks);
    let mut names: Vec<String> = Vec::new();
    let mut findings = Vec::new();
    for block in blocks {
        monitor_env_var_names(block, &mut names, &mut findings);
    }
    if findings.is_empty() {
        let mut set: Vec<String> = names
            .iter()
            .filter(|name| ROUTER_OVERRIDE_VARIABLES.contains(&name.as_str()))
            .cloned()
            .collect();
        set.sort();
        set.dedup();
        if !set.is_empty() {
            findings.push(Finding::RouterOverrides(set));
        }
    }
    // "Nothing found" is not "proven absent": only a mapping with `containers` can be certified.
    match untagged(&document) {
        Value::Mapping(mapping) if mapping.keys().any(|key| key.as_str() == Some("containers")) => {
        }
        _ => findings.push(Finding::NoContainers),
    }
    findings
}

fn monitor_env_var_names(value: &Value, names: &mut Vec<String>, malformed: &mut Vec<Finding>) {
    let push = |malformed: &mut Vec<Finding>, reason: String| {
        malformed.push(Finding::MalformedEnv(reason))
    };
    // A merge key (`<<`) is inheritance this guard cannot reason about, so the entry is malformed.
    let merge_key = Value::String("<<".to_string());
    match value {
        Value::Sequence(items) => {
            for item in items {
                match item {
                    Value::Mapping(entry) => {
                        let name_key = Value::String("name".to_string());
                        let value_key = Value::String("value".to_string());
                        if entry.contains_key(&merge_key) {
                            push(malformed, "env entry uses a YAML merge key (<<)".into());
                        } else if entry.len() == 2
                            && entry.contains_key(&name_key)
                            && entry.contains_key(&value_key)
                        {
                            match entry.get(&name_key).and_then(|n| n.as_str()) {
                                Some(name) => names.push(name.to_string()),
                                None => push(
                                    malformed,
                                    "env name/value entry has a non-string name".into(),
                                ),
                            }
                        } else if entry.len() == 1 {
                            let (key, _) = entry.iter().next().unwrap();
                            if key == &name_key {
                                push(
                                    malformed,
                                    "env entry is a lone `name` key without `value`".into(),
                                );
                            } else if let Some(name) = key.as_str() {
                                names.push(name.to_string());
                            } else {
                                push(malformed, "non-string env key".into());
                            }
                        } else {
                            push(
                                malformed,
                                "env entry is a multi-key map (neither KEY: value nor name/value)"
                                    .into(),
                            );
                        }
                    }
                    Value::String(text) => {
                        let name = text.split('=').next().unwrap_or_default().trim();
                        if name.is_empty() {
                            push(malformed, format!("env entry {text:?} has no name"));
                        } else {
                            names.push(name.to_string());
                        }
                    }
                    _ => push(
                        malformed,
                        "env entry is not a scalar or KEY: value map".into(),
                    ),
                }
            }
        }
        Value::Mapping(entries) => {
            for (key, _) in entries {
                if key == &merge_key {
                    push(malformed, "env mapping uses a YAML merge key (<<)".into());
                } else if let Some(name) = key.as_str() {
                    names.push(name.to_string());
                } else {
                    push(malformed, "non-string env key".into());
                }
            }
        }
        Value::Null => {}
        _ => push(malformed, "env is not a list or map".into()),
    }
}

#[derive(Clone, Debug)]
pub struct ReleasePredicate {
    pub snp_measurement: String,
    pub rtmr1: String,
    pub rtmr2: String,
    pub config: DeploymentConfig,
    pub cmdline: String,
}

impl ReleasePredicate {
    pub fn config_sha256(&self) -> String {
        sha256(self.config.bytes())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    #[error("{0}")]
    Predicate(&'static str),
    #[error(transparent)]
    Config(#[from] Error),
}

pub fn parse_release_predicate(
    predicate: &serde_json::Value,
) -> Result<ReleasePredicate, ReleaseError> {
    for name in ["rtmr1", "rtmr2"] {
        if !predicate["tdx_measurement"][name].is_string() {
            return Err(ReleaseError::Predicate("invalid TDX measurement"));
        }
    }
    let measurement = predicate["snp_measurement"]
        .as_str()
        .ok_or(ReleaseError::Predicate("missing SNP measurement"))?;
    if measurement.len() != 96 || !measurement.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ReleaseError::Predicate("invalid SNP measurement"));
    }
    let config = STANDARD
        .decode(predicate["config"].as_str().ok_or(ReleaseError::Predicate(
            "signed release carries no deployment config",
        ))?)
        .map_err(|_| ReleaseError::Predicate("signed release carries no deployment config"))?;
    let cmdline = predicate["cmdline"]
        .as_str()
        .ok_or(ReleaseError::Predicate(
            "signed release carries no kernel command line",
        ))?;
    Ok(ReleasePredicate {
        snp_measurement: measurement.to_ascii_lowercase(),
        rtmr1: predicate["tdx_measurement"]["rtmr1"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        rtmr2: predicate["tdx_measurement"]["rtmr2"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        config: parse(&config)?,
        cmdline: cmdline.to_owned(),
    })
}

pub fn appraise_release(release: &ReleasePredicate, repository: &str) -> Vec<Finding> {
    let mut findings = appraise_deployment(&release.config, &release.cmdline);
    findings.extend(appraise_upstream_image(&release.config, repository));
    findings
}

/// An all-zero HOST_DATA or MRCONFIGID is accepted: a CVM image that reads its config hash from
/// that field refuses to boot on zero, so the hash came from the measured command line. This
/// rests on Tinfoil's boot code as read in December 2026.
pub fn appraise_launch_config(
    launch_config_id: Option<&str>,
    release_config_sha256: Option<&str>,
) -> Option<Finding> {
    let Some(observed) = launch_config_id else {
        return Some(Finding::LaunchConfigMalformed);
    };
    if !matches!(observed.len(), 64 | 96) || !observed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(Finding::LaunchConfigMalformed);
    }
    if observed.bytes().all(|b| b == b'0') {
        return None;
    }
    let (hash, padding) = observed.split_at(64);
    let bound = release_config_sha256.is_some_and(|expected| hash.eq_ignore_ascii_case(expected))
        && padding.bytes().all(|b| b == b'0');
    (!bound).then_some(Finding::LaunchConfigMismatch)
}
