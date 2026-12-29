//! Offline Sigstore bundle verification: DSSE envelopes in bundle v0.3.
//! Bundle v0.1/v0.2 and message-signature (hashedrekord) bundles are not accepted.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use x509_cert::der::{asn1::Utf8StringRef, Decode, Encode};
use x509_cert::ext::pkix::{
    name::GeneralName, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName,
};
use x509_cert::Certificate;

pub mod rekor;
pub mod sct;

use sct::timestamp_ns;

pub const GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
pub const INTOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const INTOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const BUNDLE_V0_3: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
/// Fulcio claim OIDs: `.1` to `.6` hold raw UTF-8, `.8` and above a DER UTF8String.
const EXT: [&str; 17] = [
    "",
    "1.3.6.1.4.1.57264.1.1",
    "1.3.6.1.4.1.57264.1.2",
    "1.3.6.1.4.1.57264.1.3",
    "1.3.6.1.4.1.57264.1.4",
    "1.3.6.1.4.1.57264.1.5",
    "1.3.6.1.4.1.57264.1.6",
    "1.3.6.1.4.1.57264.1.7",
    "1.3.6.1.4.1.57264.1.8",
    "1.3.6.1.4.1.57264.1.9",
    "1.3.6.1.4.1.57264.1.10",
    "1.3.6.1.4.1.57264.1.11",
    "1.3.6.1.4.1.57264.1.12",
    "1.3.6.1.4.1.57264.1.13",
    "1.3.6.1.4.1.57264.1.14",
    "1.3.6.1.4.1.57264.1.15",
    "1.3.6.1.4.1.57264.1.16",
];

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub String);

fn invalid(message: impl Into<String>) -> Error {
    Error(message.into())
}

pub fn bytes(value: &Value) -> Result<Vec<u8>, Error> {
    STANDARD
        .decode(
            value
                .as_str()
                .ok_or_else(|| invalid("missing base64 field"))?,
        )
        .map_err(|_| invalid("invalid base64 field"))
}

pub fn certificate(der: &[u8]) -> Result<Certificate, Error> {
    Certificate::from_der(der).map_err(|e| invalid(format!("invalid certificate: {e}")))
}

pub fn check_time(cert: &Certificate, time: i64) -> Result<(), Error> {
    let validity = cert.tbs_certificate().validity();
    if time < 0
        || (time as u64) < validity.not_before.to_unix_duration().as_secs()
        || (time as u64) > validity.not_after.to_unix_duration().as_secs()
    {
        return Err(invalid("certificate is not valid at integrated time"));
    }
    Ok(())
}

fn check_issued(cert: &Certificate, issuer: &Certificate) -> Result<(), Error> {
    if cert.tbs_certificate().issuer() != issuer.tbs_certificate().subject()
        || cert.signature_algorithm() != cert.tbs_certificate().signature()
        || cert.signature_algorithm().oid.to_string() != "1.2.840.10045.4.3.3"
    {
        return Err(invalid(
            "certificate issuer or signature algorithm mismatch",
        ));
    }
    let key = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| invalid("invalid issuer public key"))?;
    let signature = cert
        .signature()
        .as_bytes()
        .ok_or_else(|| invalid("invalid certificate signature"))?;
    let tbs = cert
        .tbs_certificate()
        .to_der()
        .map_err(|_| invalid("invalid certificate encoding"))?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, key)
        .verify(&tbs, signature)
        .map_err(|_| invalid("certificate signature mismatch"))
}

pub fn extension<'a>(cert: &'a Certificate, oid: &str) -> Result<Option<&'a [u8]>, Error> {
    let mut found = None;
    for ext in cert.tbs_certificate().extensions().into_iter().flatten() {
        if ext.extn_id.to_string() == oid {
            if found.is_some() {
                return Err(invalid("duplicate certificate extension"));
            }
            found = Some(ext.extn_value.as_bytes());
        }
    }
    Ok(found)
}

pub fn required_extension<'a>(cert: &'a Certificate, oid: &str) -> Result<&'a [u8], Error> {
    extension(cert, oid)?.ok_or_else(|| invalid(format!("missing certificate extension {oid}")))
}

fn utf8_extension(value: &[u8]) -> Result<&str, Error> {
    let s = Utf8StringRef::from_der(value).map_err(|_| invalid("invalid Fulcio UTF8 extension"))?;
    Ok(s.as_str())
}

/// `time` is the Rekor integrated time, not the current time: Fulcio leaves live for minutes.
pub fn verify_chain(leaf: &Certificate, time: i64, root: &Value) -> Result<Vec<u8>, Error> {
    let authorities = root["certificateAuthorities"]
        .as_array()
        .ok_or_else(|| invalid("invalid trusted root"))?;
    let time_ns =
        u128::try_from(time).map_err(|_| invalid("invalid integrated time"))? * 1_000_000_000;
    for authority in authorities {
        let start = authority
            .pointer("/validFor/start")
            .and_then(Value::as_str)
            .and_then(timestamp_ns)
            .ok_or_else(|| invalid("invalid trusted CA validity start"))?;
        let end = authority
            .pointer("/validFor/end")
            .map(|value| {
                value
                    .as_str()
                    .and_then(timestamp_ns)
                    .ok_or_else(|| invalid("invalid trusted CA validity end"))
            })
            .transpose()?;
        if end.is_some_and(|end| end < start) {
            return Err(invalid("invalid trusted CA validity range"));
        }
        if time_ns < start || end.is_some_and(|end| time_ns > end) {
            continue;
        }
        let chain = authority["certChain"]["certificates"]
            .as_array()
            .ok_or_else(|| invalid("invalid trusted CA chain"))?;
        if chain.is_empty() {
            continue;
        }
        let ders: Vec<Vec<u8>> = chain
            .iter()
            .map(|c| bytes(&c["rawBytes"]))
            .collect::<Result<Vec<_>, _>>()?;
        let certs: Vec<Certificate> = ders
            .iter()
            .map(|d| certificate(d))
            .collect::<Result<Vec<_>, _>>()?;
        if check_time(leaf, time).is_err() || check_issued(leaf, &certs[0]).is_err() {
            continue;
        }
        if certs.iter().any(|cert| check_time(cert, time).is_err()) {
            continue;
        }
        if certs
            .windows(2)
            .any(|pair| check_issued(&pair[0], &pair[1]).is_err())
        {
            continue;
        }
        return Ok(ders[0].clone());
    }
    Err(invalid("no trusted Fulcio certificate chain"))
}

pub fn extension_string(cert_der: &[u8], oid: &str) -> Result<Option<String>, Error> {
    let cert = certificate(cert_der)?;
    let Some(value) = extension(&cert, oid)? else {
        return Ok(None);
    };
    if let Ok(text) = Utf8StringRef::from_der(value) {
        return Ok(Some(text.as_str().to_owned()));
    }
    std::str::from_utf8(value)
        .map(|text| Some(text.to_owned()))
        .map_err(|_| invalid(format!("Fulcio extension {oid} is not a UTF-8 string")))
}

pub fn leaf_certificate_der(bundle: &Value) -> Option<Vec<u8>> {
    let material = &bundle["verificationMaterial"];
    let raw = material["certificate"]["rawBytes"].as_str().or_else(|| {
        material["x509CertificateChain"]["certificates"]
            .as_array()?
            .first()?["rawBytes"]
            .as_str()
    })?;
    STANDARD.decode(raw).ok()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signer {
    pub issuers: Vec<String>,
    pub repositories: Vec<String>,
    pub workflow_ref: String,
    pub workflow_sha: Option<String>,
    pub workflow_name: Option<String>,
    pub workflow_trigger: Option<String>,
    pub identities: Vec<String>,
}

pub fn signer(cert: &Certificate) -> Result<Signer, Error> {
    let extensions = cert
        .tbs_certificate()
        .extensions()
        .ok_or_else(|| invalid("missing certificate extensions"))?;
    let mut seen = std::collections::HashSet::new();
    for ext in extensions {
        let oid = ext.extn_id.to_string();
        if !seen.insert(oid.clone()) {
            return Err(invalid("duplicate certificate extension"));
        }
        if ext.critical
            && !matches!(
                oid.as_str(),
                "2.5.29.15" | "2.5.29.17" | "2.5.29.19" | "2.5.29.37"
            )
        {
            return Err(invalid("unrecognized critical certificate extension"));
        }
    }
    let eku = ExtendedKeyUsage::from_der(required_extension(cert, "2.5.29.37")?)
        .map_err(|_| invalid("invalid extended key usage"))?;
    if !eku
        .0
        .iter()
        .any(|oid| oid.to_string() == "1.3.6.1.5.5.7.3.3")
    {
        return Err(invalid("certificate is not valid for code signing"));
    }
    let usage = KeyUsage::from_der(required_extension(cert, "2.5.29.15")?)
        .map_err(|_| invalid("invalid key usage"))?;
    if !usage.digital_signature() {
        return Err(invalid("certificate cannot sign"));
    }
    if let Some(value) = extension(cert, "2.5.29.19")? {
        if BasicConstraints::from_der(value)
            .map_err(|_| invalid("invalid basic constraints"))?
            .ca
        {
            return Err(invalid("signer is a CA"));
        }
    }
    let san = SubjectAltName::from_der(required_extension(cert, "2.5.29.17")?)
        .map_err(|_| invalid("invalid SAN"))?;
    let identities = san
        .0
        .iter()
        .filter_map(|name| match name {
            GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_str().to_owned()),
            GeneralName::Rfc822Name(name) => Some(name.as_str().to_owned()),
            GeneralName::OtherName(other) if other.type_id.to_string() == EXT[7] => {
                std::str::from_utf8(other.value.value())
                    .ok()
                    .map(str::to_owned)
            }
            _ => None,
        })
        .collect();
    let claims = |raw: usize, der: usize| -> Result<Vec<String>, Error> {
        let mut found = Vec::new();
        if let Some(value) = extension(cert, EXT[raw])? {
            if let Ok(text) = std::str::from_utf8(value) {
                found.push(text.to_owned());
            }
        }
        if let Some(value) = extension(cert, EXT[der])? {
            found.push(utf8_extension(value)?.to_owned());
        }
        Ok(found)
    };
    let mut repositories = claims(5, 12)?;
    for repository in &mut repositories {
        if let Some(path) = repository.strip_prefix("https://github.com/") {
            *repository = path.to_owned();
        }
    }
    let workflow_sha = claims(3, 10)?.into_iter().next();
    let workflow_name = claims(4, 11)?.into_iter().next();
    let workflow_trigger = claims(2, 9)?.into_iter().next();
    Ok(Signer {
        issuers: claims(1, 8)?,
        repositories,
        workflow_ref: utf8_extension(required_extension(cert, EXT[14])?)?.to_owned(),
        workflow_sha,
        workflow_name,
        workflow_trigger,
        identities,
    })
}

#[derive(Clone, Debug)]
pub struct Bundle {
    pub media_type: String,
    pub leaf_certificate_der: Vec<u8>,
    pub tlog_entry: Value,
    pub payload_type: String,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

pub fn parse(json: &[u8]) -> Result<Bundle, Error> {
    let value: Value =
        serde_json::from_slice(json).map_err(|e| invalid(format!("invalid bundle JSON: {e}")))?;
    if value["mediaType"].as_str() != Some(BUNDLE_V0_3) {
        return Err(invalid("unsupported bundle media type"));
    }
    let leaf_certificate_der = bytes(&value["verificationMaterial"]["certificate"]["rawBytes"])?;
    certificate(&leaf_certificate_der)?;
    let entries = value["verificationMaterial"]["tlogEntries"]
        .as_array()
        .ok_or_else(|| invalid("missing transparency log"))?;
    if entries.len() != 1 {
        return Err(invalid("expected exactly one transparency entry"));
    }
    let envelope = &value["dsseEnvelope"];
    let payload_type = envelope["payloadType"]
        .as_str()
        .ok_or_else(|| invalid("missing DSSE payload type"))?
        .to_owned();
    let payload = bytes(&envelope["payload"])?;
    let signatures = envelope["signatures"]
        .as_array()
        .ok_or_else(|| invalid("missing DSSE signature"))?;
    if signatures.len() != 1 {
        return Err(invalid("expected exactly one DSSE signature"));
    }
    Ok(Bundle {
        media_type: BUNDLE_V0_3.into(),
        leaf_certificate_der,
        tlog_entry: entries[0].clone(),
        payload_type,
        payload,
        signature: bytes(&signatures[0]["sig"])?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    pub media_type: String,
    pub integrated_time: i64,
    pub leaf_certificate_der: Vec<u8>,
    pub signer: Signer,
    pub payload_type: String,
    pub payload: Vec<u8>,
}

pub fn authenticate(bundle: &Bundle, trusted_root: &Value) -> Result<Facts, Error> {
    let envelope = serde_json::json!({
        "payload": STANDARD.encode(&bundle.payload),
        "signatures": [{"sig": STANDARD.encode(&bundle.signature)}],
    });
    let integrated_time = rekor::verify_rekor(
        &bundle.tlog_entry,
        &envelope,
        &bundle.leaf_certificate_der,
        trusted_root,
    )
    .map_err(invalid)?;
    let leaf = certificate(&bundle.leaf_certificate_der)?;
    let issuer_der = verify_chain(&leaf, integrated_time, trusted_root)?;
    let leaf_signer = signer(&leaf)?;
    sct::verify_sct(&bundle.leaf_certificate_der, &issuer_der, trusted_root).map_err(invalid)?;
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        bundle.payload_type.len(),
        bundle.payload_type,
        bundle.payload.len()
    )
    .into_bytes();
    pae.extend_from_slice(&bundle.payload);
    let key = leaf
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| invalid("invalid signer public key"))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
        .verify(&pae, &bundle.signature)
        .map_err(|_| invalid("invalid DSSE signature"))?;
    Ok(Facts {
        media_type: bundle.media_type.clone(),
        integrated_time,
        leaf_certificate_der: bundle.leaf_certificate_der.clone(),
        signer: leaf_signer,
        payload_type: bundle.payload_type.clone(),
        payload: bundle.payload.clone(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    pub statement_type: Option<String>,
    pub predicate_type: Option<String>,
    pub subjects: Vec<Subject>,
    pub predicate: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    pub name: Option<String>,
    pub sha256: Option<String>,
}

impl Statement {
    pub fn names_digest(&self, digest: &str) -> bool {
        self.subjects.iter().any(|subject| {
            subject
                .sha256
                .as_deref()
                .is_some_and(|sha256| sha256.eq_ignore_ascii_case(digest))
        })
    }
}

pub fn statement(facts: &Facts) -> Result<Statement, Error> {
    let statement: Value =
        serde_json::from_slice(&facts.payload).map_err(|_| invalid("DSSE payload is not JSON"))?;
    let subjects = statement["subject"]
        .as_array()
        .map(|subjects| {
            subjects
                .iter()
                .map(|subject| Subject {
                    name: subject["name"].as_str().map(str::to_owned),
                    sha256: subject["digest"]["sha256"].as_str().map(str::to_owned),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Statement {
        statement_type: statement["_type"].as_str().map(str::to_owned),
        predicate_type: statement["predicateType"].as_str().map(str::to_owned),
        subjects,
        predicate: statement["predicate"].clone(),
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaProvenance {
    pub repository: Option<String>,
    pub caller_workflow: Option<String>,
    pub workflow_ref: Option<String>,
    pub builder: Option<String>,
    pub source_commit: Option<String>,
}

pub fn slsa_provenance(statement: &Statement) -> SlsaProvenance {
    let predicate = &statement.predicate;
    let text = |value: &Value| value.as_str().map(str::to_owned);
    let workflow = &predicate["buildDefinition"]["externalParameters"]["workflow"];
    let repository = text(&workflow["repository"]);
    let source_commit = repository.as_deref().and_then(|repository| {
        predicate["buildDefinition"]["resolvedDependencies"]
            .as_array()?
            .iter()
            .find_map(|dep| {
                dep["uri"].as_str()?;
                let uri = dep["uri"].as_str().unwrap();
                (repository.is_empty() || uri.starts_with(&format!("git+{repository}")))
                    .then(|| dep["digest"]["gitCommit"].as_str().map(str::to_owned))
                    .flatten()
            })
    });
    SlsaProvenance {
        repository,
        caller_workflow: text(&workflow["path"]),
        workflow_ref: text(&workflow["ref"]),
        builder: text(&predicate["runDetails"]["builder"]["id"]),
        source_commit,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    pub issuer: &'a str,
    pub repository: &'a str,
    pub workflow: Option<&'a str>,
    pub reference: Option<&'a str>,
    pub require_tag: bool,
    pub payload_type: &'a str,
    pub statement_type: &'a str,
    pub predicate_type: Option<&'a str>,
    pub subject_sha256: Option<&'a str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    InvalidRepository,
    InvalidArtifactDigest,
    WorkflowIdentityMismatch,
    IssuerMismatch,
    RepositoryMismatch,
    RefIsNotTag,
    PayloadTypeMismatch(String),
    PayloadNotJson,
    UnexpectedStatement {
        statement_type: Option<String>,
        predicate_type: Option<String>,
    },
    SubjectDigestMismatch,
}

impl Finding {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRepository => "invalid-repository",
            Self::InvalidArtifactDigest => "invalid-artifact-digest",
            Self::WorkflowIdentityMismatch => "workflow-identity-mismatch",
            Self::IssuerMismatch => "issuer-mismatch",
            Self::RepositoryMismatch => "repository-mismatch",
            Self::RefIsNotTag => "ref-is-not-tag",
            Self::PayloadTypeMismatch(_) => "payload-type-mismatch",
            Self::PayloadNotJson => "payload-not-json",
            Self::UnexpectedStatement { .. } => "unexpected-statement",
            Self::SubjectDigestMismatch => "subject-digest-mismatch",
        }
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidRepository => "invalid repository",
            Self::InvalidArtifactDigest => "invalid artifact SHA-256",
            Self::WorkflowIdentityMismatch => "certificate workflow identity mismatch",
            Self::IssuerMismatch => "OIDC issuer mismatch",
            Self::RepositoryMismatch => "source repository mismatch",
            Self::RefIsNotTag => "source repository ref is not a tag",
            Self::PayloadTypeMismatch(_) => "unexpected DSSE payload type",
            Self::PayloadNotJson => "DSSE payload is not JSON",
            Self::UnexpectedStatement { .. } => "unsupported attestation statement",
            Self::SubjectDigestMismatch => "artifact digest mismatch",
        })
    }
}

fn workflow_identity_matches(identity: &str, repository: &str, policy: &Policy<'_>) -> bool {
    let prefix = format!("https://github.com/{repository}/.github/workflows/");
    identity
        .strip_prefix(prefix.as_str())
        .and_then(|s| s.split_once('@'))
        .is_some_and(|(workflow, reference)| {
            !workflow.is_empty()
                && policy.workflow.is_none_or(|wanted| wanted == workflow)
                && policy.reference.is_none_or(|wanted| wanted == reference)
                && (!policy.require_tag
                    || reference
                        .strip_prefix("refs/tags/")
                        .is_some_and(|tag| !tag.is_empty()))
        })
}

pub fn appraise(facts: &Facts, policy: &Policy<'_>) -> Vec<Finding> {
    let mut findings = appraise_signer(&facts.signer, policy);
    if !repository_ok(policy.repository) {
        return findings;
    }
    if policy
        .subject_sha256
        .is_some_and(|digest| digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        findings.push(Finding::InvalidArtifactDigest);
    }
    if facts.payload_type != policy.payload_type {
        findings.push(Finding::PayloadTypeMismatch(facts.payload_type.clone()));
        return findings;
    }
    let statement = match statement(facts) {
        Ok(statement) => statement,
        Err(_) => {
            findings.push(Finding::PayloadNotJson);
            return findings;
        }
    };
    if statement.statement_type.as_deref() != Some(policy.statement_type)
        || policy
            .predicate_type
            .is_some_and(|wanted| statement.predicate_type.as_deref() != Some(wanted))
    {
        findings.push(Finding::UnexpectedStatement {
            statement_type: statement.statement_type,
            predicate_type: statement.predicate_type,
        });
        return findings;
    }
    if policy
        .subject_sha256
        .is_some_and(|digest| !statement.names_digest(digest))
    {
        findings.push(Finding::SubjectDigestMismatch);
    }
    findings
}

fn repository_ok(repository: &str) -> bool {
    repository.split_once('/').is_some_and(|(owner, name)| {
        !owner.is_empty()
            && !name.is_empty()
            && !name.contains('/')
            && repository
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
    })
}

pub fn appraise_signer(signer: &Signer, policy: &Policy<'_>) -> Vec<Finding> {
    if !repository_ok(policy.repository) {
        return vec![Finding::InvalidRepository];
    }
    let mut findings = Vec::new();
    if !signer
        .identities
        .iter()
        .any(|identity| workflow_identity_matches(identity, policy.repository, policy))
    {
        findings.push(Finding::WorkflowIdentityMismatch);
    }
    // A leaf that names no issuer at all fails, like one that names a wrong one.
    if signer.issuers.is_empty() || !signer.issuers.iter().all(|issuer| issuer == policy.issuer) {
        findings.push(Finding::IssuerMismatch);
    }
    if signer.repositories.is_empty()
        || !signer
            .repositories
            .iter()
            .all(|repository| repository == policy.repository)
    {
        findings.push(Finding::RepositoryMismatch);
    }
    if policy.require_tag
        && !signer
            .workflow_ref
            .strip_prefix("refs/tags/")
            .is_some_and(|tag| !tag.is_empty())
    {
        findings.push(Finding::RefIsNotTag);
    }
    findings
}
