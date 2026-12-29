//! The operator key Confidential AI's deployment trusts, bound through its Trust Authority.
//!
//! The published chain is self-signed. The key counts only because (1) the Trust Authority's quote
//! runs the image of a Sigstore-signed C8s release, (2) its RTMR3 is the launch seed of a launch
//! file that names the key, (3) its report data binds the mesh CA key and this chain, and (4) the
//! front door commits that mesh CA and its RTMR3 replays from a node image the chain names.
//! Not verified here: who the operator is, and that the chain logged each measured policy.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha384};

use crate::error::VerifyError;
use crate::policy::TdxPolicy;

pub const LOG_PATH: &str = "/.well-known/c8s/log";
pub const CA_EVIDENCE_PATH: &str = "/.well-known/c8s/ca-evidence";
pub const IMAGE_PUBLISH_WORKFLOW: &str = "c8s-image-publish.yml";

const ENTRY_DOMAIN: &[u8] = b"c8s-cds-chain-entry-v1\0";
const SIGN_DOMAIN: &[u8] = b"c8s-cds-chain-sign-v1\0";
const EVIDENCE_DOMAIN: &[u8] = b"c8s-mesh-ca/v1";
const EVIDENCE_MAX_AGE_SECS: i64 = 30 * 60;
const CLOCK_ALLOWANCE_SECS: i64 = 5 * 60;
const PAGE_MAX_BYTES: u64 = 8 * 1024 * 1024;
const LOG_MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_PAGES: usize = 256;

pub fn image_publish_identity() -> String {
    format!(
        "https://github.com/{}/.github/workflows/{IMAGE_PUBLISH_WORKFLOW}@refs/heads/main",
        crate::c8s::C8S_RELEASE_REPO
    )
}

pub(crate) struct FrontDoor<'a> {
    pub mrtd: &'a str,
    pub rtmr1: &'a str,
    pub rtmr2: &'a str,
    pub rtmr3: &'a str,
    pub mesh_ca_sha256: &'a [u8],
    pub measured_policies: &'a [String],
}

#[derive(Debug)]
pub(crate) struct OperatorBinding {
    pub keys: Vec<Vec<u8>>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TdxImage {
    pub mrtd: String,
    pub rtmr1: String,
    pub rtmr2: String,
}

#[derive(Deserialize)]
struct Page {
    entries: Vec<WireEntry>,
}

#[derive(Deserialize, Clone)]
pub(crate) struct WireEntry {
    body: String,
    sig: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[allow(dead_code)]
    v: u64,
    cluster: String,
    seq: u64,
    prev: String,
    #[serde(rename = "type")]
    kind: String,
    payload: serde_json::Value,
}

#[derive(Debug, Clone)]
pub(crate) struct AcceptedBuild {
    pub image: TdxImage,
    pub launch_file: Vec<u8>,
    pub version: String,
}

#[derive(Debug, Clone)]
struct NodeImage {
    image: TdxImage,
    launch_file_digest: [u8; 48],
}

#[derive(Debug)]
pub(crate) struct Chain {
    pub cluster: String,
    pub hashes: Vec<[u8; 32]>,
    pub operator_keys: Vec<Vec<u8>>,
    pub ca_key: Vec<u8>,
    pub accepted: Vec<AcceptedBuild>,
    nodes: Vec<NodeImage>,
}

fn sha384(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data).into()
}

/// `launch_digest` is the SHA-384 of the launch file.
pub(crate) fn replay_rtmr3(launch_digest: &[u8; 48], policies: &[String]) -> [u8; 48] {
    let mut register = sha384(&[[0u8; 48].as_slice(), launch_digest].concat());
    for policy in policies {
        register = sha384(&[register.as_slice(), &sha384(policy.as_bytes())].concat());
    }
    register
}

fn pem_public_keys(bundle: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut keys = Vec::new();
    let mut rest = bundle;
    while let Some(start) = rest.find("-----BEGIN PUBLIC KEY-----") {
        let body = &rest[start + "-----BEGIN PUBLIC KEY-----".len()..];
        let end = body
            .find("-----END PUBLIC KEY-----")
            .ok_or("an unterminated PUBLIC KEY PEM block")?;
        let b64: String = body[..end].split_whitespace().collect();
        keys.push(
            B64.decode(b64)
                .map_err(|e| format!("a PUBLIC KEY PEM block: {e}"))?,
        );
        rest = &body[end..];
    }
    if keys.is_empty() {
        return Err("no PUBLIC KEY PEM block".to_string());
    }
    Ok(keys)
}

fn p256_key(spki_der: &[u8]) -> Option<p256::ecdsa::VerifyingKey> {
    use p256::pkcs8::DecodePublicKey;
    p256::ecdsa::VerifyingKey::from_public_key_der(spki_der).ok()
}

fn signed_by_any(keys: &[Vec<u8>], message: &[u8], sig_der: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    let Ok(signature) = p256::ecdsa::Signature::from_der(sig_der) else {
        return false;
    };
    keys.iter()
        .filter_map(|der| p256_key(der))
        .any(|key| key.verify(message, &signature).is_ok())
}

fn hex48(value: &serde_json::Value) -> Option<String> {
    value
        .as_str()
        .map(str::to_ascii_lowercase)
        .filter(|v| v.len() == 96 && v.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn measurement_images(doc: &str) -> Result<Vec<(TdxImage, serde_json::Value)>, String> {
    let doc: serde_json::Value =
        serde_json::from_str(doc).map_err(|e| format!("a measurements document: {e}"))?;
    if doc["tee"] != "tdx" {
        return Err(format!(
            "a measurements document for {} (only tdx is read here)",
            doc["tee"]
        ));
    }
    let images = doc["measurements"]
        .as_array()
        .ok_or("a measurements document names no images")?;
    images
        .iter()
        .map(|m| {
            match (
                hex48(&m["mrtd"]),
                hex48(&m["rtmr"][1]),
                hex48(&m["rtmr"][2]),
            ) {
                (Some(mrtd), Some(rtmr1), Some(rtmr2)) => {
                    Ok((TdxImage { mrtd, rtmr1, rtmr2 }, m.clone()))
                }
                _ => Err(format!("image {} has no MRTD, RTMR1 and RTMR2", m["name"])),
            }
        })
        .collect()
}

fn accepted_builds(builds: &serde_json::Value) -> Result<Vec<AcceptedBuild>, String> {
    let builds = builds.as_array().ok_or("accepted builds are not a list")?;
    let mut out = Vec::new();
    for build in builds {
        let version = build["version"].as_str().unwrap_or_default().to_string();
        let doc = build["measurements"]
            .as_str()
            .ok_or("an accepted build has no measurements")?;
        for (image, raw) in measurement_images(doc)? {
            let launch_file = raw["launch_file"]
                .as_str()
                .ok_or_else(|| format!("accepted build {version} names no launch file"))?;
            out.push(AcceptedBuild {
                image,
                launch_file: launch_file.as_bytes().to_vec(),
                version: version.clone(),
            });
        }
    }
    Ok(out)
}

fn node_images(doc: &str) -> Result<Vec<NodeImage>, String> {
    measurement_images(doc)?
        .into_iter()
        .map(|(image, raw)| {
            let digest = if let Some(file) = raw["launch_file"].as_str() {
                sha384(file.as_bytes())
            } else {
                raw["launch_file_digest"]
                    .as_str()
                    .and_then(|d| hex::decode(d).ok())
                    .and_then(|d| <[u8; 48]>::try_from(d).ok())
                    .ok_or_else(|| {
                        format!("node image {} binds no launch file digest", raw["name"])
                    })?
            };
            Ok(NodeImage {
                image,
                launch_file_digest: digest,
            })
        })
        .collect()
}

/// The genesis is self-signed: these are the operator's keys only once `check_trust_authority` passes.
pub(crate) fn verify_chain(entries: &[WireEntry]) -> Result<Chain, String> {
    let mut chain: Option<Chain> = None;
    let mut members: Vec<Vec<u8>> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let raw = B64
            .decode(&entry.body)
            .map_err(|e| format!("entry {index}: body is not base64: {e}"))?;
        let sig = B64
            .decode(&entry.sig)
            .map_err(|e| format!("entry {index}: signature is not base64: {e}"))?;
        let body: Body = serde_json::from_slice(&raw).map_err(|e| format!("entry {index}: {e}"))?;
        let hash: [u8; 32] = Sha256::digest([ENTRY_DOMAIN, &raw].concat()).into();
        let signed = [SIGN_DOMAIN, &raw].concat();
        let payload = &body.payload;
        let Some(state) = chain.as_mut() else {
            if body.seq != 0 || body.prev != "0".repeat(64) || body.kind != "genesis" {
                return Err("the chain does not start with a genesis entry".to_string());
            }
            let operator_keys =
                pem_public_keys(payload["operator_keys"].as_str().unwrap_or_default())
                    .map_err(|e| format!("genesis operator keys: {e}"))?;
            if !signed_by_any(&operator_keys, &signed, &sig) {
                return Err("the genesis is not signed by the operator keys it names".to_string());
            }
            let ca_key = pem_public_keys(payload["ca_key"].as_str().unwrap_or_default())
                .map_err(|e| format!("genesis CA key: {e}"))?;
            let [ca_key] = <[Vec<u8>; 1]>::try_from(ca_key)
                .map_err(|_| "the genesis names more than one CA key".to_string())?;
            for member in payload["members"].as_array().into_iter().flatten() {
                members.extend(pem_public_keys(member.as_str().unwrap_or_default())?);
            }
            chain = Some(Chain {
                cluster: body.cluster,
                hashes: vec![hash],
                operator_keys,
                ca_key,
                accepted: accepted_builds(&payload["accepted"])?,
                nodes: Vec::new(),
            });
            continue;
        };
        let seq = state.hashes.len() as u64;
        if body.cluster != state.cluster
            || body.seq != seq
            || body.prev != hex::encode(state.hashes[state.hashes.len() - 1])
        {
            return Err(format!("entry {index} does not follow entry {}", seq - 1));
        }
        let mut signers = state.operator_keys.clone();
        if body.kind == "member" {
            signers.extend(members.iter().cloned());
        }
        if !signed_by_any(&signers, &signed, &sig) {
            return Err(format!(
                "entry {seq} ({}) is not signed by a key in force",
                body.kind
            ));
        }
        match body.kind.as_str() {
            "operator-keys" => {
                state.operator_keys = pem_public_keys(payload["keys"].as_str().unwrap_or_default())
                    .map_err(|e| format!("entry {seq} operator keys: {e}"))?;
            }
            "accepted" => state.accepted = accepted_builds(&payload["accepted"])?,
            "nodes" => {
                state.nodes = node_images(payload["nodes"].as_str().unwrap_or_default())
                    .map_err(|e| format!("entry {seq}: {e}"))?;
            }
            "member" => {
                members.extend(pem_public_keys(
                    payload["key"].as_str().unwrap_or_default(),
                )?);
            }
            "policy" | "routes" | "secret" => {}
            other => return Err(format!("entry {seq} has unknown type {other:?}")),
        }
        state.hashes.push(hash);
    }
    chain.ok_or_else(|| "the chain log has no entries".to_string())
}

pub(crate) fn page_entries(page: &[u8]) -> Result<Vec<WireEntry>, String> {
    serde_json::from_slice::<Page>(page)
        .map(|p| p.entries)
        .map_err(|e| format!("a log page: {e}"))
}

#[derive(Debug, Deserialize)]
pub(crate) struct CaEvidence {
    pub cluster: String,
    pub ca_cert: String,
    pub genesis: String,
    pub head: HeadRef,
    pub issued_at: i64,
    pub evidence: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct HeadRef {
    pub seq: u64,
    pub hash: String,
}

impl CaEvidence {
    pub(crate) fn quote(&self) -> Result<Vec<u8>, String> {
        let envelope: serde_json::Value = B64
            .decode(&self.evidence)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .ok_or("the Trust Authority evidence envelope does not parse")?;
        if envelope["platform"] != "tdx" {
            return Err(format!(
                "the Trust Authority evidence is for platform {} (only tdx is read here)",
                envelope["platform"]
            ));
        }
        let quote = envelope["evidence"]["quote"]
            .as_str()
            .ok_or("the Trust Authority evidence carries no quote")?;
        B64.decode(quote)
            .map_err(|e| format!("the Trust Authority quote: {e}"))
    }
}

fn report_data(
    cluster: &str,
    ca_spki: &[u8],
    genesis: &[u8],
    seq: u64,
    head: &[u8],
    issued_at: i64,
) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(EVIDENCE_DOMAIN);
    h.update([0, cluster.len() as u8]);
    h.update(cluster.as_bytes());
    h.update(Sha256::digest(ca_spki));
    h.update(genesis);
    h.update(seq.to_be_bytes());
    h.update(head);
    h.update((issued_at as u64).to_be_bytes());
    h.finalize().into()
}

pub(crate) struct QuoteRegisters<'a> {
    pub mrtd: &'a str,
    pub rtmr1: &'a str,
    pub rtmr2: &'a str,
    pub rtmr3: &'a str,
    pub report_data: &'a str,
}

pub(crate) struct TrustAuthority {
    pub ca_cert_der: Vec<u8>,
    pub keys: Vec<Vec<u8>>,
    pub build: AcceptedBuild,
}

/// `quote` must come from a DCAP-verified quote and `release_image` from a Sigstore-verified release.
pub(crate) fn check_trust_authority(
    chain: &Chain,
    ev: &CaEvidence,
    quote: &QuoteRegisters<'_>,
    release_image: &TdxImage,
    now: i64,
) -> Result<TrustAuthority, String> {
    let genesis = hex::encode(chain.hashes[0]);
    if ev.cluster != chain.cluster || ev.cluster.len() > 255 {
        return Err(format!(
            "the Trust Authority evidence names cluster {:?} but the chain names {:?}",
            ev.cluster, chain.cluster
        ));
    }
    if !ev.genesis.eq_ignore_ascii_case(&genesis) {
        return Err(
            "the Trust Authority evidence names another genesis than the chain's".to_string(),
        );
    }
    let head = usize::try_from(ev.head.seq)
        .ok()
        .and_then(|seq| chain.hashes.get(seq));
    if !head.is_some_and(|h| ev.head.hash.eq_ignore_ascii_case(&hex::encode(h))) {
        return Err(format!(
            "entry {} the Trust Authority attested as head is not in the chain",
            ev.head.seq
        ));
    }
    let age = now.saturating_sub(ev.issued_at);
    if !(-CLOCK_ALLOWANCE_SECS..=EVIDENCE_MAX_AGE_SECS).contains(&age) {
        return Err(format!("the Trust Authority evidence was issued {age} s ago, outside [-{CLOCK_ALLOWANCE_SECS}, {EVIDENCE_MAX_AGE_SECS}]"));
    }
    let certs = crate::c8s::pem_certificates(&ev.ca_cert);
    let [ca_der] = <[Vec<u8>; 1]>::try_from(certs)
        .map_err(|_| "expected one CA certificate in the Trust Authority evidence".to_string())?;
    let (_, ca) = x509_parser::parse_x509_certificate(&ca_der)
        .map_err(|e| format!("the Trust Authority CA certificate: {e}"))?;
    if ca.public_key().raw != chain.ca_key.as_slice() || !ca.is_ca() {
        return Err(
            "the Trust Authority CA certificate is not a CA of the key the genesis names"
                .to_string(),
        );
    }
    if ca.verify_signature(None).is_err() {
        return Err(
            "the self-signature of the Trust Authority CA certificate did not verify".to_string(),
        );
    }
    let validity = ca.validity();
    if now + CLOCK_ALLOWANCE_SECS < validity.not_before.timestamp()
        || now > validity.not_after.timestamp()
    {
        return Err("the Trust Authority CA certificate is not valid now".to_string());
    }
    let head_hash = hex::decode(&ev.head.hash).unwrap_or_default();
    let expected = report_data(
        &ev.cluster,
        &chain.ca_key,
        &chain.hashes[0],
        ev.head.seq,
        &head_hash,
        ev.issued_at,
    );
    let expected = hex::encode([expected.as_slice(), &[0u8; 16]].concat());
    if !quote.report_data.eq_ignore_ascii_case(&expected) {
        return Err("the Trust Authority quote's report data does not bind this cluster, CA key, genesis and head".to_string());
    }
    let image = TdxImage {
        mrtd: quote.mrtd.to_ascii_lowercase(),
        rtmr1: quote.rtmr1.to_ascii_lowercase(),
        rtmr2: quote.rtmr2.to_ascii_lowercase(),
    };
    if &image != release_image {
        return Err("the Trust Authority quote's MRTD, RTMR1 and RTMR2 are not the signed C8s release's TA image".to_string());
    }
    let seeded = |b: &&AcceptedBuild| {
        b.image == image
            && hex::encode(replay_rtmr3(&sha384(&b.launch_file), &[]))
                .eq_ignore_ascii_case(quote.rtmr3)
    };
    let build = chain.accepted.iter().find(seeded).ok_or(
        "the Trust Authority quote is not an accepted build of the chain launched with its launch file (MRTD/RTMR1/RTMR2/RTMR3)",
    )?;
    #[derive(Deserialize)]
    struct LaunchFile {
        #[serde(rename = "clusterID")]
        cluster_id: String,
        #[serde(rename = "operatorPublicKeys")]
        operator_public_keys: String,
    }
    let launch: LaunchFile = serde_norway::from_slice(&build.launch_file)
        .map_err(|e| format!("the Trust Authority launch file: {e}"))?;
    if launch.cluster_id != chain.cluster {
        return Err("the Trust Authority launch file names another cluster".to_string());
    }
    let keys: Vec<Vec<u8>> = pem_public_keys(&launch.operator_public_keys)?
        .into_iter()
        .filter(|key| chain.operator_keys.contains(key))
        .collect();
    if keys.is_empty() {
        return Err(
            "no operator key of the Trust Authority launch file signs the chain".to_string(),
        );
    }
    Ok(TrustAuthority {
        ca_cert_der: ca_der,
        keys,
        build: build.clone(),
    })
}

pub(crate) fn check_front_door(
    chain: &Chain,
    ca_cert_der: &[u8],
    fd: &FrontDoor<'_>,
) -> Result<(), String> {
    if Sha256::digest(ca_cert_der).as_slice() != fd.mesh_ca_sha256 {
        return Err(
            "the front door commits another mesh CA than the Trust Authority's".to_string(),
        );
    }
    if chain.nodes.is_empty() {
        return Err("the chain certifies no node image".to_string());
    }
    let image = TdxImage {
        mrtd: fd.mrtd.to_ascii_lowercase(),
        rtmr1: fd.rtmr1.to_ascii_lowercase(),
        rtmr2: fd.rtmr2.to_ascii_lowercase(),
    };
    let mut same_image = chain.nodes.iter().filter(|n| n.image == image).peekable();
    if same_image.peek().is_none() {
        return Err("the front-door node image is not one the chain certifies".to_string());
    }
    if !same_image.any(|n| {
        hex::encode(replay_rtmr3(&n.launch_file_digest, fd.measured_policies))
            .eq_ignore_ascii_case(fd.rtmr3)
    }) {
        return Err(format!(
            "the front-door RTMR3 does not replay from the certified launch file digest and the {} measured policies the receipt lists",
            fd.measured_policies.len()
        ));
    }
    Ok(())
}

pub(crate) fn statement_ta_manifest(
    statement: &[u8],
    release: &str,
) -> Result<(String, String), String> {
    let s: serde_json::Value =
        serde_json::from_slice(statement).map_err(|e| format!("guest-statement.json: {e}"))?;
    if s["repository"] != crate::c8s::C8S_RELEASE_REPO || s["tag"] != release {
        return Err(format!(
            "the signed guest statement names {} {}, not {release}",
            s["repository"], s["tag"]
        ));
    }
    let digest = s["guests"]["ta"]["manifestJson"]
        .as_str()
        .filter(|d| {
            d.strip_prefix("sha256:")
                .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .ok_or("the signed guest statement names no TA manifest digest")?;
    let repo = s["guests"]["ta"]["raw"]
        .as_str()
        .and_then(|r| r.strip_prefix("ghcr.io/"))
        .and_then(|r| r.split('@').next())
        .filter(|r| {
            !r.is_empty()
                && r.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_./".contains(&b))
                && !r.contains("..")
        })
        .ok_or("the signed guest statement names no ghcr.io TA image")?;
    Ok((digest.to_string(), repo.to_string()))
}

pub(crate) fn manifest_tdx_image(manifest: &[u8]) -> Result<TdxImage, String> {
    let m: serde_json::Value =
        serde_json::from_slice(manifest).map_err(|e| format!("the TA guest manifest: {e}"))?;
    match (
        hex48(&m["tdx"]["mrtd"]),
        hex48(&m["tdx"]["rtmr1"]),
        hex48(&m["tdx"]["rtmr2"]),
    ) {
        (Some(mrtd), Some(rtmr1), Some(rtmr2)) => Ok(TdxImage { mrtd, rtmr1, rtmr2 }),
        _ => Err("the TA guest manifest has no TDX MRTD, RTMR1 and RTMR2".to_string()),
    }
}

#[derive(Debug)]
pub(crate) struct Unbound {
    pub reason: String,
}

impl Unbound {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl From<VerifyError> for Unbound {
    fn from(e: VerifyError) -> Self {
        Self::new(e.to_string())
    }
}

async fn fetch(
    client: &reqwest::Client,
    url: &str,
    kind: &str,
    max: u64,
    record: bool,
) -> Result<Vec<u8>, Unbound> {
    let (status, headers, body) = crate::c8s::fetch_get(client, url, kind, max, &[]).await?;
    if record {
        crate::evidence::record_http_response(kind, url, status.as_u16(), &headers, &body);
    }
    if !status.is_success() {
        return Err(VerifyError::Network {
            reason: format!("{kind} endpoint returned HTTP {status}"),
        }
        .into());
    }
    Ok(body)
}

async fn read_chain(client: &reqwest::Client, origin: &str) -> Result<Chain, Unbound> {
    let mut entries = Vec::new();
    let mut total = 0usize;
    for _ in 0..MAX_PAGES {
        let url = format!("{origin}{LOG_PATH}?from={}", entries.len());
        let page = fetch(client, &url, "c8s-chain-log", PAGE_MAX_BYTES, true).await?;
        total += page.len();
        if total > LOG_MAX_BYTES {
            return Err(Unbound::new(format!(
                "the chain exceeds {LOG_MAX_BYTES} bytes"
            )));
        }
        let next = page_entries(&page).map_err(Unbound::new)?;
        if next.is_empty() {
            return verify_chain(&entries)
                .map_err(|e| Unbound::new(format!("the published chain: {e}")));
        }
        entries.extend(next);
    }
    Err(Unbound::new(format!(
        "the chain log is longer than {MAX_PAGES} pages"
    )))
}

async fn release_ta_image(client: &reqwest::Client, release: &str) -> Result<TdxImage, Unbound> {
    let statement_url = crate::c8s::c8s_asset_url(release, "guest-statement.json");
    let sigstore_url = crate::c8s::c8s_asset_url(release, "guest-statement.sigstore.json");
    let statement = fetch(
        client,
        &statement_url,
        "c8s-guest-statement",
        1024 * 1024,
        true,
    )
    .await?;
    let sigstore = fetch(
        client,
        &sigstore_url,
        "c8s-guest-statement-sigstore",
        1024 * 1024,
        true,
    )
    .await?;
    if let Err(reason) =
        crate::c8s::verify_release_signature(&statement, &sigstore, &image_publish_identity())
            .await?
    {
        return Err(Unbound::new(format!(
            "the C8s {release} guest statement signature did not verify: {reason}"
        )));
    }
    let (digest, repo) = statement_ta_manifest(&statement, release).map_err(Unbound::new)?;
    // GHCR serves public blobs to an anonymous pull token.
    let token_url = format!("https://ghcr.io/token?scope=repository:{repo}:pull");
    let token: serde_json::Value =
        serde_json::from_slice(&fetch(client, &token_url, "ghcr-token", 64 * 1024, false).await?)
            .map_err(|e| Unbound::new(format!("the GHCR token response: {e}")))?;
    let token = token["token"]
        .as_str()
        .ok_or_else(|| Unbound::new("GHCR returned no anonymous token"))?;
    let blob_url = format!("https://ghcr.io/v2/{repo}/blobs/{digest}");
    let auth = format!("Bearer {token}");
    let (status, headers, manifest) = crate::c8s::fetch_get(
        client,
        &blob_url,
        "c8s-ta-manifest",
        1024 * 1024,
        &[("Authorization", &auth)],
    )
    .await?;
    crate::evidence::record_http_response(
        "c8s-ta-manifest",
        &blob_url,
        status.as_u16(),
        &headers,
        &manifest,
    );
    if !status.is_success() {
        return Err(VerifyError::Network {
            reason: format!("the TA manifest blob returned HTTP {status}"),
        }
        .into());
    }
    if format!("sha256:{}", hex::encode(Sha256::digest(&manifest))) != digest {
        return Err(Unbound::new(
            "the TA manifest blob does not digest to the signed statement's value",
        ));
    }
    manifest_tdx_image(&manifest).map_err(Unbound::new)
}

pub(crate) async fn bind_operator_keys(
    origin: &str,
    front_door: &FrontDoor<'_>,
    tdx_policy: &TdxPolicy,
) -> Result<OperatorBinding, Unbound> {
    let origin = origin.trim_end_matches('/');
    // Chain and evidence must come from `origin` itself, so redirects are refused.
    let router = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| Unbound::new(e.to_string()))?;
    let github = crate::c8s::github_release_client().map_err(|e| Unbound::new(e.to_string()))?;
    let chain = read_chain(&router, origin).await?;
    let ev_url = format!("{origin}{CA_EVIDENCE_PATH}");
    let ev: CaEvidence = serde_json::from_slice(
        &fetch(&router, &ev_url, "c8s-ca-evidence", 1024 * 1024, true).await?,
    )
    .map_err(|e| Unbound::new(format!("the Trust Authority evidence: {e}")))?;
    let quote = ev.quote().map_err(Unbound::new)?;
    let tdx = crate::tdx::verify_tdx_quote(&quote, None, "confidentialai", tdx_policy)
        .await
        .map_err(|e| Unbound::new(format!("the Trust Authority quote did not verify: {e}")))?;
    let registers = QuoteRegisters {
        mrtd: &tdx.mr_td,
        rtmr1: &tdx.rtmr1,
        rtmr2: &tdx.rtmr2,
        rtmr3: &tdx.rtmr3,
        report_data: &tdx.report_data,
    };
    let quoted = TdxImage {
        mrtd: tdx.mr_td.to_ascii_lowercase(),
        rtmr1: tdx.rtmr1.to_ascii_lowercase(),
        rtmr2: tdx.rtmr2.to_ascii_lowercase(),
    };
    // Only a lookup key: the signed statement and the image comparison decide.
    let release = chain
        .accepted
        .iter()
        .find(|b| b.image == quoted)
        .map(|b| b.version.clone())
        .filter(|v| crate::c8s::is_production_release_tag(v))
        .ok_or_else(|| {
            Unbound::new("the Trust Authority quote is not an accepted build of the chain")
        })?;
    let release_image = release_ta_image(&github, &release).await?;
    let now = chrono::Utc::now().timestamp();
    let ta = check_trust_authority(&chain, &ev, &registers, &release_image, now)
        .map_err(Unbound::new)?;
    check_front_door(&chain, &ta.ca_cert_der, front_door).map_err(Unbound::new)?;
    let tcb = tdx
        .tcb_out_of_date
        .as_deref()
        .map(|status| format!(" Intel reports the Trust Authority platform's TCB as {status}."))
        .unwrap_or_default();
    Ok(OperatorBinding {
        keys: ta.keys,
        summary: format!(
            "Operator key: bound by the Trust Authority. Its DCAP-verified quote runs the TA image of the Sigstore-signed C8s {} guest statement, its RTMR3 is the launch seed of the launch file that names the operator key, and its report data binds the mesh CA the front door commits and this {}-entry operator-signed chain. The front-door RTMR3 replays from a node launch file the chain certifies and {} measured policies.{tcb}",
            ta.build.version,
            chain.hashes.len(),
            front_door.measured_policies.len(),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;

    // Captured together on 2026-12-21 from api.confidential.ai.
    const LOG_GZ: &[u8] = include_bytes!("../tests/fixtures/c8s/chain-log-2026-12-21.json.gz");
    const CA_EVIDENCE: &[u8] = include_bytes!("../tests/fixtures/c8s/ca-evidence-2026-12-21.json");
    const ATTEST_LB: &[u8] = include_bytes!("../tests/fixtures/c8s/attest-lb-2026-12-21.json");
    const TA_MANIFEST: &[u8] = include_bytes!("../tests/fixtures/c8s/ta-manifest-v0.137.4.json");
    const STATEMENT: &[u8] = include_bytes!("../tests/fixtures/c8s/guest-statement-v0.137.4.json");
    const ROUTES: &[u8] = include_bytes!("../tests/fixtures/c8s/routes-2026-12-21.json");

    fn log_entries() -> Vec<WireEntry> {
        let mut raw = Vec::new();
        GzDecoder::new(LOG_GZ).read_to_end(&mut raw).unwrap();
        page_entries(&raw).unwrap()
    }

    /// The registers of a raw TDX v4 quote (header 48 bytes, then the TD report).
    fn registers(quote: &[u8]) -> [String; 5] {
        let r = &quote[48..];
        [
            &r[136..184],
            &r[376..424],
            &r[424..472],
            &r[472..520],
            &r[520..584],
        ]
        .map(hex::encode)
    }

    fn ta_quote() -> (CaEvidence, [String; 5]) {
        let ev: CaEvidence = serde_json::from_slice(CA_EVIDENCE).unwrap();
        let regs = registers(&ev.quote().unwrap());
        (ev, regs)
    }

    fn quote_registers(r: &[String; 5]) -> QuoteRegisters<'_> {
        QuoteRegisters {
            mrtd: &r[0],
            rtmr1: &r[1],
            rtmr2: &r[2],
            rtmr3: &r[3],
            report_data: &r[4],
        }
    }

    fn front_door() -> (serde_json::Value, [String; 5]) {
        let lb: serde_json::Value = serde_json::from_slice(ATTEST_LB).unwrap();
        let regs = registers(
            &B64.decode(lb["evidence"]["quote"].as_str().unwrap())
                .unwrap(),
        );
        (lb, regs)
    }

    #[test]
    fn the_published_chain_verifies_from_its_genesis() {
        let chain = verify_chain(&log_entries()).unwrap();
        assert_eq!(chain.hashes.len(), 28);
        assert_eq!(chain.operator_keys.len(), 1);
        assert_eq!(chain.accepted.len(), 1);
        assert_eq!(chain.nodes.len(), 1);

        let mut entries = log_entries();
        let mut body = B64.decode(&entries[4].body).unwrap();
        let at = body.len() - 3;
        body[at] ^= 1;
        entries[4].body = B64.encode(body);
        assert!(verify_chain(&entries).is_err());
        let mut entries = log_entries();
        entries.remove(3);
        assert!(verify_chain(&entries)
            .unwrap_err()
            .contains("does not follow"));
    }

    #[test]
    fn the_trust_authority_binds_the_operator_key_that_signs_the_chain() {
        let chain = verify_chain(&log_entries()).unwrap();
        let (ev, regs) = ta_quote();
        let release = manifest_tdx_image(TA_MANIFEST).unwrap();
        let now = ev.issued_at + 60;
        let ta =
            check_trust_authority(&chain, &ev, &quote_registers(&regs), &release, now).unwrap();
        assert_eq!(ta.keys, chain.operator_keys);
        assert_eq!(ta.build.version, "v0.137.4");

        assert!(check_trust_authority(
            &chain,
            &ev,
            &quote_registers(&regs),
            &release,
            ev.issued_at + 31 * 60
        )
        .is_err());
        let mut other = release.clone();
        other.rtmr2 = "00".repeat(48);
        assert!(check_trust_authority(&chain, &ev, &quote_registers(&regs), &other, now).is_err());
        for i in [3, 4] {
            let mut bad = regs.clone();
            bad[i] = "00".repeat(if i == 3 { 48 } else { 64 });
            assert!(
                check_trust_authority(&chain, &ev, &quote_registers(&bad), &release, now).is_err()
            );
        }
    }

    #[test]
    fn the_front_door_rtmr3_replays_from_the_chain_and_its_measured_policies() {
        let chain = verify_chain(&log_entries()).unwrap();
        let (ev, ta_regs) = ta_quote();
        let release = manifest_tdx_image(TA_MANIFEST).unwrap();
        let ta = check_trust_authority(
            &chain,
            &ev,
            &quote_registers(&ta_regs),
            &release,
            ev.issued_at,
        )
        .unwrap();
        let (lb, r) = front_door();
        let policies: Vec<String> =
            serde_json::from_value(lb["measured_policies"].clone()).unwrap();
        assert_eq!(policies.len(), 13);
        let mesh_ca = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(
                lb["identity_proof"]["mesh_ca_sha256"]
                    .as_str()
                    .unwrap()
                    .trim_end_matches('='),
            )
            .unwrap();
        let fd = |policies: &[String], rtmr3: &str| {
            check_front_door(
                &chain,
                &ta.ca_cert_der,
                &FrontDoor {
                    mrtd: &r[0],
                    rtmr1: &r[1],
                    rtmr2: &r[2],
                    rtmr3,
                    mesh_ca_sha256: &mesh_ca,
                    measured_policies: policies,
                },
            )
        };
        fd(&policies, &r[3]).unwrap();
        assert!(fd(&policies[..12], &r[3]).is_err());
        let rtmr2 = r[2].clone();
        assert!(fd(&policies, &rtmr2).is_err());
    }

    #[test]
    fn the_signed_statement_names_the_ta_manifest_by_digest() {
        let (digest, repo) = statement_ta_manifest(STATEMENT, "v0.137.4").unwrap();
        assert_eq!(
            digest,
            format!("sha256:{}", hex::encode(Sha256::digest(TA_MANIFEST)))
        );
        assert_eq!(repo, "confidential-dot-ai/guests/trust-authority");
        assert!(statement_ta_manifest(STATEMENT, "v0.137.5").is_err());
        assert_eq!(
            image_publish_identity(),
            "https://github.com/confidential-dot-ai/confidential-kubernetes/.github/workflows/c8s-image-publish.yml@refs/heads/main"
        );
    }

    #[test]
    fn the_routes_token_is_signed_by_the_trust_authority_bound_key() {
        use crate::c8s::{verify_routes_token, verify_routes_token_bound, RoutesToken};
        let chain = verify_chain(&log_entries()).unwrap();
        let (ev, regs) = ta_quote();
        let release = manifest_tdx_image(TA_MANIFEST).unwrap();
        let ta =
            check_trust_authority(&chain, &ev, &quote_registers(&regs), &release, ev.issued_at)
                .unwrap();
        let routes: serde_json::Value = serde_json::from_slice(ROUTES).unwrap();
        let manifest = B64.decode(routes["manifest"].as_str().unwrap()).unwrap();
        let token = routes["token"].as_str().unwrap();
        let trusted = |spki: &[u8]| ta.keys.iter().any(|key| key == spki);
        let expected = hex::encode(Sha256::digest(&ta.keys[0]));
        assert_eq!(
            verify_routes_token_bound(token, &manifest, &trusted, "bound", "unbound"),
            RoutesToken::OperatorBound {
                operator_key_sha256: expected
            }
        );
        let (_, fd) = front_door();
        assert!(matches!(
            verify_routes_token(token, &manifest, &fd[3]),
            RoutesToken::Unbound(_)
        ));
        let untrusted = |_: &[u8]| false;
        assert!(matches!(
            verify_routes_token_bound(token, &manifest, &untrusted, "bound", "unbound"),
            RoutesToken::Unbound(_)
        ));
    }
}
