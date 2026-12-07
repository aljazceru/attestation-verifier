//! The shape of the public API: no function is named after the caller it was
//! written for, and a value that more than one module needs is defined once.

use std::path::{Path, PathBuf};

fn sources() -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let source = std::fs::read_to_string(&path).unwrap();
            (path.display().to_string(), source)
        })
        .collect()
}

fn public_fn_name(line: &str) -> Option<&str> {
    let text = line.trim_start().strip_prefix("pub")?.trim_start();
    let text = text.strip_prefix("(crate)").unwrap_or(text).trim_start();
    let text = text.strip_prefix("const ").unwrap_or(text);
    let text = text.strip_prefix("async ").unwrap_or(text);
    let text = text.strip_prefix("unsafe ").unwrap_or(text);
    let text = text.strip_prefix("fn ")?.trim_start();
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .filter(|name| !name.is_empty())
}

fn pub_consts() -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (path, source) in sources() {
        let mut rest = source.as_str();
        while let Some((_, after)) = rest.split_once("pub const ") {
            let (declaration, next) = after.split_once(';').unwrap_or((after, ""));
            rest = next;
            if let Some((left, value)) = declaration.split_once('=') {
                let name = left.split(':').next().unwrap_or("").trim();
                out.push((path.clone(), name.to_owned(), value.trim().to_owned()));
            }
        }
    }
    out
}

#[test]
fn no_caller_named_twins() {
    let twins: Vec<String> = sources()
        .iter()
        .flat_map(|(path, source)| {
            source
                .lines()
                .enumerate()
                .filter_map(move |(index, line)| {
                    let name = public_fn_name(line)?;
                    let stem = ["_sdk", "_monitor", "_relaxed"]
                        .iter()
                        .find_map(|suffix| name.strip_suffix(suffix))?;
                    (!stem.is_empty()).then(|| format!("{path}:{}: {name}", index + 1))
                })
        })
        .collect();
    assert!(twins.is_empty(), "functions named after a caller:\n{}", twins.join("\n"));
}

#[test]
fn shared_constants_defined_once() {
    assert_eq!(attestation_core::tdx::MIN_QUOTE_BYTES, 48);
    assert_eq!(attestation_core::snp::REPORT_BYTES, 1184);
    assert_eq!(
        attestation_core::tinfoil::TDX_GUEST_V2_FORMAT,
        "https://tinfoil.sh/predicate/tdx-guest/v2"
    );
    assert_eq!(
        attestation_core::tinfoil::SEV_SNP_GUEST_V2_FORMAT,
        "https://tinfoil.sh/predicate/sev-snp-guest/v2"
    );
    let shared: [(&str, fn(&str, &str) -> bool); 4] = [
        (
            "the minimum size of a TDX quote",
            |name, value| {
                value == "48"
                    && ((name.contains("TDX") && name.contains("QUOTE") && name.ends_with("BYTES"))
                        || name == "MIN_QUOTE_BYTES")
            },
        ),
        (
            "the size of an SEV-SNP report",
            |name, value| {
                value == "1184" && ((name.contains("SNP") && name.contains("REPORT")) || name == "REPORT_BYTES")
            },
        ),
        ("the tdx-guest/v2 format URL", |_, value| {
            value.contains("\"https://tinfoil.sh/predicate/tdx-guest/v2\"")
        }),
        ("the sev-snp-guest/v2 format URL", |_, value| {
            value.contains("\"https://tinfoil.sh/predicate/sev-snp-guest/v2\"")
        }),
    ];
    let consts = pub_consts();
    for (what, carries) in shared {
        let definitions: Vec<String> = consts
            .iter()
            .filter(|(_, name, value)| carries(name, value))
            .map(|(path, name, _)| format!("{path}: {name}"))
            .collect();
        assert!(
            definitions.len() <= 1,
            "{what} is defined more than once:\n{}",
            definitions.join("\n")
        );
    }
}
