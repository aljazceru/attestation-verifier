use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

fn main() {
    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let workspace_root = manifest_dir
        .parent()
        .and_then(|path| path.parent())
        .expect("attestation-verifier must be two directories below the workspace root");
    let providers_dir = workspace_root.join("crates/attestation-providers");
    let lockfile = workspace_root.join("Cargo.lock");
    let mut inputs = vec![
        manifest_dir.join("Cargo.toml"),
        providers_dir.join("Cargo.toml"),
        lockfile.clone(),
    ];
    collect_source_files(&manifest_dir.join("src"), &mut inputs);
    collect_source_files(&providers_dir.join("src"), &mut inputs);
    collect_source_files(&manifest_dir.join("policies"), &mut inputs);
    inputs.sort();

    let mut source_hasher = Sha256::new();
    for path in &inputs {
        println!("cargo:rerun-if-changed={}", path.display());
        let relative = path.strip_prefix(workspace_root).unwrap_or(path);
        let bytes = fs::read(path).unwrap_or_default();
        source_hasher.update(relative.to_string_lossy().as_bytes());
        source_hasher.update((bytes.len() as u64).to_be_bytes());
        source_hasher.update(&bytes);
    }

    let lock_bytes = fs::read(&lockfile).unwrap_or_default();
    let git_commit = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(workspace_root)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_default();

    println!(
        "cargo:rustc-env=VERIFIER_SOURCE_HASH={}",
        hex::encode(source_hasher.finalize())
    );
    println!(
        "cargo:rustc-env=VERIFIER_CARGO_LOCK_HASH={}",
        hex::encode(Sha256::digest(lock_bytes))
    );
    println!("cargo:rustc-env=VERIFIER_GIT_COMMIT={git_commit}");
}

/// Collects every file, not only Rust sources: `include_str!` can compile any of them in.
fn collect_source_files(directory: &Path, output: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_source_files(&path, output);
        } else {
            output.push(path);
        }
    }
}
