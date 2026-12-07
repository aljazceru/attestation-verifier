//! End-to-end tests for the `attestation-verifier` binary. Each child gets dead proxy variables
//! and no provider credentials, so no test reaches the network or a real database.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const DEAD_PROXY: &str = "http://127.0.0.1:9";

const CLEARED_ENV: &[&str] = &[
    "TINFOIL_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "TINFOIL_BILLABLE_PROBES",
    "NEAR_API_KEY",
    "CHUTES_API_KEY",
    "CHUTES_VERIFY_CONCURRENCY",
    "PRIVATEMODE_API_KEY",
    "PRIVATEMODE_RECORD_ATTEST",
    "NANOGPT_API_KEY",
    "PREM_API_KEY",
    "ATTESTATION_DB_PATH",
    "ATTESTATION_CHECK_TIMEOUT_SECS",
    "PCCS_URL",
];

const PROXY_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "attestation-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn verifier() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_attestation-verifier"));
    for var in CLEARED_ENV {
        command.env_remove(var);
    }
    for var in ["NO_PROXY", "no_proxy"] {
        command.env_remove(var);
    }
    for var in PROXY_VARS {
        command.env(var, DEAD_PROXY);
    }
    command
}

fn output_text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn attestation_schema(path: &Path) -> Vec<(String, String, Option<String>)> {
    let conn = rusqlite::Connection::open(path).expect("open database");
    let mut stmt = conn
        .prepare(
            "SELECT type, name, sql FROM sqlite_master
             WHERE name LIKE 'attestation_%' OR name LIKE 'idx_attestation_%'
             ORDER BY type, name",
        )
        .expect("prepare schema query");
    stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })
    .expect("query schema")
    .collect::<rusqlite::Result<Vec<_>>>()
    .expect("collect schema")
}

fn table_exists(path: &Path, table: &str) -> bool {
    let conn = rusqlite::Connection::open(path).expect("open database");
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [table],
        |row| row.get::<_, i64>(0),
    )
    .expect("table lookup")
        == 1
}

#[test]
fn run_with_nothing_enabled_exits_nonzero_and_explains() {
    let dir = temp_dir("empty-run");
    let db = dir.join("attestation.sqlite3");
    let output = verifier()
        .args(["run", "--database"])
        .arg(&db)
        .output()
        .expect("run binary");
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("provider enable"), "{text}");
    assert!(!db.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enable_unknown_slug_fails_and_lists_known() {
    let dir = temp_dir("enable-unknown");
    let db = dir.join("attestation.sqlite3");

    let migrated = verifier()
        .args(["migrate", "--database"])
        .arg(&db)
        .output()
        .expect("migrate binary");
    assert_eq!(
        migrated.status.code(),
        Some(0),
        "{}",
        output_text(&migrated)
    );

    let output = verifier()
        .args(["provider", "enable", "not-a-provider", "--database"])
        .arg(&db)
        .output()
        .expect("provider enable binary");
    let text = output_text(&output);
    assert_ne!(output.status.code(), Some(0), "{text}");
    assert!(text.contains("tinfoil"), "{text}");
    assert!(text.contains("privatemode"), "{text}");

    let output = verifier()
        .args([
            "provider",
            "enable",
            "tinfoil",
            "not-a-provider",
            "--database",
        ])
        .arg(&db)
        .output()
        .expect("provider enable binary");
    assert_ne!(output.status.code(), Some(0), "{}", output_text(&output));

    let conn = rusqlite::Connection::open(&db).expect("open database");
    let enabled: i64 = conn
        .query_row("SELECT COUNT(*) FROM verifier_enabled", [], |row| {
            row.get(0)
        })
        .expect("count verifier_enabled");
    assert_eq!(enabled, 0, "a rejected enable must not write rows");
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn existing_database_without_enabled_table_still_runs_only() {
    let dir = temp_dir("legacy-db");
    let migrated_db = dir.join("migrated.sqlite3");
    let site_db = dir.join("site.sqlite3");

    let migrated = verifier()
        .args(["migrate", "--database"])
        .arg(&migrated_db)
        .output()
        .expect("migrate binary");
    assert_eq!(
        migrated.status.code(),
        Some(0),
        "{}",
        output_text(&migrated)
    );
    std::fs::copy(&migrated_db, &site_db).expect("copy database");
    {
        let conn = rusqlite::Connection::open(&site_db).expect("open copy");
        conn.execute_batch("DROP TABLE verifier_enabled;")
            .expect("drop verifier_enabled");
    }
    let schema_before = attestation_schema(&site_db);
    assert_eq!(
        schema_before
            .iter()
            .filter(|(kind, _, _)| kind == "table")
            .count(),
        7,
        "expected the seven attestation_* tables: {schema_before:?}"
    );
    assert!(!table_exists(&site_db, "verifier_enabled"));

    let output = verifier()
        .args(["providers", "--json", "--database"])
        .arg(&site_db)
        .output()
        .expect("providers binary");
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("providers JSON");
    let providers = payload["providers"]
        .as_array()
        .expect("providers array");
    assert_eq!(
        providers.len(),
        attestation_verifier::providers::PROVIDERS.len()
    );
    for provider in providers {
        assert_eq!(provider["enabled"], false, "{provider}");
    }
    assert!(!table_exists(&site_db, "verifier_enabled"));

    let output = verifier()
        .args(["run", "--only", "chutes", "--database"])
        .arg(&site_db)
        .output()
        .expect("run binary");
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert_eq!(attestation_schema(&site_db), schema_before);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn enabled_provider_missing_key_is_reported_and_others_still_run() {
    let dir = temp_dir("missing-key");
    let db = dir.join("attestation.sqlite3");

    for args in [
        vec!["migrate", "--database"],
        vec!["provider", "enable", "privatemode", "maple", "--database"],
    ] {
        let output = verifier().args(&args).arg(&db).output().expect("cli");
        assert_eq!(output.status.code(), Some(0), "{}", output_text(&output));
    }

    let output = verifier()
        .args(["run", "--database"])
        .arg(&db)
        .output()
        .expect("run binary");
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");

    let conn = rusqlite::Connection::open(&db).expect("open database");
    let (status, error): (String, Option<String>) = conn
        .query_row(
            "SELECT status, error FROM attestation_provider_attempts
             WHERE provider = 'privatemode'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("privatemode attempt row");
    assert_eq!(status, "failed");
    let error = error.expect("privatemode attempt error");
    assert!(error.contains("PRIVATEMODE_API_KEY"), "{error}");
    let maple_checks: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM attestation_checks WHERE provider = 'maple'",
            [],
            |row| row.get(0),
        )
        .expect("count maple checks");
    assert_eq!(maple_checks, 1);
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
}
