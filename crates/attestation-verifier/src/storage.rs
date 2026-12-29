//! SQLite persistence for attestation run history.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::runner::{CheckResult, RunResults};

const STORAGE_SCHEMA_VERSION: i64 = 2;

const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(5000);

fn open_connection(database_path: &Path) -> Result<Connection> {
    let conn = Connection::open(database_path)
        .with_context(|| format!("opening SQLite database {}", database_path.display()))?;
    conn.busy_timeout(BUSY_TIMEOUT)
        .context("setting SQLite busy_timeout")?;
    Ok(conn)
}

/// Hold this lock for the whole producer lifecycle. The lock file is never unlinked: that would
/// let another writer lock a different inode while the first process still runs.
pub fn acquire_writer(database_path: &Path) -> Result<std::fs::File> {
    if let Some(parent) = database_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let path = if database_path.exists() {
        database_path.canonicalize()?
    } else {
        database_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()?
            .join(
                database_path
                    .file_name()
                    .context("database filename missing")?,
            )
    };
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_extension("writer.lock"))?;
    lock.try_lock()
        .context("another attestation writer holds the database lock")?;
    Ok(lock)
}

/// Call only while holding the writer lock; a run still marked running is closed as aborted.
pub fn begin_run(database_path: &Path, run: &RunResults) -> Result<i64> {
    if let Some(parent) = database_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut conn = open_connection(database_path)?;
    init_schema(&conn)?;
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE attestation_provider_attempts SET status = 'aborted', completed_at = ?1,
         error = COALESCE(error, 'Previous writer exited before completing this attempt')
         WHERE completed_at = '' AND status IN ('running', 'aborted')",
        [&run.started_at],
    )?;
    tx.execute(
        "UPDATE attestation_runs SET status = 'aborted', completed_at = ?1 WHERE status = 'running'",
        [&run.started_at],
    )?;
    tx.execute(
        "INSERT INTO attestation_runs (
            completed_at, summary_total, summary_verified, summary_partial,
            summary_failed, summary_unreachable, verifier_version, policy_hash,
            target_set_hash, snapshot_json, schema_version, started_at, status,
            policy_json, targets_json, verifier_build_json
        ) VALUES ('', 0, 0, 0, 0, 0, ?1, ?2, ?3, ?4, ?5, ?6, 'running', ?7, ?8, ?9)",
        params![
            run.verifier_version,
            run.policy_hash,
            run.target_set_hash,
            serde_json::to_string(run)?,
            STORAGE_SCHEMA_VERSION,
            run.started_at,
            serde_json::to_string(&run.policy)?,
            serde_json::to_string(&run.targets)?,
            serde_json::to_string(&run.verifier_build)?
        ],
    )?;
    let id = tx.last_insert_rowid();
    tx.commit()?;
    Ok(id)
}

pub fn update_run_context(database_path: &Path, run_id: i64, run: &RunResults) -> Result<()> {
    let conn = open_connection(database_path)?;
    anyhow::ensure!(conn.execute(
        "UPDATE attestation_runs SET target_set_hash = ?1, targets_json = ?2, snapshot_json = ?3
         WHERE id = ?4 AND status = 'running'",
        params![run.target_set_hash, serde_json::to_string(&run.targets)?,
            serde_json::to_string(run)?, run_id],
    )? == 1, "cannot update an absent or terminal run");
    Ok(())
}

pub fn finalize_run(database_path: &Path, run_id: i64, run: &RunResults) -> Result<()> {
    let mut conn = open_connection(database_path)
        .with_context(|| format!("opening SQLite database {}", database_path.display()))?;
    init_schema(&conn)?;
    let tx = conn
        .transaction()
        .context("starting attestation finalize transaction")?;

    // Only sealed runs link into the digest chain; an unsealed row must never be a previous link.
    let previous_run_digest = tx
        .query_row(
            "SELECT run_digest FROM attestation_runs
             WHERE run_digest <> '' AND id < ?1 AND status = 'complete'
             ORDER BY id DESC LIMIT 1",
            [run_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or_default();
    let snapshot_json = serde_json::to_string(run).context("serializing attestation run")?;
    let policy_json = serde_json::to_string(&run.policy).context("serializing policy")?;
    let targets_json = serde_json::to_string(&run.targets).context("serializing targets")?;
    let verifier_build_json =
        serde_json::to_string(&run.verifier_build).context("serializing verifier build")?;
    let run_digest = digest_parts(&[
        previous_run_digest.as_bytes(),
        run.started_at.as_bytes(),
        run.last_run.as_bytes(),
        run.verifier_version.as_bytes(),
        run.policy_hash.as_bytes(),
        run.target_set_hash.as_bytes(),
        snapshot_json.as_bytes(),
    ]);

    let updated = tx
        .execute(
            "UPDATE attestation_runs SET
            completed_at = ?1, summary_total = ?2, summary_verified = ?3,
            summary_partial = ?4, summary_failed = ?5, summary_unreachable = ?6,
            verifier_version = ?7, policy_hash = ?8, target_set_hash = ?9,
            snapshot_json = ?10, schema_version = ?11, started_at = ?12,
            policy_json = ?13, targets_json = ?14, previous_run_digest = ?15,
            run_digest = ?16, verifier_build_json = ?17, status = 'complete'
         WHERE id = ?18 AND status = 'running'",
            params![
                run.last_run,
                run.summary.total as i64,
                run.summary.verified as i64,
                run.summary.partial as i64,
                run.summary.failed as i64,
                run.summary.unreachable as i64,
                &run.verifier_version,
                &run.policy_hash,
                &run.target_set_hash,
                snapshot_json,
                STORAGE_SCHEMA_VERSION,
                &run.started_at,
                policy_json,
                targets_json,
                previous_run_digest,
                run_digest,
                verifier_build_json,
                run_id,
            ],
        )
        .context("finalizing attestation run")?;
    anyhow::ensure!(updated == 1, "cannot finalize an absent or terminal run");
    write_run_checks(&tx, run_id, run)?;
    let persisted: i64 = tx.query_row(
        "SELECT COUNT(*) FROM attestation_checks WHERE run_id = ?1",
        [run_id],
        |row| row.get(0),
    )?;
    anyhow::ensure!(
        persisted == run.checks.len() as i64,
        "snapshot omits persisted check results"
    );
    tx.commit().context("committing attestation run finalize")?;
    Ok(())
}

pub fn previous_expected_targets(
    database_path: &Path,
    run_id: i64,
    provider: &str,
) -> Result<Vec<String>> {
    let conn = open_connection(database_path)?;
    let json: Option<String> = conn
        .query_row(
            "SELECT expected_target_ids_json FROM attestation_provider_attempts
         WHERE provider = ?1 AND run_id < ?2 AND status = 'complete'
           AND discovery_status IN ('complete', 'intentional-empty')
         ORDER BY run_id DESC LIMIT 1",
            params![provider, run_id],
            |row| row.get(0),
        )
        .optional()?;
    match json {
        Some(json) => {
            anyhow::ensure!(
                json.len() <= 1024 * 1024,
                "expected coverage ledger exceeds its read bound"
            );
            Ok(serde_json::from_str(&json)?)
        }
        None => Ok(Vec::new()),
    }
}

/// Unfinished discovery only adds to last-known coverage; it cannot drop targets by finding fewer.
pub fn record_progress(
    database_path: &Path,
    run_id: i64,
    attempt: &mut crate::runner::ProviderAttempt,
    completed: Option<(&CheckResult, &crate::runner::RecordedTarget)>,
) -> Result<()> {
    let mut conn = open_connection(database_path)?;
    let tx = conn.transaction()?;
    let status: String = tx.query_row(
        "SELECT status FROM attestation_runs WHERE id = ?1",
        [run_id],
        |row| row.get(0),
    )?;
    anyhow::ensure!(status == "running", "cannot append to a terminal run");
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT started_at, expected_target_ids_json FROM attestation_provider_attempts
         WHERE run_id = ?1 AND provider = ?2",
            params![run_id, attempt.provider],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((started_at, _)) = &existing {
        if attempt.started_at != *started_at {
            attempt.started_at.clone_from(started_at);
        }
    }
    if matches!(
        attempt.discovery_status.as_str(),
        "running" | "failed" | "partial"
    ) {
        let previous = if let Some((_, json)) = existing {
            Some(json)
        } else {
            tx.query_row(
                "SELECT expected_target_ids_json FROM attestation_provider_attempts
                 WHERE provider = ?1 AND run_id < ?2 AND status = 'complete'
                   AND discovery_status IN ('complete', 'intentional-empty')
                 ORDER BY run_id DESC LIMIT 1",
                params![attempt.provider, run_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        };
        if let Some(json) = previous {
            anyhow::ensure!(
                json.len() <= 1024 * 1024,
                "expected coverage ledger exceeds its read bound"
            );
            let previous: Vec<String> = serde_json::from_str(&json)?;
            let mut ids = attempt
                .expected_target_ids
                .iter()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>();
            ids.extend(previous);
            attempt.expected_target_ids = ids.into_iter().collect();
        }
    }
    if let Some((check, target)) = completed {
        anyhow::ensure!(
            check.provider == attempt.provider
                && target.provider == check.provider
                && target.id == check.id
                && attempt.attempted_target_ids.contains(&check.id)
                && attempt.completed_target_ids.contains(&check.id),
            "check completion does not match its attempted target"
        );
        let inserted = write_check(&tx, run_id, check, Some(target))?;
        if inserted {
            tx.execute(
                "UPDATE attestation_runs SET summary_total = summary_total + 1,
                 summary_verified = summary_verified + ?1, summary_partial = summary_partial + ?2,
                 summary_failed = summary_failed + ?3, summary_unreachable = summary_unreachable + ?4
                 WHERE id = ?5",
                params![(check.status == "verified") as i64, (check.status == "partial") as i64,
                    (check.status == "failed") as i64, (check.status == "unreachable") as i64, run_id],
            )?;
        }
    }
    tx.execute(
        "INSERT INTO attestation_provider_attempts (
            run_id, provider, status, discovery_status, started_at, completed_at,
            discovered_target_ids_json, expected_target_ids_json, attempted_target_ids_json,
            completed_target_ids_json, exclusions_json, error
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
        ON CONFLICT(run_id, provider) DO UPDATE SET
            status = excluded.status, discovery_status = excluded.discovery_status,
            completed_at = excluded.completed_at,
            discovered_target_ids_json = excluded.discovered_target_ids_json,
            expected_target_ids_json = excluded.expected_target_ids_json,
            attempted_target_ids_json = excluded.attempted_target_ids_json,
            completed_target_ids_json = excluded.completed_target_ids_json,
            exclusions_json = excluded.exclusions_json, error = excluded.error",
        params![
            run_id,
            attempt.provider,
            attempt.status,
            attempt.discovery_status,
            attempt.started_at,
            attempt.completed_at,
            serde_json::to_string(&attempt.discovered_target_ids)?,
            serde_json::to_string(&attempt.expected_target_ids)?,
            serde_json::to_string(&attempt.attempted_target_ids)?,
            serde_json::to_string(&attempt.completed_target_ids)?,
            serde_json::to_string(&attempt.exclusions)?,
            attempt.error
        ],
    )?;
    tx.commit()?;
    Ok(())
}

fn write_run_checks(tx: &rusqlite::Transaction<'_>, run_id: i64, run: &RunResults) -> Result<()> {
    let targets = run
        .targets
        .iter()
        .map(|target| ((target.provider.as_str(), target.id.as_str()), target))
        .collect::<BTreeMap<_, _>>();
    for check in &run.checks {
        write_check(
            tx,
            run_id,
            check,
            targets
                .get(&(check.provider.as_str(), check.id.as_str()))
                .copied(),
        )?;
    }
    Ok(())
}

fn write_check(
    tx: &rusqlite::Transaction<'_>,
    run_id: i64,
    check: &CheckResult,
    target: Option<&crate::runner::RecordedTarget>,
) -> Result<bool> {
    let result_json = serde_json::to_string(check)?;
    let result_digest = hex::encode(Sha256::digest(result_json.as_bytes()));
    let target_json = target
        .map(serde_json::to_string)
        .transpose()?
        .unwrap_or_else(|| "{}".to_string());
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT result_digest, target_json FROM attestation_checks
         WHERE run_id = ?1 AND provider = ?2 AND check_id = ?3 LIMIT 1",
            params![run_id, check.provider, check.id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((digest, recorded_target)) = existing {
        anyhow::ensure!(
            digest == result_digest && recorded_target == target_json,
            "completed attestation results are immutable"
        );
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO attestation_checks (
            run_id, provider, check_id, label, status, checked_at,
            latency_ms, error, result_json, model, trust_tier,
            route_binding, parsed_evidence_digest, result_digest,
            target_json, artifact_count
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            run_id,
            check.provider,
            check.id,
            check.label,
            check.status,
            check.ts,
            check.latency_ms as i64,
            check.error,
            result_json,
            check.model,
            check.trust_tier,
            check.route.route_binding,
            check.evidence_meta.parsed_evidence_digest,
            result_digest,
            target_json,
            check.evidence_artifacts.len() as i64
        ],
    )?;
    let check_row_id = tx.last_insert_rowid();
    write_check_indexes(tx, check_row_id, check)?;
    write_check_artifacts(tx, check_row_id, check)?;
    Ok(true)
}

pub fn migrate_database(database_path: &Path) -> Result<()> {
    if let Some(parent) = database_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating database directory {}", parent.display()))?;
    }
    let conn = open_connection(database_path)
        .with_context(|| format!("opening SQLite database {}", database_path.display()))?;
    init_schema(&conn)
}

pub fn enabled_slugs(database_path: &Path) -> Result<std::collections::BTreeSet<String>> {
    if !database_path.exists() {
        return Ok(std::collections::BTreeSet::new());
    }
    let conn = open_connection(database_path)?;
    let table_exists: bool = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'verifier_enabled'",
        [],
        |row| row.get::<_, i64>(0),
    )? > 0;
    if !table_exists {
        return Ok(std::collections::BTreeSet::new());
    }
    let mut stmt = conn.prepare("SELECT slug FROM verifier_enabled ORDER BY slug")?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut slugs = std::collections::BTreeSet::new();
    for slug in rows {
        slugs.insert(slug?);
    }
    Ok(slugs)
}

/// Does not take the writer lock: this is one short transaction on one table.
pub fn set_provider_enabled(
    database_path: &Path,
    slug: &str,
    enabled: bool,
    note: Option<&str>,
) -> Result<()> {
    if let Some(parent) = database_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating database directory {}", parent.display()))?;
    }
    let conn = open_connection(database_path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS verifier_enabled (
            slug       TEXT PRIMARY KEY,
            enabled_at TEXT NOT NULL,
            note       TEXT
        );",
    )
    .context("creating verifier_enabled table")?;
    if enabled {
        conn.execute(
            "INSERT INTO verifier_enabled (slug, enabled_at, note) VALUES (?1, ?2, ?3)
             ON CONFLICT(slug) DO UPDATE SET
                enabled_at = excluded.enabled_at,
                note = excluded.note",
            params![slug, chrono::Utc::now().to_rfc3339(), note],
        )
        .context("enabling provider")?;
    } else {
        conn.execute("DELETE FROM verifier_enabled WHERE slug = ?1", [slug])
            .context("disabling provider")?;
    }
    Ok(())
}

fn write_check_indexes(
    tx: &rusqlite::Transaction<'_>,
    check_row_id: i64,
    check: &CheckResult,
) -> Result<()> {
    for (role, party) in [
        ("router", check.route.router.as_ref()),
        ("workload-operator", check.route.workload_operator.as_ref()),
        ("tee-platform", check.route.tee_platform.as_ref()),
        ("cloud-host", check.route.cloud_host.as_ref()),
    ] {
        let Some(party) = party else { continue };
        tx.execute(
            "INSERT INTO attestation_route_edges
             (check_row_id, role, organization, confidence, evidence)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                check_row_id,
                role,
                &party.organization,
                &party.confidence,
                &party.evidence,
            ],
        )
        .context("inserting attestation route edge")?;
    }

    for (gate_name, gate) in [
        ("hardware", &check.gates.hardware),
        ("tcb", &check.gates.tcb),
        ("freshness", &check.gates.freshness),
        ("channel", &check.gates.channel),
        ("workload", &check.gates.workload),
        ("source-provenance", &check.gates.source_provenance),
        ("route", &check.gates.route),
    ] {
        let state = serde_json::to_value(&gate.state)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| "not-proven".to_string());
        tx.execute(
            "INSERT INTO attestation_gate_results
             (check_row_id, gate_name, state, detail) VALUES (?1, ?2, ?3, ?4)",
            params![check_row_id, gate_name, state, gate.detail.as_deref()],
        )
        .context("inserting attestation gate result")?;
    }
    Ok(())
}

fn write_check_artifacts(
    tx: &rusqlite::Transaction<'_>,
    check_row_id: i64,
    check: &CheckResult,
) -> Result<()> {
    for artifact in &check.evidence_artifacts {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&artifact.content)
            .context("compressing attestation artifact")?;
        let compressed = encoder.finish().context("finishing artifact compression")?;
        tx.execute(
            "INSERT OR IGNORE INTO attestation_artifacts
             (sha256, media_type, encoding, size_bytes, content_encoding, content)
             VALUES (?1, ?2, ?3, ?4, 'gzip', ?5)",
            params![
                &artifact.sha256,
                &artifact.media_type,
                &artifact.encoding,
                artifact.size_bytes as i64,
                compressed,
            ],
        )
        .context("inserting attestation artifact")?;
        let metadata_json =
            serde_json::to_string(&artifact.metadata).context("serializing artifact metadata")?;
        tx.execute(
            "INSERT OR IGNORE INTO attestation_check_artifacts
             (check_row_id, artifact_sha256, kind, source_url, collected_at, metadata_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                check_row_id,
                &artifact.sha256,
                &artifact.kind,
                artifact.source_url.as_deref().unwrap_or(""),
                &artifact.collected_at,
                metadata_json,
            ],
        )
        .context("linking attestation artifact")?;
    }
    Ok(())
}

fn digest_parts(parts: &[&[u8]]) -> String {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    hex::encode(digest.finalize())
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        PRAGMA foreign_keys = ON;
        PRAGMA journal_mode = WAL;

        CREATE TABLE IF NOT EXISTS attestation_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            completed_at TEXT NOT NULL,
            summary_total INTEGER NOT NULL,
            summary_verified INTEGER NOT NULL,
            summary_partial INTEGER NOT NULL DEFAULT 0,
            summary_failed INTEGER NOT NULL,
            summary_unreachable INTEGER NOT NULL,
            verifier_version TEXT NOT NULL DEFAULT '',
            policy_hash TEXT NOT NULL DEFAULT '',
            target_set_hash TEXT NOT NULL DEFAULT '',
            snapshot_json TEXT NOT NULL,
            schema_version INTEGER NOT NULL DEFAULT 1,
            started_at TEXT NOT NULL DEFAULT '',
            policy_json TEXT NOT NULL DEFAULT '{}',
            targets_json TEXT NOT NULL DEFAULT '[]',
            previous_run_digest TEXT NOT NULL DEFAULT '',
            run_digest TEXT NOT NULL DEFAULT '',
            verifier_build_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );

        CREATE TABLE IF NOT EXISTS attestation_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL REFERENCES attestation_runs(id) ON DELETE CASCADE,
            provider TEXT NOT NULL,
            check_id TEXT NOT NULL,
            label TEXT NOT NULL,
            status TEXT NOT NULL,
            checked_at TEXT NOT NULL,
            latency_ms INTEGER NOT NULL,
            error TEXT,
            result_json TEXT NOT NULL
            ,model TEXT
            ,trust_tier TEXT
            ,route_binding TEXT NOT NULL DEFAULT 'not-verified'
            ,parsed_evidence_digest TEXT NOT NULL DEFAULT ''
            ,result_digest TEXT NOT NULL DEFAULT ''
            ,target_json TEXT NOT NULL DEFAULT '{}'
            ,artifact_count INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS attestation_route_edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            check_row_id INTEGER NOT NULL REFERENCES attestation_checks(id) ON DELETE CASCADE,
            role TEXT NOT NULL,
            organization TEXT NOT NULL,
            confidence TEXT NOT NULL,
            evidence TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS attestation_gate_results (
            check_row_id INTEGER NOT NULL REFERENCES attestation_checks(id) ON DELETE CASCADE,
            gate_name TEXT NOT NULL,
            state TEXT NOT NULL,
            detail TEXT,
            PRIMARY KEY (check_row_id, gate_name)
        );

        CREATE TABLE IF NOT EXISTS attestation_artifacts (
            sha256 TEXT PRIMARY KEY,
            media_type TEXT NOT NULL,
            encoding TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            content_encoding TEXT NOT NULL,
            content BLOB NOT NULL,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );

        CREATE TABLE IF NOT EXISTS attestation_check_artifacts (
            check_row_id INTEGER NOT NULL REFERENCES attestation_checks(id) ON DELETE CASCADE,
            artifact_sha256 TEXT NOT NULL REFERENCES attestation_artifacts(sha256),
            kind TEXT NOT NULL,
            source_url TEXT NOT NULL DEFAULT '',
            collected_at TEXT NOT NULL,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            PRIMARY KEY (check_row_id, artifact_sha256, kind, source_url)
        );

        CREATE TABLE IF NOT EXISTS attestation_provider_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL REFERENCES attestation_runs(id) ON DELETE CASCADE,
            provider TEXT NOT NULL,
            status TEXT NOT NULL,
            discovery_status TEXT NOT NULL DEFAULT 'complete',
            started_at TEXT NOT NULL DEFAULT '',
            completed_at TEXT NOT NULL DEFAULT '',
            discovered_target_ids_json TEXT NOT NULL DEFAULT '[]',
            expected_target_ids_json TEXT NOT NULL DEFAULT '[]',
            attempted_target_ids_json TEXT NOT NULL DEFAULT '[]',
            completed_target_ids_json TEXT NOT NULL DEFAULT '[]',
            exclusions_json TEXT NOT NULL DEFAULT '[]',
            error TEXT,
            UNIQUE(run_id, provider)
        );

        CREATE INDEX IF NOT EXISTS idx_attestation_runs_completed_at
            ON attestation_runs(completed_at DESC);
        CREATE INDEX IF NOT EXISTS idx_attestation_checks_run_provider
            ON attestation_checks(run_id, provider);
        CREATE INDEX IF NOT EXISTS idx_attestation_checks_status
            ON attestation_checks(status);
        CREATE INDEX IF NOT EXISTS idx_attestation_checks_provider_check_run
            ON attestation_checks(provider, check_id, run_id DESC);
        CREATE INDEX IF NOT EXISTS idx_attestation_route_edges_org_role
            ON attestation_route_edges(organization, role);
        CREATE INDEX IF NOT EXISTS idx_attestation_check_artifacts_check
            ON attestation_check_artifacts(check_row_id);
        CREATE INDEX IF NOT EXISTS idx_attestation_provider_attempts_run
            ON attestation_provider_attempts(run_id, provider);
        CREATE INDEX IF NOT EXISTS idx_attestation_provider_attempts_provider_run
            ON attestation_provider_attempts(provider, run_id DESC);

        CREATE TABLE IF NOT EXISTS verifier_enabled (
            slug       TEXT PRIMARY KEY,
            enabled_at TEXT NOT NULL,
            note       TEXT
        );
        ",
    )
    .context("initializing attestation SQLite schema")?;

    if !column_exists(conn, "attestation_runs", "summary_partial")? {
        conn.execute(
            "ALTER TABLE attestation_runs
             ADD COLUMN summary_partial INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .context("adding summary_partial to attestation_runs")?;
    }

    for column in ["verifier_version", "policy_hash", "target_set_hash"] {
        if !column_exists(conn, "attestation_runs", column)? {
            conn.execute(
                &format!(
                    "ALTER TABLE attestation_runs ADD COLUMN {column} TEXT NOT NULL DEFAULT ''"
                ),
                [],
            )
            .with_context(|| format!("adding {column} to attestation_runs"))?;
        }
    }

    for (column, definition) in [
        ("schema_version", "INTEGER NOT NULL DEFAULT 1"),
        ("started_at", "TEXT NOT NULL DEFAULT ''"),
        ("policy_json", "TEXT NOT NULL DEFAULT '{}'"),
        ("targets_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("previous_run_digest", "TEXT NOT NULL DEFAULT ''"),
        ("run_digest", "TEXT NOT NULL DEFAULT ''"),
        ("status", "TEXT NOT NULL DEFAULT 'complete'"),
        ("verifier_build_json", "TEXT NOT NULL DEFAULT '{}'"),
    ] {
        ensure_column(conn, "attestation_runs", column, definition)?;
    }
    for (column, definition) in [
        ("model", "TEXT"),
        ("trust_tier", "TEXT"),
        ("route_binding", "TEXT NOT NULL DEFAULT 'not-verified'"),
        ("parsed_evidence_digest", "TEXT NOT NULL DEFAULT ''"),
        ("result_digest", "TEXT NOT NULL DEFAULT ''"),
        ("target_json", "TEXT NOT NULL DEFAULT '{}'"),
        ("artifact_count", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        ensure_column(conn, "attestation_checks", column, definition)?;
    }

    Ok(())
}

fn ensure_column(conn: &Connection, table: &str, column: &str, definition: &str) -> Result<()> {
    if column_exists(conn, table, column)? {
        return Ok(());
    }
    conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
        [],
    )
    .with_context(|| format!("adding {column} to {table}"))?;
    Ok(())
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .with_context(|| format!("reading {table} schema"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::EvidenceArtifact;
    use crate::policy::Policy;
    use crate::runner::{
        CheckResult, EvidenceMetadata, RecordedTarget, RouteEvidence, RunResults, RunSummary,
        VerificationGates, VerifierBuildMetadata,
    };

    #[test]
    fn provider_enable_disable_round_trip() {
        let path = std::env::temp_dir().join(format!(
            "attestation-enabled-{}-{}.sqlite3",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let _ = std::fs::remove_file(&path);

        assert!(enabled_slugs(&path).unwrap().is_empty());
        assert!(!path.exists());

        set_provider_enabled(&path, "maple", true, Some("trial run")).expect("enable maple");
        let enabled = enabled_slugs(&path).unwrap();
        assert_eq!(enabled.iter().collect::<Vec<_>>(), ["maple"]);

        let conn = Connection::open(&path).unwrap();
        let (enabled_at, note): (String, Option<String>) = conn
            .query_row(
                "SELECT enabled_at, note FROM verifier_enabled WHERE slug = 'maple'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(!enabled_at.is_empty());
        assert_eq!(note.as_deref(), Some("trial run"));

        set_provider_enabled(&path, "maple", false, None).expect("disable maple");
        assert!(enabled_slugs(&path).unwrap().is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn migrate_adds_verifier_enabled_and_preserves_existing_rows() {
        let path = std::env::temp_dir().join(format!(
            "attestation-migrate-{}-{}.sqlite3",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let _ = std::fs::remove_file(&path);

        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE attestation_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    target_set_hash TEXT NOT NULL,
                    targets_json TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    previous_run_hash TEXT NOT NULL DEFAULT '',
                    chain_hash TEXT NOT NULL DEFAULT '',
                    summary_total INTEGER NOT NULL DEFAULT 0,
                    summary_verified INTEGER NOT NULL DEFAULT 0,
                    summary_partial INTEGER NOT NULL DEFAULT 0,
                    summary_failed INTEGER NOT NULL DEFAULT 0,
                    summary_unreachable INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO attestation_runs
                    (started_at, completed_at, status, target_set_hash,
                     targets_json, snapshot_json)
                VALUES ('2024-01-01T00:00:00Z', '2024-01-01T00:01:00Z', 'complete',
                        'hash', '[]', '{}');",
            )
            .unwrap();
        }

        migrate_database(&path).expect("migrate baseline");

        let conn = Connection::open(&path).unwrap();
        let runs: i64 = conn
            .query_row("SELECT COUNT(*) FROM attestation_runs", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(runs, 1);
        let enabled_table: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'verifier_enabled'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(enabled_table, 1);
        for table in [
            "attestation_runs",
            "attestation_checks",
            "attestation_route_edges",
            "attestation_gate_results",
            "attestation_artifacts",
            "attestation_check_artifacts",
            "attestation_provider_attempts",
        ] {
            let exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(exists, 1, "missing table {table}");
        }
        drop(conn);

        assert!(enabled_slugs(&path).unwrap().is_empty());
        set_provider_enabled(&path, "near", true, None).unwrap();
        assert_eq!(
            enabled_slugs(&path).unwrap().iter().collect::<Vec<_>>(),
            ["near"]
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn incremental_checks_are_immutable_and_finalization_preserves_artifacts() {
        let path = std::env::temp_dir().join(format!(
            "attestation-history-{}-{}.sqlite3",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let mut run = RunResults {
            schema_version: 2,
            started_at: "2026-05-29T09:59:59Z".to_string(),
            last_run: "2026-05-29T10:00:00Z".to_string(),
            verifier_version: "test".to_string(),
            verifier_build: VerifierBuildMetadata {
                git_commit: "commit".to_string(),
                source_hash: "source".to_string(),
                cargo_lock_hash: "lock".to_string(),
                binary_hash: "binary".to_string(),
            },
            policy_hash: "policy".to_string(),
            target_set_hash: "targets".to_string(),
            policy: Policy::default(),
            targets: vec![RecordedTarget {
                provider: "tinfoil".to_string(),
                id: "router".to_string(),
                label: "Router".to_string(),
                check_type: "tinfoil".to_string(),
                url: "https://example.invalid/attestation".to_string(),
                host: Some("example.invalid".to_string()),
                model: None,
                metadata: BTreeMap::new(),
            }],
            source_registry: serde_json::Value::Null,
            provider_attempts: Vec::new(),
            summary: RunSummary {
                total: 1,
                verified: 1,
                partial: 0,
                failed: 0,
                unreachable: 0,
            },
            checks: vec![CheckResult {
                provider: "tinfoil".to_string(),
                id: "router".to_string(),
                label: "Router".to_string(),
                model: None,
                status: "verified".to_string(),
                ts: "2026-05-29T10:00:00Z".to_string(),
                latency_ms: 12,
                evidence_attempts: None,
                error: None,
                delegated_admission: None,
                quotes_gateway: None,
                dstack_report_data_bound: None,
                dstack_host_data_bound: None,
                tdx: None,
                snp: None,
                nvidia: None,
                compose_hash_valid: None,
                compose_hash_vs_tcb: None,
                compose_manager_quote_verified: None,
                compose_manager_report_data_bound: None,
                compose_manager_same_td: None,
                images_verified: None,
                tls_fingerprint: None,
                tls_matches: None,
                tls_endpoint: None,
                gateway_quote_verified: None,
                gateway_tls_bound: None,
                version: None,
                last_deploy_tag: None,
                app_name: None,
                app_id: None,
                report_data_binds_signer: None,
                channel_key_unproven: None,
                report_data_binds_nonce: None,
                compose_images: None,
                compose_images_provenance: None,
                compose_files: None,
                sigstore_match: None,
                sigstore_bundle_verified: None,
                sigstore_tag: None,
                release_digest: None,
                sigstore_repo: None,
                backend_host: None,
                backend_tdx: None,
                backend_snp: None,
                backend_tls_matches: None,
                backend_sigstore_repo: None,
                backend_sigstore_tag: None,
                backend_sigstore_match: None,
                backend_sigstore_bundle_verified: None,
                backend_sigstore_error: None,
                backend_sigstore_error_is_transient: None,
                backend_release_digest: None,
                backend_images_verified: None,
                certificate_domain_matches: None,
                certificate_binds_hpke: None,
                certificate_binds_attestation: None,
                cert_chain_trusted: None,
                router_tls_live: None,
                router_config_images: None,
                backend_config_images: None,
                config_images: None,
                manifest_pinned_measurements: None,
                manifest_workloads: None,
                privatemode_sdk: None,
                maple: None,
                c8s_pins: None,
                prem: None,
                served_models: None,
                rtmr0: None,
                mrtd: None,
                os_image_hash: None,
                source_url: None,
                signing_public_key: None,
                signing_algo: None,
                e2ee_public_key: None,
                e2ee_key_algo: None,
                tinfoil_direct_enclave: None,
                trust_tier: None,
                workload_reference: None,
                route: RouteEvidence::default(),
                gates: VerificationGates::default(),
                evidence_meta: EvidenceMetadata::default(),
                evidence_artifacts: vec![EvidenceArtifact::from_bytes(
                    "tdx-quote",
                    "application/vnd.intel.tdx.quote",
                    None,
                    b"raw quote".to_vec(),
                    BTreeMap::new(),
                )],
            }],
        };

        let first_id = begin_run(&path, &run).unwrap();
        let mut attempt = crate::runner::ProviderAttempt {
            provider: "tinfoil".into(),
            status: "running".into(),
            discovery_status: "complete".into(),
            started_at: run.started_at.clone(),
            completed_at: String::new(),
            discovered_target_ids: vec!["router".into()],
            expected_target_ids: vec!["router".into()],
            attempted_target_ids: vec!["router".into()],
            completed_target_ids: vec!["router".into()],
            exclusions: Vec::new(),
            error: None,
        };
        record_progress(
            &path,
            first_id,
            &mut attempt,
            Some((&run.checks[0], &run.targets[0])),
        )
        .unwrap();
        record_progress(
            &path,
            first_id,
            &mut attempt,
            Some((&run.checks[0], &run.targets[0])),
        )
        .unwrap();
        let recorded_status = std::mem::replace(&mut run.checks[0].status, "failed".into());
        assert!(
            record_progress(
                &path,
                first_id,
                &mut attempt,
                Some((&run.checks[0], &run.targets[0]))
            )
            .is_err(),
            "a completed result cannot be replaced by a different verdict"
        );
        run.checks[0].status = recorded_status;
        run.checks[0].evidence_artifacts[0].content = Vec::new();
        attempt.status = "complete".into();
        attempt.completed_at = run.last_run.clone();
        record_progress(&path, first_id, &mut attempt, None).unwrap();
        finalize_run(&path, first_id, &run).unwrap();
        let second_id = begin_run(&path, &run).unwrap();
        record_progress(
            &path,
            second_id,
            &mut attempt,
            Some((&run.checks[0], &run.targets[0])),
        )
        .unwrap();
        finalize_run(&path, second_id, &run).unwrap();

        let conn = Connection::open(&path).unwrap();
        let run_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM attestation_runs", [], |row| {
                row.get(0)
            })
            .unwrap();
        let check_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM attestation_checks", [], |row| {
                row.get(0)
            })
            .unwrap();
        let artifact_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM attestation_artifacts", [], |row| {
                row.get(0)
            })
            .unwrap();
        let linked_artifact_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM attestation_check_artifacts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let digests = conn
            .prepare("SELECT previous_run_digest, run_digest FROM attestation_runs ORDER BY id")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();

        assert_ne!(first_id, second_id);
        assert_eq!(run_count, 2);
        assert_eq!(check_count, 2);
        assert_eq!(
            artifact_count, 1,
            "artifact bodies are content-addressed and deduplicated"
        );
        assert_eq!(linked_artifact_count, 2);
        assert!(digests[0].0.is_empty());
        assert_eq!(digests[1].0, digests[0].1);
        assert_ne!(digests[0].1, digests[1].1);
        let compressed: Vec<u8> = conn
            .query_row("SELECT content FROM attestation_artifacts", [], |row| {
                row.get(0)
            })
            .unwrap();
        let mut decoded = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::GzDecoder::new(compressed.as_slice()),
            &mut decoded,
        )
        .unwrap();
        assert_eq!(
            decoded, b"raw quote",
            "replay/finalization must preserve the already committed evidence bytes"
        );

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn migrate_database_upgrades_the_legacy_schema_in_place() {
        let path = std::env::temp_dir().join(format!(
            "attestation-migration-{}-{}.sqlite3",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE attestation_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                completed_at TEXT NOT NULL,
                summary_total INTEGER NOT NULL,
                summary_verified INTEGER NOT NULL,
                summary_partial INTEGER NOT NULL DEFAULT 0,
                summary_failed INTEGER NOT NULL,
                summary_unreachable INTEGER NOT NULL,
                snapshot_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE attestation_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL REFERENCES attestation_runs(id),
                provider TEXT NOT NULL,
                check_id TEXT NOT NULL,
                label TEXT NOT NULL,
                status TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                latency_ms INTEGER NOT NULL,
                error TEXT,
                result_json TEXT NOT NULL
             );",
        )
        .unwrap();
        drop(conn);

        migrate_database(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        assert!(column_exists(&conn, "attestation_runs", "run_digest").unwrap());
        assert!(column_exists(&conn, "attestation_runs", "verifier_build_json").unwrap());
        assert!(column_exists(&conn, "attestation_checks", "target_json").unwrap());
        let artifact_table: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'attestation_artifacts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(artifact_table, 1);

        let _ = std::fs::remove_file(path);
    }

    fn temp_db(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "attestation-{name}-{}-{}.sqlite3",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ))
    }

    #[test]
    fn migration_creates_the_provider_attempts_ledger() {
        let path = temp_db("attempts-migration");
        migrate_database(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'table' AND name = 'attestation_provider_attempts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "attestation_provider_attempts table must exist");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn partial_discovery_unions_coverage_and_reviewed_empty_does_not_revive_old_targets() {
        use crate::runner::ProviderAttempt;
        let path = temp_db("attempts-ledger");
        let old = RunResults::from_checks_with_context(
            Vec::new(),
            &Policy::default(),
            &[],
            "2026-10-14T00:00:00Z",
        );
        let old_id = begin_run(&path, &old).unwrap();
        let mut prior = ProviderAttempt {
            provider: "example".to_string(),
            status: "complete".to_string(),
            discovery_status: "complete".to_string(),
            started_at: old.started_at.clone(),
            completed_at: old.last_run.clone(),
            discovered_target_ids: vec!["m1".into(), "m2".into()],
            expected_target_ids: vec!["m1".into(), "m2".into()],
            attempted_target_ids: Vec::new(),
            completed_target_ids: Vec::new(),
            exclusions: Vec::new(),
            error: None,
        };
        record_progress(&path, old_id, &mut prior, None).unwrap();
        finalize_run(&path, old_id, &old).unwrap();
        let current = RunResults::from_checks_with_context(
            Vec::new(),
            &Policy::default(),
            &[],
            "2026-10-15T00:00:00Z",
        );
        let current_id = begin_run(&path, &current).unwrap();
        let mut partial = ProviderAttempt {
            provider: "example".to_string(),
            status: "running".to_string(),
            discovery_status: "partial".to_string(),
            started_at: current.started_at.clone(),
            completed_at: String::new(),
            discovered_target_ids: vec!["m3".into()],
            expected_target_ids: vec!["m3".into()],
            attempted_target_ids: Vec::new(),
            completed_target_ids: Vec::new(),
            exclusions: Vec::new(),
            error: Some("partial catalog".into()),
        };
        record_progress(&path, current_id, &mut partial, None).unwrap();
        assert_eq!(partial.expected_target_ids, ["m1", "m2", "m3"]);
        let empty_run = RunResults::from_checks_with_context(
            Vec::new(),
            &Policy::default(),
            &[],
            "2026-10-16T00:00:00Z",
        );
        let empty_id = begin_run(&path, &empty_run).unwrap();
        let conn = Connection::open(&path).unwrap();
        let aborted: (String, String) = conn.query_row(
            "SELECT status, expected_target_ids_json FROM attestation_provider_attempts WHERE run_id = ?1",
            [current_id], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(aborted.0, "aborted");
        assert_eq!(
            serde_json::from_str::<Vec<String>>(&aborted.1).unwrap(),
            ["m1", "m2", "m3"]
        );
        let mut empty = ProviderAttempt {
            provider: "example".to_string(),
            status: "complete".to_string(),
            discovery_status: "intentional-empty".to_string(),
            started_at: empty_run.started_at.clone(),
            completed_at: empty_run.last_run.clone(),
            discovered_target_ids: Vec::new(),
            expected_target_ids: Vec::new(),
            attempted_target_ids: Vec::new(),
            completed_target_ids: Vec::new(),
            exclusions: Vec::new(),
            error: None,
        };
        record_progress(&path, empty_id, &mut empty, None).unwrap();
        finalize_run(&path, empty_id, &empty_run).unwrap();
        let failed_run = RunResults::from_checks_with_context(
            Vec::new(),
            &Policy::default(),
            &[],
            "2026-10-17T00:00:00Z",
        );
        let failed_id = begin_run(&path, &failed_run).unwrap();
        empty.status = "failed".into();
        empty.discovery_status = "failed".into();
        empty.started_at = failed_run.started_at.clone();
        empty.completed_at = failed_run.last_run.clone();
        record_progress(&path, failed_id, &mut empty, None).unwrap();
        assert!(
            empty.expected_target_ids.is_empty(),
            "a reviewed empty baseline must supersede older coverage"
        );
        drop(conn);
        std::fs::remove_file(path).unwrap();
    }
}
