use anyhow::Context as _;
use attestation_verifier::runner::{CheckTarget, RunResults};
use attestation_verifier::Policy;
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "attestation-verifier")]
#[command(about = "Zero-trust TEE attestation verifier for confidential inference")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// `run` flags. With no subcommand this binary behaves exactly like `run`.
    #[command(flatten)]
    run: RunArgs,
}

#[derive(Args, Clone, Default)]
struct RunArgs {
    /// SQLite database path for attestation run history (or ATTESTATION_DB_PATH)
    #[arg(long)]
    database: Option<String>,

    /// Optional JSON snapshot export path
    #[arg(long)]
    output: Option<String>,

    /// Apply SQLite schema migrations without contacting providers
    #[arg(long)]
    migrate_only: bool,

    /// Only run specific providers (comma-separated slugs; works for providers
    /// that are not enabled)
    #[arg(short, long)]
    only: Option<String>,

    /// Accept reviewed empty catalogs or mass removals for these providers.
    /// Malformed catalogs and missing credentials can never be overridden.
    #[arg(long)]
    accept_coverage_removal: Option<String>,

    /// Directory for the sidecar cache files (github-release-lists.json,
    /// c8s-matched-release.json). Default: the database's directory.
    #[arg(long)]
    cache_dir: Option<PathBuf>,

    /// JSON file listing Prem model ids to check (array of ids, or an object
    /// with a "models" array of ids / {"source_id": ...}). Required to run prem.
    #[arg(long)]
    models_file: Option<PathBuf>,

    /// Verbose output
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Command {
    /// List every provider this binary knows and whether it is enabled
    Providers {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,

        /// SQLite database holding verifier_enabled (or ATTESTATION_DB_PATH).
        /// Without one every provider is reported as disabled.
        #[arg(long)]
        database: Option<String>,
    },

    /// Enable or disable providers for `run`
    Provider {
        #[command(subcommand)]
        action: ProviderAction,
    },

    /// Check one provider once. Writes no database and no history.
    Check {
        /// Provider slug (see `providers`)
        slug: String,

        /// Check only this model id (required for catalog/discovery providers)
        #[arg(long)]
        model: Option<String>,

        /// Emit machine-readable JSON results
        #[arg(long)]
        json: bool,

        /// Directory for the sidecar cache files (default: user cache dir)
        #[arg(long)]
        cache_dir: Option<PathBuf>,
    },

    /// Run enabled providers, or exactly --only, and store results in SQLite
    Run {
        #[command(flatten)]
        args: RunArgs,
    },

    /// Create or upgrade the SQLite schema without contacting providers
    Migrate {
        /// SQLite database path (or ATTESTATION_DB_PATH)
        #[arg(long)]
        database: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProviderAction {
    /// Enable providers (one or more slugs)
    Enable {
        /// Provider slugs to enable
        #[arg(required = true)]
        slugs: Vec<String>,

        /// Optional note stored with the enable record
        #[arg(long)]
        note: Option<String>,

        /// SQLite database path (or ATTESTATION_DB_PATH)
        #[arg(long)]
        database: Option<String>,
    },

    /// Disable providers (one or more slugs)
    Disable {
        /// Provider slugs to disable
        #[arg(required = true)]
        slugs: Vec<String>,

        /// SQLite database path (or ATTESTATION_DB_PATH)
        #[arg(long)]
        database: Option<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let code = dispatch(cli).await?;
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    std::process::exit(i32::from(code));
}

async fn dispatch(cli: Cli) -> anyhow::Result<u8> {
    match cli.command {
        None => cmd_run(&cli.run).await,
        Some(Command::Providers { json, database }) => cmd_providers(json, database.as_deref()),
        Some(Command::Provider { action }) => cmd_provider(action),
        Some(Command::Check {
            slug,
            model,
            json,
            cache_dir,
        }) => cmd_check(&slug, model.as_deref(), json, cache_dir.as_deref()).await,
        Some(Command::Run { args }) => cmd_run(&args).await,
        Some(Command::Migrate { database }) => cmd_migrate(database.as_deref()),
    }
}

fn init_logging(verbose: bool) {
    let _ =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(if verbose {
            "info"
        } else {
            "warn"
        }))
        .try_init();
}

fn require_database(cli_path: Option<&str>) -> anyhow::Result<PathBuf> {
    if let Some(path) = cli_path.filter(|path| !path.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    if let Some(path) = std::env::var_os("ATTESTATION_DB_PATH") {
        return Ok(PathBuf::from(path));
    }
    anyhow::bail!("a database path is required: pass --database <path> or set ATTESTATION_DB_PATH")
}

fn optional_database(cli_path: Option<&str>) -> Option<PathBuf> {
    cli_path
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("ATTESTATION_DB_PATH").map(PathBuf::from))
}

fn sidecar_cache_paths(cache_dir: &Path) -> (PathBuf, PathBuf) {
    (
        cache_dir.join("github-release-lists.json"),
        cache_dir.join("c8s-matched-release.json"),
    )
}

fn set_sidecar_cache_paths(cache_dir: &Path) {
    let (release_lists, c8s_release) = sidecar_cache_paths(cache_dir);
    attestation_verifier::tinfoil::set_release_list_cache_path(release_lists);
    attestation_verifier::c8s::set_remembered_release_path(c8s_release);
}

fn resolve_run_scope(
    only: Option<&str>,
    database_path: &Path,
    known: &BTreeSet<String>,
) -> anyhow::Result<BTreeSet<String>> {
    if let Some(value) = only {
        return parse_provider_list(value, known);
    }
    let enabled = attestation_verifier::storage::enabled_slugs(database_path)?;
    let unknown: Vec<&str> = enabled
        .iter()
        .filter(|slug| !known.contains(*slug))
        .map(String::as_str)
        .collect();
    anyhow::ensure!(
        unknown.is_empty(),
        "database enables providers this binary does not know: {}",
        unknown.join(", ")
    );
    Ok(enabled)
}

fn provider_manifest_json() -> serde_json::Value {
    serde_json::json!({
        "providers": attestation_verifier::providers::PROVIDERS
            .iter()
            .map(|provider| serde_json::json!({
                "slug": provider.slug,
                "name": provider.name,
                "summary": provider.summary,
                "model_checks": provider.model_checks,
                "env_vars": provider.env_vars,
            }))
            .collect::<Vec<_>>(),
    })
}

fn load_models_file(path: &Path) -> anyhow::Result<HashSet<String>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading models file {}", path.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .with_context(|| format!("parsing models file {}", path.display()))?;
    let entries = match &value {
        serde_json::Value::Array(items) => items.clone(),
        serde_json::Value::Object(_) => value
            .get("models")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("models file has no \"models\" array"))?,
        _ => anyhow::bail!("models file must be a JSON array or an object with a \"models\" array"),
    };
    anyhow::ensure!(entries.len() <= 5000, "models file exceeds 5000 entries");
    let mut ids = HashSet::new();
    for entry in &entries {
        let id = match entry {
            serde_json::Value::String(id) => id.clone(),
            serde_json::Value::Object(_) => entry
                .get("source_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("model entry has no source_id"))?
                .to_string(),
            _ => anyhow::bail!("model entries must be strings or {{\"source_id\": ...}} objects"),
        };
        anyhow::ensure!(
            !id.is_empty() && id.trim() == id && id.len() <= 512,
            "invalid model id {id:?}"
        );
        anyhow::ensure!(ids.insert(id.clone()), "duplicate model id {id:?}");
    }
    Ok(ids)
}

fn providers_payload(database: Option<&Path>, enabled: &BTreeSet<String>) -> serde_json::Value {
    serde_json::json!({
        "database": database.map(|path| path.display().to_string()),
        "providers": attestation_verifier::providers::PROVIDERS
            .iter()
            .map(|provider| serde_json::json!({
                "slug": provider.slug,
                "name": provider.name,
                "summary": provider.summary,
                "enabled": enabled.contains(provider.slug),
                "model_checks": provider.model_checks,
                "env_vars": provider.env_vars,
            }))
            .collect::<Vec<_>>(),
        "global_env_vars": attestation_verifier::providers::GLOBAL_ENV_VARS,
    })
}

fn cmd_providers(json: bool, database: Option<&str>) -> anyhow::Result<u8> {
    let database = optional_database(database);
    let enabled = match database.as_deref() {
        Some(path) if path.exists() => attestation_verifier::storage::enabled_slugs(path)?,
        _ => BTreeSet::new(),
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&providers_payload(database.as_deref(), &enabled))?
        );
        return Ok(0);
    }
    let mut enabled_count = 0usize;
    for provider in attestation_verifier::providers::PROVIDERS {
        let on = enabled.contains(provider.slug);
        enabled_count += usize::from(on);
        let env = if provider.env_vars.is_empty() {
            "-".to_string()
        } else {
            provider.env_vars.join(" ")
        };
        println!(
            "{:<16} {:<8} {}",
            provider.slug,
            if on { "enabled" } else { "disabled" },
            env
        );
    }
    let total = attestation_verifier::providers::PROVIDERS.len();
    match database.as_deref() {
        Some(path) => {
            let state = if path.exists() {
                "present"
            } else {
                "not found"
            };
            eprintln!(
                "{total} provider(s) known, {enabled_count} enabled (database {state}: {})",
                path.display()
            );
        }
        None => eprintln!(
            "{total} provider(s) known, {enabled_count} enabled \
             (no database; pass --database or set ATTESTATION_DB_PATH)"
        ),
    }
    Ok(0)
}

fn cmd_provider(action: ProviderAction) -> anyhow::Result<u8> {
    let (enabled, slugs, note, database) = match action {
        ProviderAction::Enable {
            slugs,
            note,
            database,
        } => (true, slugs, note, database),
        ProviderAction::Disable { slugs, database } => (false, slugs, None, database),
    };
    let known = attestation_verifier::providers::known_slugs()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    for slug in &slugs {
        anyhow::ensure!(
            attestation_verifier::providers::provider_info(slug).is_some(),
            "unknown provider '{slug}' (known providers: {known}; \
             see `attestation-verifier providers`)"
        );
    }
    let database_path = require_database(database.as_deref())?;
    for slug in &slugs {
        attestation_verifier::storage::set_provider_enabled(
            &database_path,
            slug,
            enabled,
            note.as_deref(),
        )?;
        println!("{} {}", if enabled { "enabled" } else { "disabled" }, slug);
    }
    Ok(0)
}

fn cmd_migrate(database: Option<&str>) -> anyhow::Result<u8> {
    let database_path = require_database(database)?;
    let _writer = attestation_verifier::storage::acquire_writer(&database_path)?;
    attestation_verifier::storage::migrate_database(&database_path)?;
    eprintln!(
        "Migrated attestation database at {}",
        database_path.display()
    );
    Ok(0)
}

fn discard_progress(_: attestation_verifier::runner::RunProgress<'_>) -> anyhow::Result<()> {
    Ok(())
}

fn default_check_cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CACHE_HOME") {
        return PathBuf::from(dir).join("attestation-verifier");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join(".cache")
            .join("attestation-verifier");
    }
    std::env::temp_dir().join("attestation-verifier-cache")
}

async fn check_targets(slug: &str, model: Option<&str>) -> anyhow::Result<Vec<CheckTarget>> {
    match model {
        None => Ok(
            build_targets_with_catalogs(None, None, None, None, None, None)
                .into_iter()
                .filter(|target| target.provider == slug)
                .collect(),
        ),
        Some(model) => model_check_targets(slug, model).await,
    }
}

async fn model_check_targets(slug: &str, model: &str) -> anyhow::Result<Vec<CheckTarget>> {
    match slug {
        "chutes" | "privatemode" => {
            let found = if slug == "chutes" {
                fetch_chutes_model_targets_detailed().await
            } else {
                fetch_privatemode_model_targets_detailed().await
            }
            .map_err(|error| anyhow::anyhow!("{error}"))?;
            let targets: Vec<CheckTarget> = found
                .targets
                .into_iter()
                .filter(|target| target.model.as_deref() == Some(model))
                .collect();
            anyhow::ensure!(
                !targets.is_empty(),
                "no discovered {slug} target for model '{model}'"
            );
            Ok(targets)
        }
        "prem" => {
            let catalog = HashSet::from([model.to_string()]);
            let mut targets = Vec::new();
            let prem_api_key = std::env::var("PREM_API_KEY").unwrap_or_default();
            emit_model_targets(
                &mut targets,
                "prem",
                Some(&catalog),
                "https://gateway.prem.io",
                "gateway.prem.io",
                "",
                |metadata| {
                    if !prem_api_key.is_empty() {
                        metadata.insert("api_key".into(), prem_api_key.clone());
                    }
                },
            );
            Ok(targets)
        }
        "maple" | "confidentialai" => {
            anyhow::bail!("provider '{slug}' has no per-model checks")
        }
        _ => {
            let catalog = HashSet::from([model.to_string()]);
            let targets: Vec<CheckTarget> = build_targets_with_catalogs(
                (slug == "tinfoil").then_some(&catalog),
                (slug == "venice").then_some(&catalog),
                (slug == "redpill").then_some(&catalog),
                (slug == "near").then_some(&catalog),
                (slug == "nanogpt").then_some(&catalog),
                (slug == "ppq").then_some(&catalog),
            )
            .into_iter()
            .filter(|target| target.provider == slug && target.model.as_deref() == Some(model))
            .collect();
            anyhow::ensure!(
                !targets.is_empty(),
                "model '{model}' is not a checkable {slug} model \
                 (unsupported class or filtered by the provider catalog rules)"
            );
            Ok(targets)
        }
    }
}

async fn cmd_check(
    slug: &str,
    model: Option<&str>,
    json: bool,
    cache_dir: Option<&Path>,
) -> anyhow::Result<u8> {
    init_logging(false);
    anyhow::ensure!(
        attestation_verifier::providers::provider_info(slug).is_some(),
        "unknown provider '{slug}' (see `attestation-verifier providers`)"
    );
    let cache_dir = cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_check_cache_dir);
    set_sidecar_cache_paths(&cache_dir);
    let targets = check_targets(slug, model).await?;
    if targets.is_empty() {
        let hint = match (model, attestation_verifier::providers::provider_info(slug)) {
            (None, Some(info)) if info.model_checks => {
                " (it has only per-model checks; pass --model <id>)".to_string()
            }
            _ => String::new(),
        };
        anyhow::bail!("provider '{slug}' has no checks{hint}");
    }
    let policy = Policy::default();
    let discovery = attestation_verifier::runner::ProviderDiscoveryMap::new();
    let (checks, _attempts) = attestation_verifier::runner::run_all_with_progress(
        &targets,
        &policy,
        &discovery,
        &discard_progress,
    )
    .await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&checks)?);
    } else {
        for check in &checks {
            let mark = match check.status.as_str() {
                "verified" => "PASS",
                "partial" => "WARN",
                _ => "FAIL",
            };
            let error = check
                .error
                .as_deref()
                .map(|error| format!(" — {error}"))
                .unwrap_or_default();
            println!(
                "{mark} {}/{}: {}{}",
                check.provider, check.label, check.status, error
            );
        }
        let verified = checks
            .iter()
            .filter(|check| check.status == "verified")
            .count();
        eprintln!("{verified}/{} check(s) verified", checks.len());
    }
    Ok(if checks.iter().all(|check| check.status == "verified") {
        0
    } else {
        1
    })
}

async fn cmd_run(args: &RunArgs) -> anyhow::Result<u8> {
    init_logging(args.verbose);
    let database_path = require_database(args.database.as_deref())?;
    let cache_dir = args.cache_dir.clone().unwrap_or_else(|| {
        database_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    });
    set_sidecar_cache_paths(&cache_dir);
    let known = attestation_verifier::providers::known_slugs();
    let accepted = args
        .accept_coverage_removal
        .as_deref()
        .map(|value| parse_provider_list(value, &known))
        .transpose()?
        .unwrap_or_default();
    anyhow::ensure!(
        !args.migrate_only || (args.only.is_none() && args.output.is_none() && accepted.is_empty()),
        "--migrate-only cannot be combined with run selectors or output"
    );
    if args.migrate_only {
        let _writer = attestation_verifier::storage::acquire_writer(&database_path)?;
        attestation_verifier::storage::migrate_database(&database_path)?;
        eprintln!(
            "Migrated attestation database at {}",
            database_path.display()
        );
        return Ok(0);
    }
    // Scope is resolved before the writer lock so that "nothing enabled" creates no files.
    let selected = resolve_run_scope(args.only.as_deref(), &database_path, &known)?;
    anyhow::ensure!(
        accepted.is_subset(&selected),
        "coverage-removal approval is outside the requested scope"
    );
    if selected.is_empty() {
        eprintln!("No providers enabled; nothing to run.");
        eprintln!(
            "Enable one with `attestation-verifier provider enable <slug>` \
             (see `attestation-verifier providers`), or name one with `--only`."
        );
        return Ok(1);
    }
    let _writer = attestation_verifier::storage::acquire_writer(&database_path)?;
    let policy = Policy::default();
    let started_at = chrono::Utc::now().to_rfc3339();
    let mut targets = build_targets();
    targets.retain(|target| selected.contains(&target.provider));
    let mut run = RunResults::from_checks_with_context(Vec::new(), &policy, &targets, &started_at);
    run.set_targets(&targets);
    run.source_registry = serde_json::json!({
        "provider_manifest": provider_manifest_json(),
        "requested_providers": selected,
        "accepted_coverage_removals": accepted,
        "prem_catalog_source": "operator-supplied --models-file JSON, not an independent vendor fetch",
        "discovery_policy": { "unexpected_removal_fraction": 0.5, "maximum_catalog_entries": 5000 }
    });
    let run_id = attestation_verifier::storage::begin_run(&database_path, &run)?;
    for provider in &selected {
        let mut attempt = attestation_verifier::runner::ProviderAttempt {
            provider: provider.clone(),
            status: "running".to_string(),
            discovery_status: "running".to_string(),
            started_at: started_at.clone(),
            completed_at: String::new(),
            discovered_target_ids: Vec::new(),
            expected_target_ids: Vec::new(),
            attempted_target_ids: Vec::new(),
            completed_target_ids: Vec::new(),
            exclusions: Vec::new(),
            error: None,
        };
        attestation_verifier::storage::record_progress(&database_path, run_id, &mut attempt, None)?;
    }
    let mut discovery = attestation_verifier::runner::ProviderDiscoveryMap::new();
    let mut catalogs = HashMap::<String, HashSet<String>>::new();
    for provider in &selected {
        let mut outcome = match provider.as_str() {
            "prem" => {
                let published = match args.models_file.as_deref() {
                    Some(path) => {
                        load_models_file(path)
                            .map(|ids| (ids, Vec::new()))
                            .map_err(|error| attestation_verifier::VerifyError::Decode {
                                reason: format!(
                                    "Prem models file {} discovery failed: {error:#}",
                                    path.display()
                                ),
                            })
                    }
                    None => Err(attestation_verifier::VerifyError::Decode {
                        reason: "prem requires --models-file <path> listing upstream model ids"
                            .to_string(),
                    }),
                };
                let (catalog, outcome) = catalog_discovery(published, accepted.contains(provider));
                if let Some(catalog) = catalog {
                    catalogs.insert(provider.clone(), catalog);
                }
                outcome
            }
            "venice" | "redpill" | "near" | "nanogpt" | "tinfoil" | "ppq" => {
                let (catalog, outcome) = catalog_discovery(
                    attestation_verifier::runner::fetch_model_catalog_detailed(provider).await,
                    accepted.contains(provider),
                );
                if let Some(catalog) = catalog {
                    catalogs.insert(provider.clone(), catalog);
                }
                outcome
            }
            "chutes" | "privatemode" => {
                let result = if provider == "chutes" {
                    fetch_chutes_model_targets_detailed().await
                } else {
                    fetch_privatemode_model_targets_detailed().await
                };
                targets.retain(|target| target.provider != *provider);
                match result {
                    Ok(mut found) => {
                        if found.targets.is_empty() && found.discovery.status == "complete" {
                            found.discovery.status = if accepted.contains(provider) {
                                "intentional-empty"
                            } else {
                                "failed"
                            }
                            .to_string();
                            if !accepted.contains(provider) {
                                found.discovery.error =
                                    Some("Unexpectedly empty discovered target set".to_string());
                            }
                        }
                        targets.extend(found.targets);
                        found.discovery
                    }
                    Err(error) => attestation_verifier::runner::ProviderDiscovery {
                        status: "failed".to_string(),
                        error: Some(error.to_string()),
                        ..Default::default()
                    },
                }
            }
            _ => attestation_verifier::runner::ProviderDiscovery {
                status: "complete".to_string(),
                ..Default::default()
            },
        };
        outcome.expected_target_ids = targets
            .iter()
            .filter(|target| target.provider == *provider)
            .map(|target| target.id.clone())
            .collect();
        if let Some(catalog) = catalogs.get(provider) {
            let mut emitted = HashSet::new();
            let mut models: Vec<&String> = catalog.iter().collect();
            models.sort_unstable();
            for model in models {
                if !is_supported_catalog_model(provider, model) {
                    outcome.exclusions.push(
                        attestation_verifier::runner::ProviderAttemptExclusion {
                            model: Some(model.clone()),
                            target: None,
                            reason: "unsupported utility/modality or non-confidential model class"
                                .to_string(),
                        },
                    );
                    continue;
                }
                if let Some(id) =
                    model_check_id(provider, model).filter(|id| emitted.insert(id.clone()))
                {
                    outcome.expected_target_ids.push(id);
                } else {
                    outcome.status = "partial".to_string();
                    outcome.error = Some(
                        "Catalog contains an uncheckable or ambiguous target identity".to_string(),
                    );
                    outcome.exclusions.push(
                        attestation_verifier::runner::ProviderAttemptExclusion {
                            model: Some(model.clone()),
                            target: None,
                            reason: "uncheckable or colliding target id".to_string(),
                        },
                    );
                }
            }
        }
        outcome.expected_target_ids.sort_unstable();
        outcome.expected_target_ids.dedup();
        let previous = attestation_verifier::storage::previous_expected_targets(
            &database_path,
            run_id,
            provider,
        )?;
        guard_coverage_removal(&mut outcome, &previous, accepted.contains(provider));
        let mut attempt = attestation_verifier::runner::ProviderAttempt {
            provider: provider.clone(),
            status: "running".to_string(),
            discovery_status: outcome.status.clone(),
            started_at: started_at.clone(),
            completed_at: String::new(),
            discovered_target_ids: outcome.expected_target_ids.clone(),
            expected_target_ids: outcome.expected_target_ids.clone(),
            attempted_target_ids: Vec::new(),
            completed_target_ids: Vec::new(),
            exclusions: outcome.exclusions.clone(),
            error: outcome.error.clone(),
        };
        attestation_verifier::storage::record_progress(&database_path, run_id, &mut attempt, None)?;
        outcome.expected_target_ids = attempt.expected_target_ids;
        discovery.insert(provider.clone(), outcome);
    }
    let mut generated = build_targets_with_catalogs(
        catalogs.get("tinfoil"),
        catalogs.get("venice"),
        catalogs.get("redpill"),
        catalogs.get("near"),
        catalogs.get("nanogpt"),
        catalogs.get("ppq"),
    );
    let prem_api_key = std::env::var("PREM_API_KEY").unwrap_or_default();
    emit_model_targets(
        &mut generated,
        "prem",
        catalogs.get("prem"),
        "https://gateway.prem.io",
        "gateway.prem.io",
        "",
        |metadata| {
            if !prem_api_key.is_empty() {
                metadata.insert("api_key".into(), prem_api_key.clone());
            }
        },
    );
    // Chutes and Privatemode targets were already added by their own discovery.
    targets.extend(generated.into_iter().filter(|target| {
        target.model.is_some()
            && !matches!(target.provider.as_str(), "chutes" | "privatemode")
            && selected.contains(&target.provider)
    }));
    run.set_targets(&targets);
    attestation_verifier::storage::update_run_context(&database_path, run_id, &run)?;
    let recorded: std::collections::BTreeMap<_, _> = run
        .targets
        .iter()
        .map(|target| ((target.provider.as_str(), target.id.as_str()), target))
        .collect();
    let sink = |progress: attestation_verifier::runner::RunProgress<'_>| -> anyhow::Result<()> {
        use attestation_verifier::runner::RunProgress;
        match progress {
            RunProgress::AttemptUpdated(attempt) => attestation_verifier::storage::record_progress(
                &database_path,
                run_id,
                attempt,
                None,
            ),
            RunProgress::CheckCompleted { attempt, check } => {
                let target = recorded
                    .get(&(check.provider.as_str(), check.id.as_str()))
                    .ok_or_else(|| anyhow::anyhow!("completed check has no recorded target"))?;
                attestation_verifier::storage::record_progress(
                    &database_path,
                    run_id,
                    attempt,
                    Some((check, target)),
                )
            }
        }
    };
    eprintln!(
        "Zero-trust TEE verifier: {} checks; run #{}",
        targets.len(),
        run_id
    );
    let (checks, attempts) =
        attestation_verifier::runner::run_all_with_progress(&targets, &policy, &discovery, &sink)
            .await?;
    drop(recorded);
    run.finish(checks, attempts);
    attestation_verifier::storage::finalize_run(&database_path, run_id, &run)?;
    eprintln!(
        "Stored run #{}: {} checks, {} verified, {} partial, {} failed, {} unreachable",
        run_id,
        run.summary.total,
        run.summary.verified,
        run.summary.partial,
        run.summary.failed,
        run.summary.unreachable
    );
    if let Some(output) = &args.output {
        std::fs::write(output, serde_json::to_vec_pretty(&run)?)?;
    }
    Ok(0)
}

fn parse_provider_list(
    value: &str,
    known: &std::collections::BTreeSet<String>,
) -> anyhow::Result<std::collections::BTreeSet<String>> {
    let mut selected = std::collections::BTreeSet::new();
    for provider in value.split(',').map(str::trim) {
        anyhow::ensure!(
            known.contains(provider),
            "unknown or empty provider selector"
        );
        anyhow::ensure!(
            selected.insert(provider.to_string()),
            "duplicate provider selector"
        );
    }
    Ok(selected)
}

fn catalog_discovery(
    result: Result<
        (
            HashSet<String>,
            Vec<attestation_verifier::runner::ProviderAttemptExclusion>,
        ),
        attestation_verifier::VerifyError,
    >,
    accept_empty: bool,
) -> (
    Option<HashSet<String>>,
    attestation_verifier::runner::ProviderDiscovery,
) {
    use attestation_verifier::runner::ProviderDiscovery;
    match result {
        Err(error) => (
            None,
            ProviderDiscovery {
                status: "failed".to_string(),
                error: Some(error.to_string()),
                ..Default::default()
            },
        ),
        Ok((ids, exclusions)) => {
            let malformed = exclusions.iter().any(|item| item.model.is_none());
            let status = if ids.is_empty() && (!accept_empty || malformed) {
                "failed"
            } else if malformed {
                "partial"
            } else if ids.is_empty() {
                "intentional-empty"
            } else {
                "complete"
            };
            let error = match status {
                "failed" => Some("Unexpectedly empty or malformed model catalog".to_string()),
                "partial" => Some("Model catalog contains malformed identities".to_string()),
                _ => None,
            };
            (
                Some(ids),
                ProviderDiscovery {
                    status: status.to_string(),
                    exclusions,
                    error,
                    ..Default::default()
                },
            )
        }
    }
}

fn guard_coverage_removal(
    outcome: &mut attestation_verifier::runner::ProviderDiscovery,
    previous: &[String],
    accepted: bool,
) {
    if accepted || previous.is_empty() || outcome.status != "complete" {
        return;
    }
    let current: HashSet<&str> = outcome
        .expected_target_ids
        .iter()
        .map(String::as_str)
        .collect();
    let retained = previous
        .iter()
        .filter(|id| current.contains(id.as_str()))
        .count();
    if retained * 2 < previous.len() {
        outcome.status = "partial".to_string();
        outcome.error = Some(format!("Unexpected mass coverage removal: {retained}/{} previous targets retained; review source before accepting removals", previous.len()));
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiModelsResponse {
    data: Vec<OpenAiModel>,
}

#[derive(Debug, Deserialize)]
struct OpenAiModel {
    id: String,
}

#[derive(Debug, Deserialize)]
struct ChutesApiResponse {
    items: Vec<ChutesApiItem>,
}

#[derive(Debug, Deserialize)]
struct ChutesApiItem {
    chute_id: String,
    name: String,
    #[serde(default)]
    tee: bool,
    image: Option<ChutesApiImage>,
    revision: Option<String>,
    chutes_version: Option<String>,
    allow_external_egress: Option<bool>,
    lock_modules: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ChutesApiImage {
    image_id: Option<String>,
    name: Option<String>,
    tag: Option<String>,
    status: Option<String>,
    patch_version: Option<String>,
    chutes_version: Option<String>,
    digest: Option<String>,
    user: Option<ChutesApiImageUser>,
}

#[derive(Debug, Deserialize)]
struct ChutesApiImageUser {
    username: Option<String>,
}

struct DiscoveredTargets {
    targets: Vec<CheckTarget>,
    discovery: attestation_verifier::runner::ProviderDiscovery,
}

async fn fetch_chutes_model_targets_detailed(
) -> Result<DiscoveredTargets, Box<dyn std::error::Error + Send + Sync>> {
    let api_key = std::env::var("CHUTES_API_KEY").unwrap_or_default();
    if api_key.trim().is_empty() {
        return Ok(DiscoveredTargets {
            targets: Vec::new(),
            discovery: attestation_verifier::runner::ProviderDiscovery {
                status: "failed".to_string(),
                expected_target_ids: Vec::new(),
                exclusions: Vec::new(),
                error: Some("CHUTES_API_KEY not configured".to_string()),
            },
        });
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // Never follow redirects on a credential-bearing request.
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let models: OpenAiModelsResponse = serde_json::from_slice(
        &attestation_verifier::evidence::bounded_response_body(
            client
                .get("https://llm.chutes.ai/v1/models")
                .bearer_auth(&api_key)
                .header("User-Agent", "attestation-verifier")
                .send()
                .await?
                .error_for_status()?,
            16 * 1024 * 1024,
        )
        .await?,
    )?;
    let chutes: ChutesApiResponse = serde_json::from_slice(
        &attestation_verifier::evidence::bounded_response_body(
            client
                .get("https://api.chutes.ai/chutes/?limit=500&include_public=true")
                .bearer_auth(&api_key)
                .header("User-Agent", "attestation-verifier")
                .send()
                .await?
                .error_for_status()?,
            16 * 1024 * 1024,
        )
        .await?,
    )?;
    chutes_model_targets(models, chutes, &api_key)
}

fn chutes_model_targets(
    mut models: OpenAiModelsResponse,
    chutes: ChutesApiResponse,
    api_key: &str,
) -> Result<DiscoveredTargets, Box<dyn std::error::Error + Send + Sync>> {
    if models.data.len() > 5000 || chutes.items.len() > 5000 {
        return Err("Chutes discovery exceeds 5000 entries".into());
    }
    let mut incomplete = chutes.items.len() >= 500;

    let mut chute_items = HashMap::new();
    let mut ambiguous = HashSet::new();
    for mut item in chutes.items {
        match chute_items.entry(std::mem::take(&mut item.name)) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(item);
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                ambiguous.insert(entry.key().clone());
            }
        }
    }
    models.data.sort_by(|left, right| left.id.cmp(&right.id));
    let duplicate_models: HashSet<String> = models
        .data
        .windows(2)
        .filter(|pair| pair[0].id == pair[1].id)
        .map(|pair| pair[0].id.clone())
        .collect();
    let mut emitted = HashSet::new();
    let mut targets = Vec::new();
    let mut exclusions = Vec::new();
    for model in models.data {
        if model.id.trim().is_empty()
            || model.id.len() > 512
            || duplicate_models.contains(&model.id)
            || ambiguous.contains(&model.id)
        {
            incomplete = true;
            exclusions.push(attestation_verifier::runner::ProviderAttemptExclusion {
                target: None,
                model: Some(model.id),
                reason: "Missing or ambiguous exact model/chute identity".into(),
            });
            continue;
        }
        let Some(chute) = chute_items.get(&model.id) else {
            incomplete = true;
            exclusions.push(attestation_verifier::runner::ProviderAttemptExclusion {
                target: None,
                model: Some(model.id.clone()),
                reason: "Catalog model has no exact source-id chute join".to_string(),
            });
            continue;
        };
        if !chute.tee {
            exclusions.push(attestation_verifier::runner::ProviderAttemptExclusion {
                target: None,
                model: Some(model.id),
                reason: "Structured chute TEE flag is false".into(),
            });
            continue;
        }
        let check_id = format!("chutes-{}", sanitize_model_for_id(&model.id));
        if !emitted.insert(check_id.clone()) {
            incomplete = true;
            exclusions.push(attestation_verifier::runner::ProviderAttemptExclusion {
                target: Some(check_id),
                model: Some(model.id),
                reason: "Colliding target identity".into(),
            });
            continue;
        }
        let mut metadata = HashMap::new();
        metadata.insert("api_key".into(), api_key.to_string());
        metadata.insert("chute_id".into(), chute.chute_id.clone());
        metadata.insert("chute_name".into(), model.id.clone());
        if let Some(revision) = chute.revision.as_deref().filter(|value| !value.is_empty()) {
            metadata.insert("revision".into(), revision.to_string());
        }
        if let Some(chutes_version) = chute
            .chutes_version
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            metadata.insert("chutes_version".into(), chutes_version.to_string());
        }
        if let Some(value) = chute.allow_external_egress {
            metadata.insert("allow_external_egress".into(), value.to_string());
        }
        if let Some(value) = chute.lock_modules {
            metadata.insert("lock_modules".into(), value.to_string());
        }
        if let Some(image) = &chute.image {
            if let Some(value) = image.image_id.as_deref().filter(|value| !value.is_empty()) {
                metadata.insert("image_id".into(), value.to_string());
            }
            if let Some(value) = image.name.as_deref().filter(|value| !value.is_empty()) {
                metadata.insert("image_name".into(), value.to_string());
            }
            if let Some(value) = image.tag.as_deref().filter(|value| !value.is_empty()) {
                metadata.insert("image_tag".into(), value.to_string());
            }
            if let Some(value) = image.status.as_deref().filter(|value| !value.is_empty()) {
                metadata.insert("image_status".into(), value.to_string());
            }
            if let Some(value) = image
                .patch_version
                .as_deref()
                .filter(|value| !value.is_empty())
            {
                metadata.insert("image_patch_version".into(), value.to_string());
            }
            if let Some(value) = image
                .chutes_version
                .as_deref()
                .filter(|value| !value.is_empty())
            {
                metadata.insert("image_chutes_version".into(), value.to_string());
            }
            if let Some(value) = image.digest.as_deref().filter(|value| !value.is_empty()) {
                metadata.insert("image_digest".into(), value.to_string());
            }
            if let Some(value) = image
                .user
                .as_ref()
                .and_then(|user| user.username.as_deref())
                .filter(|value| !value.is_empty())
            {
                metadata.insert("image_user".into(), value.to_string());
            }
        }
        targets.push(CheckTarget {
            provider: "chutes".into(),
            id: check_id,
            label: format!("{} (TEE)", prettify_model_label(&model.id)),
            check_type: "chutes".into(),
            url: "https://api.chutes.ai/chutes/?limit=1&include_public=true".into(),
            host: None,
            model: Some(model.id),
            metadata,
        });
    }

    Ok(DiscoveredTargets {
        targets,
        discovery: attestation_verifier::runner::ProviderDiscovery {
            status: if incomplete { "partial" } else { "complete" }.to_string(),
            expected_target_ids: Vec::new(),
            exclusions,
            error: incomplete.then(|| {
                "Chutes catalog was truncated, ambiguous, or could not be fully joined".to_string()
            }),
        },
    })
}

async fn fetch_privatemode_model_targets_detailed(
) -> Result<DiscoveredTargets, Box<dyn std::error::Error + Send + Sync>> {
    let api_key = std::env::var("PRIVATEMODE_API_KEY")
        .ok()
        .filter(|key| !key.trim().is_empty());
    let Some(api_key) = api_key else {
        return Ok(DiscoveredTargets {
            targets: Vec::new(),
            discovery: attestation_verifier::runner::ProviderDiscovery {
                status: "failed".to_string(),
                expected_target_ids: Vec::new(),
                exclusions: Vec::new(),
                error: Some("PRIVATEMODE_API_KEY not configured".to_string()),
            },
        });
    };

    let models_url = "https://api.privatemode.ai/v1/models";
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let models: OpenAiModelsResponse = serde_json::from_slice(
        &attestation_verifier::evidence::bounded_response_body(
            client
                .get(models_url)
                .header("User-Agent", "attestation-verifier")
                .header("Authorization", format!("Bearer {api_key}"))
                .send()
                .await?
                .error_for_status()?,
            16 * 1024 * 1024,
        )
        .await?,
    )?;
    if models.data.len() > 5000 {
        return Err("Privatemode catalog exceeds 5000 entries".into());
    }
    let mut exclusions = Vec::new();
    let mut emitted = HashSet::new();
    let mut incomplete = false;
    let mut targets = Vec::new();
    for model in models.data {
        let check_id = format!("privatemode-{}", sanitize_model_for_id(&model.id));
        if model.id.trim().is_empty() || model.id.len() > 512 || !emitted.insert(check_id.clone()) {
            incomplete = true;
            exclusions.push(attestation_verifier::runner::ProviderAttemptExclusion {
                target: Some(check_id),
                model: Some(model.id),
                reason: "Missing or colliding source identity".into(),
            });
            continue;
        }
        let mut metadata = HashMap::new();
        metadata.insert("api_key".into(), api_key.clone());
        targets.push(CheckTarget {
            provider: "privatemode".into(),
            id: check_id,
            label: prettify_model_label(&model.id),
            check_type: "privatemode".into(),
            url: models_url.into(),
            host: None,
            model: Some(model.id),
            metadata,
        });
    }
    targets.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(DiscoveredTargets {
        targets,
        discovery: attestation_verifier::runner::ProviderDiscovery {
            status: if incomplete { "partial" } else { "complete" }.to_string(),
            expected_target_ids: Vec::new(),
            exclusions,
            error: None,
        },
    })
}

fn build_targets() -> Vec<CheckTarget> {
    build_targets_with_catalogs(None, None, None, None, None, None)
}

fn build_targets_with_catalogs(
    tinfoil_catalog: Option<&HashSet<String>>,
    venice_catalog: Option<&HashSet<String>>,
    redpill_catalog: Option<&HashSet<String>>,
    near_catalog: Option<&HashSet<String>>,
    nanogpt_catalog: Option<&HashSet<String>>,
    ppq_catalog: Option<&HashSet<String>>,
) -> Vec<CheckTarget> {
    let mut t = Vec::new();

    let tinfoil_api_key = std::env::var("TINFOIL_API_KEY").unwrap_or_default();
    let tinfoil_router_repo = "tinfoilsh/confidential-model-router";
    {
        let mut metadata = HashMap::new();
        metadata.insert("repo".into(), tinfoil_router_repo.into());
        metadata.insert("channel".into(), "gateway".into());
        // The router is itself the attested endpoint: its channel binding is its route evidence.
        metadata.insert("route_self".into(), "true".into());
        t.push(CheckTarget {
            provider: "tinfoil".into(),
            id: "tinfoil-router".into(),
            label: "Router".into(),
            check_type: "tinfoil".into(),
            url: "https://inference.tinfoil.sh".into(),
            host: Some("inference.tinfoil.sh".into()),
            model: None,
            metadata,
        });
    }
    emit_model_targets(
        &mut t,
        "tinfoil",
        tinfoil_catalog,
        "https://inference.tinfoil.sh",
        "inference.tinfoil.sh",
        " (router-verified)",
        |metadata| {
            metadata.insert("repo".into(), tinfoil_router_repo.into());
            if !tinfoil_api_key.is_empty() {
                metadata.insert("api_key".into(), tinfoil_api_key.clone());
            }
        },
    );

    emit_model_targets(
        &mut t,
        "venice",
        venice_catalog,
        "https://api.venice.ai",
        "api.venice.ai",
        " (TEE)",
        |_| {},
    );
    emit_model_targets(
        &mut t,
        "redpill",
        redpill_catalog,
        "https://api.redpill.ai",
        "api.redpill.ai",
        " (TEE)",
        |_| {},
    );

    let near_api_key = std::env::var("NEAR_API_KEY").unwrap_or_default();
    emit_model_targets(
        &mut t,
        "near",
        near_catalog,
        "https://cloud-api.near.ai",
        "cloud-api.near.ai",
        " (TEE)",
        |metadata| {
            if !near_api_key.is_empty() {
                metadata.insert("api_key".into(), near_api_key.clone());
            }
        },
    );

    let nanogpt_api_key = std::env::var("NANOGPT_API_KEY").unwrap_or_default();
    let chutes_api_key = std::env::var("CHUTES_API_KEY").unwrap_or_default();
    emit_model_targets(
        &mut t,
        "nanogpt",
        nanogpt_catalog,
        "https://api.nano-gpt.com",
        "api.nano-gpt.com",
        " (TEE)",
        |metadata| {
            metadata.insert("channel".into(), "external-gateway".into());
            if !nanogpt_api_key.is_empty() {
                metadata.insert("api_key".into(), nanogpt_api_key.clone());
            }
            // The Chutes-evidence relay path needs this key to fetch E2E instance keys.
            if !chutes_api_key.is_empty() {
                metadata.insert("chutes_api_key".into(), chutes_api_key.clone());
            }
        },
    );

    emit_model_targets(
        &mut t,
        "ppq",
        ppq_catalog,
        "https://api.ppq.ai/private",
        "api.ppq.ai",
        " (TEE)",
        |metadata| {
            metadata.insert("repo".into(), "tinfoilsh/confidential-model-router".into());
        },
    );

    let mut chutes_metadata = HashMap::new();
    if !chutes_api_key.is_empty() {
        chutes_metadata.insert("api_key".into(), chutes_api_key);
    }
    t.push(CheckTarget {
        provider: "chutes".into(),
        id: "chutes-api".into(),
        label: "Chutes".into(),
        check_type: "chutes".into(),
        url: "https://api.chutes.ai/chutes/?limit=1&include_public=true".into(),
        host: None,
        model: None,
        metadata: chutes_metadata,
    });

    let mut privatemode_metadata = HashMap::new();
    if let Ok(api_key) = std::env::var("PRIVATEMODE_API_KEY") {
        if !api_key.trim().is_empty() {
            privatemode_metadata.insert("api_key".into(), api_key.trim().into());
        }
    }
    t.push(CheckTarget {
        provider: "privatemode".into(),
        id: "privatemode-api".into(),
        label: "Privatemode".into(),
        check_type: "privatemode".into(),
        url: "https://api.privatemode.ai".into(),
        host: None,
        model: None,
        metadata: privatemode_metadata,
    });

    t.push(CheckTarget {
        provider: "maple".into(),
        id: "maple-enclave".into(),
        label: "Maple Enclave (AWS Nitro)".into(),
        check_type: "maple".into(),
        url: "https://enclave.trymaple.ai".into(),
        host: Some("enclave.trymaple.ai".into()),
        model: None,
        // The enclave is itself the attested endpoint: its verified session is its route evidence.
        metadata: HashMap::from([("route_self".into(), "true".into())]),
    });

    t.push(CheckTarget {
        provider: "confidentialai".into(),
        id: "confidentialai-cluster".into(),
        label: "Confidential AI cluster (c8s)".into(),
        check_type: "confidentialai".into(),
        url: "https://api.confidential.ai/.well-known/c8s/attest-lb".into(),
        host: Some("api.confidential.ai".into()),
        model: None,
        metadata: HashMap::new(),
    });

    t
}

fn emit_model_targets(
    targets: &mut Vec<CheckTarget>,
    provider: &str,
    catalog: Option<&HashSet<String>>,
    url: &str,
    host: &str,
    label_suffix: &str,
    metadata_for: impl Fn(&mut HashMap<String, String>),
) {
    for model in sorted_catalog_values(catalog) {
        if !is_supported_catalog_model(provider, &model) {
            continue;
        }
        let Some(id) = model_check_id(provider, &model) else {
            continue;
        };
        let mut metadata = HashMap::new();
        metadata_for(&mut metadata);
        push_unique_model_target(
            targets,
            CheckTarget {
                provider: provider.into(),
                id,
                label: format!("{}{}", model_label(&model), label_suffix),
                check_type: provider.into(),
                url: url.into(),
                host: Some(host.into()),
                model: Some(model),
                metadata,
            },
        );
    }
}

fn display_model_id(model: &str) -> &str {
    let after_namespace = model.rsplit('/').next().unwrap_or(model);
    after_namespace
        .strip_prefix("e2ee-")
        .unwrap_or(after_namespace)
}

fn model_check_id(provider: &str, model: &str) -> Option<String> {
    let slug = sanitize_model_for_id(display_model_id(model));
    (!slug.is_empty()).then(|| format!("{}-{}", provider, slug))
}

fn push_unique_model_target(t: &mut Vec<CheckTarget>, target: CheckTarget) {
    if t.iter().all(|existing| existing.id != target.id) {
        t.push(target);
    }
}

fn model_label(model: &str) -> String {
    let display = display_model_id(model);
    let display = display.strip_suffix("-p").unwrap_or(display);
    prettify_model_label(display)
}

fn sorted_catalog_values(catalog: Option<&HashSet<String>>) -> Vec<String> {
    let mut values = catalog
        .into_iter()
        .flat_map(|models| models.iter())
        .cloned()
        .collect::<Vec<_>>();
    values.sort_unstable();
    values
}

fn sanitize_model_for_id(model: &str) -> String {
    let mut out = String::new();
    for ch in model.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }

    out.trim_end_matches('-').to_string()
}

fn prettify_model_label(model: &str) -> String {
    const UPPERCASE_TOKENS: &[&str] = &[
        "ai", "api", "cpu", "fp8", "glm", "gpt", "gpu", "hf", "llm", "ocr", "oss", "sft", "stt",
        "tdx", "tee", "tts", "vl",
    ];

    let mut words: Vec<String> = Vec::new();
    for token in model
        .split(|ch: char| ch == '-' || ch == '_' || ch.is_whitespace())
        .filter(|token| !token.is_empty())
    {
        let is_digit_token = token.chars().all(|ch| ch.is_ascii_digit());
        let lower = token.to_ascii_lowercase();
        let word = if lower == "deepseek" {
            "DeepSeek".to_string()
        } else if UPPERCASE_TOKENS.contains(&lower.as_str()) {
            lower.to_ascii_uppercase()
        } else if lower.ends_with('b')
            && lower.len() > 1
            && lower.chars().any(|ch| ch.is_ascii_digit())
        {
            token.to_ascii_uppercase()
        } else {
            let mut chars = token.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => continue,
            }
        };

        if is_digit_token
            && words
                .last()
                .is_some_and(|prev: &String| prev.ends_with(|ch: char| ch.is_ascii_digit()))
        {
            let prev = words.last_mut().unwrap();
            prev.push('.');
            prev.push_str(&word);
            continue;
        }
        words.push(word);
    }

    words.join(" ")
}

fn is_supported_catalog_model(provider: &str, model: &str) -> bool {
    let normalized = model.to_ascii_lowercase();
    const NON_CONFIDENTIAL_TERM: &[&str] = &[
        "audio",
        "doc",
        "embed",
        "embedding",
        "whisper",
        "image",
        "rerank",
        "reranker",
        "search",
        "stt",
        "tts",
        "upload",
        "voxtral",
        "websearch",
    ];

    const TINFOIL_CHECKED_MODALITY_TERM: &[&str] = &[
        "audio",
        "embed",
        "embedding",
        "whisper",
        "stt",
        "tts",
        "voxtral",
    ];

    let has_non_confidential_term = |candidate: &str| {
        NON_CONFIDENTIAL_TERM
            .iter()
            .any(|term| candidate.contains(term))
    };

    match provider {
        "prem" => true,
        // Only PPQ's private/ namespace is served through the TEE router.
        "ppq" => model.starts_with("private/"),
        "tinfoil" => !NON_CONFIDENTIAL_TERM
            .iter()
            .filter(|term| !TINFOIL_CHECKED_MODALITY_TERM.contains(term))
            .any(|term| normalized.contains(term)),
        // Other catalogs are already filtered to TEE-capable models when fetched.
        _ => !has_non_confidential_term(&normalized),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashSet};

    #[test]
    fn prem_published_ids_are_not_filtered_again_by_modality_or_name() {
        let models: HashSet<String> = ["vendor/audio-model", "vendor/chat-with-image-context"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut targets = Vec::new();
        emit_model_targets(
            &mut targets,
            "prem",
            Some(&models),
            "https://gateway.prem.io",
            "gateway.prem.io",
            "",
            |_| {},
        );
        let emitted: HashSet<&str> = targets
            .iter()
            .filter_map(|target| target.model.as_deref())
            .collect();
        let expected: HashSet<&str> = models.iter().map(String::as_str).collect();
        assert_eq!(emitted, expected);
    }

    #[test]
    fn chutes_uses_structured_tee_and_exact_model_join_not_name_substrings() {
        let models = serde_json::from_value(serde_json::json!({"data": [
            {"id": "org/plain-name"}, {"id": "org/tee-but-not-confidential"}
        ]}))
        .unwrap();
        let chutes = serde_json::from_value(serde_json::json!({"items": [
            {"chute_id": "a", "name": "org/plain-name", "tee": true},
            {"chute_id": "b", "name": "org/tee-but-not-confidential", "tee": false}
        ]}))
        .unwrap();
        let found = chutes_model_targets(models, chutes, "fixture-key").unwrap();
        assert_eq!(
            found
                .targets
                .iter()
                .map(|target| target.model.as_deref())
                .collect::<Vec<_>>(),
            [Some("org/plain-name")]
        );
        assert_eq!(found.discovery.status, "complete");
        assert_eq!(
            found.discovery.exclusions[0].model.as_deref(),
            Some("org/tee-but-not-confidential")
        );
    }

    #[test]
    fn ambiguous_chute_names_never_choose_the_first_attestation_subject() {
        let models =
            serde_json::from_value(serde_json::json!({"data": [{"id": "org/model"}]})).unwrap();
        let chutes = serde_json::from_value(serde_json::json!({"items": [
            {"chute_id": "a", "name": "org/model", "tee": true},
            {"chute_id": "b", "name": "org/model", "tee": true}
        ]}))
        .unwrap();
        let found = chutes_model_targets(models, chutes, "fixture-key").unwrap();
        assert!(
            found.targets.is_empty(),
            "ambiguous subjects cannot receive a positive target"
        );
        assert_eq!(found.discovery.status, "partial");
        assert_eq!(
            found.discovery.exclusions[0].model.as_deref(),
            Some("org/model")
        );
    }

    #[test]
    fn empty_catalog_approval_cannot_override_malformed_identities() {
        let (_, unexpected) = catalog_discovery(Ok((HashSet::new(), Vec::new())), false);
        assert_eq!(unexpected.status, "failed");
        let (_, reviewed) = catalog_discovery(Ok((HashSet::new(), Vec::new())), true);
        assert_eq!(reviewed.status, "intentional-empty");
        let (_, malformed) = catalog_discovery(
            Ok((
                HashSet::new(),
                vec![attestation_verifier::runner::ProviderAttemptExclusion {
                    target: None,
                    model: None,
                    reason: "Missing stable identity".into(),
                }],
            )),
            true,
        );
        assert_eq!(malformed.status, "failed");
    }

    #[test]
    fn provider_selectors_reject_unknown_empty_and_duplicate_members() {
        let known = BTreeSet::from(["alpha".to_string(), "beta".to_string()]);
        for invalid in ["", "unknown", "alpha,", "alpha,alpha"] {
            assert!(parse_provider_list(invalid, &known).is_err(), "{invalid}");
        }
        assert_eq!(parse_provider_list("beta,alpha", &known).unwrap(), known);
    }

    #[test]
    fn mass_removals_need_review_but_ordinary_delists_do_not() {
        let previous = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        let mut outcome = attestation_verifier::runner::ProviderDiscovery {
            status: "complete".into(),
            expected_target_ids: vec!["a".into()],
            ..Default::default()
        };
        guard_coverage_removal(&mut outcome, &previous, false);
        assert_eq!(outcome.status, "partial");
        outcome.status = "complete".into();
        guard_coverage_removal(&mut outcome, &previous, true);
        assert_eq!(outcome.status, "complete");
        outcome.expected_target_ids = vec!["a".into(), "b".into(), "c".into()];
        guard_coverage_removal(&mut outcome, &previous, false);
        assert_eq!(outcome.status, "complete");
    }

    #[test]
    fn build_targets_generates_ppq_models_from_catalog() {
        let catalog = HashSet::from([
            "private/gpt-oss-120b".to_string(),
            "private/llama3-3-70b".to_string(),
            "private/glm-5-3".to_string(),
            "private/gemma4-31b".to_string(),
            "private/deepseek-v4-flash".to_string(),
            "private/kimi-k3".to_string(),
        ]);
        let targets = build_targets_with_catalogs(None, None, None, None, None, Some(&catalog));
        let ppq_models = targets
            .iter()
            .filter(|target| target.provider == "ppq")
            .filter_map(|target| target.model.as_deref())
            .collect::<Vec<_>>();

        assert_eq!(
            ppq_models,
            vec![
                "private/deepseek-v4-flash",
                "private/gemma4-31b",
                "private/glm-5-3",
                "private/gpt-oss-120b",
                "private/kimi-k3",
                "private/llama3-3-70b",
            ]
        );

        let glm = targets
            .iter()
            .find(|target| target.model.as_deref() == Some("private/glm-5-3"))
            .expect("expected catalog PPQ GLM target");
        assert_eq!(glm.id, "ppq-glm-5-3");
        assert_eq!(glm.metadata.get("backend_host"), None);
        assert_eq!(glm.metadata.get("backend_repo"), None);
    }

    #[test]
    fn build_targets_with_catalogs_generates_nanogpt_targets_from_catalog() {
        let catalog = HashSet::from(["TEE/kimi-k2.6".to_string(), "TEE/llama3-3-70b".to_string()]);

        let targets = build_targets_with_catalogs(None, None, None, None, Some(&catalog), None);
        let nanogpt_targets: Vec<_> = targets
            .into_iter()
            .filter(|target| target.provider == "nanogpt")
            .collect();

        assert_eq!(nanogpt_targets.len(), 2);
        assert!(nanogpt_targets
            .iter()
            .any(|target| target.model.as_deref() == Some("TEE/llama3-3-70b")));
        assert!(nanogpt_targets
            .iter()
            .any(|target| target.model.as_deref() == Some("TEE/kimi-k2.6")));
        assert!(
            !nanogpt_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("TEE/gemma4-31b")),
            "models not present in the catalog must not produce targets",
        );
    }

    #[test]
    fn build_targets_emits_no_model_checks_when_catalog_unavailable() {
        let targets = build_targets_with_catalogs(None, None, None, None, None, None);

        for provider in ["tinfoil", "venice", "redpill", "near", "nanogpt", "ppq"] {
            assert!(
                !targets
                    .iter()
                    .any(|target| target.provider == provider && target.model.is_some()),
                "expected no {provider} model targets without a catalog"
            );
        }
        for id in ["tinfoil-router", "maple-enclave"] {
            let target = targets
                .iter()
                .find(|target| target.id == id && target.model.is_none())
                .unwrap_or_else(|| panic!("expected target {id}"));
            assert_eq!(
                target.metadata.get("route_self").map(String::as_str),
                Some("true"),
                "expected route_self on {id}"
            );
        }
    }

    #[test]
    fn build_targets_with_catalogs_adds_dynamic_near_models() {
        let catalog = HashSet::from([
            "Qwen/Qwen3-30B-A3B-Instruct-2507".to_string(),
            "Qwen/Qwen3-30B-A3B-Instruct-2507-thinking".to_string(),
        ]);

        let targets = build_targets_with_catalogs(None, None, None, Some(&catalog), None, None);
        let near_targets: Vec<_> = targets
            .into_iter()
            .filter(|target| target.provider == "near")
            .collect();

        assert!(
            near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("Qwen/Qwen3-30B-A3B-Instruct-2507")),
            "expected catalog near model to produce a target"
        );
        assert!(
            near_targets.iter().any(|target| target.model.as_deref()
                == Some("Qwen/Qwen3-30B-A3B-Instruct-2507-thinking")),
            "expected second catalog near model to produce a target"
        );
        assert!(
            !near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("openai/gpt-oss-120b")),
            "models not present in the catalog must not produce targets"
        );
    }

    #[test]
    fn build_targets_with_catalogs_skips_non_confidential_near_models() {
        let catalog = HashSet::from([
            "Qwen/Qwen3-30B-A3B-Instruct-2507".to_string(),
            "Qwen/Qwen3-Embedding-0.6B".to_string(),
            "Qwen/Qwen3-Reranker-0.6B".to_string(),
            "openai/gpt-oss-120b".to_string(),
            "openai/privacy-filter".to_string(),
            "openai/whisper-large-v3".to_string(),
            "moonshotai/kimi-k2.6".to_string(),
            "z-ai/glm-5.3-flash".to_string(),
            "deepseek/deepseek-v3.2".to_string(),
            "deepseek-ai/DeepSeek-V4-Flash".to_string(),
            "qwen/qwen3-32b".to_string(),
        ]);

        let targets = build_targets_with_catalogs(None, None, None, Some(&catalog), None, None);
        let near_targets: Vec<_> = targets
            .into_iter()
            .filter(|target| target.provider == "near")
            .collect();

        assert!(
            near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("Qwen/Qwen3-30B-A3B-Instruct-2507")),
            "expected near dynamic confidential model to be included"
        );
        assert!(
            near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("deepseek-ai/DeepSeek-V4-Flash")),
            "expected nearai-owned deepseek-v4-flash to be included"
        );
        assert!(
            near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("openai/privacy-filter")),
            "expected nearai-owned privacy filter to be included"
        );
        assert!(
            near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("deepseek/deepseek-v3.2")),
            "expected attested-3p deepseek model to be included"
        );
        assert!(
            near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("qwen/qwen3-32b")),
            "expected attested-3p qwen model to be included"
        );
        assert!(
            !near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("Qwen/Qwen3-Embedding-0.6B")),
            "expected non-confidential embedding model to be skipped"
        );
        assert!(
            !near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("Qwen/Qwen3-Reranker-0.6B")),
            "expected non-confidential reranker model to be skipped"
        );
        assert!(
            !near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("openai/whisper-large-v3")),
            "expected non-confidential speech model to be skipped"
        );
        assert!(
            near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("openai/gpt-oss-120b")),
            "expected known confidential near model to be included"
        );
        assert!(
            near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("moonshotai/kimi-k2.6")),
            "expected moonshotai model to be included"
        );
        assert!(
            near_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("z-ai/glm-5.3-flash")),
            "expected z-ai confidential GLM model to be included"
        );
    }

    #[test]
    fn build_targets_with_catalogs_filters_tinfoil_tool_services_only() {
        let catalog = HashSet::from([
            "gemma4-31b".to_string(),
            "nomic-embed-text".to_string(),
            "doc-upload".to_string(),
            "voxtral-small-24b".to_string(),
            "voxtral-mini-4b-realtime".to_string(),
            "whisper-large-v3-turbo".to_string(),
            "qwen3-tts".to_string(),
            "websearch".to_string(),
        ]);

        let targets = build_targets_with_catalogs(Some(&catalog), None, None, None, None, None);
        let models: HashSet<_> = targets
            .iter()
            .filter(|target| target.provider == "tinfoil")
            .filter_map(|target| target.model.as_deref())
            .collect();

        assert_eq!(
            models,
            HashSet::from([
                "gemma4-31b",
                "nomic-embed-text",
                "voxtral-small-24b",
                "voxtral-mini-4b-realtime",
                "whisper-large-v3-turbo",
                "qwen3-tts",
            ])
        );
    }

    #[test]
    fn build_targets_with_catalogs_skips_non_confidential_nanogpt_models() {
        let catalog = HashSet::from([
            "TEE/llama3-3-70b".to_string(),
            "TEE/nomic-embed-text".to_string(),
            "tee/nomic-embedding-text-v1".to_string(),
            "tee/whisper-large-v3".to_string(),
            "TEE/qwen3-tts".to_string(),
        ]);

        let targets = build_targets_with_catalogs(None, None, None, None, Some(&catalog), None);
        let nanogpt_targets: Vec<_> = targets
            .into_iter()
            .filter(|target| target.provider == "nanogpt")
            .collect();

        assert!(
            nanogpt_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("TEE/llama3-3-70b")),
            "expected confidential NanoGPT model to be included"
        );
        assert!(
            !nanogpt_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("TEE/nomic-embed-text")),
            "expected non-confidential embedding model to be skipped"
        );
        assert!(
            !nanogpt_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("tee/nomic-embedding-text-v1")),
            "expected non-confidential embedding model to be skipped"
        );
        assert!(
            !nanogpt_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("tee/whisper-large-v3")),
            "expected non-confidential speech model to be skipped"
        );
        assert!(
            !nanogpt_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("TEE/qwen3-tts")),
            "expected non-confidential speech model to be skipped"
        );
    }

    #[test]
    fn build_targets_with_catalogs_includes_new_ppq_private_models() {
        let catalog = HashSet::from([
            "private/gpt-oss-120b".to_string(),
            "private/new-private-model".to_string(),
            "gpt-oss-120b".to_string(),
        ]);

        let targets = build_targets_with_catalogs(None, None, None, None, None, Some(&catalog));
        let ppq_targets: Vec<_> = targets
            .into_iter()
            .filter(|target| target.provider == "ppq")
            .collect();

        assert!(
            ppq_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("private/gpt-oss-120b")),
            "expected catalog ppq model to produce a target"
        );
        let new_model = ppq_targets
            .iter()
            .find(|target| target.model.as_deref() == Some("private/new-private-model"))
            .expect("expected newly-listed PPQ private model to produce a target");
        assert_eq!(new_model.id, "ppq-new-private-model");
        assert!(!new_model.metadata.contains_key("backend_host"));
        assert!(
            !ppq_targets
                .iter()
                .any(|target| target.model.as_deref() == Some("gpt-oss-120b")),
            "expected non-private ppq IDs to be filtered out"
        );
    }

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "attestation-cli-{tag}-{}-{}.sqlite3",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ))
    }

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "attestation-cli-{tag}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ))
    }

    #[test]
    fn providers_payload_lists_every_known_provider_with_env_vars() {
        let enabled = BTreeSet::from(["maple".to_string()]);
        let payload = providers_payload(Some(Path::new("/tmp/attestation.sqlite3")), &enabled);
        let providers = payload["providers"]
            .as_array()
            .expect("providers is an array");
        assert_eq!(
            providers.len(),
            attestation_verifier::providers::PROVIDERS.len()
        );
        for entry in providers {
            for key in [
                "slug",
                "name",
                "summary",
                "enabled",
                "model_checks",
                "env_vars",
            ] {
                assert!(entry.get(key).is_some(), "missing key {key} in {entry}");
            }
            assert!(entry["env_vars"].is_array());
        }
        let maple = providers
            .iter()
            .find(|entry| entry["slug"] == "maple")
            .expect("maple entry");
        assert_eq!(maple["enabled"], true);
        assert_eq!(maple["name"], "Maple");
        let tinfoil = providers
            .iter()
            .find(|entry| entry["slug"] == "tinfoil")
            .expect("tinfoil entry");
        assert_eq!(tinfoil["enabled"], false);
        assert!(tinfoil["env_vars"]
            .as_array()
            .unwrap()
            .iter()
            .any(|var| var == "TINFOIL_API_KEY"));
        assert_eq!(payload["database"], "/tmp/attestation.sqlite3");
        assert!(payload["global_env_vars"]
            .as_array()
            .unwrap()
            .iter()
            .any(|var| var == "ATTESTATION_DB_PATH"));
    }

    #[test]
    fn models_file_accepts_both_documented_shapes() {
        let dir = std::env::temp_dir();
        let array_path = dir.join(format!(
            "attestation-models-array-{}.json",
            std::process::id()
        ));
        std::fs::write(&array_path, r#"["vendor/a", "vendor/b"]"#).unwrap();
        let ids = load_models_file(&array_path).unwrap();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains("vendor/a"));
        let _ = std::fs::remove_file(&array_path);

        let object_path = dir.join(format!(
            "attestation-models-object-{}.json",
            std::process::id()
        ));
        std::fs::write(
            &object_path,
            r#"{"models": [{"source_id": "vendor/x"}, {"source_id": "vendor/y"}]}"#,
        )
        .unwrap();
        let ids = load_models_file(&object_path).unwrap();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains("vendor/x"));
        let _ = std::fs::remove_file(&object_path);

        for (name, body) in [
            ("no-models", r#"{"other": []}"#),
            ("scalar", "42"),
            ("dup", r#"["a", "a"]"#),
            ("bad-entry", r#"[{"name": "no-id"}]"#),
        ] {
            let path = dir.join(format!(
                "attestation-models-bad-{name}-{}.json",
                std::process::id()
            ));
            std::fs::write(&path, body).unwrap();
            assert!(load_models_file(&path).is_err(), "{name}");
            let _ = std::fs::remove_file(&path);
        }
        assert!(load_models_file(Path::new("/nonexistent/models.json")).is_err());
    }

    #[test]
    fn provider_command_rejects_unknown_slug_before_touching_the_database() {
        let result = cmd_provider(ProviderAction::Enable {
            slugs: vec!["not-a-provider".to_string()],
            note: None,
            database: None,
        });
        let error = result.unwrap_err();
        assert!(error.to_string().contains("unknown provider"));
    }

    #[tokio::test]
    async fn run_with_nothing_enabled_does_nothing() {
        let path = temp_path("empty-run");
        let _ = std::fs::remove_file(&path);
        let code = cmd_run(&RunArgs {
            database: Some(path.to_string_lossy().into_owned()),
            ..RunArgs::default()
        })
        .await
        .expect("run command");
        assert_eq!(code, 1);
        assert!(!path.exists());
        assert!(!path.with_extension("writer.lock").exists());
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn run_only_works_for_a_disabled_provider_offline() {
        std::env::remove_var("CHUTES_API_KEY");
        let path = temp_path("only-run");
        let _ = std::fs::remove_file(&path);
        let cache = temp_dir("only-cache");
        std::fs::create_dir_all(&cache).unwrap();
        let code = cmd_run(&RunArgs {
            database: Some(path.to_string_lossy().into_owned()),
            only: Some("chutes".to_string()),
            cache_dir: Some(cache.clone()),
            ..RunArgs::default()
        })
        .await
        .expect("run --only chutes");
        assert_eq!(code, 0);
        assert!(attestation_verifier::storage::enabled_slugs(&path)
            .unwrap()
            .is_empty());
        let conn = rusqlite::Connection::open(&path).unwrap();
        let runs: i64 = conn
            .query_row("SELECT COUNT(*) FROM attestation_runs", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(runs, 1);
        let attempts: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM attestation_provider_attempts WHERE provider = 'chutes'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(attempts, 1);
        drop(conn);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(&cache);
    }

    #[tokio::test]
    async fn check_needs_no_database() {
        std::env::remove_var("CHUTES_API_KEY");
        let dir = temp_dir("check-dir");
        std::fs::create_dir_all(&dir).unwrap();
        let code = cmd_check("chutes", None, false, Some(&dir))
            .await
            .expect("check chutes");
        assert_eq!(code, 1);
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(!name.to_string_lossy().ends_with(".sqlite3"), "{name:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn check_rejects_unknown_provider() {
        let result = cmd_check("not-a-provider", None, false, None).await;
        assert!(result.unwrap_err().to_string().contains("unknown provider"));
    }

    #[tokio::test]
    async fn missing_api_key_names_the_variable() {
        std::env::remove_var("PRIVATEMODE_API_KEY");
        let found = fetch_privatemode_model_targets_detailed()
            .await
            .expect("a missing key is a named discovery failure, not an error");
        assert!(found.targets.is_empty());
        assert_eq!(found.discovery.status, "failed");
        let error = found
            .discovery
            .error
            .expect("discovery records why it failed");
        assert!(error.contains("PRIVATEMODE_API_KEY"), "{error}");
    }
}
