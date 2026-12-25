use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use mind_cli::engine::{OneMindEngine, init_vault_dir, mount_vault_in_config};
use mind_cli::fs_util::{resolve_config_path, write_atomic};
use mind_cli::m2::{ConsolidateRequest, WriteGoalRequest, parse_since_spec};
use mind_cli::mcp::run_stdio_server;
use mind_core::CONTRACT_VERSION;
use mind_core::config::{VaultConfig, VaultKind, parse_config};
use mind_core::error::{ErrorCode, MindError};
use mind_core::governance::render_codeowners_template;
use mind_core::id::parse_rfc3339_utc;
use mind_core::schema::{Milestone, MilestoneStatus};
use mind_sync::{Actor, CommitRequest, GitBackend, RepoCtx, SyncBackend, VaultId};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "onemind",
    about = "One-Mind: federated Obsidian-compatible cognitive memory, SOPS+age secret broker & cross-model resume middleware",
    version = concat!(env!("CARGO_PKG_VERSION"), " (contract ", "1.0.0", ")")
)]
struct Cli {
    /// Path to onemind.toml config file
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Override default actor user slug
    #[arg(long, global = true)]
    actor: Option<String>,

    /// Override default model slug
    #[arg(long, global = true)]
    model: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliVaultKind {
    Personal,
    Team,
    Project,
}

impl From<CliVaultKind> for VaultKind {
    fn from(k: CliVaultKind) -> Self {
        match k {
            CliVaultKind::Personal => VaultKind::Personal,
            CliVaultKind::Team => VaultKind::Team,
            CliVaultKind::Project => VaultKind::Project,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new One-Mind Vault directory and Git repository
    Init {
        /// Target directory for the Vault
        path: PathBuf,
        /// Vault name (lowercase kebab slug)
        #[arg(long)]
        name: String,
        /// Vault kind: personal | team | project
        #[arg(long, value_enum, default_value = "personal")]
        kind: CliVaultKind,
        /// Optional Git remote URL
        #[arg(long)]
        remote: Option<String>,
        /// Default Git branch
        #[arg(long, default_value = "main")]
        branch: String,
        /// Projects associated with this vault (required for kind=project)
        #[arg(long = "project")]
        projects: Vec<String>,
        /// Backend name (git | none)
        #[arg(long, default_value = "git")]
        backend: String,
        /// Protected path globs requiring proposal branches (e.g. goals/**, decisions/**)
        #[arg(long = "proposal-required")]
        proposal_required: Vec<String>,
        /// Generate CODEOWNERS protecting goals/, decisions/, .sops.yaml, secrets/ for these owners
        #[arg(long = "codeowner")]
        codeowners: Vec<String>,
        /// Do not register into onemind.toml
        #[arg(long)]
        no_mount: bool,
    },
    /// Mount an existing Vault into onemind.toml
    Mount {
        /// Vault name (unique in config)
        #[arg(long)]
        name: String,
        /// Vault kind: personal | team | project
        #[arg(long, value_enum)]
        kind: CliVaultKind,
        /// Local filesystem path to the Vault
        #[arg(long)]
        path: PathBuf,
        /// Optional Git remote URL
        #[arg(long)]
        remote: Option<String>,
        /// Git branch name
        #[arg(long, default_value = "main")]
        branch: String,
        /// Associated projects (required for kind=project)
        #[arg(long = "project")]
        projects: Vec<String>,
        /// Backend name (git | none)
        #[arg(long, default_value = "git")]
        backend: String,
        /// Protected path globs requiring proposal branches (e.g. goals/**, decisions/**)
        #[arg(long = "proposal-required")]
        proposal_required: Vec<String>,
    },
    /// Show federated Vault index and sync status
    Status {
        /// Filter to a specific Vault
        #[arg(long)]
        vault: Option<String>,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
    /// Synchronize mounted Vaults (pull --rebase & push)
    Sync {
        /// Filter to a specific Vault
        #[arg(long)]
        vault: Option<String>,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
    /// Assemble a token-budgeted cross-model resume pack for a project
    Resume {
        /// Project slug
        project: String,
        /// Optional target Vault
        #[arg(long)]
        vault: Option<String>,
        /// Token budget (default from config)
        #[arg(long)]
        max_tokens: Option<usize>,
        /// Max recent sessions to include
        #[arg(long, default_value_t = 5)]
        session_limit: usize,
        /// Optional focus topic for within-tier relevance sorting
        #[arg(long)]
        focus: Option<String>,
        /// Include superseded decisions in non-active section
        #[arg(long)]
        include_superseded: bool,
        /// Emit full MCP envelope JSON
        #[arg(long)]
        json: bool,
    },
    /// Search across federated Vaults (FTS5 / graph / hybrid)
    Search {
        /// Search query (FTS5 syntax or doc id/path in graph mode)
        query: String,
        /// Optional target Vault
        #[arg(long)]
        vault: Option<String>,
        /// Filter by document type
        #[arg(long = "type")]
        types: Vec<String>,
        /// Filter by project slug
        #[arg(long)]
        project: Option<String>,
        /// Search mode: fts | graph | hybrid
        #[arg(long, default_value = "fts")]
        mode: String,
        /// Graph traversal depth (1 or 2)
        #[arg(long, default_value_t = 1)]
        depth: usize,
        /// Max results (1..=100)
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Emit full MCP envelope JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage SOPS + age encrypted secret zone (`secrets/*.enc.yaml`)
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },
    /// Zero-exposure Secret Broker: decrypt secret handles into child env and scrub stdout/stderr
    Run {
        /// Secret handle(s) to inject (`secret://<vault>/<name>` or `ENV_VAR=secret://<vault>/<name>`)
        #[arg(long = "secret", required = true)]
        secrets: Vec<String>,
        /// Explicit age private key file path (overrides env/default key discovery)
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Command and arguments to execute after `--`
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Manage project goal alignment cards (`goals/<project>.md`) with proposal branch governance
    Goal {
        #[command(subcommand)]
        action: GoalCommands,
    },
    /// Consolidate fragmented sessions into reviewable Obsidian `knowledge/` drafts without overwriting curated notes
    Consolidate {
        /// Limit scanning to a specific source Vault
        #[arg(long)]
        vault: Option<String>,
        /// Target Vault where generated `knowledge/` drafts will be written
        #[arg(long)]
        target_vault: Option<String>,
        /// Filter sessions to a single project slug
        #[arg(long)]
        project: Option<String>,
        /// Time window start (relative like `7d` / `24h` or RFC 3339 UTC)
        #[arg(long, default_value = "7d")]
        since: String,
        /// Time window end (RFC 3339 UTC; defaults to now)
        #[arg(long)]
        until: Option<String>,
        /// Minimum sessions per topic cluster to emit a draft
        #[arg(long, default_value_t = 1)]
        min_sessions: usize,
        /// Preview drafts without writing to disk or committing
        #[arg(long)]
        dry_run: bool,
        /// Write drafts without creating a Git commit
        #[arg(long)]
        no_commit: bool,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
    /// Start the MCP stdio server (JSON-RPC 2.0)
    Mcp,
}

#[derive(Subcommand)]
enum SecretCommands {
    /// Initialize SOPS + age `.sops.yaml` in a Vault (optionally generating an age keypair outside the vault)
    Init {
        /// Target Vault name
        #[arg(long)]
        vault: String,
        /// Authorized age recipient public key(s) (`age1...`)
        #[arg(long = "recipient")]
        recipients: Vec<String>,
        /// Generate a new age keypair and write the private key to this path (must be outside any vault)
        #[arg(long = "generate-key")]
        generate_key: Option<PathBuf>,
        /// Install `.git/hooks/pre-commit` calling `onemind secret guard --staged`
        #[arg(long)]
        install_hook: bool,
        /// Do not auto-commit `.sops.yaml`
        #[arg(long)]
        no_commit: bool,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
    /// Encrypt and store a secret in `secrets/<name>.enc.yaml`
    Set {
        /// Target Vault name
        #[arg(long)]
        vault: String,
        /// Secret name (lowercase kebab slug)
        name: String,
        /// Human-readable purpose shown by `mind_secret_list`
        #[arg(long)]
        purpose: String,
        /// Secret format: env | raw
        #[arg(long, default_value = "env")]
        format: String,
        /// Key/value pair `KEY=VALUE` (repeatable)
        #[arg(long = "kv")]
        kv: Vec<String>,
        /// Read value for `KEY` from current process environment variable `KEY` (repeatable)
        #[arg(long = "from-env")]
        from_env: Vec<String>,
        /// Read value for `KEY` from stdin (trimmed of trailing newline)
        #[arg(long = "stdin-key")]
        stdin_key: Option<String>,
        /// Replace all existing keys instead of merging
        #[arg(long)]
        replace: bool,
        /// Override owner user slug
        #[arg(long)]
        owner: Option<String>,
        /// Explicit age private key file (needed when merging with an existing secret)
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Do not auto-commit
        #[arg(long)]
        no_commit: bool,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
    /// List encrypted secret handles and metadata (ZERO plaintext exposure, never decrypts)
    List {
        /// Filter to a specific Vault
        #[arg(long)]
        vault: Option<String>,
        /// Filter by scope: personal | team | project
        #[arg(long)]
        scope: Option<String>,
        /// Filter by project slug
        #[arg(long)]
        project: Option<String>,
        /// Include secrets that cannot be decrypted by local age identities
        #[arg(long)]
        include_unavailable: bool,
        /// Explicit age key file for availability check (no decryption)
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
    /// Grant an age recipient public key access to vault secrets or a single secret
    Grant {
        /// Target Vault name
        #[arg(long)]
        vault: String,
        /// Age recipient public key (`age1...`)
        #[arg(long)]
        recipient: String,
        /// Optional single secret name to scope the grant
        #[arg(long)]
        secret: Option<String>,
        /// Explicit age private key file of an existing authorized member
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Do not auto-commit
        #[arg(long)]
        no_commit: bool,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
    /// Revoke an age recipient public key from vault secrets or a single secret
    Revoke {
        /// Target Vault name
        #[arg(long)]
        vault: String,
        /// Age recipient public key (`age1...`) to revoke
        #[arg(long)]
        recipient: String,
        /// Optional single secret name to scope the revocation
        #[arg(long)]
        secret: Option<String>,
        /// Immediately rotate AES-256-GCM data encryption key(s) during revoke
        #[arg(long)]
        rotate: bool,
        /// Explicit age private key file of a remaining authorized member
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Do not auto-commit
        #[arg(long)]
        no_commit: bool,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
    /// Rotate AES-256-GCM data key(s) and re-encrypt exclusively for currently authorized recipients
    Rotate {
        /// Target Vault name
        #[arg(long)]
        vault: String,
        /// Optional single secret name to rotate
        name: Option<String>,
        /// Rotate all secrets in the Vault
        #[arg(long)]
        all: bool,
        /// Optional updated `KEY=VALUE` pair(s) when rotating a single secret
        #[arg(long = "kv")]
        kv: Vec<String>,
        /// Explicit age private key file of an authorized member
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Do not auto-commit
        #[arg(long)]
        no_commit: bool,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
    /// Fail-closed pre-commit / vault scanner blocking plaintext credentials and unencrypted secret values
    Guard {
        /// Optional Vault name (scans all mounted vaults if omitted)
        #[arg(long)]
        vault: Option<String>,
        /// Scan only Git staged files (for use in `.git/hooks/pre-commit`)
        #[arg(long)]
        staged: bool,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum GoalCommands {
    /// Create or update `goals/<project>.md` (automatically opens proposal branch if `goals/**` is protected)
    Set {
        /// Project slug
        project: String,
        /// Optional target Vault
        #[arg(long)]
        vault: Option<String>,
        /// Goal card title
        #[arg(long)]
        title: String,
        /// Single-sentence north star (1..=280 chars)
        #[arg(long = "north-star")]
        north_star: String,
        /// Goal owner user slug (defaults to actor)
        #[arg(long)]
        owner: Option<String>,
        /// Milestone entry `ID:STATUS:TITLE[:YYYY-MM-DD]` (repeatable; status = done|active|planned)
        #[arg(long = "milestone")]
        milestones: Vec<String>,
        /// Non-goal item (repeatable)
        #[arg(long = "non-goal")]
        non_goals: Vec<String>,
        /// Constraint item (repeatable)
        #[arg(long = "constraint")]
        constraints: Vec<String>,
        /// Tag slug (repeatable)
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Do not auto-commit (disallowed on proposal_required paths)
        #[arg(long)]
        no_commit: bool,
        /// Emit raw JSON output
        #[arg(long)]
        json: bool,
    },
}

fn load_engine(cli: &Cli) -> Result<OneMindEngine, MindError> {
    let cfg_path = resolve_config_path(cli.config.as_deref()).ok_or_else(|| {
        MindError::new(
            ErrorCode::EConfigInvalid,
            "onemind.toml not found (checked --config, ONEMIND_CONFIG, ./onemind.toml, ~/.config/onemind/onemind.toml)",
        )
        .with_hint("run `onemind init <dir> --name personal --kind personal` to create one")
    })?;
    let raw = fs::read_to_string(&cfg_path).map_err(|e| {
        MindError::new(
            ErrorCode::EConfigInvalid,
            format!("failed to read '{}': {e}", cfg_path.display()),
        )
    })?;
    let home = std::env::var("HOME").ok();
    let cfg = parse_config(&raw, home.as_deref())?;
    Ok(OneMindEngine::new(cfg)
        .with_actor(cli.actor.clone())
        .with_model(cli.model.clone()))
}

fn default_write_config_path(cli_opt: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_opt {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("ONEMIND_CONFIG")
        && !env_p.trim().is_empty()
    {
        return PathBuf::from(env_p);
    }
    PathBuf::from("./onemind.toml")
}

fn parse_kv_inputs(
    kv: &[String],
    from_env: &[String],
    stdin_key: Option<&str>,
) -> Result<BTreeMap<String, Zeroizing<String>>, MindError> {
    let mut map = BTreeMap::new();
    for pair in kv {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                "invalid --kv entry (expected KEY=VALUE)",
            ));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                "secret key name cannot be empty",
            ));
        }
        map.insert(key.to_string(), Zeroizing::new(v.to_string()));
    }
    for env_key in from_env {
        let val = std::env::var(env_key).map_err(|_| {
            MindError::new(
                ErrorCode::ENotFound,
                format!("environment variable '{env_key}' not set for --from-env"),
            )
        })?;
        map.insert(env_key.clone(), Zeroizing::new(val));
    }
    if let Some(sk) = stdin_key {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut buf).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to read secret value from stdin: {e}"),
            )
        })?;
        let trimmed = buf.trim_end_matches(['\r', '\n']).to_string();
        map.insert(sk.to_string(), Zeroizing::new(trimmed));
    }
    Ok(map)
}

fn parse_milestone_arg(raw: &str) -> Result<Milestone, MindError> {
    let parts: Vec<&str> = raw.splitn(4, ':').collect();
    if parts.len() < 3 {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            format!("invalid --milestone '{raw}'; expected ID:STATUS:TITLE[:YYYY-MM-DD]"),
        ));
    }
    let status = match parts[1] {
        "done" => MilestoneStatus::Done,
        "active" => MilestoneStatus::Active,
        "planned" => MilestoneStatus::Planned,
        other => {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid milestone status '{other}'; expected done|active|planned"),
            ));
        }
    };
    let due = parts
        .get(3)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(String::from);
    Ok(Milestone {
        id: parts[0].trim().to_string(),
        title: parts[2].trim().to_string(),
        status,
        due,
    })
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    let _ = CONTRACT_VERSION;

    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("Error [{}]: {}", e.code.as_str(), e.message);
            if let Some(hint) = e.hint {
                eprintln!("Hint: {hint}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<u8, MindError> {
    match &cli.command {
        Commands::Init {
            path,
            name,
            kind,
            remote,
            branch,
            projects,
            backend,
            proposal_required,
            codeowners,
            no_mount,
        } => {
            let abs_path = if path.is_absolute() {
                path.clone()
            } else {
                std::env::current_dir()
                    .map_err(|e| MindError::new(ErrorCode::EInternal, e.to_string()))?
                    .join(path)
            };
            let actor = cli
                .actor
                .clone()
                .or_else(|| std::env::var("ONEMIND_ACTOR").ok())
                .unwrap_or_else(|| "user".to_string());
            init_vault_dir(&abs_path, name, branch, remote.as_deref(), &actor)?;

            if !codeowners.is_empty() {
                let co_content = render_codeowners_template(codeowners)?;
                write_atomic(&abs_path.join("CODEOWNERS"), co_content.as_bytes())?;
                if backend == "git" {
                    let git = GitBackend::default();
                    let ctx = RepoCtx {
                        vault: VaultId(name.clone()),
                        path: abs_path.clone(),
                        remote: remote.clone(),
                        branch: branch.clone(),
                        actor: Actor {
                            user: actor.clone(),
                            model: "onemind-init".into(),
                        },
                    };
                    let _ = git.commit(
                        &ctx,
                        &CommitRequest {
                            paths: vec![PathBuf::from("CODEOWNERS")],
                            message: format!("chore({name}): add CODEOWNERS governance rules"),
                            op_id: "init-codeowners".into(),
                            actor: ctx.actor.clone(),
                        },
                    );
                }
            }

            if !no_mount {
                let vkind: VaultKind = (*kind).into();
                let proj_list = if projects.is_empty() {
                    if vkind == VaultKind::Project {
                        vec![name.clone()]
                    } else {
                        vec!["*".to_string()]
                    }
                } else {
                    projects.clone()
                };
                let vc = VaultConfig {
                    name: name.clone(),
                    kind: vkind,
                    path: abs_path.to_string_lossy().to_string(),
                    remote: remote.clone(),
                    branch: branch.clone(),
                    backend: Some(backend.clone()),
                    enabled: true,
                    priority: None,
                    projects: proj_list,
                    read: vec!["**".to_string()],
                    write: vec![
                        "goals/**".into(),
                        "decisions/**".into(),
                        "handoffs/**".into(),
                        "sessions/**".into(),
                        "knowledge/**".into(),
                    ],
                    deny: vec!["private/**".into()],
                    proposal_required: proposal_required.clone(),
                };
                let cfg_path = default_write_config_path(cli.config.as_deref());
                mount_vault_in_config(&cfg_path, vc, &actor)?;
                println!(
                    "Initialized vault '{}' at {} and mounted in {}",
                    name,
                    abs_path.display(),
                    cfg_path.display()
                );
            } else {
                println!("Initialized vault '{}' at {}", name, abs_path.display());
            }
            Ok(0)
        }
        Commands::Mount {
            name,
            kind,
            path,
            remote,
            branch,
            projects,
            backend,
            proposal_required,
        } => {
            let abs_path = if path.is_absolute() {
                path.clone()
            } else {
                std::env::current_dir()
                    .map_err(|e| MindError::new(ErrorCode::EInternal, e.to_string()))?
                    .join(path)
            };
            let vkind: VaultKind = (*kind).into();
            let proj_list = if projects.is_empty() {
                vec!["*".to_string()]
            } else {
                projects.clone()
            };
            let actor = cli
                .actor
                .clone()
                .or_else(|| std::env::var("ONEMIND_ACTOR").ok())
                .unwrap_or_else(|| "user".to_string());
            let vc = VaultConfig {
                name: name.clone(),
                kind: vkind,
                path: abs_path.to_string_lossy().to_string(),
                remote: remote.clone(),
                branch: branch.clone(),
                backend: Some(backend.clone()),
                enabled: true,
                priority: None,
                projects: proj_list,
                read: vec!["**".to_string()],
                write: vec![
                    "goals/**".into(),
                    "decisions/**".into(),
                    "handoffs/**".into(),
                    "sessions/**".into(),
                    "knowledge/**".into(),
                ],
                deny: vec!["private/**".into()],
                proposal_required: proposal_required.clone(),
            };
            let cfg_path = default_write_config_path(cli.config.as_deref());
            mount_vault_in_config(&cfg_path, vc, &actor)?;
            println!(
                "Mounted vault '{}' ({}) in {}",
                name,
                abs_path.display(),
                cfg_path.display()
            );
            Ok(0)
        }
        Commands::Status {
            vault,
            json: as_json,
        } => {
            let mut engine = load_engine(&cli)?;
            let out = engine.cli_status(vault.as_deref())?;
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            } else {
                println!("Actor: {}", out["actor"].as_str().unwrap_or(""));
                if let Some(arr) = out["vaults"].as_array() {
                    for v in arr {
                        let pw = v["plaintext_secret_warnings"]
                            .as_array()
                            .map(|a| a.len())
                            .unwrap_or(0);
                        println!(
                            "- {} [{}] prio={} docs={} errors={} secret_warnings={} sync={} ({})",
                            v["name"].as_str().unwrap_or(""),
                            v["kind"].as_str().unwrap_or(""),
                            v["priority"].as_i64().unwrap_or(0),
                            v["indexed_docs"].as_u64().unwrap_or(0),
                            v["validation_errors"].as_u64().unwrap_or(0),
                            pw,
                            v["sync"]["state"].as_str().unwrap_or("unknown"),
                            v["path"].as_str().unwrap_or(""),
                        );
                    }
                }
            }
            Ok(0)
        }
        Commands::Sync {
            vault,
            json: as_json,
        } => {
            let mut engine = load_engine(&cli)?;
            let out = engine.cli_sync(vault.as_deref())?;
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            } else if let Some(arr) = out["synced"].as_array() {
                for s in arr {
                    println!(
                        "- {}: pushed={} pending={} rebased={} ff={}",
                        s["vault"].as_str().unwrap_or(""),
                        s["pushed"].as_bool().unwrap_or(false),
                        s["pending"].as_bool().unwrap_or(false),
                        s["rebased"].as_bool().unwrap_or(false),
                        s["fast_forwarded"].as_bool().unwrap_or(false),
                    );
                }
            }
            Ok(0)
        }
        Commands::Resume {
            project,
            vault,
            max_tokens,
            session_limit,
            focus,
            include_superseded,
            json: as_json,
        } => {
            let mut engine = load_engine(&cli)?;
            let mut args = json!({
                "project": project,
                "session_limit": session_limit,
                "include_superseded": include_superseded,
            });
            let map = args.as_object_mut().unwrap();
            if let Some(v) = vault {
                map.insert("vault".into(), json!(v));
            }
            if let Some(mt) = max_tokens {
                map.insert("max_tokens".into(), json!(mt));
            }
            if let Some(f) = focus {
                map.insert("focus".into(), json!(f));
            }
            let env = engine.call_tool("mind_resume", &args);
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&env).unwrap());
            } else if env["ok"].as_bool().unwrap_or(false) {
                println!("{}", env["data"]["pack"].as_str().unwrap_or(""));
            } else {
                return Err(MindError::new(
                    ErrorCode::EInternal,
                    env["error"]["message"]
                        .as_str()
                        .unwrap_or("resume failed")
                        .to_string(),
                ));
            }
            Ok(0)
        }
        Commands::Search {
            query,
            vault,
            types,
            project,
            mode,
            depth,
            limit,
            json: as_json,
        } => {
            let mut engine = load_engine(&cli)?;
            let mut args = json!({
                "query": query,
                "mode": mode,
                "depth": depth,
                "limit": limit,
            });
            let map = args.as_object_mut().unwrap();
            if let Some(v) = vault {
                map.insert("vault".into(), json!(v));
            }
            if !types.is_empty() {
                map.insert("types".into(), json!(types));
            }
            if let Some(p) = project {
                map.insert("project".into(), json!(p));
            }
            let env = engine.call_tool("mind_search", &args);
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&env).unwrap());
            } else if env["ok"].as_bool().unwrap_or(false) {
                if let Some(results) = env["data"]["results"].as_array() {
                    for r in results {
                        println!(
                            "[{}] {} ({}) {} — {}",
                            r["vault"].as_str().unwrap_or(""),
                            r["id"].as_str().unwrap_or(""),
                            r["type"].as_str().unwrap_or(""),
                            r["title"].as_str().unwrap_or(""),
                            r["path"].as_str().unwrap_or(""),
                        );
                    }
                }
            } else {
                return Err(MindError::new(
                    ErrorCode::EInternal,
                    env["error"]["message"]
                        .as_str()
                        .unwrap_or("search failed")
                        .to_string(),
                ));
            }
            Ok(0)
        }
        Commands::Secret { action } => {
            let mut engine = load_engine(&cli)?;
            match action {
                SecretCommands::Init {
                    vault,
                    recipients,
                    generate_key,
                    install_hook,
                    no_commit,
                    json: as_json,
                } => {
                    let out = engine.cli_secret_init(
                        vault,
                        recipients,
                        generate_key.as_deref(),
                        *install_hook,
                        *no_commit,
                    )?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else {
                        println!(
                            "Initialized secret zone in vault '{}' ({} recipient(s))",
                            vault,
                            out["recipients"].as_array().map(|a| a.len()).unwrap_or(0)
                        );
                        if let Some(pk) = out["generated_public_key"].as_str() {
                            println!("Generated age public key: {pk}");
                        }
                        if let Some(kf) = out["generated_key_file"].as_str() {
                            println!("Saved age private key (0600) to: {kf}");
                        }
                    }
                }
                SecretCommands::Set {
                    vault,
                    name,
                    purpose,
                    format,
                    kv,
                    from_env,
                    stdin_key,
                    replace,
                    owner,
                    key_file,
                    no_commit,
                    json: as_json,
                } => {
                    let pairs = parse_kv_inputs(kv, from_env, stdin_key.as_deref())?;
                    let out = engine.cli_secret_set(
                        vault,
                        name,
                        purpose,
                        format,
                        owner.as_deref(),
                        pairs,
                        *replace,
                        key_file.as_deref(),
                        *no_commit,
                    )?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else {
                        println!(
                            "Encrypted {} ({} key(s), {} recipient(s))",
                            out["handle"].as_str().unwrap_or(""),
                            out["key_names"].as_array().map(|a| a.len()).unwrap_or(0),
                            out["recipients_count"].as_u64().unwrap_or(0),
                        );
                    }
                }
                SecretCommands::List {
                    vault,
                    scope,
                    project,
                    include_unavailable,
                    key_file,
                    json: as_json,
                } => {
                    let out = engine.cli_secret_list(
                        vault.as_deref(),
                        scope.as_deref(),
                        project.as_deref(),
                        *include_unavailable,
                        key_file.as_deref(),
                    )?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else if let Some(arr) = out["secrets"].as_array() {
                        if arr.is_empty() {
                            println!("No accessible secrets found.");
                        }
                        for s in arr {
                            let keys = s["key_names"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str())
                                        .collect::<Vec<_>>()
                                        .join(",")
                                })
                                .unwrap_or_default();
                            println!(
                                "- {} [{}] available={} keys=[{}] — {}",
                                s["handle"].as_str().unwrap_or(""),
                                s["format"].as_str().unwrap_or(""),
                                s["available"].as_bool().unwrap_or(false),
                                keys,
                                s["purpose"].as_str().unwrap_or(""),
                            );
                        }
                    }
                }
                SecretCommands::Grant {
                    vault,
                    recipient,
                    secret,
                    key_file,
                    no_commit,
                    json: as_json,
                } => {
                    let out = engine.cli_secret_grant(
                        vault,
                        recipient,
                        secret.as_deref(),
                        key_file.as_deref(),
                        *no_commit,
                    )?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else {
                        println!(
                            "Granted {} in vault '{}' ({} file(s) updated)",
                            out["granted"].as_str().unwrap_or(""),
                            vault,
                            out["updated_files"]
                                .as_array()
                                .map(|a| a.len())
                                .unwrap_or(0),
                        );
                    }
                }
                SecretCommands::Revoke {
                    vault,
                    recipient,
                    secret,
                    rotate,
                    key_file,
                    no_commit,
                    json: as_json,
                } => {
                    let out = engine.cli_secret_revoke(
                        vault,
                        recipient,
                        secret.as_deref(),
                        *rotate,
                        key_file.as_deref(),
                        *no_commit,
                    )?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else {
                        println!(
                            "Revoked {} in vault '{}' (rotated={}, {} file(s) updated)",
                            out["revoked"].as_str().unwrap_or(""),
                            vault,
                            rotate,
                            out["updated_files"]
                                .as_array()
                                .map(|a| a.len())
                                .unwrap_or(0),
                        );
                        if !rotate {
                            eprintln!(
                                "Note: run `onemind secret rotate --vault {vault} --all` to rotate underlying data keys."
                            );
                        }
                    }
                }
                SecretCommands::Rotate {
                    vault,
                    name,
                    all,
                    kv,
                    key_file,
                    no_commit,
                    json: as_json,
                } => {
                    let overrides = if kv.is_empty() {
                        None
                    } else {
                        Some(parse_kv_inputs(kv, &[], None)?)
                    };
                    let out = engine.cli_secret_rotate(
                        vault,
                        name.as_deref(),
                        *all,
                        overrides,
                        key_file.as_deref(),
                        *no_commit,
                    )?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else {
                        println!(
                            "Rotated {} secret file(s) in vault '{}' at {}",
                            out["rotated_files"]
                                .as_array()
                                .map(|a| a.len())
                                .unwrap_or(0),
                            vault,
                            out["rotated_at"].as_str().unwrap_or(""),
                        );
                    }
                }
                SecretCommands::Guard {
                    vault,
                    staged,
                    json: as_json,
                } => {
                    let out = engine.cli_secret_guard(vault.as_deref(), *staged)?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else {
                        println!(
                            "Secret guard passed ({} file(s) scanned, 0 findings)",
                            out["files_scanned"].as_u64().unwrap_or(0)
                        );
                    }
                }
            }
            Ok(0)
        }
        Commands::Run {
            secrets,
            key_file,
            cmd,
        } => {
            let engine = load_engine(&cli)?;
            let program = cmd.first().ok_or_else(|| {
                MindError::new(ErrorCode::EInvalidArgument, "missing command after `--`")
            })?;
            let args = cmd[1..].to_vec();
            let res = engine.cli_run_with_secrets(secrets, key_file.as_deref(), program, &args)?;
            let code = (res.exit_code.clamp(0, 255)) as u8;
            Ok(code)
        }
        Commands::Goal { action } => {
            let mut engine = load_engine(&cli)?;
            match action {
                GoalCommands::Set {
                    project,
                    vault,
                    title,
                    north_star,
                    owner,
                    milestones,
                    non_goals,
                    constraints,
                    tags,
                    no_commit,
                    json: as_json,
                } => {
                    let mut parsed_ms = Vec::with_capacity(milestones.len());
                    for m in milestones {
                        parsed_ms.push(parse_milestone_arg(m)?);
                    }
                    let out = engine.cli_write_goal(WriteGoalRequest {
                        project: project.clone(),
                        vault: vault.clone(),
                        title: title.clone(),
                        north_star: north_star.clone(),
                        owner: owner.clone(),
                        milestones: parsed_ms,
                        non_goals: non_goals.clone(),
                        constraints: constraints.clone(),
                        tags: tags.clone(),
                        body: None,
                        no_commit: *no_commit,
                    })?;
                    if *as_json {
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    } else if let Some(pb) = out["proposal_branch"].as_str() {
                        println!(
                            "Goal '{}' written to proposal branch '{}' (protected path; main untouched)",
                            out["id"].as_str().unwrap_or(""),
                            pb
                        );
                        if let Some(url) = out["proposal"]["compare_url"].as_str() {
                            println!("Open PR: {url}");
                        }
                    } else {
                        println!(
                            "Updated {} in vault '{}' (rev {})",
                            out["id"].as_str().unwrap_or(""),
                            out["vault"].as_str().unwrap_or(""),
                            out["revision"].as_u64().unwrap_or(1),
                        );
                    }
                }
            }
            Ok(0)
        }
        Commands::Consolidate {
            vault,
            target_vault,
            project,
            since,
            until,
            min_sessions,
            dry_run,
            no_commit,
            json: as_json,
        } => {
            let mut engine = load_engine(&cli)?;
            let now = Utc::now();
            let since_dt = parse_since_spec(since, now)?;
            let until_dt = match until {
                Some(u) => parse_rfc3339_utc(u).ok_or_else(|| {
                    MindError::new(
                        ErrorCode::EInvalidArgument,
                        format!("invalid --until timestamp '{u}'; expected RFC 3339 UTC"),
                    )
                })?,
                None => now,
            };
            let out = engine.cli_consolidate(ConsolidateRequest {
                vault: vault.clone(),
                target_vault: target_vault.clone(),
                project: project.clone(),
                since: since_dt,
                until: until_dt,
                min_sessions: *min_sessions,
                dry_run: *dry_run,
                no_commit: *no_commit,
            })?;
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            } else {
                println!(
                    "Consolidation complete (dry_run={}): scanned={} matched={} drafts={} skipped={}",
                    dry_run,
                    out["scanned_sessions"].as_u64().unwrap_or(0),
                    out["matched_sessions"].as_u64().unwrap_or(0),
                    out["drafts"].as_array().map(|a| a.len()).unwrap_or(0),
                    out["skipped"].as_array().map(|a| a.len()).unwrap_or(0),
                );
                if let Some(arr) = out["drafts"].as_array() {
                    for d in arr {
                        println!(
                            "- [draft] {} ({}) — {} source(s)",
                            d["path"].as_str().unwrap_or(""),
                            d["id"].as_str().unwrap_or(""),
                            d["sources"].as_array().map(|a| a.len()).unwrap_or(0),
                        );
                    }
                }
            }
            Ok(0)
        }
        Commands::Mcp => {
            let mut engine = load_engine(&cli)?;
            run_stdio_server(&mut engine).map_err(|e| {
                MindError::new(ErrorCode::EInternal, format!("MCP stdio error: {e}"))
            })?;
            Ok(0)
        }
    }
}
