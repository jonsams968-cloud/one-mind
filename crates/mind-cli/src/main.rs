use clap::{Parser, Subcommand, ValueEnum};
use mind_cli::engine::{OneMindEngine, init_vault_dir, mount_vault_in_config};
use mind_cli::fs_util::resolve_config_path;
use mind_cli::mcp::run_stdio_server;
use mind_core::CONTRACT_VERSION;
use mind_core::config::{VaultConfig, VaultKind, parse_config};
use mind_core::error::{ErrorCode, MindError};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "onemind",
    about = "One-Mind: federated Obsidian-compatible cognitive memory & cross-model resume middleware",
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
    /// Start the MCP stdio server (JSON-RPC 2.0)
    Mcp,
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

    let res = run(cli);
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error [{}]: {}", e.code.as_str(), e.message);
            if let Some(hint) = e.hint {
                eprintln!("Hint: {hint}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), MindError> {
    match &cli.command {
        Commands::Init {
            path,
            name,
            kind,
            remote,
            branch,
            projects,
            backend,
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
                    proposal_required: vec![],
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
            Ok(())
        }
        Commands::Mount {
            name,
            kind,
            path,
            remote,
            branch,
            projects,
            backend,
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
                proposal_required: vec![],
            };
            let cfg_path = default_write_config_path(cli.config.as_deref());
            mount_vault_in_config(&cfg_path, vc, &actor)?;
            println!(
                "Mounted vault '{}' ({}) in {}",
                name,
                abs_path.display(),
                cfg_path.display()
            );
            Ok(())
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
                        println!(
                            "- {} [{}] prio={} docs={} errors={} sync={} ({})",
                            v["name"].as_str().unwrap_or(""),
                            v["kind"].as_str().unwrap_or(""),
                            v["priority"].as_i64().unwrap_or(0),
                            v["indexed_docs"].as_u64().unwrap_or(0),
                            v["validation_errors"].as_u64().unwrap_or(0),
                            v["sync"]["state"].as_str().unwrap_or("unknown"),
                            v["path"].as_str().unwrap_or(""),
                        );
                    }
                }
            }
            Ok(())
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
            Ok(())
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
            Ok(())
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
            Ok(())
        }
        Commands::Mcp => {
            let mut engine = load_engine(&cli)?;
            run_stdio_server(&mut engine)
                .map_err(|e| MindError::new(ErrorCode::EInternal, format!("MCP stdio error: {e}")))
        }
    }
}
