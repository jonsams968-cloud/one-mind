use crate::embedding::{DEFAULT_EMBEDDING_DIM, LOCAL_EMBEDDER_MODEL_ID};
use crate::error::{ErrorCode, MindError};
use crate::id::{is_valid_secret_name, is_valid_slug, is_valid_user_slug, is_valid_vault_name};
use crate::schema::DocType;
use crate::secret_guard::detect_plaintext_secret;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultKind {
    Personal,
    Team,
    Project,
}

impl VaultKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Team => "team",
            Self::Project => "project",
        }
    }

    pub fn default_priority(&self) -> i32 {
        match self {
            Self::Personal => 100,
            Self::Team => 200,
            Self::Project => 300,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneMindConfig {
    pub version: u32,
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub sync: SyncConfig,
    pub vaults: Vec<VaultConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default, skip_serializing_if = "is_default_embedding")]
    pub embedding: EmbeddingConfig,
    #[serde(default, skip_serializing_if = "is_default_archive")]
    pub archive: ArchiveConfig,
    #[serde(default, skip_serializing_if = "is_default_a2a")]
    pub a2a: A2aConfig,
}

fn is_default_embedding(c: &EmbeddingConfig) -> bool {
    c == &EmbeddingConfig::default()
}
fn is_default_archive(c: &ArchiveConfig) -> bool {
    c == &ArchiveConfig::default()
}
fn is_default_a2a(c: &A2aConfig) -> bool {
    c == &A2aConfig::default()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbeddingConfig {
    #[serde(default = "default_embedding_provider")]
    pub provider: String, // "local" | "disabled" | "external"
    #[serde(default = "default_embedding_dim")]
    pub dimensions: usize,
    #[serde(default = "default_embedding_model")]
    pub model: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default = "default_rrf_k")]
    pub rrf_k: u32,
}

impl Default for EmbeddingConfig {
    fn default() -> Self {
        Self {
            provider: default_embedding_provider(),
            dimensions: default_embedding_dim(),
            model: default_embedding_model(),
            endpoint: None,
            rrf_k: default_rrf_k(),
        }
    }
}

/// Cold archive backend configuration (local / AWS S3 / Cloudflare R2 / MinIO).
/// By security invariant, credentials MUST NEVER appear in `onemind.toml` — only
/// environment variable names (`*_env`) or a One-Mind `secret://<vault>/<name>` handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveConfig {
    #[serde(default = "default_archive_store")]
    pub default_store: String, // "local" | "s3" | "r2"
    #[serde(default = "default_archive_local_dir")]
    pub local_dir: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default = "default_archive_region")]
    pub region: String,
    #[serde(default)]
    pub bucket: Option<String>,
    #[serde(default = "default_archive_prefix")]
    pub prefix: String,
    #[serde(default = "default_true")]
    pub path_style: bool,
    #[serde(default = "default_archive_access_key_env")]
    pub access_key_env: String,
    #[serde(default = "default_archive_secret_key_env")]
    pub secret_key_env: String,
    #[serde(default)]
    pub session_token_env: Option<String>,
    #[serde(default)]
    pub secret_handle: Option<String>,
}

impl Default for ArchiveConfig {
    fn default() -> Self {
        Self {
            default_store: default_archive_store(),
            local_dir: default_archive_local_dir(),
            endpoint: None,
            region: default_archive_region(),
            bucket: None,
            prefix: default_archive_prefix(),
            path_style: true,
            access_key_env: default_archive_access_key_env(),
            secret_key_env: default_archive_secret_key_env(),
            session_token_env: None,
            secret_handle: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedA2aKey {
    pub key_id: String,
    #[serde(default)]
    pub org_id: Option<String>,
    pub public_key: String, // base64url / standard base64 / hex Ed25519 verifying key
}

/// Optional A2A-Link ecosystem interop configuration (100% optional; One-Mind runs standalone).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct A2aConfig {
    #[serde(default = "default_a2a_node_bin")]
    pub a2a_node_bin: String,
    #[serde(default)]
    pub state_dir: Option<String>,
    #[serde(default)]
    pub require_approval_for: Vec<String>,
    #[serde(default)]
    pub trusted_keys_file: Option<String>,
    #[serde(default)]
    pub trusted_keys: Vec<TrustedA2aKey>,
    #[serde(default)]
    pub audit_log_path: Option<String>,
}

impl Default for A2aConfig {
    fn default() -> Self {
        Self {
            a2a_node_bin: default_a2a_node_bin(),
            state_dir: None,
            require_approval_for: Vec::new(),
            trusted_keys_file: None,
            trusted_keys: Vec::new(),
            audit_log_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralConfig {
    #[serde(default = "default_actor")]
    pub actor: String,
    #[serde(default = "default_max_tokens")]
    pub default_max_tokens: usize,
    #[serde(default = "default_max_tokens_cap")]
    pub max_tokens_cap: usize,
    #[serde(default = "default_true")]
    pub index_watch: bool,
    #[serde(default = "default_true")]
    pub auto_reindex: bool,
    #[serde(default = "default_lock_timeout_ms")]
    pub lock_timeout_ms: u64,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            actor: default_actor(),
            default_max_tokens: default_max_tokens(),
            max_tokens_cap: default_max_tokens_cap(),
            index_watch: true,
            auto_reindex: true,
            lock_timeout_ms: default_lock_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConfig {
    #[serde(default = "default_backend")]
    pub default_backend: String,
    #[serde(default = "default_true")]
    pub pull_before_write: bool,
    #[serde(default = "default_true")]
    pub push_after_commit: bool,
    #[serde(default = "default_rebase_retries")]
    pub rebase_retries: u32,
    #[serde(default = "default_conflict_prefix")]
    pub conflict_branch_prefix: String,
    #[serde(default = "default_proposal_prefix")]
    pub proposal_branch_prefix: String,
    #[serde(default = "default_true")]
    pub push_conflict_branch: bool,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            default_backend: default_backend(),
            pull_before_write: true,
            push_after_commit: true,
            rebase_retries: default_rebase_retries(),
            conflict_branch_prefix: default_conflict_prefix(),
            proposal_branch_prefix: default_proposal_prefix(),
            push_conflict_branch: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    pub name: String,
    pub kind: VaultKind,
    pub path: String,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default)]
    pub backend: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: Option<i32>,
    #[serde(default = "default_projects")]
    pub projects: Vec<String>,
    #[serde(default = "default_read")]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub proposal_required: Vec<String>,
}

impl VaultConfig {
    pub fn effective_priority(&self) -> i32 {
        self.priority
            .unwrap_or_else(|| self.kind.default_priority())
    }

    pub fn effective_backend<'a>(&'a self, sync: &'a SyncConfig) -> &'a str {
        self.backend.as_deref().unwrap_or(&sync.default_backend)
    }

    pub fn matches_project(&self, project: &str) -> bool {
        if project == "*" {
            return self.projects.iter().any(|p| p == "*");
        }
        self.projects.iter().any(|p| p == "*" || p == project)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingRule {
    #[serde(default)]
    pub match_type: Option<Vec<DocType>>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    pub vault: String,
}

fn default_actor() -> String {
    "user".to_string()
}
fn default_max_tokens() -> usize {
    4000
}
fn default_max_tokens_cap() -> usize {
    64000
}
fn default_lock_timeout_ms() -> u64 {
    3000
}
fn default_backend() -> String {
    "git".to_string()
}
fn default_rebase_retries() -> u32 {
    3
}
fn default_conflict_prefix() -> String {
    "conflict/".to_string()
}
fn default_proposal_prefix() -> String {
    "proposal/".to_string()
}
fn default_branch() -> String {
    "main".to_string()
}
fn default_projects() -> Vec<String> {
    vec!["*".to_string()]
}
fn default_read() -> Vec<String> {
    vec!["**".to_string()]
}
fn default_true() -> bool {
    true
}
fn default_embedding_provider() -> String {
    "local".to_string()
}
fn default_embedding_dim() -> usize {
    DEFAULT_EMBEDDING_DIM
}
fn default_embedding_model() -> String {
    LOCAL_EMBEDDER_MODEL_ID.to_string()
}
fn default_rrf_k() -> u32 {
    60
}
fn default_archive_store() -> String {
    "local".to_string()
}
fn default_archive_local_dir() -> String {
    "~/.onemind/archive".to_string()
}
fn default_archive_region() -> String {
    "auto".to_string()
}
fn default_archive_prefix() -> String {
    "transcripts/".to_string()
}
fn default_archive_access_key_env() -> String {
    "ONEMIND_ARCHIVE_ACCESS_KEY_ID".to_string()
}
fn default_archive_secret_key_env() -> String {
    "ONEMIND_ARCHIVE_SECRET_ACCESS_KEY".to_string()
}
fn default_a2a_node_bin() -> String {
    "a2a-node".to_string()
}

fn is_valid_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_uppercase() || first == '_') {
        return false;
    }
    if name.starts_with("AKIA") || name.starts_with("ASIA") {
        return false;
    }
    chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn is_valid_secret_handle(handle: &str) -> bool {
    let Some(rest) = handle.strip_prefix("secret://") else {
        return false;
    };
    let Some((vault, name)) = rest.split_once('/') else {
        return false;
    };
    is_valid_vault_name(vault) && is_valid_secret_name(name)
}

/// Expand leading `~` or `~/` using the provided home directory string (pure, no env IO).
pub fn expand_tilde(path: &str, home: Option<&str>) -> String {
    if path == "~" {
        return home.unwrap_or("~").to_string();
    }
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(h) = home
    {
        let h_trimmed = h.trim_end_matches('/');
        return format!("{h_trimmed}/{rest}");
    }
    path.to_string()
}

/// Normalize a path string lexically (remove trailing `/` and redundant `./`) for duplicate checks.
fn normalize_config_path(p: &str) -> String {
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parse and validate `onemind.toml` content per FEDERATION_AND_SYNC §2.
pub fn parse_config(toml_str: &str, home: Option<&str>) -> Result<OneMindConfig, MindError> {
    let mut cfg: OneMindConfig = toml::from_str(toml_str).map_err(|e| {
        MindError::new(
            ErrorCode::EConfigInvalid,
            format!("failed to parse onemind.toml: {e}"),
        )
        .with_hint("fix syntax or remove unknown keys in onemind.toml")
    })?;

    if cfg.version != 1 {
        return Err(MindError::new(
            ErrorCode::EConfigUnsupportedVersion,
            format!("unsupported config version {}, expected 1", cfg.version),
        ));
    }

    if !is_valid_user_slug(&cfg.general.actor) {
        return Err(MindError::new(
            ErrorCode::EConfigInvalid,
            format!("invalid general.actor '{}'", cfg.general.actor),
        ));
    }

    let known_backends = ["git", "none"];
    if !known_backends.contains(&cfg.sync.default_backend.as_str()) {
        return Err(MindError::new(
            ErrorCode::EConfigInvalid,
            format!(
                "unknown sync.default_backend '{}'",
                cfg.sync.default_backend
            ),
        ));
    }

    if cfg.vaults.is_empty() {
        return Err(MindError::new(
            ErrorCode::EConfigInvalid,
            "at least one [[vaults]] entry is required",
        ));
    }

    let mut seen_names = HashSet::new();
    let mut seen_paths = HashSet::new();

    for v in &mut cfg.vaults {
        if !is_valid_vault_name(&v.name) {
            return Err(MindError::new(
                ErrorCode::EConfigInvalid,
                format!("invalid vault name '{}'", v.name),
            ));
        }
        if !seen_names.insert(v.name.clone()) {
            return Err(MindError::new(
                ErrorCode::EConfigInvalid,
                format!("duplicate vault name '{}'", v.name),
            ));
        }
        v.path = expand_tilde(&v.path, home);
        let norm_path = normalize_config_path(&v.path);
        if !seen_paths.insert(norm_path) {
            return Err(MindError::new(
                ErrorCode::EConfigInvalid,
                format!("duplicate vault path '{}'", v.path),
            ));
        }
        if v.kind == VaultKind::Project
            && (v.projects.is_empty() || v.projects.iter().any(|p| p == "*"))
        {
            return Err(MindError::new(
                ErrorCode::EConfigInvalid,
                format!(
                    "project vault '{}' must declare explicit non-wildcard projects",
                    v.name
                ),
            ));
        }
        for p in &v.projects {
            if p != "*" && !is_valid_slug(p) {
                return Err(MindError::new(
                    ErrorCode::EConfigInvalid,
                    format!("invalid project slug '{}' in vault '{}'", p, v.name),
                ));
            }
        }
        let backend = v.effective_backend(&cfg.sync);
        if !known_backends.contains(&backend) {
            return Err(MindError::new(
                ErrorCode::EConfigInvalid,
                format!("unknown backend '{}' in vault '{}'", backend, v.name),
            ));
        }
    }

    for rule in &cfg.routing.rules {
        if !seen_names.contains(&rule.vault) {
            return Err(MindError::new(
                ErrorCode::EConfigInvalid,
                format!("routing rule references unknown vault '{}'", rule.vault),
            ));
        }
        if let Some(proj) = &rule.project
            && proj != "*"
            && !is_valid_slug(proj)
        {
            return Err(MindError::new(
                ErrorCode::EConfigInvalid,
                format!("invalid project '{proj}' in routing rule"),
            ));
        }
    }

    // Validate [embedding]
    if !matches!(
        cfg.embedding.provider.as_str(),
        "local" | "disabled" | "external"
    ) {
        return Err(MindError::new(
            ErrorCode::EConfigInvalid,
            format!(
                "unknown embedding.provider '{}', expected local|disabled|external",
                cfg.embedding.provider
            ),
        ));
    }
    if !(32..=2048).contains(&cfg.embedding.dimensions) {
        return Err(MindError::new(
            ErrorCode::EConfigInvalid,
            "embedding.dimensions must be between 32 and 2048",
        ));
    }
    if cfg.embedding.rrf_k == 0 {
        return Err(MindError::new(
            ErrorCode::EConfigInvalid,
            "embedding.rrf_k must be >= 1",
        ));
    }

    // Validate [archive] + enforce ZERO plaintext cloud credentials in onemind.toml
    if !matches!(cfg.archive.default_store.as_str(), "local" | "s3" | "r2") {
        return Err(MindError::new(
            ErrorCode::EConfigInvalid,
            format!(
                "unknown archive.default_store '{}', expected local|s3|r2",
                cfg.archive.default_store
            ),
        ));
    }
    cfg.archive.local_dir = expand_tilde(&cfg.archive.local_dir, home);
    if !is_valid_env_var_name(&cfg.archive.access_key_env) {
        return Err(MindError::new(
            ErrorCode::EPlaintextSecret,
            "archive.access_key_env must be an uppercase environment variable name (never a literal access key)",
        ));
    }
    if !is_valid_env_var_name(&cfg.archive.secret_key_env) {
        return Err(MindError::new(
            ErrorCode::EPlaintextSecret,
            "archive.secret_key_env must be an uppercase environment variable name (never a literal secret key)",
        ));
    }
    if let Some(tok_env) = &cfg.archive.session_token_env
        && !is_valid_env_var_name(tok_env)
    {
        return Err(MindError::new(
            ErrorCode::EPlaintextSecret,
            "archive.session_token_env must be an uppercase environment variable name",
        ));
    }
    if let Some(handle) = &cfg.archive.secret_handle
        && !is_valid_secret_handle(handle)
    {
        return Err(MindError::new(
            ErrorCode::EConfigInvalid,
            format!("invalid archive.secret_handle '{handle}'; expected secret://<vault>/<name>"),
        ));
    }
    for field in [
        cfg.archive.endpoint.as_deref().unwrap_or(""),
        cfg.archive.bucket.as_deref().unwrap_or(""),
        cfg.archive.prefix.as_str(),
        cfg.archive.local_dir.as_str(),
    ] {
        if let Some(rule) = detect_plaintext_secret(field) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!("plaintext credential detected in [archive] config ({rule})"),
            ));
        }
    }

    // Expand ~ in [a2a] paths
    if let Some(sd) = &cfg.a2a.state_dir {
        cfg.a2a.state_dir = Some(expand_tilde(sd, home));
    }
    if let Some(kf) = &cfg.a2a.trusted_keys_file {
        cfg.a2a.trusted_keys_file = Some(expand_tilde(kf, home));
    }
    if let Some(ap) = &cfg.a2a.audit_log_path {
        cfg.a2a.audit_log_path = Some(expand_tilde(ap, home));
    }

    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config_and_rejects_invalid() {
        let toml = r#"
version = 1

[general]
actor = "dick"

[[vaults]]
name = "personal"
kind = "personal"
path = "~/Vaults/personal"
write = ["sessions/**", "handoffs/**"]

[[vaults]]
name = "proj-one-mind"
kind = "project"
path = "/tmp/proj-one-mind"
projects = ["one-mind"]
write = ["sessions/**", "handoffs/**"]
"#;
        let cfg = parse_config(toml, Some("/home/dick")).unwrap();
        assert_eq!(cfg.vaults[0].path, "/home/dick/Vaults/personal");
        assert_eq!(cfg.vaults[0].effective_priority(), 100);
        assert_eq!(cfg.vaults[1].effective_priority(), 300);

        // Unknown key rejected
        let bad_unknown = format!("{toml}\nunknown_top = true\n");
        assert_eq!(
            parse_config(&bad_unknown, None).unwrap_err().code,
            ErrorCode::EConfigInvalid
        );

        // Wrong version rejected
        let bad_ver = toml.replace("version = 1", "version = 2");
        assert_eq!(
            parse_config(&bad_ver, None).unwrap_err().code,
            ErrorCode::EConfigUnsupportedVersion
        );

        // Project vault with wildcard projects rejected
        let bad_proj = toml.replace("projects = [\"one-mind\"]", "projects = [\"*\"]");
        assert_eq!(
            parse_config(&bad_proj, None).unwrap_err().code,
            ErrorCode::EConfigInvalid
        );
    }
}
