use age::secrecy::ExposeSecret;
use age::x25519;
use mind_core::error::{ErrorCode, MindError};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Generated age X25519 keypair.
/// The private key is wrapped in `Zeroizing` and never exposed via `Debug`.
pub struct GeneratedKeypair {
    pub public_key: String,
    pub secret_key: Zeroizing<String>,
}

impl std::fmt::Debug for GeneratedKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedKeypair")
            .field("public_key", &self.public_key)
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// Generate a fresh X25519 age keypair (`age1...` / `AGE-SECRET-KEY-1...`).
pub fn generate_age_keypair() -> GeneratedKeypair {
    let identity = x25519::Identity::generate();
    let public_key = identity.to_public().to_string();
    let secret_str = identity.to_string();
    let secret_key = Zeroizing::new(secret_str.expose_secret().to_string());
    GeneratedKeypair {
        public_key,
        secret_key,
    }
}

/// Validate and parse an `age1...` X25519 recipient public key.
/// Explicitly rejects `AGE-SECRET-KEY-1...` private keys to prevent accidental commits.
pub fn parse_age_recipient(raw: &str) -> Result<x25519::Recipient, MindError> {
    let trimmed = raw.trim();
    if trimmed.starts_with("AGE-SECRET-KEY-") {
        return Err(MindError::new(
            ErrorCode::EPlaintextSecret,
            "refusing to accept an age private key where a public recipient (age1...) is required",
        )
        .with_hint("provide the public key starting with 'age1...'"));
    }
    trimmed.parse::<x25519::Recipient>().map_err(|e| {
        MindError::new(
            ErrorCode::EInvalidArgument,
            format!("invalid age recipient public key '{trimmed}': {e}"),
        )
        .with_hint("expected a valid Bech32 age public key starting with 'age1'")
    })
}

/// Parse one or more `AGE-SECRET-KEY-1...` lines from text (ignoring comments and blank lines).
pub fn parse_identities_from_str(content: &str) -> Result<Vec<x25519::Identity>, MindError> {
    let mut ids = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let id = trimmed.parse::<x25519::Identity>().map_err(|_| {
            MindError::new(
                ErrorCode::EInvalidArgument,
                "invalid age private key entry in key source",
            )
        })?;
        ids.push(id);
    }
    Ok(ids)
}

/// Resolve local age identities in standard priority order (compatible with both One-Mind and SOPS):
/// 1. Explicit `key_file` argument
/// 2. `ONEMIND_AGE_KEY` env var (raw key text)
/// 3. `SOPS_AGE_KEY` env var (raw key text)
/// 4. `ONEMIND_AGE_KEY_FILE` env var (path)
/// 5. `SOPS_AGE_KEY_FILE` env var (path)
/// 6. `${XDG_CONFIG_HOME:-~/.config}/onemind/age/keys.txt`
/// 7. `${XDG_CONFIG_HOME:-~/.config}/sops/age/keys.txt`
pub fn load_local_identities(
    explicit_key_file: Option<&Path>,
) -> Result<Vec<x25519::Identity>, MindError> {
    if let Some(p) = explicit_key_file {
        let raw = Zeroizing::new(fs::read_to_string(p).map_err(|e| {
            MindError::new(
                ErrorCode::ENotFound,
                format!("failed to read age key file '{}': {e}", p.display()),
            )
        })?);
        return parse_identities_from_str(&raw);
    }

    for env_key in ["ONEMIND_AGE_KEY", "SOPS_AGE_KEY"] {
        if let Ok(val) = std::env::var(env_key) {
            let z = Zeroizing::new(val);
            if !z.trim().is_empty() {
                return parse_identities_from_str(&z);
            }
        }
    }

    for env_path in ["ONEMIND_AGE_KEY_FILE", "SOPS_AGE_KEY_FILE"] {
        if let Ok(p) = std::env::var(env_path)
            && !p.trim().is_empty()
        {
            let path = PathBuf::from(&p);
            let raw = Zeroizing::new(fs::read_to_string(&path).map_err(|e| {
                MindError::new(
                    ErrorCode::ENotFound,
                    format!("failed to read age key file '{p}': {e}"),
                )
            })?);
            return parse_identities_from_str(&raw);
        }
    }

    for candidate in default_key_file_candidates() {
        if candidate.is_file() {
            let raw = Zeroizing::new(fs::read_to_string(&candidate).map_err(|e| {
                MindError::new(
                    ErrorCode::EInternal,
                    format!("failed to read age key file '{}': {e}", candidate.display()),
                )
            })?);
            return parse_identities_from_str(&raw);
        }
    }

    Ok(Vec::new())
}

/// Extract the set of `age1...` public keys corresponding to currently available local identities.
/// Never decrypts any secret payload.
pub fn local_public_keys(explicit_key_file: Option<&Path>) -> HashSet<String> {
    load_local_identities(explicit_key_file)
        .unwrap_or_default()
        .into_iter()
        .map(|id| id.to_public().to_string())
        .collect()
}

/// Default local key file locations (outside any Git vault).
pub fn default_key_file_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let config_base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config"))
        });

    if let Some(base) = config_base {
        out.push(base.join("onemind/age/keys.txt"));
        out.push(base.join("sops/age/keys.txt"));
    }
    out
}

/// Persist a generated age private key to `dest` with `0600` permissions on Unix.
/// Fails closed if `dest` is inside any forbidden Vault root directory so private keys
/// can NEVER accidentally be stored inside a Git-tracked vault.
pub fn write_key_file_safely(
    dest: &Path,
    keypair: &GeneratedKeypair,
    forbidden_vault_roots: &[PathBuf],
    created_at_rfc3339: &str,
) -> Result<(), MindError> {
    // Resolve destination parent to check containment against vault roots
    let abs_dest = if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| MindError::new(ErrorCode::EInternal, e.to_string()))?
            .join(dest)
    };
    let check_dir = abs_dest.parent().unwrap_or(&abs_dest);
    let canon_check = fs::canonicalize(check_dir).unwrap_or_else(|_| check_dir.to_path_buf());
    for root in forbidden_vault_roots {
        let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if canon_check.starts_with(&canon_root) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!(
                    "refusing to write age private key inside vault directory '{}'",
                    root.display()
                ),
            )
            .with_hint(
                "store your age private key outside the vault, e.g. ~/.config/onemind/age/keys.txt",
            ));
        }
    }

    if let Some(parent) = abs_dest.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to create key directory: {e}"),
            )
        })?;
    }

    let content = Zeroizing::new(format!(
        "# created: {created_at_rfc3339}\n# public key: {}\n{}\n",
        keypair.public_key,
        keypair.secret_key.as_str()
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&abs_dest)
            .map_err(|e| {
                MindError::new(
                    ErrorCode::EInternal,
                    format!("failed to write key file '{}': {e}", abs_dest.display()),
                )
            })?;
        f.write_all(content.as_bytes()).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to write key file: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to fsync key file: {e}"),
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::File::create(&abs_dest).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to write key file '{}': {e}", abs_dest.display()),
            )
        })?;
        f.write_all(content.as_bytes()).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to write key file: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to fsync key file: {e}"),
            )
        })?;
    }

    Ok(())
}
