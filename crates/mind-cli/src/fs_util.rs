use chrono::{DateTime, Duration, Utc};
use fs2::FileExt;
use mind_core::error::{ErrorCode, MindError};
use mind_core::etag::sha256_hex;
use mind_core::supersession::SupersessionJournal;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration as StdDuration, Instant};

/// Atomic file write per VAULT_SPEC §3.7:
/// same-directory temp file `.<name>.tmp-<rand>` -> write -> fsync -> rename -> fsync parent dir.
pub fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), MindError> {
    let parent = target.parent().ok_or_else(|| {
        MindError::new(ErrorCode::EInternal, "target path has no parent directory")
    })?;
    fs::create_dir_all(parent).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to create parent directory: {e}"),
        )
    })?;

    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let rand_suffix: u32 = rand::thread_rng().r#gen();
    let tmp_path = parent.join(format!(".{fname}.tmp-{rand_suffix:08x}"));

    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                MindError::new(
                    ErrorCode::EInternal,
                    format!("failed to create temp file: {e}"),
                )
            })?;
        f.write_all(bytes).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to write temp file: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to fsync temp file: {e}"),
            )
        })?;
    }

    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to rename temp file into place: {e}"),
        )
    })?;

    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Exclusive advisory write lock on `<vault_root>/.onemind/locks/vault.lock`.
pub struct VaultLock {
    file: File,
}

impl VaultLock {
    pub fn acquire(vault_root: &Path, timeout_ms: u64) -> Result<Self, MindError> {
        let lock_dir = vault_root.join(".onemind/locks");
        fs::create_dir_all(&lock_dir).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to create lock directory: {e}"),
            )
        })?;
        let lock_path = lock_dir.join("vault.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| {
                MindError::new(
                    ErrorCode::EInternal,
                    format!("failed to open vault lock file: {e}"),
                )
            })?;

        let deadline = Instant::now() + StdDuration::from_millis(timeout_ms.max(50));
        loop {
            match file.try_lock_exclusive() {
                Ok(()) => return Ok(Self { file }),
                Err(_) if Instant::now() < deadline => {
                    thread::sleep(StdDuration::from_millis(10));
                }
                Err(e) => {
                    return Err(MindError::new(
                        ErrorCode::EInternal,
                        format!("timed out acquiring vault write lock after {timeout_ms}ms: {e}"),
                    )
                    .with_retryable(true));
                }
            }
        }
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

/// Idempotency record stored at `<vault_root>/.onemind/idempotency/<tool>-<sha256(key)>.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub result: Value,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub fn load_idempotency(
    vault_root: &Path,
    tool: &str,
    key: &str,
    now: DateTime<Utc>,
) -> Option<Value> {
    let path = idempotency_path(vault_root, tool, key);
    let raw = fs::read_to_string(&path).ok()?;
    let rec: IdempotencyRecord = serde_json::from_str(&raw).ok()?;
    if rec.expires_at > now {
        Some(rec.result)
    } else {
        let _ = fs::remove_file(&path);
        None
    }
}

pub fn save_idempotency(
    vault_root: &Path,
    tool: &str,
    key: &str,
    result: &Value,
    now: DateTime<Utc>,
) -> Result<(), MindError> {
    let path = idempotency_path(vault_root, tool, key);
    let rec = IdempotencyRecord {
        result: result.clone(),
        created_at: now,
        expires_at: now + Duration::hours(24),
    };
    let bytes = serde_json::to_vec_pretty(&rec).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to serialize idempotency record: {e}"),
        )
    })?;
    write_atomic(&path, &bytes)
}

fn idempotency_path(vault_root: &Path, tool: &str, key: &str) -> PathBuf {
    let hash = sha256_hex(key.as_bytes());
    vault_root
        .join(".onemind/idempotency")
        .join(format!("{tool}-{hash}.json"))
}

/// Write a multi-file supersession journal before mutating files per VAULT_SPEC §3.7.
pub fn write_journal(
    vault_root: &Path,
    journal: &SupersessionJournal,
) -> Result<PathBuf, MindError> {
    let path = vault_root
        .join(".onemind/journal")
        .join(format!("{}.json", journal.op_id));
    let bytes = serde_json::to_vec_pretty(journal).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to serialize journal: {e}"),
        )
    })?;
    write_atomic(&path, &bytes)?;
    Ok(path)
}

pub fn remove_journal(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Recover any incomplete multi-file supersession journals in `<vault_root>/.onemind/journal/`.
/// Per VAULT_SPEC §3.7:
/// - If new ADR already exists on disk -> finish applying any unapplied old ADR updates, then delete journal.
/// - If new ADR does NOT exist -> clean up and delete journal so old ADRs remain active.
pub fn recover_journals(vault_root: &Path) -> Result<usize, MindError> {
    let jdir = vault_root.join(".onemind/journal");
    if !jdir.is_dir() {
        return Ok(0);
    }
    let mut recovered = 0usize;
    let entries = fs::read_dir(&jdir).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to read journal dir: {e}"),
        )
    })?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(journal) = serde_json::from_str::<SupersessionJournal>(&raw) else {
            let _ = fs::remove_file(&p);
            continue;
        };
        let new_adr_abs = vault_root.join(&journal.new_adr_path);
        if new_adr_abs.is_file() {
            // Roll forward: ensure all superseded targets are marked superseded
            for upd in &journal.updates {
                let target_abs = vault_root.join(&upd.path);
                let needs_write = fs::read(&target_abs)
                    .map(|b| mind_core::etag::compute_etag(&b) != upd.new_etag)
                    .unwrap_or(true);
                if needs_write {
                    write_atomic(&target_abs, upd.new_content.as_bytes())?;
                }
            }
        }
        // Whether rolled forward or rolled back (new ADR never landed), remove journal
        let _ = fs::remove_file(&p);
        recovered += 1;
    }
    Ok(recovered)
}

/// Resolve `onemind.toml` config path per FEDERATION_AND_SYNC §2.1 priority:
/// 1. `--config <path>`
/// 2. `ONEMIND_CONFIG` env var
/// 3. `./onemind.toml`
/// 4. `${XDG_CONFIG_HOME:-~/.config}/onemind/onemind.toml`
pub fn resolve_config_path(cli_opt: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = cli_opt {
        return Some(p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("ONEMIND_CONFIG")
        && !env_p.trim().is_empty()
    {
        let p = PathBuf::from(env_p);
        if p.is_file() {
            return Some(p);
        }
    }
    let cwd = PathBuf::from("./onemind.toml");
    if cwd.is_file() {
        return Some(cwd);
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        let p = PathBuf::from(xdg).join("onemind/onemind.toml");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".config/onemind/onemind.toml");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Ensure a Vault directory has the standard One-Mind skeleton & `.gitignore` per VAULT_SPEC §2.
pub fn scaffold_vault_dirs(vault_root: &Path, vault_name: &str) -> Result<Vec<String>, MindError> {
    let dirs = [
        "goals",
        "decisions",
        "handoffs",
        "sessions",
        "knowledge",
        "knowledge/assets",
        "assets",
        ".onemind",
        ".onemind/journal",
        ".onemind/idempotency",
        ".onemind/locks",
    ];
    for d in dirs {
        fs::create_dir_all(vault_root.join(d)).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to create directory '{d}': {e}"),
            )
        })?;
    }

    let mut created_files = Vec::new();
    let gitignore_path = vault_root.join(".gitignore");
    if !gitignore_path.exists() {
        let content = ".onemind/\n.obsidian/workspace*.json\n*.tmp\n*.swp\n.DS_Store\n";
        write_atomic(&gitignore_path, content.as_bytes())?;
        created_files.push(".gitignore".to_string());
    }

    let readme_path = vault_root.join("README.md");
    if !readme_path.exists() {
        let content = format!(
            "# One-Mind Vault: {vault_name}\n\nStandard Obsidian-compatible One-Mind Vault.\n"
        );
        write_atomic(&readme_path, content.as_bytes())?;
        created_files.push("README.md".to_string());
    }

    for keep_dir in ["goals", "decisions", "handoffs", "sessions", "knowledge"] {
        let keep = vault_root.join(keep_dir).join(".gitkeep");
        if !keep.exists() {
            write_atomic(&keep, b"")?;
            created_files.push(format!("{keep_dir}/.gitkeep"));
        }
    }

    Ok(created_files)
}

/// Verify that `vault_root.join(rel_path)` does not escape `vault_root` via symlinks.
pub fn verify_no_symlink_escape(vault_root: &Path, rel_path: &str) -> Result<PathBuf, MindError> {
    let canon_root = fs::canonicalize(vault_root).map_err(|e| {
        MindError::new(
            ErrorCode::EVaultNotFound,
            format!("vault root unavailable: {e}"),
        )
    })?;
    let abs = vault_root.join(rel_path);
    if abs.exists() {
        let canon = fs::canonicalize(&abs)
            .map_err(|e| MindError::new(ErrorCode::EScopeDenied, format!("invalid path: {e}")))?;
        if !canon.starts_with(&canon_root) {
            return Err(MindError::new(
                ErrorCode::EScopeDenied,
                format!("symlink escape denied for '{rel_path}'"),
            ));
        }
    } else if let Some(parent) = abs.parent()
        && parent.exists()
    {
        let canon_parent = fs::canonicalize(parent).map_err(|e| {
            MindError::new(ErrorCode::EScopeDenied, format!("invalid parent path: {e}"))
        })?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(MindError::new(
                ErrorCode::EScopeDenied,
                format!("symlink escape denied for parent of '{rel_path}'"),
            ));
        }
    }
    Ok(abs)
}

/// Generate a 4-char lowercase hex shortid.
pub fn random_shortid() -> String {
    let v: u16 = rand::thread_rng().r#gen();
    format!("{v:04x}")
}

/// Generate a unique operation ID (`op-<16hex>`).
pub fn random_op_id() -> String {
    let v: u64 = rand::thread_rng().r#gen();
    format!("op-{v:016x}")
}
