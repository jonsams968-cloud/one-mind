use crate::engine::{OneMindEngine, load_vault_codeowners, schema_validation_error};
use crate::fs_util::{VaultLock, random_op_id, verify_no_symlink_escape, write_atomic};
use chrono::{DateTime, Duration, Utc};
use mind_core::SCHEMA_VERSION;
use mind_core::consolidate::{
    ConsolidateOptions, ConsolidationSession, ExistingKnowledgeInfo, plan_consolidation,
};
use mind_core::error::{ErrorCode, MindError, WarningCode};
use mind_core::etag::compute_etag;
use mind_core::governance::build_proposal_info;
use mind_core::id::{format_rfc3339_utc, is_valid_secret_name, is_valid_slug, parse_rfc3339_utc};
use mind_core::routing::resolve_write_vault;
use mind_core::schema::{
    CommonEnvelope, DocStatus, DocType, GoalFields, Milestone, NotePayload, serialize_note,
};
use mind_core::scope::{ScopeAccess, ScopeOutcome, ToolKind, check_scope, is_secret_path};
use mind_core::secret_guard::{
    detect_plaintext_secret, detect_plaintext_secret_in_slice, validate_encrypted_secret_yaml,
};
use mind_core::validate::{parse_note_lenient, validate_note};
use mind_secret::broker::{BrokerRunResult, SecretBroker, SecretHandleSpec};
use mind_secret::crypto::{
    SecretFileMeta, decrypt_secret_file, encrypt_secret_file, reencrypt_secret_file,
    validate_secret_meta,
};
use mind_secret::keys::{
    generate_age_keypair, load_local_identities, parse_age_recipient, write_key_file_safely,
};
use mind_secret::sops_config::SopsConfig;
use mind_secret::{AgeKeyAvailabilityChecker, list_vault_secrets};
use mind_sync::{CommitRequest, GitBackend, SyncError};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use zeroize::Zeroizing;

/// Input payload for `onemind goal set`.
#[derive(Debug, Clone)]
pub struct WriteGoalRequest {
    pub project: String,
    pub vault: Option<String>,
    pub title: String,
    pub north_star: String,
    pub owner: Option<String>,
    pub milestones: Vec<Milestone>,
    pub non_goals: Vec<String>,
    pub constraints: Vec<String>,
    pub tags: Vec<String>,
    pub body: Option<String>,
    pub no_commit: bool,
}

/// Input options for `onemind consolidate`.
#[derive(Debug, Clone)]
pub struct ConsolidateRequest {
    pub vault: Option<String>,
    pub target_vault: Option<String>,
    pub project: Option<String>,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub min_sessions: usize,
    pub dry_run: bool,
    pub no_commit: bool,
}

/// Parse a relative time window (e.g. `7d`, `24h`, `30m`) or strict RFC 3339 UTC timestamp.
pub fn parse_since_spec(spec: &str, now: DateTime<Utc>) -> Result<DateTime<Utc>, MindError> {
    let s = spec.trim();
    if let Some(dt) = parse_rfc3339_utc(s) {
        return Ok(dt);
    }
    if let Some(days) = s.strip_suffix('d')
        && let Ok(n) = days.parse::<i64>()
        && n >= 0
    {
        return Ok(now - Duration::days(n));
    }
    if let Some(hours) = s.strip_suffix('h')
        && let Ok(n) = hours.parse::<i64>()
        && n >= 0
    {
        return Ok(now - Duration::hours(n));
    }
    if let Some(mins) = s.strip_suffix('m')
        && let Ok(n) = mins.parse::<i64>()
        && n >= 0
    {
        return Ok(now - Duration::minutes(n));
    }
    Err(MindError::new(
        ErrorCode::EInvalidArgument,
        format!(
            "invalid --since value '{spec}'; use RFC 3339 UTC or relative duration like 7d / 24h"
        ),
    ))
}

impl OneMindEngine {
    // =========================================================================
    // 1. SOPS + age Secret Zone CLI operations (init / set / list / grant / revoke / rotate / guard)
    // =========================================================================

    /// `onemind secret init --vault <vault> [--recipient <age1...>] [--generate-key <path>] [--install-hook]`
    pub fn cli_secret_init(
        &mut self,
        vault_name: &str,
        recipients: &[String],
        generate_key_path: Option<&Path>,
        install_hook: bool,
        no_commit: bool,
    ) -> Result<Value, MindError> {
        let vault = self.get_vault(vault_name)?.clone();
        let vault_root = PathBuf::from(&vault.path);
        let now_str = format_rfc3339_utc(Utc::now());

        let mut all_recipients: Vec<String> = Vec::new();
        for r in recipients {
            let canon = parse_age_recipient(r)?.to_string();
            if !all_recipients.contains(&canon) {
                all_recipients.push(canon);
            }
        }

        let mut generated_pubkey: Option<String> = None;
        let mut generated_key_file: Option<String> = None;
        if let Some(kpath) = generate_key_path {
            let forbidden: Vec<PathBuf> = self
                .config
                .vaults
                .iter()
                .map(|v| PathBuf::from(&v.path))
                .collect();
            let kp = generate_age_keypair();
            write_key_file_safely(kpath, &kp, &forbidden, &now_str)?;
            if !all_recipients.contains(&kp.public_key) {
                all_recipients.push(kp.public_key.clone());
            }
            generated_pubkey = Some(kp.public_key);
            generated_key_file = Some(kpath.display().to_string());
        }

        if all_recipients.is_empty() {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                "provide at least one --recipient <age1...> or --generate-key <path>",
            ));
        }

        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        fs::create_dir_all(vault_root.join("secrets")).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to create secrets directory: {e}"),
            )
        })?;

        let sops_cfg = SopsConfig::new_default(&all_recipients)?;
        let sops_yaml = sops_cfg.to_yaml_string()?;
        write_atomic(&vault_root.join(".sops.yaml"), sops_yaml.as_bytes())?;

        let mut hook_installed = false;
        if install_hook {
            let git = GitBackend::default();
            if git.install_pre_commit_hook(&vault_root).is_ok() {
                hook_installed = true;
            }
        }

        let mut warnings = Vec::new();
        let (committed, pending_sync) = if !no_commit {
            let backend = self.backend_for(&vault)?;
            let model = self.effective_model(None);
            let ctx = self.repo_ctx(&vault, &model);
            let req = CommitRequest {
                paths: vec![PathBuf::from(".sops.yaml")],
                message: format!("secret({vault_name}): initialize SOPS+age secret zone"),
                op_id: random_op_id(),
                actor: ctx.actor.clone(),
            };
            let (c, p, _) = self.commit_and_push(&*backend, &ctx, &req, &mut warnings)?;
            (c, p)
        } else {
            (false, false)
        };

        Ok(json!({
            "ok": true,
            "vault": vault.name,
            "sops_config": ".sops.yaml",
            "recipients": all_recipients,
            "generated_public_key": generated_pubkey,
            "generated_key_file": generated_key_file,
            "pre_commit_hook_installed": hook_installed,
            "committed": committed,
            "pending_sync": pending_sync,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    /// `onemind secret set --vault <vault> <name> --purpose <p> [--format env|raw] --kv K=V ...`
    #[allow(clippy::too_many_arguments)]
    pub fn cli_secret_set(
        &mut self,
        vault_name: &str,
        name: &str,
        purpose: &str,
        format: &str,
        owner: Option<&str>,
        kv_pairs: BTreeMap<String, Zeroizing<String>>,
        replace: bool,
        explicit_key_file: Option<&Path>,
        no_commit: bool,
    ) -> Result<Value, MindError> {
        if !is_valid_secret_name(name) {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid secret name '{name}'"),
            ));
        }
        if kv_pairs.is_empty() {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                "at least one secret key/value (--kv, --from-env, or --stdin-key) is required",
            ));
        }

        let vault = self.get_vault(vault_name)?.clone();
        let vault_root = PathBuf::from(&vault.path);
        let rel_path = format!("secrets/{name}.enc.yaml");
        let abs_path = verify_no_symlink_escape(&vault_root, &rel_path)?;

        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        let backend = self.backend_for(&vault)?;
        let model = self.effective_model(None);
        let ctx = self.repo_ctx(&vault, &model);
        let mut warnings = Vec::new();
        if !no_commit && self.config.sync.pull_before_write {
            self.pull_or_isolate(&*backend, &ctx, &mut warnings)?;
        }

        let sops_cfg = SopsConfig::load_from_vault(&vault_root)?;
        let recipients = sops_cfg.recipients_for_path(&rel_path)?;

        // Merge with existing keys if updating without `--replace`
        let mut final_data = BTreeMap::new();
        if !replace && abs_path.is_file() {
            let existing_yaml = fs::read_to_string(&abs_path).map_err(|e| {
                MindError::new(ErrorCode::EInternal, format!("failed to read secret: {e}"))
            })?;
            let identities = load_local_identities(explicit_key_file)?;
            let dec = decrypt_secret_file(&existing_yaml, &identities)?;
            final_data = dec.data;
        }
        for (k, v) in kv_pairs {
            final_data.insert(k, v);
        }

        let now_str = format_rfc3339_utc(Utc::now());
        let handle = format!("secret://{vault_name}/{name}");
        let owner_slug = owner
            .map(String::from)
            .unwrap_or_else(|| self.effective_actor());
        let meta = SecretFileMeta {
            handle: handle.clone(),
            purpose: purpose.to_string(),
            owner: owner_slug.clone(),
            rotated_at: now_str.clone(),
            format: format.to_string(),
        };
        validate_secret_meta(&meta, vault_name, name)?;

        let encrypted_yaml = encrypt_secret_file(&meta, &final_data, &recipients, &now_str)?;
        write_atomic(&abs_path, encrypted_yaml.as_bytes())?;

        let key_names: Vec<String> = final_data.keys().cloned().collect();
        drop(final_data);

        let (committed, pending_sync) = if !no_commit {
            let req = CommitRequest {
                paths: vec![PathBuf::from(&rel_path)],
                message: format!("secret({vault_name}): set {name}"),
                op_id: random_op_id(),
                actor: ctx.actor.clone(),
            };
            let (c, p, _) = self.commit_and_push(&*backend, &ctx, &req, &mut warnings)?;
            (c, p)
        } else {
            (false, false)
        };

        Ok(json!({
            "ok": true,
            "handle": handle,
            "vault": vault.name,
            "path": rel_path,
            "purpose": purpose,
            "owner": owner_slug,
            "format": format,
            "rotated_at": now_str,
            "key_names": key_names,
            "recipients_count": recipients.len(),
            "committed": committed,
            "pending_sync": pending_sync,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    /// `onemind secret list` (zero-exposure metadata only, NEVER decrypts!)
    pub fn cli_secret_list(
        &self,
        vault_opt: Option<&str>,
        scope_opt: Option<&str>,
        project_opt: Option<&str>,
        include_unavailable: bool,
        explicit_key_file: Option<&Path>,
    ) -> Result<Value, MindError> {
        let mut vaults = self.enabled_vaults(vault_opt)?;
        if let Some(sc) = scope_opt {
            vaults.retain(|v| v.kind.as_str() == sc);
        }
        if let Some(proj) = project_opt {
            vaults.retain(|v| v.matches_project(proj));
        }

        let checker = AgeKeyAvailabilityChecker::new(explicit_key_file.map(Path::to_path_buf));
        let mut initialized = false;
        let mut secrets = Vec::new();
        let mut warnings = Vec::new();

        for v in &vaults {
            if check_scope(
                v,
                "secrets/probe.enc.yaml",
                ScopeAccess::Read,
                ToolKind::SecretMetadata,
                false,
            )
            .is_err()
            {
                continue;
            }
            let out = list_vault_secrets(
                &v.name,
                v.kind,
                Path::new(&v.path),
                include_unavailable,
                &checker,
            )?;
            if out.initialized {
                initialized = true;
            }
            secrets.extend(out.secrets);
            for w in out.warnings {
                if !warnings.contains(&w) {
                    warnings.push(w);
                }
            }
        }

        let count = secrets.len();
        Ok(json!({
            "ok": true,
            "initialized": initialized,
            "secrets": secrets,
            "count": count,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    /// `onemind secret grant --vault <vault> --recipient <age1...> [--secret <name>]`
    pub fn cli_secret_grant(
        &mut self,
        vault_name: &str,
        recipient: &str,
        secret_name: Option<&str>,
        explicit_key_file: Option<&Path>,
        no_commit: bool,
    ) -> Result<Value, MindError> {
        let canon_rec = parse_age_recipient(recipient)?.to_string();
        if let Some(name) = secret_name
            && !is_valid_secret_name(name)
        {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid secret name '{name}'"),
            ));
        }

        let vault = self.get_vault(vault_name)?.clone();
        let vault_root = PathBuf::from(&vault.path);
        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        let backend = self.backend_for(&vault)?;
        let model = self.effective_model(None);
        let ctx = self.repo_ctx(&vault, &model);
        let mut warnings = Vec::new();
        if !no_commit && self.config.sync.pull_before_write {
            self.pull_or_isolate(&*backend, &ctx, &mut warnings)?;
        }

        let mut sops_cfg = SopsConfig::load_from_vault(&vault_root)?;
        let active_recipients = sops_cfg.grant_recipient(&canon_rec, secret_name)?;
        let sops_yaml = sops_cfg.to_yaml_string()?;

        let target_files = collect_matching_secret_files(&vault_root, secret_name)?;
        let identities = if !target_files.is_empty() {
            load_local_identities(explicit_key_file)?
        } else {
            Vec::new()
        };

        let now_str = format_rfc3339_utc(Utc::now());
        let mut updated_paths = vec![PathBuf::from(".sops.yaml")];
        let mut reencrypted_files = Vec::new();

        // Prepare all re-encrypted secret payloads BEFORE touching disk (fail-closed)
        let mut staged_writes: Vec<(PathBuf, String, String)> = Vec::new();
        for (rel, abs) in &target_files {
            let recs = sops_cfg.recipients_for_path(rel)?;
            let raw = fs::read_to_string(abs).map_err(|e| {
                MindError::new(ErrorCode::EInternal, format!("failed to read '{rel}': {e}"))
            })?;
            let new_yaml = reencrypt_secret_file(&raw, &identities, &recs, false, &now_str, None)?;
            staged_writes.push((abs.clone(), rel.clone(), new_yaml));
        }

        write_atomic(&vault_root.join(".sops.yaml"), sops_yaml.as_bytes())?;
        for (abs, rel, new_yaml) in staged_writes {
            write_atomic(&abs, new_yaml.as_bytes())?;
            updated_paths.push(PathBuf::from(&rel));
            reencrypted_files.push(rel);
        }

        let (committed, pending_sync) = if !no_commit {
            let scope_label = secret_name.unwrap_or("vault");
            let req = CommitRequest {
                paths: updated_paths,
                message: format!("secret({vault_name}): grant recipient on {scope_label}"),
                op_id: random_op_id(),
                actor: ctx.actor.clone(),
            };
            let (c, p, _) = self.commit_and_push(&*backend, &ctx, &req, &mut warnings)?;
            (c, p)
        } else {
            (false, false)
        };

        Ok(json!({
            "ok": true,
            "vault": vault.name,
            "granted": canon_rec,
            "secret": secret_name,
            "recipients": active_recipients,
            "updated_files": reencrypted_files,
            "committed": committed,
            "pending_sync": pending_sync,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    /// `onemind secret revoke --vault <vault> --recipient <age1...> [--secret <name>] [--rotate]`
    pub fn cli_secret_revoke(
        &mut self,
        vault_name: &str,
        recipient: &str,
        secret_name: Option<&str>,
        rotate: bool,
        explicit_key_file: Option<&Path>,
        no_commit: bool,
    ) -> Result<Value, MindError> {
        let canon_rec = parse_age_recipient(recipient)?.to_string();
        if let Some(name) = secret_name
            && !is_valid_secret_name(name)
        {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid secret name '{name}'"),
            ));
        }

        let vault = self.get_vault(vault_name)?.clone();
        let vault_root = PathBuf::from(&vault.path);
        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        let backend = self.backend_for(&vault)?;
        let model = self.effective_model(None);
        let ctx = self.repo_ctx(&vault, &model);
        let mut warnings = Vec::new();
        if !no_commit && self.config.sync.pull_before_write {
            self.pull_or_isolate(&*backend, &ctx, &mut warnings)?;
        }

        let mut sops_cfg = SopsConfig::load_from_vault(&vault_root)?;
        let remaining_recipients = sops_cfg.revoke_recipient(&canon_rec, secret_name)?;
        let sops_yaml = sops_cfg.to_yaml_string()?;

        let target_files = collect_matching_secret_files(&vault_root, secret_name)?;
        let identities = if !target_files.is_empty() {
            load_local_identities(explicit_key_file)?
        } else {
            Vec::new()
        };

        let now_str = format_rfc3339_utc(Utc::now());
        let mut staged_writes: Vec<(PathBuf, String, String)> = Vec::new();
        for (rel, abs) in &target_files {
            let recs = sops_cfg.recipients_for_path(rel)?;
            let raw = fs::read_to_string(abs).map_err(|e| {
                MindError::new(ErrorCode::EInternal, format!("failed to read '{rel}': {e}"))
            })?;
            let new_yaml = reencrypt_secret_file(&raw, &identities, &recs, rotate, &now_str, None)?;
            staged_writes.push((abs.clone(), rel.clone(), new_yaml));
        }

        let mut updated_paths = vec![PathBuf::from(".sops.yaml")];
        let mut reencrypted_files = Vec::new();
        write_atomic(&vault_root.join(".sops.yaml"), sops_yaml.as_bytes())?;
        for (abs, rel, new_yaml) in staged_writes {
            write_atomic(&abs, new_yaml.as_bytes())?;
            updated_paths.push(PathBuf::from(&rel));
            reencrypted_files.push(rel);
        }

        let (committed, pending_sync) = if !no_commit {
            let scope_label = secret_name.unwrap_or("vault");
            let verb = if rotate { "revoke+rotate" } else { "revoke" };
            let req = CommitRequest {
                paths: updated_paths,
                message: format!("secret({vault_name}): {verb} recipient on {scope_label}"),
                op_id: random_op_id(),
                actor: ctx.actor.clone(),
            };
            let (c, p, _) = self.commit_and_push(&*backend, &ctx, &req, &mut warnings)?;
            (c, p)
        } else {
            (false, false)
        };

        Ok(json!({
            "ok": true,
            "vault": vault.name,
            "revoked": canon_rec,
            "secret": secret_name,
            "rotated": rotate,
            "remaining_recipients": remaining_recipients,
            "updated_files": reencrypted_files,
            "committed": committed,
            "pending_sync": pending_sync,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    /// `onemind secret rotate --vault <vault> [<name> | --all] [--kv KEY=VAL]...`
    /// Generates brand-new 32-byte AES-256-GCM DEK(s) and IVs, re-encrypting only for current
    /// `.sops.yaml` recipients so revoked keys and any old cached DEKs can NEVER decrypt.
    #[allow(clippy::too_many_arguments)]
    pub fn cli_secret_rotate(
        &mut self,
        vault_name: &str,
        secret_name: Option<&str>,
        all: bool,
        overrides: Option<BTreeMap<String, Zeroizing<String>>>,
        explicit_key_file: Option<&Path>,
        no_commit: bool,
    ) -> Result<Value, MindError> {
        if secret_name.is_none() && !all {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                "specify a secret <name> or pass --all to rotate every secret in the vault",
            ));
        }
        if let Some(name) = secret_name
            && !is_valid_secret_name(name)
        {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid secret name '{name}'"),
            ));
        }
        if all && overrides.as_ref().is_some_and(|m| !m.is_empty()) {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                "--kv overrides can only be used when rotating a single named secret",
            ));
        }

        let vault = self.get_vault(vault_name)?.clone();
        let vault_root = PathBuf::from(&vault.path);
        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        let backend = self.backend_for(&vault)?;
        let model = self.effective_model(None);
        let ctx = self.repo_ctx(&vault, &model);
        let mut warnings = Vec::new();
        if !no_commit && self.config.sync.pull_before_write {
            self.pull_or_isolate(&*backend, &ctx, &mut warnings)?;
        }

        let sops_cfg = SopsConfig::load_from_vault(&vault_root)?;
        let target_files = collect_matching_secret_files(&vault_root, secret_name)?;
        if target_files.is_empty() {
            return Err(MindError::new(
                ErrorCode::ENotFound,
                "no matching encrypted secret files found to rotate",
            ));
        }

        let identities = load_local_identities(explicit_key_file)?;
        let now_str = format_rfc3339_utc(Utc::now());
        let mut staged_writes: Vec<(PathBuf, String, String)> = Vec::new();

        for (rel, abs) in &target_files {
            let recs = sops_cfg.recipients_for_path(rel)?;
            let raw = fs::read_to_string(abs).map_err(|e| {
                MindError::new(ErrorCode::EInternal, format!("failed to read '{rel}': {e}"))
            })?;
            let new_yaml = reencrypt_secret_file(
                &raw,
                &identities,
                &recs,
                true,
                &now_str,
                overrides.as_ref(),
            )?;
            staged_writes.push((abs.clone(), rel.clone(), new_yaml));
        }

        let mut updated_paths = Vec::with_capacity(staged_writes.len());
        let mut rotated_files = Vec::with_capacity(staged_writes.len());
        for (abs, rel, new_yaml) in staged_writes {
            write_atomic(&abs, new_yaml.as_bytes())?;
            updated_paths.push(PathBuf::from(&rel));
            rotated_files.push(rel);
        }

        let (committed, pending_sync) = if !no_commit {
            let scope_label = secret_name.unwrap_or("all");
            let req = CommitRequest {
                paths: updated_paths,
                message: format!("secret({vault_name}): rotate data key(s) for {scope_label}"),
                op_id: random_op_id(),
                actor: ctx.actor.clone(),
            };
            let (c, p, _) = self.commit_and_push(&*backend, &ctx, &req, &mut warnings)?;
            (c, p)
        } else {
            (false, false)
        };

        Ok(json!({
            "ok": true,
            "vault": vault.name,
            "rotated_at": now_str,
            "rotated_files": rotated_files,
            "committed": committed,
            "pending_sync": pending_sync,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    /// `onemind secret guard [--vault <v>] [--staged]`
    /// Scans staged files (or all tracked/working files in mounted vaults) for plaintext secrets
    /// and unencrypted `secrets/*.enc.yaml` values. Returns an error if any violation is found.
    pub fn cli_secret_guard(
        &self,
        vault_opt: Option<&str>,
        staged_only: bool,
    ) -> Result<Value, MindError> {
        let vaults = self.enabled_vaults(vault_opt)?;
        let git = GitBackend::default();
        let mut findings: Vec<Value> = Vec::new();
        let mut files_scanned = 0usize;

        for v in &vaults {
            let root = PathBuf::from(&v.path);
            let rel_paths: Vec<String> = if staged_only {
                git.staged_files(&root).unwrap_or_default()
            } else {
                collect_vault_text_files(&root)
            };

            for rel in rel_paths {
                let abs = root.join(&rel);
                if !abs.is_file() {
                    continue;
                }
                let Ok(content) = fs::read_to_string(&abs) else {
                    continue;
                };
                files_scanned += 1;
                if is_secret_path(&rel) {
                    if let Err(rule) = validate_encrypted_secret_yaml(&content) {
                        findings.push(json!({
                            "vault": v.name,
                            "path": rel,
                            "rule": rule,
                            "code": ErrorCode::EPlaintextSecretValue.as_str(),
                        }));
                    }
                } else if let Some(rule) = detect_plaintext_secret(&content) {
                    findings.push(json!({
                        "vault": v.name,
                        "path": rel,
                        "rule": rule,
                        "code": ErrorCode::EPlaintextSecret.as_str(),
                    }));
                }
            }
        }

        if !findings.is_empty() {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!(
                    "secret guard blocked {} file(s) containing plaintext credentials",
                    findings.len()
                ),
            )
            .with_hint("remove plaintext credentials or store them via `onemind secret set`")
            .with_details(json!({
                "files_scanned": files_scanned,
                "findings": findings,
            })));
        }

        Ok(json!({
            "ok": true,
            "files_scanned": files_scanned,
            "findings": [],
        }))
    }

    // =========================================================================
    // 2. Zero-Exposure Secret Broker (`onemind run --secret <handle> -- <cmd>`)
    // =========================================================================

    pub fn cli_run_with_secrets(
        &self,
        raw_handles: &[String],
        explicit_key_file: Option<&Path>,
        program: &str,
        args: &[String],
    ) -> Result<BrokerRunResult, MindError> {
        let mut specs = Vec::with_capacity(raw_handles.len());
        for raw in raw_handles {
            specs.push(SecretHandleSpec::parse(raw)?);
        }

        let (env_vars, needles) =
            SecretBroker::resolve_env_for_handles(&specs, explicit_key_file, |vname| {
                let v = self.get_vault(vname)?;
                Ok(PathBuf::from(&v.path))
            })?;

        SecretBroker::run_stdio(program, args, &env_vars, needles)
    }

    // =========================================================================
    // 3. Protected Directory Governance (`goals/` proposal workflow + CODEOWNERS)
    // =========================================================================

    pub fn cli_write_goal(&mut self, req: WriteGoalRequest) -> Result<Value, MindError> {
        if !is_valid_slug(&req.project) {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid project slug '{}'", req.project),
            ));
        }

        let vault = resolve_write_vault(
            &self.config,
            DocType::Goal,
            &req.project,
            req.vault.as_deref(),
        )?
        .clone();
        let vault_root = PathBuf::from(&vault.path);
        let rel_path = format!("goals/{}.md", req.project);
        let backend = self.backend_for(&vault)?;
        let scope_outcome = check_scope(
            &vault,
            &rel_path,
            ScopeAccess::Write,
            ToolKind::Content,
            backend.capabilities().proposal_branches,
        )?;

        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        let actor = self.effective_actor();
        let model = self.effective_model(None);
        let ctx = self.repo_ctx(&vault, &model);
        let mut warnings = Vec::new();
        if !req.no_commit && self.config.sync.pull_before_write {
            self.pull_or_isolate(&*backend, &ctx, &mut warnings)?;
        }

        let target_abs = verify_no_symlink_escape(&vault_root, &rel_path)?;
        let now_str = format_rfc3339_utc(Utc::now());

        let (created_at, revision, created) = if target_abs.is_file() {
            let bytes = fs::read(&target_abs).map_err(|e| {
                MindError::new(ErrorCode::EInternal, format!("failed to read goal: {e}"))
            })?;
            if let Ok(parsed) = parse_note_lenient(&rel_path, &bytes) {
                (
                    parsed.note.envelope.created_at,
                    parsed.note.envelope.revision + 1,
                    false,
                )
            } else {
                (now_str.clone(), 1, false)
            }
        } else {
            (now_str.clone(), 1, true)
        };

        let owner = req.owner.unwrap_or_else(|| actor.clone());
        let doc_id = format!("goal-{}", req.project);
        let envelope = CommonEnvelope {
            schema_version: SCHEMA_VERSION,
            id: doc_id.clone(),
            doc_type: DocType::Goal,
            title: req.title.clone(),
            status: DocStatus::Active,
            project: Some(req.project.clone()),
            created_at,
            updated_at: now_str,
            revision,
            author: actor.clone(),
            author_model: model.clone(),
            tags: req.tags,
        };
        let fields = GoalFields {
            north_star: req.north_star.clone(),
            owner,
            milestones: req.milestones,
            non_goals: req.non_goals,
            constraints: req.constraints,
            superseded_by: None,
            superseded_at: None,
        };
        let body = req
            .body
            .unwrap_or_else(|| format!("## North Star\n\n{}\n", req.north_star));
        let serialized = serialize_note(&envelope, &NotePayload::Goal(fields), None, &body)
            .map_err(|e| MindError::new(ErrorCode::ESchemaInvalid, e.message))?;

        // Fail-closed plaintext secret guard
        if let Some(rule) = detect_plaintext_secret_in_slice([serialized.as_str()]) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!("plaintext secret pattern detected ({rule}); goal write blocked"),
            ));
        }

        if let Err(errs) = validate_note(&rel_path, serialized.as_bytes()) {
            return Err(schema_validation_error(&errs));
        }

        write_atomic(&target_abs, serialized.as_bytes())?;
        let new_etag = compute_etag(serialized.as_bytes());

        let (committed, pending_sync, proposal_branch, merged, proposal_info) = if scope_outcome
            == ScopeOutcome::ProposalRequired
        {
            if req.no_commit {
                return Err(MindError::new(
                    ErrorCode::EProposalUnsupported,
                    "cannot use --no-commit on a proposal_required protected path",
                ));
            }
            let ts_br = Utc::now().format("%Y%m%d-%H%M").to_string();
            let prop_br = format!(
                "{}{}-{}",
                self.config.sync.proposal_branch_prefix, actor, ts_br
            );
            let commit_req = CommitRequest {
                paths: vec![PathBuf::from(&rel_path)],
                message: format!("proposal({}): update {doc_id}", req.project),
                op_id: random_op_id(),
                actor: ctx.actor.clone(),
            };
            let cb = backend
                .commit_proposal(&ctx, &commit_req, &prop_br)
                .map_err(|e| match e {
                    SyncError::Unsupported(u) => MindError::new(ErrorCode::EProposalUnsupported, u),
                    SyncError::SecretGuardBlocked {
                        path,
                        rule,
                        is_secret_file,
                    } => MindError::new(
                        if is_secret_file {
                            ErrorCode::EPlaintextSecretValue
                        } else {
                            ErrorCode::EPlaintextSecret
                        },
                        format!("secret guard blocked commit of '{path}' ({rule})"),
                    ),
                    other => MindError::new(ErrorCode::EInternal, other.to_string()),
                })?;
            let pending = !cb.pushed;
            if pending && !warnings.contains(&WarningCode::WSyncPending) {
                warnings.push(WarningCode::WSyncPending);
            }
            let co = load_vault_codeowners(&vault_root);
            let info = build_proposal_info(
                &req.project,
                &format!("update {doc_id} ({})", req.title),
                &cb.name,
                &vault.branch,
                vault.remote.as_deref(),
                vec![rel_path.clone()],
                &actor,
                &model,
                &format!("North star: {}", req.north_star),
                co.as_deref(),
            );
            (true, pending, Some(cb.name), false, Some(info))
        } else {
            if let Ok(idx) = self.ensure_index(&vault.name) {
                let _ = idx.index_file(&rel_path);
            }
            let (c, p) = if !req.no_commit {
                let commit_req = CommitRequest {
                    paths: vec![PathBuf::from(&rel_path)],
                    message: format!("goal({}): update {doc_id}", req.project),
                    op_id: random_op_id(),
                    actor: ctx.actor.clone(),
                };
                let (c, p, _) =
                    self.commit_and_push(&*backend, &ctx, &commit_req, &mut warnings)?;
                (c, p)
            } else {
                (false, false)
            };
            (c, p, None, true, None)
        };

        Ok(json!({
            "ok": true,
            "id": doc_id,
            "vault": vault.name,
            "path": rel_path,
            "etag": new_etag,
            "revision": revision,
            "created": created,
            "committed": committed,
            "proposal_branch": proposal_branch,
            "merged": merged,
            "proposal": proposal_info,
            "pending_sync": pending_sync,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    // =========================================================================
    // 4. Memory Consolidation Governance (`onemind consolidate`)
    // =========================================================================

    pub fn cli_consolidate(&mut self, req: ConsolidateRequest) -> Result<Value, MindError> {
        let source_vaults = self.enabled_vaults(req.vault.as_deref())?;
        let mut sessions: Vec<ConsolidationSession> = Vec::new();
        let mut existing_knowledge: Vec<ExistingKnowledgeInfo> = Vec::new();

        // Scan sessions and existing knowledge across readable vaults
        for v in &source_vaults {
            let root = PathBuf::from(&v.path);
            let idx = self.ensure_index(&v.name)?;
            let sess_docs = idx.list_docs(
                Some(DocType::Session),
                req.project.as_deref(),
                Some(&[DocStatus::Active]),
            )?;
            for d in sess_docs {
                if check_scope(v, &d.path, ScopeAccess::Read, ToolKind::Content, false).is_err() {
                    continue;
                }
                let abs = root.join(&d.path);
                let Ok(bytes) = fs::read(&abs) else { continue };
                let Ok(parsed) = parse_note_lenient(&d.path, &bytes) else {
                    continue;
                };
                if let NotePayload::Session(fields) = parsed.note.payload.clone() {
                    sessions.push(ConsolidationSession {
                        vault: v.name.clone(),
                        path: d.path,
                        note: parsed.note,
                        fields,
                    });
                }
            }
        }

        // Also scan all knowledge notes in EVERY enabled vault (especially target vault)
        // so we NEVER overwrite any existing human-curated note!
        let all_vaults = self.enabled_vaults(None)?;
        for v in &all_vaults {
            let kdir = Path::new(&v.path).join("knowledge");
            if !kdir.is_dir() {
                continue;
            }
            if let Ok(entries) = fs::read_dir(&kdir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !p.is_file() || p.extension().and_then(|s| s.to_str()) != Some("md") {
                        continue;
                    }
                    let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let stem = fname.trim_end_matches(".md").to_string();
                    let rel = format!("knowledge/{fname}");
                    if let Ok(bytes) = fs::read(&p)
                        && let Ok(parsed) = parse_note_lenient(&rel, &bytes)
                        && let NotePayload::Knowledge(kf) = &parsed.note.payload
                    {
                        existing_knowledge.push(ExistingKnowledgeInfo {
                            slug: kf.slug.clone(),
                            path: rel,
                            status: parsed.note.envelope.status,
                            author_model: parsed.note.envelope.author_model,
                            tags: parsed.note.envelope.tags,
                            sources: kf.sources.clone(),
                        });
                    } else {
                        // Even an unparsed / hand-written Obsidian note in `knowledge/` MUST be protected!
                        existing_knowledge.push(ExistingKnowledgeInfo {
                            slug: stem,
                            path: rel,
                            status: DocStatus::Active,
                            author_model: "human".to_string(),
                            tags: Vec::new(),
                            sources: Vec::new(),
                        });
                    }
                }
            }
        }

        let now = Utc::now();
        let actor = self.effective_actor();
        let model = self.effective_model(Some("onemind-consolidate"));
        let opts = ConsolidateOptions {
            project_filter: req.project.clone(),
            since: req.since,
            until: req.until,
            min_sessions: req.min_sessions,
            actor: actor.clone(),
            model: model.clone(),
            now_rfc3339: format_rfc3339_utc(now),
            date_stamp: now.format("%Y%m%d").to_string(),
        };

        let plan = plan_consolidation(&sessions, &existing_knowledge, &opts)?;

        if req.dry_run {
            let preview: Vec<Value> = plan
                .drafts
                .iter()
                .map(|d| {
                    json!({
                        "id": d.id,
                        "path": d.path,
                        "project": d.project,
                        "topic": d.topic,
                        "title": d.title,
                        "status": "draft",
                        "confidence": d.confidence,
                        "sources": d.sources,
                        "renamed_from": d.renamed_from,
                    })
                })
                .collect();
            return Ok(json!({
                "ok": true,
                "dry_run": true,
                "scanned_sessions": plan.scanned_sessions,
                "matched_sessions": plan.matched_sessions,
                "drafts": preview,
                "skipped": plan.skipped,
            }));
        }

        // Write each draft to its resolved Knowledge vault (strictly non-overwriting!)
        let mut written = Vec::new();
        let mut warnings = Vec::new();
        let mut commits_by_vault: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();

        for draft in &plan.drafts {
            let target_hint = req.target_vault.as_deref().or(req.vault.as_deref());
            let vault = resolve_write_vault(
                &self.config,
                DocType::Knowledge,
                &draft.project,
                target_hint,
            )?
            .clone();
            let vault_root = PathBuf::from(&vault.path);
            let backend = self.backend_for(&vault)?;
            let _scope = check_scope(
                &vault,
                &draft.path,
                ScopeAccess::Write,
                ToolKind::Content,
                backend.capabilities().proposal_branches,
            )?;

            let abs = verify_no_symlink_escape(&vault_root, &draft.path)?;
            // Defense-in-depth: NEVER overwrite an existing file on disk!
            if abs.exists() {
                return Err(MindError::new(
                    ErrorCode::EEtagMismatch,
                    format!(
                        "refusing to overwrite existing knowledge file '{}'",
                        draft.path
                    ),
                ));
            }

            let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
            write_atomic(&abs, draft.markdown.as_bytes())?;
            if let Ok(idx) = self.ensure_index(&vault.name) {
                let _ = idx.index_file(&draft.path);
            }

            commits_by_vault
                .entry(vault.name.clone())
                .or_default()
                .push(PathBuf::from(&draft.path));

            written.push(json!({
                "id": draft.id,
                "vault": vault.name,
                "path": draft.path,
                "project": draft.project,
                "topic": draft.topic,
                "title": draft.title,
                "status": "draft",
                "confidence": draft.confidence,
                "sources": draft.sources,
                "renamed_from": draft.renamed_from,
                "etag": compute_etag(draft.markdown.as_bytes()),
            }));
        }

        let mut committed_vaults = Vec::new();
        if !req.no_commit {
            for (vname, paths) in commits_by_vault {
                let vault = self.get_vault(&vname)?.clone();
                let backend = self.backend_for(&vault)?;
                let ctx = self.repo_ctx(&vault, &model);
                let commit_req = CommitRequest {
                    paths,
                    message: format!(
                        "knowledge({}): consolidate {} draft note(s)",
                        req.project.as_deref().unwrap_or("*"),
                        written.len()
                    ),
                    op_id: random_op_id(),
                    actor: ctx.actor.clone(),
                };
                let (c, p, _) =
                    self.commit_and_push(&*backend, &ctx, &commit_req, &mut warnings)?;
                committed_vaults.push(json!({
                    "vault": vname,
                    "committed": c,
                    "pending_sync": p,
                }));
            }
        }

        Ok(json!({
            "ok": true,
            "dry_run": false,
            "scanned_sessions": plan.scanned_sessions,
            "matched_sessions": plan.matched_sessions,
            "drafts": written,
            "skipped": plan.skipped,
            "commits": committed_vaults,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }
}

fn collect_matching_secret_files(
    vault_root: &Path,
    secret_name: Option<&str>,
) -> Result<Vec<(String, PathBuf)>, MindError> {
    if let Some(name) = secret_name {
        let rel = format!("secrets/{name}.enc.yaml");
        let abs = vault_root.join(&rel);
        if abs.is_file() {
            return Ok(vec![(rel, abs)]);
        }
        return Ok(Vec::new());
    }

    let sdir = vault_root.join("secrets");
    if !sdir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let entries = fs::read_dir(&sdir).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to scan secrets directory: {e}"),
        )
    })?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file()
            && let Some(fname) = p.file_name().and_then(|s| s.to_str())
            && fname.ends_with(".enc.yaml")
        {
            out.push((format!("secrets/{fname}"), p));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

pub(crate) fn collect_vault_text_files(vault_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for entry in WalkDir::new(vault_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            name != ".git" && name != ".onemind" && name != "private"
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(vault_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.ends_with(".md")
            || rel_str.ends_with(".yaml")
            || rel_str.ends_with(".yml")
            || rel_str.ends_with(".toml")
            || rel_str.ends_with(".json")
            || rel_str.ends_with(".txt")
        {
            out.push(rel_str);
        }
    }
    out.sort();
    out
}
