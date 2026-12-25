use crate::engine::{OneMindEngine, schema_validation_error};
use crate::fs_util::{VaultLock, random_op_id, verify_no_symlink_escape, write_atomic};
use chrono::Utc;
use mind_a2a::{
    TrustedKeyring, append_audit_entry, send_pointer_via_a2a_node, verify_a2a_node_audit,
    verify_approval_json, verify_audit_chain,
};
use mind_core::a2a::{
    A2A_POINTER_SCHEMA, OneMindHandoffPointer, SecretExecutionAuditSummary,
    compute_command_fingerprint, handle_requires_approval, safe_program_name, sanitize_remote_url,
};
use mind_core::error::{ErrorCode, MindError, WarningCode};
use mind_core::etag::compute_etag;
use mind_core::id::{format_rfc3339_utc, is_valid_slug};
use mind_core::routing::resolve_write_vault;
use mind_core::schema::{DocType, NotePayload, TranscriptRef, TranscriptStore, serialize_note};
use mind_core::scope::{ScopeAccess, ToolKind, check_scope, normalize_rel_path};
use mind_core::validate::{parse_note_lenient, validate_note};
use mind_secret::broker::{BrokerRunResult, SecretBroker, SecretHandleSpec};
use mind_sync::{
    ArchiveBackend, ArchiveError, ArchiveMeta, ArchiveRef, CommitRequest, LocalArchiveBackend,
    S3ArchiveBackend, S3ArchiveConfig,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

/// Input for `onemind archive put`.
#[derive(Debug, Clone)]
pub struct ArchivePutRequest {
    pub file: PathBuf,
    pub key: Option<String>,
    pub store: Option<String>,
    pub content_type: String,
    pub project: Option<String>,
    pub session_id: Option<String>,
    /// Optional `(vault_name, rel_session_path)` to backfill `transcript_ref` into Session Frontmatter.
    pub attach_session: Option<(String, String)>,
    pub secret_handle: Option<String>,
    pub key_file: Option<PathBuf>,
    /// When remote S3/R2 is offline/unreachable, fall back to local archive instead of failing or corrupting Git.
    pub fallback_local: bool,
    pub no_commit: bool,
}

/// Input for `onemind archive get`.
#[derive(Debug, Clone)]
pub struct ArchiveGetRequest {
    pub uri: Option<String>,
    pub sha256: Option<String>,
    pub bytes: Option<u64>,
    pub store: Option<String>,
    pub from_session: Option<(String, String)>,
    pub out_path: PathBuf,
    pub secret_handle: Option<String>,
    pub key_file: Option<PathBuf>,
}

/// Input for `onemind archive verify`.
#[derive(Debug, Clone)]
pub struct ArchiveVerifyRequest {
    pub vault: Option<String>,
    pub session_path: Option<String>,
    pub uri: Option<String>,
    pub sha256: Option<String>,
    pub bytes: Option<u64>,
    pub store: Option<String>,
    pub secret_handle: Option<String>,
    pub key_file: Option<PathBuf>,
}

/// Input for `onemind a2a handoff`.
#[derive(Debug, Clone)]
pub struct A2aHandoffRequest {
    pub project: String,
    pub vault: Option<String>,
    pub out_file: Option<PathBuf>,
    pub via_a2a_node: bool,
    pub a2a_bin: Option<String>,
    pub a2a_state_dir: Option<PathBuf>,
    pub capability: Option<String>,
    pub operation: String,
    pub resource: Option<String>,
    pub relay: Option<String>,
    pub peer: Option<String>,
    pub allow_insecure_loopback: bool,
}

/// Input for `onemind a2a receive`.
#[derive(Debug, Clone)]
pub struct A2aReceiveRequest {
    pub pointer_json: String,
    pub vault_override: Option<String>,
    pub max_tokens: Option<usize>,
    pub session_limit: usize,
    pub focus: Option<String>,
    pub strict_commit: bool,
}

/// Input for A2A-gated `onemind run --secret`.
#[derive(Debug, Clone)]
pub struct GatedSecretRunRequest {
    pub raw_handles: Vec<String>,
    pub explicit_key_file: Option<PathBuf>,
    pub program: String,
    pub args: Vec<String>,
    pub require_a2a_approval: bool,
    pub approval_file: Option<PathBuf>,
    pub trusted_keys_file: Option<PathBuf>,
    pub audit_log_path: Option<PathBuf>,
}

fn map_archive_err(err: ArchiveError) -> MindError {
    match err {
        ArchiveError::Unavailable(m) => MindError::new(ErrorCode::ESyncFailed, m)
            .with_hint("check network/endpoint reachability or pass --fallback-local for offline staging")
            .with_details(json!({ "reason": "archive_unavailable" })),
        ArchiveError::NotFound(m) => MindError::new(ErrorCode::ENotFound, m)
            .with_details(json!({ "reason": "archive_not_found" })),
        ArchiveError::AuthFailed(m) => MindError::new(ErrorCode::EScopeDenied, m)
            .with_hint("inject S3/R2 credentials via env vars or --secret <handle>")
            .with_details(json!({ "reason": "archive_auth_failed" })),
        ArchiveError::IntegrityMismatch {
            expected_sha256,
            actual_sha256,
            expected_bytes,
            actual_bytes,
        } => MindError::new(
            ErrorCode::ESchemaInvalid,
            format!(
                "archive SHA-256 verification failed (expected {expected_sha256} [{expected_bytes}B], got {actual_sha256} [{actual_bytes}B])"
            ),
        )
        .with_hint("object was corrupted or tampered with; refusing to use unverified data")
        .with_details(json!({
            "reason": "archive_integrity_mismatch",
            "expected_sha256": expected_sha256,
            "actual_sha256": actual_sha256,
            "expected_bytes": expected_bytes,
            "actual_bytes": actual_bytes,
        })),
        ArchiveError::InvalidConfig(m) => MindError::new(ErrorCode::EConfigInvalid, m),
        ArchiveError::HttpStatus { status, body } => MindError::new(
            ErrorCode::ESyncFailed,
            format!("archive remote returned HTTP {status}: {body}"),
        )
        .with_details(json!({ "http_status": status })),
        ArchiveError::Io(e) => MindError::new(ErrorCode::EInternal, format!("archive io error: {e}")),
    }
}

type S3Credentials = (
    Zeroizing<String>,
    Zeroizing<String>,
    Option<Zeroizing<String>>,
);

impl OneMindEngine {
    // =========================================================================
    // 1. Cold Data Archive (`local` + S3/R2 SigV4)
    // =========================================================================

    fn resolve_s3_credentials(
        &self,
        secret_handle_override: Option<&str>,
        key_file: Option<&Path>,
    ) -> Result<S3Credentials, MindError> {
        let handle_opt = secret_handle_override.or(self.config.archive.secret_handle.as_deref());
        let ak_env = &self.config.archive.access_key_env;
        let sk_env = &self.config.archive.secret_key_env;
        let st_env = self.config.archive.session_token_env.as_deref();

        // 1. Secret Broker handle injection (zero plaintext on disk/config)
        if let Some(handle_str) = handle_opt {
            let spec = SecretHandleSpec::parse(handle_str)?;
            let (env_map, _needles) =
                SecretBroker::resolve_env_for_handles(&[spec], key_file, |vname| {
                    let v = self.get_vault(vname)?;
                    Ok(PathBuf::from(&v.path))
                })?;

            let ak = env_map
                .get(ak_env)
                .or_else(|| env_map.get("AWS_ACCESS_KEY_ID"))
                .or_else(|| env_map.get("R2_ACCESS_KEY_ID"))
                .or_else(|| env_map.get("ACCESS_KEY_ID"))
                .cloned()
                .ok_or_else(|| {
                    MindError::new(
                        ErrorCode::EScopeDenied,
                        format!(
                            "secret '{handle_str}' is missing access key ({ak_env} / AWS_ACCESS_KEY_ID)"
                        ),
                    )
                })?;
            let sk = env_map
                .get(sk_env)
                .or_else(|| env_map.get("AWS_SECRET_ACCESS_KEY"))
                .or_else(|| env_map.get("R2_SECRET_ACCESS_KEY"))
                .or_else(|| env_map.get("SECRET_ACCESS_KEY"))
                .cloned()
                .ok_or_else(|| {
                    MindError::new(
                        ErrorCode::EScopeDenied,
                        format!(
                            "secret '{handle_str}' is missing secret key ({sk_env} / AWS_SECRET_ACCESS_KEY)"
                        ),
                    )
                })?;
            let tok = st_env
                .and_then(|k| env_map.get(k))
                .or_else(|| env_map.get("AWS_SESSION_TOKEN"))
                .cloned();
            return Ok((ak, sk, tok));
        }

        // 2. Environment variables ONLY (never plaintext in onemind.toml)
        let ak = std::env::var(ak_env)
            .or_else(|_| std::env::var("AWS_ACCESS_KEY_ID"))
            .map(Zeroizing::new)
            .map_err(|_| {
                MindError::new(
                    ErrorCode::EScopeDenied,
                    format!(
                        "missing S3/R2 access key env var '{ak_env}' (or AWS_ACCESS_KEY_ID); pass --secret <handle> or export env var"
                    ),
                )
            })?;
        let sk = std::env::var(sk_env)
            .or_else(|_| std::env::var("AWS_SECRET_ACCESS_KEY"))
            .map(Zeroizing::new)
            .map_err(|_| {
                MindError::new(
                    ErrorCode::EScopeDenied,
                    format!(
                        "missing S3/R2 secret key env var '{sk_env}' (or AWS_SECRET_ACCESS_KEY); pass --secret <handle> or export env var"
                    ),
                )
            })?;
        let tok = st_env
            .and_then(|k| std::env::var(k).ok())
            .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok())
            .map(Zeroizing::new);
        Ok((ak, sk, tok))
    }

    fn build_archive_backend(
        &self,
        store_override: Option<&str>,
        secret_handle_override: Option<&str>,
        key_file: Option<&Path>,
    ) -> Result<Box<dyn ArchiveBackend>, MindError> {
        let store = store_override.unwrap_or(&self.config.archive.default_store);
        match store {
            "local" => Ok(Box::new(LocalArchiveBackend::new(
                &self.config.archive.local_dir,
            ))),
            "s3" | "r2" => {
                let endpoint = self.config.archive.endpoint.clone().ok_or_else(|| {
                    MindError::new(
                        ErrorCode::EConfigInvalid,
                        "archive.endpoint is required for s3/r2 store",
                    )
                })?;
                let bucket = self.config.archive.bucket.clone().ok_or_else(|| {
                    MindError::new(
                        ErrorCode::EConfigInvalid,
                        "archive.bucket is required for s3/r2 store",
                    )
                })?;
                let (ak, sk, tok) =
                    self.resolve_s3_credentials(secret_handle_override, key_file)?;
                let s3 = S3ArchiveBackend::new(S3ArchiveConfig {
                    store: store.to_string(),
                    endpoint,
                    region: self.config.archive.region.clone(),
                    bucket,
                    path_style: self.config.archive.path_style,
                    access_key_id: ak,
                    secret_access_key: sk,
                    session_token: tok,
                    timeout_secs: 15,
                })
                .map_err(map_archive_err)?;
                Ok(Box::new(s3))
            }
            other => Err(MindError::new(
                ErrorCode::EConfigInvalid,
                format!("unsupported archive store '{other}', expected local|s3|r2"),
            )),
        }
    }

    /// `onemind archive put <file> [...]`
    pub fn cli_archive_put(&mut self, req: ArchivePutRequest) -> Result<Value, MindError> {
        if !req.file.is_file() {
            return Err(MindError::new(
                ErrorCode::ENotFound,
                format!("input file '{}' not found", req.file.display()),
            ));
        }
        let bytes = fs::read(&req.file).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to read '{}': {e}", req.file.display()),
            )
        })?;

        let fname = req
            .file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("transcript.bin");
        let object_key = if let Some(k) = &req.key {
            k.clone()
        } else {
            let pref = self.config.archive.prefix.trim_matches('/');
            let ym = Utc::now().format("%Y-%m").to_string();
            let proj = req.project.as_deref().unwrap_or("general");
            if pref.is_empty() {
                format!("{proj}/{ym}/{fname}")
            } else {
                format!("{pref}/{proj}/{ym}/{fname}")
            }
        };

        let meta = ArchiveMeta {
            content_type: req.content_type.clone(),
            project: req.project.clone(),
            session_id: req.session_id.clone(),
        };

        let mut warnings: Vec<WarningCode> = Vec::new();
        let mut offline_fallback = false;
        let backend = self.build_archive_backend(
            req.store.as_deref(),
            req.secret_handle.as_deref(),
            req.key_file.as_deref(),
        )?;

        let archive_ref = match backend.put(&object_key, &bytes, &meta) {
            Ok(r) => r,
            Err(ArchiveError::Unavailable(msg))
                if req.fallback_local && backend.name() != "local" =>
            {
                let _ = msg;
                warnings.push(WarningCode::WOffline);
                offline_fallback = true;
                let local = LocalArchiveBackend::new(&self.config.archive.local_dir);
                local
                    .put(&object_key, &bytes, &meta)
                    .map_err(map_archive_err)?
            }
            Err(e) => return Err(map_archive_err(e)),
        };

        // Optional: backfill `transcript_ref` into an existing Session note Frontmatter
        let mut updated_session: Option<Value> = None;
        if let Some((vault_name, rel_session_path)) = &req.attach_session {
            let attached = self.attach_transcript_ref_to_session(
                vault_name,
                rel_session_path,
                &archive_ref,
                req.no_commit,
                &mut warnings,
            )?;
            updated_session = Some(attached);
        }

        Ok(json!({
            "ok": true,
            "ref": archive_ref,
            "key": object_key,
            "offline_fallback": offline_fallback,
            "session": updated_session,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    fn attach_transcript_ref_to_session(
        &mut self,
        vault_name: &str,
        rel_path_raw: &str,
        archive_ref: &ArchiveRef,
        no_commit: bool,
        warnings: &mut Vec<WarningCode>,
    ) -> Result<Value, MindError> {
        let vault = self.get_vault(vault_name)?.clone();
        let vault_root = PathBuf::from(&vault.path);
        let rel_path = normalize_rel_path(rel_path_raw)?;
        let backend = self.backend_for(&vault)?;
        check_scope(
            &vault,
            &rel_path,
            ScopeAccess::Write,
            ToolKind::Content,
            backend.capabilities().proposal_branches,
        )?;

        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        let target_abs = verify_no_symlink_escape(&vault_root, &rel_path)?;
        let existing_bytes = fs::read(&target_abs).map_err(|e| {
            MindError::new(
                ErrorCode::ENotFound,
                format!("session file '{rel_path}' not found: {e}"),
            )
        })?;
        let parsed = parse_note_lenient(&rel_path, &existing_bytes)
            .map_err(|errs| schema_validation_error(&errs))?;
        let mut note = parsed.note;
        let NotePayload::Session(ref mut sf) = note.payload else {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("'{rel_path}' is not a session note"),
            ));
        };

        let store_enum = match archive_ref.store.as_str() {
            "s3" => TranscriptStore::S3,
            "r2" => TranscriptStore::R2,
            _ => TranscriptStore::Local,
        };
        sf.transcript_ref = Some(TranscriptRef {
            store: store_enum,
            uri: archive_ref.uri.clone(),
            sha256: archive_ref.sha256.clone(),
            bytes: archive_ref.bytes,
        });
        note.envelope.revision += 1;
        note.envelope.updated_at = format_rfc3339_utc(Utc::now());

        let mut extra_map = serde_json::Map::new();
        for k in &note.unknown_fields {
            if let Some(v) = note.frontmatter_json.get(k) {
                extra_map.insert(k.clone(), v.clone());
            }
        }
        let extra_opt = if extra_map.is_empty() {
            None
        } else {
            Some(&extra_map)
        };
        let serialized = serialize_note(&note.envelope, &note.payload, extra_opt, &note.body)
            .map_err(|e| MindError::new(ErrorCode::ESchemaInvalid, e.message))?;

        if let Err(errs) = validate_note(&rel_path, serialized.as_bytes()) {
            return Err(schema_validation_error(&errs));
        }

        write_atomic(&target_abs, serialized.as_bytes())?;
        let new_etag = compute_etag(serialized.as_bytes());

        if let Ok(idx) = self.ensure_index(&vault.name) {
            let _ = idx.index_file(&rel_path);
        }

        let (committed, pending_sync) = if !no_commit {
            let model = self.effective_model(None);
            let ctx = self.repo_ctx(&vault, &model);
            let commit_req = CommitRequest {
                paths: vec![PathBuf::from(&rel_path)],
                message: format!(
                    "session({}): attach cold transcript_ref to {}",
                    note.envelope.project.as_deref().unwrap_or("vault"),
                    note.envelope.id
                ),
                op_id: random_op_id(),
                actor: ctx.actor.clone(),
            };
            let (c, p, _) = self.commit_and_push(&*backend, &ctx, &commit_req, warnings)?;
            (c, p)
        } else {
            (false, false)
        };

        Ok(json!({
            "vault": vault.name,
            "path": rel_path,
            "id": note.envelope.id,
            "etag": new_etag,
            "revision": note.envelope.revision,
            "committed": committed,
            "pending_sync": pending_sync,
        }))
    }

    fn read_session_transcript_ref(
        &self,
        vault_name: &str,
        rel_session_path: &str,
    ) -> Result<ArchiveRef, MindError> {
        let vault = self.get_vault(vault_name)?;
        let rel = normalize_rel_path(rel_session_path)?;
        let abs = verify_no_symlink_escape(Path::new(&vault.path), &rel)?;
        let bytes = fs::read(&abs).map_err(|e| {
            MindError::new(
                ErrorCode::ENotFound,
                format!("session file '{rel}' not found: {e}"),
            )
        })?;
        let parsed =
            parse_note_lenient(&rel, &bytes).map_err(|errs| schema_validation_error(&errs))?;
        let NotePayload::Session(sf) = parsed.note.payload else {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("'{rel}' is not a session note"),
            ));
        };
        let tref = sf.transcript_ref.ok_or_else(|| {
            MindError::new(
                ErrorCode::ENotFound,
                format!("session '{rel}' has no transcript_ref"),
            )
        })?;
        let store_str = match tref.store {
            TranscriptStore::Local => "local",
            TranscriptStore::S3 => "s3",
            TranscriptStore::R2 => "r2",
        };
        Ok(ArchiveRef {
            store: store_str.to_string(),
            uri: tref.uri,
            sha256: tref.sha256,
            bytes: tref.bytes,
        })
    }

    /// `onemind archive get` — fetches & strictly enforces SHA-256 integrity BEFORE writing `--out`.
    pub fn cli_archive_get(&self, req: ArchiveGetRequest) -> Result<Value, MindError> {
        let aref = if let Some((vname, spath)) = &req.from_session {
            self.read_session_transcript_ref(vname, spath)?
        } else {
            let uri = req.uri.clone().ok_or_else(|| {
                MindError::new(
                    ErrorCode::EInvalidArgument,
                    "provide either --uri <uri> or --vault <v> --session-path <rel>",
                )
            })?;
            let store = req
                .store
                .clone()
                .unwrap_or_else(|| infer_store_from_uri(&uri, &self.config.archive.default_store));
            let sha256 = req.sha256.clone().ok_or_else(|| {
                MindError::new(
                    ErrorCode::EInvalidArgument,
                    "--sha256 is required for fail-closed integrity verification (or use --vault/--session-path)",
                )
            })?;
            let bytes = req.bytes.ok_or_else(|| {
                MindError::new(
                    ErrorCode::EInvalidArgument,
                    "--bytes is required for fail-closed integrity verification (or use --vault/--session-path)",
                )
            })?;
            ArchiveRef {
                store,
                uri,
                sha256,
                bytes,
            }
        };

        let backend = self.build_archive_backend(
            Some(&aref.store),
            req.secret_handle.as_deref(),
            req.key_file.as_deref(),
        )?;
        let data = backend.get(&aref).map_err(map_archive_err)?;
        write_atomic(&req.out_path, &data)?;

        Ok(json!({
            "ok": true,
            "ref": aref,
            "out_path": req.out_path.display().to_string(),
            "bytes_written": data.len(),
            "verified": true,
        }))
    }

    /// `onemind archive verify` — verifies an explicit `ArchiveRef` or all session `transcript_ref`s.
    pub fn cli_archive_verify(&mut self, req: ArchiveVerifyRequest) -> Result<Value, MindError> {
        let mut targets: Vec<(Option<String>, ArchiveRef)> = Vec::new();

        if let Some(uri) = &req.uri {
            let store = req
                .store
                .clone()
                .unwrap_or_else(|| infer_store_from_uri(uri, &self.config.archive.default_store));
            let sha256 = req.sha256.clone().ok_or_else(|| {
                MindError::new(
                    ErrorCode::EInvalidArgument,
                    "--sha256 is required with --uri",
                )
            })?;
            let bytes = req.bytes.ok_or_else(|| {
                MindError::new(
                    ErrorCode::EInvalidArgument,
                    "--bytes is required with --uri",
                )
            })?;
            targets.push((
                None,
                ArchiveRef {
                    store,
                    uri: uri.clone(),
                    sha256,
                    bytes,
                },
            ));
        } else if let (Some(vname), Some(spath)) = (&req.vault, &req.session_path) {
            let aref = self.read_session_transcript_ref(vname, spath)?;
            targets.push((Some(format!("{vname}:{spath}")), aref));
        } else {
            let vaults = self.enabled_vaults(req.vault.as_deref())?;
            for v in vaults {
                let idx = self.ensure_index(&v.name)?;
                let docs = idx.list_docs(Some(DocType::Session), None, None)?;
                for d in docs {
                    if let Ok(aref) = self.read_session_transcript_ref(&v.name, &d.path) {
                        targets.push((Some(format!("{}:{}", v.name, d.path)), aref));
                    }
                }
            }
        }

        let mut reports = Vec::new();
        for (source, aref) in targets {
            let backend = self.build_archive_backend(
                Some(&aref.store),
                req.secret_handle.as_deref(),
                req.key_file.as_deref(),
            )?;
            let rep = backend.verify(&aref).map_err(map_archive_err)?;
            reports.push(json!({
                "source": source,
                "report": rep,
            }));
        }

        Ok(json!({
            "ok": true,
            "verified_count": reports.len(),
            "results": reports,
        }))
    }

    /// `onemind archive list [--prefix <p>] [--store local|s3|r2]`
    pub fn cli_archive_list(
        &self,
        store: Option<&str>,
        prefix: Option<&str>,
        secret_handle: Option<&str>,
        key_file: Option<&Path>,
    ) -> Result<Value, MindError> {
        let backend = self.build_archive_backend(store, secret_handle, key_file)?;
        let items = backend.list(prefix).map_err(map_archive_err)?;
        Ok(json!({
            "ok": true,
            "store": backend.name(),
            "count": items.len(),
            "objects": items,
        }))
    }

    // =========================================================================
    // 2. A2A-Link Workflow A: Cross-Device Pointer Handoff & Receive
    // =========================================================================

    /// `onemind a2a handoff <project>` — commits/syncs latest handoff, emits a compact
    /// secret-free `OneMindHandoffPointer`, and optionally bridges via `a2a-node call`.
    pub fn cli_a2a_handoff(&mut self, req: A2aHandoffRequest) -> Result<Value, MindError> {
        if !is_valid_slug(&req.project) {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid project slug '{}'", req.project),
            ));
        }

        let vault = resolve_write_vault(
            &self.config,
            DocType::Handoff,
            &req.project,
            req.vault.as_deref(),
        )?
        .clone();
        let vault_root = PathBuf::from(&vault.path);
        let rel_path = format!("handoffs/{}.md", req.project);
        let abs_path = verify_no_symlink_escape(&vault_root, &rel_path)?;
        if !abs_path.is_file() {
            return Err(MindError::new(
                ErrorCode::ENotFound,
                format!(
                    "handoff snapshot '{rel_path}' not found in vault '{}'; run mind_checkpoint first",
                    vault.name
                ),
            ));
        }

        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        let backend = self.backend_for(&vault)?;
        let model = self.effective_model(None);
        let ctx = self.repo_ctx(&vault, &model);
        let mut warnings = Vec::new();
        let mut pending_sync = false;

        // Ensure handoff file is committed if dirty, and push to remote if configured
        let st = backend.status(&ctx).ok();
        if let Some(status) = &st {
            let rel_pb = PathBuf::from(&rel_path);
            if status.pending_files.contains(&rel_pb) {
                let commit_req = CommitRequest {
                    paths: vec![rel_pb],
                    message: format!("handoff({}): sync before a2a pointer handoff", req.project),
                    op_id: random_op_id(),
                    actor: ctx.actor.clone(),
                };
                let (_c, p, _) =
                    self.commit_and_push(&*backend, &ctx, &commit_req, &mut warnings)?;
                pending_sync = p;
            } else if vault.remote.is_some() {
                match backend.push(&ctx) {
                    Ok(pr) if pr.pushed => {}
                    Ok(_) => {
                        pending_sync = true;
                        warnings.push(WarningCode::WSyncPending);
                    }
                    Err(_) => {
                        pending_sync = true;
                        warnings.push(WarningCode::WOffline);
                    }
                }
            }
        }

        let bytes = fs::read(&abs_path).map_err(|e| {
            MindError::new(ErrorCode::EInternal, format!("failed to read handoff: {e}"))
        })?;
        let etag = compute_etag(&bytes);
        let parsed =
            parse_note_lenient(&rel_path, &bytes).map_err(|errs| schema_validation_error(&errs))?;

        let commit_sha = git_rev_parse_head(&vault_root)?;
        let sanitized_remote = vault.remote.as_deref().map(sanitize_remote_url);

        let pointer = OneMindHandoffPointer {
            schema: A2A_POINTER_SCHEMA.to_string(),
            pointer_id: format!("ptr-{}", random_op_id()),
            vault: vault.name.clone(),
            project: req.project.clone(),
            handoff_id: parsed.note.envelope.id.clone(),
            handoff_path: rel_path,
            commit: commit_sha,
            etag,
            revision: parsed.note.envelope.revision,
            branch: vault.branch.clone(),
            remote: sanitized_remote,
            actor: self.effective_actor(),
            model,
            created_at: format_rfc3339_utc(Utc::now()),
        };
        pointer.validate()?;

        if let Some(out_p) = &req.out_file {
            let pretty = serde_json::to_string_pretty(&pointer).unwrap();
            write_atomic(out_p, pretty.as_bytes())?;
        }

        let bridge = if req.via_a2a_node {
            let bin = req
                .a2a_bin
                .as_deref()
                .unwrap_or(&self.config.a2a.a2a_node_bin);
            let sd_cfg = self.config.a2a.state_dir.as_deref().map(PathBuf::from);
            let state_dir = req.a2a_state_dir.as_deref().or(sd_cfg.as_deref());
            let capability = req.capability.as_deref().ok_or_else(|| {
                MindError::new(
                    ErrorCode::EInvalidArgument,
                    "--capability <id> is required with --via-a2a-node",
                )
            })?;
            let resource = req.resource.as_deref().ok_or_else(|| {
                MindError::new(
                    ErrorCode::EInvalidArgument,
                    "--resource <uri> is required with --via-a2a-node",
                )
            })?;
            Some(send_pointer_via_a2a_node(
                bin,
                state_dir,
                capability,
                &req.operation,
                resource,
                req.relay.as_deref(),
                req.peer.as_deref(),
                req.allow_insecure_loopback,
                &pointer,
            )?)
        } else {
            None
        };

        Ok(json!({
            "ok": true,
            "pointer": pointer,
            "pending_sync": pending_sync,
            "bridge": bridge,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    /// `onemind a2a receive` — validates incoming pointer, pulls matching Git commit,
    /// verifies `etag`, and invokes `mind_resume` seamlessly.
    pub fn cli_a2a_receive(&mut self, req: A2aReceiveRequest) -> Result<Value, MindError> {
        let pointer: OneMindHandoffPointer =
            serde_json::from_str(&req.pointer_json).map_err(|e| {
                MindError::new(
                    ErrorCode::ESchemaInvalid,
                    format!("invalid A2A handoff pointer JSON: {e}"),
                )
            })?;
        pointer.validate()?;

        // Resolve target vault (explicit override -> pointer.vault -> default route for project)
        let vault = if let Some(vname) = &req.vault_override {
            self.get_vault(vname)?.clone()
        } else if let Ok(v) = self.get_vault(&pointer.vault) {
            v.clone()
        } else {
            resolve_write_vault(&self.config, DocType::Handoff, &pointer.project, None)?.clone()
        };

        let vault_root = PathBuf::from(&vault.path);
        let backend = self.backend_for(&vault)?;
        let model = self.effective_model(None);
        let ctx = self.repo_ctx(&vault, &model);
        let mut warnings = Vec::new();

        {
            let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
            self.pull_or_isolate(&*backend, &ctx, &mut warnings)?;
        }

        let head_commit = git_rev_parse_head(&vault_root).unwrap_or_default();
        let commit_matched = if !head_commit.is_empty() {
            head_commit == pointer.commit || git_is_ancestor(&vault_root, &pointer.commit, "HEAD")
        } else {
            false
        };

        if req.strict_commit && !commit_matched {
            return Err(MindError::new(
                ErrorCode::ESyncFailed,
                format!(
                    "target commit '{}' not reached in vault '{}' (HEAD is '{}')",
                    pointer.commit, vault.name, head_commit
                ),
            )
            .with_hint(
                "ensure both nodes share the same Git remote and push succeeded on sender",
            ));
        }

        // Refresh derived SQLite index after pull
        let _ = self.ensure_index(&vault.name)?;

        // Check handoff ETag consistency
        let abs_handoff = verify_no_symlink_escape(&vault_root, &pointer.handoff_path)?;
        let current_etag = if abs_handoff.is_file() {
            fs::read(&abs_handoff).ok().map(|b| compute_etag(&b))
        } else {
            None
        };
        let etag_matched = current_etag.as_deref() == Some(pointer.etag.as_str());
        if req.strict_commit && !etag_matched {
            return Err(MindError::new(
                ErrorCode::EEtagMismatch,
                format!(
                    "handoff ETag mismatch after pull: pointer expects {}, local is {:?}",
                    pointer.etag, current_etag
                ),
            ));
        }

        // Execute `mind_resume` for seamless continuation
        let mut resume_args = json!({
            "project": pointer.project,
            "vault": vault.name,
            "session_limit": req.session_limit,
        });
        let map = resume_args.as_object_mut().unwrap();
        if let Some(mt) = req.max_tokens {
            map.insert("max_tokens".into(), json!(mt));
        }
        if let Some(f) = &req.focus {
            map.insert("focus".into(), json!(f));
        }
        let resume_env = self.call_tool("mind_resume", &resume_args);
        if !resume_env["ok"].as_bool().unwrap_or(false) {
            return Err(MindError::new(
                ErrorCode::ENotFound,
                resume_env["error"]["message"]
                    .as_str()
                    .unwrap_or("mind_resume failed after receiving A2A pointer")
                    .to_string(),
            ));
        }

        Ok(json!({
            "ok": true,
            "pointer": pointer,
            "vault": vault.name,
            "head_commit": head_commit,
            "commit_matched": commit_matched,
            "etag_matched": etag_matched,
            "current_etag": current_etag,
            "resume": resume_env,
            "warnings": warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
        }))
    }

    // =========================================================================
    // 3. A2A-Link Workflow B: Sensitive Secret Approval Gate & Audit Chain
    // =========================================================================

    fn load_a2a_keyring(
        &self,
        extra_keys_file: Option<&Path>,
    ) -> Result<TrustedKeyring, MindError> {
        let mut kr = TrustedKeyring::default();
        kr.load_config_entries(&self.config.a2a.trusted_keys)?;
        if let Some(cfg_file) = &self.config.a2a.trusted_keys_file {
            let p = Path::new(cfg_file);
            if p.is_file() {
                kr.load_json_file(p)?;
            }
        }
        if let Some(extra) = extra_keys_file {
            kr.load_json_file(extra)?;
        }
        Ok(kr)
    }

    /// Execute `onemind run --secret <handle> -- <cmd>` with optional A2A-Link cryptographic
    /// approval gate (fail-closed BEFORE decryption!) and desensitized tamper-evident audit chain.
    pub fn cli_run_with_secrets_gated(
        &self,
        req: GatedSecretRunRequest,
    ) -> Result<BrokerRunResult, MindError> {
        let mut specs = Vec::with_capacity(req.raw_handles.len());
        for raw in &req.raw_handles {
            specs.push(SecretHandleSpec::parse(raw)?);
        }
        let handles: Vec<String> = specs.iter().map(|s| s.handle.clone()).collect();

        let approval_required = req.require_a2a_approval
            || req.approval_file.is_some()
            || handles
                .iter()
                .any(|h| handle_requires_approval(h, &self.config.a2a.require_approval_for));

        let audit_path: Option<PathBuf> = req
            .audit_log_path
            .clone()
            .or_else(|| self.config.a2a.audit_log_path.as_deref().map(PathBuf::from));

        let cmd_fp = compute_command_fingerprint(&req.program, &req.args);
        let prog_name = safe_program_name(&req.program);
        let actor = self.effective_actor();

        // STEP 1: Fail-closed A2A approval check BEFORE touching any age private key or decrypting!
        let verified_approval = if approval_required {
            let Some(approval_path) = &req.approval_file else {
                let err = MindError::new(
                    ErrorCode::EScopeDenied,
                    format!(
                        "A2A-Link approval credential is required for secret handle(s): {}",
                        handles.join(", ")
                    ),
                )
                .with_hint("pass --a2a-approval <signed-preauth-or-approval.json> and --a2a-trusted-keys <keys.json>")
                .with_details(json!({ "reason": "a2a_approval_missing" }));
                if let Some(ap) = &audit_path {
                    let _ = append_audit_entry(
                        ap,
                        SecretExecutionAuditSummary {
                            handles: handles.clone(),
                            program: prog_name.clone(),
                            command_fingerprint: cmd_fp.clone(),
                            decision: "deny".into(),
                            exit_code: None,
                            redacted_count: 0,
                            approval_id: None,
                            approval_kind: None,
                            reason: Some("a2a_approval_missing".into()),
                            actor: actor.clone(),
                            occurred_at: format_rfc3339_utc(Utc::now()),
                        },
                        None,
                    );
                }
                return Err(err);
            };

            let raw_approval = fs::read_to_string(approval_path).map_err(|e| {
                MindError::new(
                    ErrorCode::EScopeDenied,
                    format!(
                        "failed to read A2A approval file '{}': {e}",
                        approval_path.display()
                    ),
                )
                .with_details(json!({ "reason": "a2a_approval_missing" }))
            })?;

            let keyring = self.load_a2a_keyring(req.trusted_keys_file.as_deref())?;
            match verify_approval_json(&raw_approval, &handles, &keyring, Utc::now()) {
                Ok(v) => Some(v),
                Err(err) => {
                    let reason = err
                        .details
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .unwrap_or("a2a_approval_denied")
                        .to_string();
                    if let Some(ap) = &audit_path {
                        let _ = append_audit_entry(
                            ap,
                            SecretExecutionAuditSummary {
                                handles: handles.clone(),
                                program: prog_name.clone(),
                                command_fingerprint: cmd_fp.clone(),
                                decision: "deny".into(),
                                exit_code: None,
                                redacted_count: 0,
                                approval_id: None,
                                approval_kind: None,
                                reason: Some(reason),
                                actor: actor.clone(),
                                occurred_at: format_rfc3339_utc(Utc::now()),
                            },
                            None,
                        );
                    }
                    return Err(err);
                }
            }
        } else {
            None
        };

        // STEP 2: Decrypt secrets ONLY after approval succeeds
        let (env_vars, needles) = SecretBroker::resolve_env_for_handles(
            &specs,
            req.explicit_key_file.as_deref(),
            |vname| {
                let v = self.get_vault(vname)?;
                Ok(PathBuf::from(&v.path))
            },
        )?;

        // STEP 3: Execute subprocess with streaming stdout/stderr redaction
        let run_res = SecretBroker::run_stdio(&req.program, &req.args, &env_vars, needles)?;

        // STEP 4: Append desensitized audit entry (handles, command fingerprint, exit code, timestamp — ZERO secrets!)
        if let Some(ap) = &audit_path {
            let summary = SecretExecutionAuditSummary {
                handles,
                program: prog_name,
                command_fingerprint: cmd_fp,
                decision: "allow".to_string(),
                exit_code: Some(run_res.exit_code),
                redacted_count: run_res.redacted_count,
                approval_id: verified_approval.as_ref().map(|a| a.approval_id.clone()),
                approval_kind: verified_approval.as_ref().map(|a| a.kind.clone()),
                reason: None,
                actor,
                occurred_at: format_rfc3339_utc(Utc::now()),
            };
            append_audit_entry(ap, summary, None)?;
        }

        Ok(run_res)
    }

    /// `onemind a2a audit --verify` — verify local hash-chained secret audit ledger and/or `a2a-node audit --verify`.
    pub fn cli_a2a_audit(
        &self,
        verify: bool,
        audit_log: Option<&Path>,
        trusted_keys: Option<&Path>,
        via_a2a_node: bool,
        a2a_bin: Option<&str>,
        a2a_state_dir: Option<&Path>,
    ) -> Result<Value, MindError> {
        let cfg_log = self.config.a2a.audit_log_path.as_deref().map(PathBuf::from);
        let log_path = audit_log.or(cfg_log.as_deref());

        let local_report = if let Some(lp) = log_path {
            let kr = if verify {
                let k = self.load_a2a_keyring(trusted_keys)?;
                if k.is_empty() { None } else { Some(k) }
            } else {
                None
            };
            Some(verify_audit_chain(lp, kr.as_ref())?)
        } else {
            None
        };

        let node_report = if via_a2a_node {
            let bin = a2a_bin.unwrap_or(&self.config.a2a.a2a_node_bin);
            let sd_cfg = self.config.a2a.state_dir.as_deref().map(PathBuf::from);
            let sd = a2a_state_dir.or(sd_cfg.as_deref());
            Some(verify_a2a_node_audit(bin, sd)?)
        } else {
            None
        };

        if local_report.is_none() && node_report.is_none() {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                "provide --audit-log <path> (or configure [a2a].audit_log_path) or pass --via-a2a-node",
            ));
        }

        Ok(json!({
            "ok": true,
            "local_audit": local_report,
            "a2a_node_audit": node_report,
        }))
    }
}

fn infer_store_from_uri(uri: &str, default_store: &str) -> String {
    if uri.starts_with("file://") {
        "local".to_string()
    } else if uri.starts_with("r2://") {
        "r2".to_string()
    } else if uri.starts_with("s3://") {
        "s3".to_string()
    } else {
        default_store.to_string()
    }
}

fn git_rev_parse_head(repo_root: &Path) -> Result<String, MindError> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| {
            MindError::new(
                ErrorCode::ESyncFailed,
                format!("failed to resolve git HEAD: {e}"),
            )
        })?;
    if !out.status.success() {
        return Err(MindError::new(
            ErrorCode::ESyncFailed,
            format!(
                "git rev-parse HEAD failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_is_ancestor(repo_root: &Path, ancestor: &str, descendant: &str) -> bool {
    Command::new("git")
        .current_dir(repo_root)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
