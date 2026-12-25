use crate::fs_util::{
    VaultLock, load_idempotency, random_op_id, random_shortid, recover_journals, remove_journal,
    save_idempotency, scaffold_vault_dirs, verify_no_symlink_escape, write_atomic, write_journal,
};
use crate::mcp_schema::validate_tool_args;
use chrono::Utc;
use mind_core::config::{OneMindConfig, VaultConfig, VaultKind};
use mind_core::embedding::{Embedder, LocalSemanticEmbedder};
use mind_core::error::{ErrorCode, MindError, WarningCode};
use mind_core::etag::{compute_etag, sha256_hex};
use mind_core::governance::build_proposal_info;
use mind_core::id::{
    format_adr_id, format_rfc3339_utc, parse_adr_number, session_ts_parts, slugify_title,
};
use mind_core::resume::{VaultDoc, build_align, build_resume};
use mind_core::routing::{ShadowedCopy, arbitrate_same_id, resolve_write_vault, vault_rank};
use mind_core::schema::{
    ActionPriority, Alternative, Artifact, Blocker, CommonEnvelope, DecisionFields, DocStatus,
    DocType, HandoffFields, NextAction, NotePayload, ParsedNote, SessionFields, TranscriptRef,
    render_decision_body, render_handoff_body, render_session_body, serialize_note,
};
use mind_core::scope::{
    ScopeAccess, ScopeOutcome, ToolKind, check_scope, is_private_path, is_secret_path,
    normalize_rel_path,
};
use mind_core::secret_guard::{detect_plaintext_secret, detect_plaintext_secret_in_slice};
use mind_core::supersession::{
    JournalTargetUpdate, SupersessionJournal, SupersessionNode, prepare_supersession_targets,
    resolve_effective_target, validate_supersession_graph,
};
use mind_core::validate::{parse_note_lenient, validate_note};
use mind_core::wikilink::{LinkCandidate, extract_all_links, resolve_link};
use mind_core::{
    CONTRACT_VERSION, SCHEMA_VERSION, SESSION_MAX_BODY_BYTES, SESSION_MAX_BYTES, SESSION_WARN_BYTES,
};
use mind_index::{
    IndexedDoc, SearchCursor, SearchHit, SearchMode, SearchQuery, VaultIndex, decode_cursor,
    encode_cursor,
};
use mind_secret::{DefaultKeyChecker, KeyAvailabilityChecker, list_vault_secrets};
use mind_sync::{
    Actor, CommitRequest, GitBackend, RepoCtx, SyncBackend, SyncError, SyncState, VaultId,
    create_backend,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

pub type BackendFactory =
    Arc<dyn Fn(&str, bool, &str) -> Option<Box<dyn SyncBackend>> + Send + Sync>;

type FederatedDocs = (Vec<IndexedDoc>, Vec<ShadowedCopy>, Vec<WarningCode>);
type ReadMatch = (
    VaultConfig,
    String,
    Vec<u8>,
    ParsedNote,
    Vec<String>,
    Vec<WarningCode>,
);
type DecisionScan = (
    u32,
    HashMap<String, (String, ParsedNote)>,
    Vec<SupersessionNode>,
);

pub struct OneMindEngine {
    pub config: OneMindConfig,
    pub actor_override: Option<String>,
    pub model_override: Option<String>,
    backend_factory: BackendFactory,
    key_checker: Arc<dyn KeyAvailabilityChecker>,
    indexes: HashMap<String, VaultIndex>,
}

impl OneMindEngine {
    pub fn new(config: OneMindConfig) -> Self {
        Self {
            config,
            actor_override: None,
            model_override: None,
            backend_factory: Arc::new(|name, push_conflict, prefix| {
                create_backend(name, push_conflict, prefix)
            }),
            key_checker: Arc::new(DefaultKeyChecker::default()),
            indexes: HashMap::new(),
        }
    }

    pub fn with_actor(mut self, actor: Option<String>) -> Self {
        self.actor_override = actor;
        self
    }

    pub fn with_model(mut self, model: Option<String>) -> Self {
        self.model_override = model;
        self
    }

    pub fn with_backend_factory(mut self, factory: BackendFactory) -> Self {
        self.backend_factory = factory;
        self
    }

    pub fn with_key_checker(mut self, checker: Arc<dyn KeyAvailabilityChecker>) -> Self {
        self.key_checker = checker;
        self
    }

    pub fn effective_actor(&self) -> String {
        self.actor_override
            .clone()
            .or_else(|| {
                std::env::var("ONEMIND_ACTOR")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| self.config.general.actor.clone())
    }

    pub fn effective_model(&self, arg_model: Option<&str>) -> String {
        if let Some(m) = arg_model {
            return m.to_string();
        }
        self.model_override
            .clone()
            .or_else(|| {
                std::env::var("ONEMIND_MODEL")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "unknown".to_string())
    }

    fn mounted_vault_names(&self) -> HashSet<String> {
        self.config
            .vaults
            .iter()
            .filter(|v| v.enabled)
            .map(|v| v.name.clone())
            .collect()
    }

    pub(crate) fn get_vault(&self, name: &str) -> Result<&VaultConfig, MindError> {
        self.config
            .vaults
            .iter()
            .find(|v| v.name == name && v.enabled)
            .ok_or_else(|| {
                MindError::new(
                    ErrorCode::EVaultNotFound,
                    format!("vault '{name}' is not mounted or disabled"),
                )
            })
    }

    pub(crate) fn backend_for(
        &self,
        vault: &VaultConfig,
    ) -> Result<Box<dyn SyncBackend>, MindError> {
        let name = vault.effective_backend(&self.config.sync);
        (self.backend_factory)(
            name,
            self.config.sync.push_conflict_branch,
            &self.config.sync.conflict_branch_prefix,
        )
        .ok_or_else(|| {
            MindError::new(
                ErrorCode::EBackendUnsupported,
                format!("unknown sync backend '{name}'"),
            )
        })
    }

    pub(crate) fn repo_ctx(&self, vault: &VaultConfig, model: &str) -> RepoCtx {
        RepoCtx {
            vault: VaultId(vault.name.clone()),
            path: PathBuf::from(&vault.path),
            remote: vault.remote.clone(),
            branch: vault.branch.clone(),
            actor: Actor {
                user: self.effective_actor(),
                model: model.to_string(),
            },
        }
    }

    fn build_embedder(&self) -> Option<Arc<dyn Embedder>> {
        match self.config.embedding.provider.as_str() {
            "disabled" => None,
            _ => {
                let emb = LocalSemanticEmbedder::new(self.config.embedding.dimensions)
                    .with_model_id(format!(
                        "{}-{}d",
                        self.config.embedding.model, self.config.embedding.dimensions
                    ));
                Some(Arc::new(emb))
            }
        }
    }

    /// Lazily open and incrementally sync the SQLite index for `vault_name`.
    pub fn ensure_index(&mut self, vault_name: &str) -> Result<&mut VaultIndex, MindError> {
        let vault_path = self.get_vault(vault_name)?.path.clone();
        let auto_reindex = self.config.general.auto_reindex;
        let mounted = self.mounted_vault_names();
        let embedder = self.build_embedder();
        let rrf_k = self.config.embedding.rrf_k as f64;

        if !self.indexes.contains_key(vault_name) {
            let mut idx =
                VaultIndex::open_with_embedder(vault_name, &vault_path, mounted, embedder, rrf_k)?;
            if auto_reindex {
                let _ = idx.sync_incremental()?;
            }
            self.indexes.insert(vault_name.to_string(), idx);
        } else if auto_reindex {
            if let Some(idx) = self.indexes.get_mut(vault_name) {
                // If index.db was deleted externally, reopen and rebuild
                if !idx.db_path().is_file() {
                    let mut fresh = VaultIndex::open_with_embedder(
                        vault_name,
                        &vault_path,
                        mounted,
                        embedder,
                        rrf_k,
                    )?;
                    fresh.rebuild_all()?;
                    self.indexes.insert(vault_name.to_string(), fresh);
                } else {
                    let _ = idx.sync_incremental()?;
                }
            }
        }
        Ok(self.indexes.get_mut(vault_name).unwrap())
    }

    pub(crate) fn enabled_vaults(
        &self,
        filter_vault: Option<&str>,
    ) -> Result<Vec<VaultConfig>, MindError> {
        if let Some(vn) = filter_vault {
            Ok(vec![self.get_vault(vn)?.clone()])
        } else {
            Ok(self
                .config
                .vaults
                .iter()
                .filter(|v| v.enabled)
                .cloned()
                .collect())
        }
    }

    /// Unified MCP tool dispatcher returning the MCP envelope JSON (`ok: true` or `ok: false`).
    pub fn call_tool(&mut self, tool: &str, args: &Value) -> Value {
        if let Err(e) = validate_tool_args(tool, args) {
            return err_envelope(&e);
        }
        let res = match tool {
            "mind_align" => self.tool_align(args),
            "mind_resume" => self.tool_resume(args),
            "mind_search" => self.tool_search(args),
            "mind_read" => self.tool_read(args),
            "mind_checkpoint" => self.tool_checkpoint(args),
            "mind_log_session" => self.tool_log_session(args),
            "mind_propose_decision" => self.tool_propose_decision(args),
            "mind_secret_list" => self.tool_secret_list(args),
            _ => Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("unknown tool '{tool}'"),
            )),
        };
        match res {
            Ok(val) => val,
            Err(e) => err_envelope(&e),
        }
    }

    /// Collect all indexed docs across readable vaults, filtered by scope & arbitrated by priority.
    fn collect_federated_docs(
        &mut self,
        filter_vault: Option<&str>,
        doc_type: Option<DocType>,
        project: Option<&str>,
        statuses: Option<&[DocStatus]>,
    ) -> Result<FederatedDocs, MindError> {
        let vaults = self.enabled_vaults(filter_vault)?;
        let mut by_id: HashMap<String, Vec<IndexedDoc>> = HashMap::new();

        for v in &vaults {
            let idx = self.ensure_index(&v.name)?;
            let docs = idx.list_docs(doc_type, project, statuses)?;
            for d in docs {
                if !d.validation_errors.is_empty() {
                    continue;
                }
                if check_scope(v, &d.path, ScopeAccess::Read, ToolKind::Content, false).is_err() {
                    continue;
                }
                by_id.entry(d.id.clone()).or_default().push(d);
            }
        }

        let mut winners = Vec::new();
        let mut shadowed = Vec::new();
        let mut warnings = Vec::new();

        for (_, copies) in by_id {
            if let Some(arb) = arbitrate_same_id(&self.config, copies, |d| {
                (&d.vault, &d.path, &d.etag, &d.updated_at)
            }) {
                winners.push(arb.winner);
                shadowed.extend(arb.shadowed);
                for w in arb.warnings {
                    if !warnings.contains(&w) {
                        warnings.push(w);
                    }
                }
            }
        }

        Ok((winners, shadowed, warnings))
    }

    fn load_typed_note(&self, doc: &IndexedDoc) -> Option<ParsedNote> {
        let vault = self.get_vault(&doc.vault).ok()?;
        let abs = Path::new(&vault.path).join(&doc.path);
        let bytes = fs::read(&abs).ok()?;
        parse_note_lenient(&doc.path, &bytes).ok().map(|p| p.note)
    }

    // -------------------------------------------------------------------------
    // 1. mind_align
    // -------------------------------------------------------------------------
    fn tool_align(&mut self, args: &Value) -> Result<Value, MindError> {
        let project = args["project"].as_str().unwrap();
        let vault_opt = args.get("vault").and_then(|v| v.as_str());
        let max_tokens = args
            .get("max_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(2000) as usize;
        let include_superseded = args
            .get("include_superseded")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let include_drafts = args
            .get("include_drafts")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let (goal_docs, mut shadowed, mut warnings) = self.collect_federated_docs(
            vault_opt,
            Some(DocType::Goal),
            Some(project),
            Some(&[DocStatus::Active]),
        )?;
        let goal_doc = goal_docs
            .into_iter()
            .find(|d| d.project.as_deref() == Some(project))
            .and_then(|d| {
                let note = self.load_typed_note(&d)?;
                if let NotePayload::Goal(fields) = note.payload.clone() {
                    Some(VaultDoc {
                        vault: d.vault,
                        path: d.path,
                        note,
                        fields,
                        focus_score: 0,
                    })
                } else {
                    None
                }
            });

        let (dec_docs, dec_sh, dec_w) =
            self.collect_federated_docs(vault_opt, Some(DocType::Decision), Some(project), None)?;
        shadowed.extend(dec_sh);
        merge_warnings(&mut warnings, dec_w);

        let mut active_decs = Vec::new();
        let mut sup_decs = Vec::new();
        let mut draft_decs = Vec::new();
        for d in dec_docs {
            let Some(note) = self.load_typed_note(&d) else {
                continue;
            };
            let NotePayload::Decision(fields) = note.payload.clone() else {
                continue;
            };
            let vd = VaultDoc {
                vault: d.vault,
                path: d.path,
                note,
                fields,
                focus_score: 0,
            };
            match d.status {
                DocStatus::Active => active_decs.push(vd),
                DocStatus::Superseded => sup_decs.push(vd),
                DocStatus::Draft => draft_decs.push(vd),
                DocStatus::Archived => {}
            }
        }

        let primary_vault = goal_doc.as_ref().map(|g| g.vault.clone());
        let (out, align_w) = build_align(
            project,
            goal_doc.as_ref(),
            active_decs,
            sup_decs,
            draft_decs,
            max_tokens,
            include_superseded,
            include_drafts,
        )?;
        merge_warnings(&mut warnings, align_w);

        Ok(ok_envelope(
            serde_json::to_value(out).unwrap(),
            primary_vault.as_deref(),
            None,
            None,
            &warnings,
            &shadowed,
        ))
    }

    // -------------------------------------------------------------------------
    // 2. mind_resume
    // -------------------------------------------------------------------------
    fn tool_resume(&mut self, args: &Value) -> Result<Value, MindError> {
        let project = args["project"].as_str().unwrap();
        let vault_opt = args.get("vault").and_then(|v| v.as_str());
        let max_tokens = args
            .get("max_tokens")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(self.config.general.default_max_tokens)
            .min(self.config.general.max_tokens_cap);
        let session_limit = args
            .get("session_limit")
            .and_then(|v| v.as_u64())
            .unwrap_or(5) as usize;
        let focus = args.get("focus").and_then(|v| v.as_str());
        let include_superseded = args
            .get("include_superseded")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut shadowed = Vec::new();
        let mut warnings = Vec::new();

        // Compute optional focus scores using FTS5 across readable vaults
        let mut focus_scores: HashMap<String, i64> = HashMap::new();
        if let Some(focus_q) = focus {
            let vaults = self.enabled_vaults(vault_opt)?;
            for v in &vaults {
                if let Ok(idx) = self.ensure_index(&v.name)
                    && let Ok(hits) = idx.search(&SearchQuery {
                        query: focus_q.to_string(),
                        types: None,
                        project: Some(project.to_string()),
                        statuses: vec![DocStatus::Active],
                        limit: 100,
                        offset: 0,
                        mode: SearchMode::Fts,
                        depth: 1,
                        snippet: false,
                    })
                {
                    for h in hits {
                        let sc = (h.score * 1000.0) as i64;
                        let entry = focus_scores.entry(h.id).or_insert(0);
                        if sc > *entry {
                            *entry = sc;
                        }
                    }
                }
            }
        }

        // Goal
        let (goal_docs, sh, w) = self.collect_federated_docs(
            vault_opt,
            Some(DocType::Goal),
            Some(project),
            Some(&[DocStatus::Active]),
        )?;
        shadowed.extend(sh);
        merge_warnings(&mut warnings, w);
        let goal_doc = goal_docs
            .into_iter()
            .find(|d| d.project.as_deref() == Some(project))
            .and_then(|d| {
                let note = self.load_typed_note(&d)?;
                if let NotePayload::Goal(fields) = note.payload.clone() {
                    Some(VaultDoc {
                        vault: d.vault,
                        path: d.path,
                        note,
                        fields,
                        focus_score: 0,
                    })
                } else {
                    None
                }
            });

        // Handoff
        let (handoff_docs, sh, w) = self.collect_federated_docs(
            vault_opt,
            Some(DocType::Handoff),
            Some(project),
            Some(&[DocStatus::Active]),
        )?;
        shadowed.extend(sh);
        merge_warnings(&mut warnings, w);
        let handoff_doc = handoff_docs
            .into_iter()
            .find(|d| d.project.as_deref() == Some(project))
            .and_then(|d| {
                let note = self.load_typed_note(&d)?;
                if let NotePayload::Handoff(fields) = note.payload.clone() {
                    Some(VaultDoc {
                        vault: d.vault,
                        path: d.path,
                        note,
                        fields,
                        focus_score: 0,
                    })
                } else {
                    None
                }
            });

        // Decisions
        let (dec_docs, sh, w) =
            self.collect_federated_docs(vault_opt, Some(DocType::Decision), Some(project), None)?;
        shadowed.extend(sh);
        merge_warnings(&mut warnings, w);

        let mut active_decs = Vec::new();
        let mut sup_decs = Vec::new();
        let mut has_drafts = false;
        let mut sup_nodes = Vec::new();
        for d in dec_docs {
            let Some(note) = self.load_typed_note(&d) else {
                continue;
            };
            let NotePayload::Decision(fields) = note.payload.clone() else {
                continue;
            };
            sup_nodes.push(SupersessionNode {
                id: d.id.clone(),
                vault: d.vault.clone(),
                path: d.path.clone(),
                doc_type: DocType::Decision,
                status: d.status,
                superseded_by: fields.superseded_by.clone(),
                superseded_at: fields.superseded_at.clone(),
            });
            let fs = focus_scores.get(&d.id).copied().unwrap_or(0);
            let vd = VaultDoc {
                vault: d.vault,
                path: d.path,
                note,
                fields,
                focus_score: fs,
            };
            match d.status {
                DocStatus::Active => active_decs.push(vd),
                DocStatus::Superseded => sup_decs.push(vd),
                DocStatus::Draft => has_drafts = true,
                DocStatus::Archived => {}
            }
        }
        if let Ok(sw) = validate_supersession_graph(&sup_nodes) {
            merge_warnings(&mut warnings, sw);
        }

        // Sessions
        let (sess_docs, sh, w) = self.collect_federated_docs(
            vault_opt,
            Some(DocType::Session),
            Some(project),
            Some(&[DocStatus::Active]),
        )?;
        shadowed.extend(sh);
        merge_warnings(&mut warnings, w);
        let mut sessions = Vec::new();
        for d in sess_docs {
            if d.project.as_deref() != Some(project) {
                continue;
            }
            let Some(note) = self.load_typed_note(&d) else {
                continue;
            };
            let NotePayload::Session(fields) = note.payload.clone() else {
                continue;
            };
            let fs = focus_scores.get(&d.id).copied().unwrap_or(0);
            sessions.push(VaultDoc {
                vault: d.vault,
                path: d.path,
                note,
                fields,
                focus_score: fs,
            });
        }

        // Knowledge (linked or project-matched/tagged)
        let (know_docs, sh, w) = self.collect_federated_docs(
            vault_opt,
            Some(DocType::Knowledge),
            None,
            Some(&[DocStatus::Active]),
        )?;
        shadowed.extend(sh);
        merge_warnings(&mut warnings, w);

        let mut context_tags: HashSet<String> = HashSet::new();
        let mut linked_ids: HashSet<String> = HashSet::new();
        let mounted = self.mounted_vault_names();
        if let Some(g) = &goal_doc {
            context_tags.extend(g.note.envelope.tags.iter().cloned());
            for l in extract_all_links(&g.note, &mounted) {
                linked_ids.insert(l.clean_target);
            }
        }
        if let Some(h) = &handoff_doc {
            context_tags.extend(h.note.envelope.tags.iter().cloned());
            for l in extract_all_links(&h.note, &mounted) {
                linked_ids.insert(l.clean_target);
            }
        }
        for dec in &active_decs {
            context_tags.extend(dec.note.envelope.tags.iter().cloned());
            for l in extract_all_links(&dec.note, &mounted) {
                linked_ids.insert(l.clean_target);
            }
        }

        let mut knowledge = Vec::new();
        for d in know_docs {
            let related = d.project.as_deref() == Some(project)
                || linked_ids.contains(&d.id)
                || linked_ids.contains(d.path.trim_end_matches(".md"))
                || d.tags.iter().any(|t| context_tags.contains(t));
            if !related {
                continue;
            }
            let Some(note) = self.load_typed_note(&d) else {
                continue;
            };
            let NotePayload::Knowledge(fields) = note.payload.clone() else {
                continue;
            };
            let fs = focus_scores.get(&d.id).copied().unwrap_or(0);
            knowledge.push(VaultDoc {
                vault: d.vault,
                path: d.path,
                note,
                fields,
                focus_score: fs,
            });
        }

        let generated_at = format_rfc3339_utc(Utc::now());
        let primary_vault = handoff_doc
            .as_ref()
            .map(|h| h.vault.clone())
            .or_else(|| goal_doc.as_ref().map(|g| g.vault.clone()));

        let (out, res_w) = build_resume(
            project,
            goal_doc.as_ref(),
            handoff_doc.as_ref(),
            active_decs,
            sup_decs,
            sessions,
            knowledge,
            max_tokens,
            session_limit,
            include_superseded,
            has_drafts,
            &generated_at,
        )?;
        merge_warnings(&mut warnings, res_w);

        Ok(ok_envelope(
            serde_json::to_value(out).unwrap(),
            primary_vault.as_deref(),
            None,
            None,
            &warnings,
            &shadowed,
        ))
    }

    // -------------------------------------------------------------------------
    // 3. mind_search
    // -------------------------------------------------------------------------
    fn tool_search(&mut self, args: &Value) -> Result<Value, MindError> {
        let query_str = args["query"].as_str().unwrap();
        let vault_opt = args.get("vault").and_then(|v| v.as_str());
        let project = args
            .get("project")
            .and_then(|v| v.as_str())
            .map(String::from);
        let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
        let depth = args.get("depth").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
        let snippet = args
            .get("snippet")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let mode = match args.get("mode").and_then(|v| v.as_str()).unwrap_or("fts") {
            "graph" => SearchMode::Graph,
            "vector" => SearchMode::Vector,
            "hybrid" => SearchMode::Hybrid,
            _ => SearchMode::Fts,
        };

        // Guard restricted paths if queried directly (especially in graph mode)
        let q_trim = query_str.trim().trim_start_matches('/');
        if is_private_path(q_trim) {
            return Err(MindError::new(
                ErrorCode::EPrivateDenied,
                "cannot search private/ paths",
            ));
        }
        if is_secret_path(q_trim) {
            return Err(MindError::new(
                ErrorCode::ESecretExposureBlocked,
                "cannot search secrets/ paths; use mind_secret_list",
            ));
        }

        let types: Option<Vec<DocType>> = args.get("types").and_then(|v| v.as_array()).map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| match s {
                    "goal" => DocType::Goal,
                    "decision" => DocType::Decision,
                    "handoff" => DocType::Handoff,
                    "session" => DocType::Session,
                    _ => DocType::Knowledge,
                })
                .collect()
        });
        let statuses: Vec<DocStatus> = args
            .get("status")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| match s {
                        "draft" => DocStatus::Draft,
                        "superseded" => DocStatus::Superseded,
                        "archived" => DocStatus::Archived,
                        _ => DocStatus::Active,
                    })
                    .collect()
            })
            .unwrap_or_else(|| vec![DocStatus::Active]);

        let vaults = self.enabled_vaults(vault_opt)?;

        // Compute combined vault fingerprint and query hash for pagination cursor
        let mut combined_fp = String::new();
        for v in &vaults {
            let idx = self.ensure_index(&v.name)?;
            combined_fp.push_str(&v.name);
            combined_fp.push(':');
            combined_fp.push_str(&idx.fingerprint());
            combined_fp.push(';');
        }
        let fp_hash = sha256_hex(combined_fp.as_bytes());
        let query_hash = sha256_hex(
            format!(
                "{query_str}|{vault_opt:?}|{types:?}|{project:?}|{statuses:?}|{}|{depth}",
                mode.as_str()
            )
            .as_bytes(),
        );

        let offset = if let Some(cur_raw) = args.get("cursor").and_then(|v| v.as_str()) {
            decode_cursor(cur_raw, &query_hash, &fp_hash)?.offset
        } else {
            0
        };

        let start = Instant::now();
        let mut by_id: HashMap<String, Vec<SearchHit>> = HashMap::new();
        let mut graph_found_any = false;

        let sq = SearchQuery {
            query: query_str.to_string(),
            types,
            project,
            statuses,
            limit: (offset + limit + 1).min(500),
            offset: 0,
            mode,
            depth,
            snippet,
        };

        for v in &vaults {
            let idx = self.ensure_index(&v.name)?;
            match idx.search(&sq) {
                Ok(hits) => {
                    graph_found_any = true;
                    for h in hits {
                        if check_scope(v, &h.path, ScopeAccess::Read, ToolKind::Content, false)
                            .is_err()
                        {
                            continue;
                        }
                        by_id.entry(h.id.clone()).or_default().push(h);
                    }
                }
                Err(e) if mode == SearchMode::Graph && e.code == ErrorCode::ENotFound => {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }

        if mode == SearchMode::Graph && !graph_found_any {
            return Err(MindError::new(
                ErrorCode::ENotFound,
                format!("graph seed '{query_str}' not found"),
            ));
        }

        let mut deduped: Vec<SearchHit> = Vec::new();
        let mut shadowed = Vec::new();
        let mut warnings = Vec::new();

        for (_, copies) in by_id {
            if let Some(arb) = arbitrate_same_id(&self.config, copies, |h| {
                (&h.vault, &h.path, &h.etag, &h.updated_at)
            }) {
                deduped.push(arb.winner);
                shadowed.extend(arb.shadowed);
                merge_warnings(&mut warnings, arb.warnings);
            }
        }

        deduped.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        let total_estimate = deduped.len();
        let page: Vec<SearchHit> = deduped.into_iter().skip(offset).take(limit).collect();
        let next_cursor = if offset + page.len() < total_estimate {
            Some(encode_cursor(&SearchCursor {
                offset: offset + page.len(),
                query_hash,
                vault_fingerprint: fp_hash,
            }))
        } else {
            None
        };
        let took_ms = start.elapsed().as_millis() as u64;

        let data = json!({
            "results": page,
            "next_cursor": next_cursor,
            "total_estimate": total_estimate,
            "took_ms": took_ms,
            "mode": mode.as_str(),
        });

        Ok(ok_envelope(data, None, None, None, &warnings, &shadowed))
    }

    // -------------------------------------------------------------------------
    // 4. mind_read
    // -------------------------------------------------------------------------
    fn tool_read(&mut self, args: &Value) -> Result<Value, MindError> {
        let id_opt = args.get("id").and_then(|v| v.as_str());
        let path_opt = args.get("path").and_then(|v| v.as_str());
        let vault_opt = args.get("vault").and_then(|v| v.as_str());
        let max_bytes = args
            .get("max_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(262_144) as usize;
        let include_raw = args
            .get("include_raw")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        // If `path` is provided, run hard scope check BEFORE looking up files
        let norm_path_opt = if let Some(p) = path_opt {
            let norm = normalize_rel_path(p)?;
            if is_private_path(&norm) {
                return Err(MindError::new(
                    ErrorCode::EPrivateDenied,
                    format!("access to private path '{norm}' is denied"),
                ));
            }
            if is_secret_path(&norm) {
                return Err(MindError::new(
                    ErrorCode::ESecretExposureBlocked,
                    format!("cannot read secret path '{norm}'; use mind_secret_list"),
                ));
            }
            Some(norm)
        } else {
            None
        };

        let vaults = self.enabled_vaults(vault_opt)?;
        let mut matches: Vec<(VaultConfig, String, Vec<u8>)> = Vec::new();

        for v in &vaults {
            if let Some(norm_p) = &norm_path_opt {
                check_scope(v, norm_p, ScopeAccess::Read, ToolKind::Content, false)?;
                let abs = verify_no_symlink_escape(Path::new(&v.path), norm_p)?;
                if abs.is_file() {
                    let bytes = fs::read(&abs).map_err(|e| {
                        MindError::new(ErrorCode::EInternal, format!("read error: {e}"))
                    })?;
                    matches.push((v.clone(), norm_p.clone(), bytes));
                }
            } else if let Some(id) = id_opt {
                let idx = self.ensure_index(&v.name)?;
                if let Some(doc) = idx.get_by_id(id)? {
                    check_scope(v, &doc.path, ScopeAccess::Read, ToolKind::Content, false)?;
                    let abs = verify_no_symlink_escape(Path::new(&v.path), &doc.path)?;
                    if abs.is_file() {
                        let bytes = fs::read(&abs).map_err(|e| {
                            MindError::new(ErrorCode::EInternal, format!("read error: {e}"))
                        })?;
                        matches.push((v.clone(), doc.path, bytes));
                    }
                }
            }
        }

        if matches.is_empty() {
            return Err(MindError::new(
                ErrorCode::ENotFound,
                "requested document not found",
            ));
        }

        // Parse every match leniently
        let mut parsed_matches: Vec<ReadMatch> = Vec::new();
        for (v, p, bytes) in matches {
            let lenient = parse_note_lenient(&p, &bytes).map_err(|errs| {
                MindError::new(
                    ErrorCode::ESchemaInvalid,
                    errs.iter()
                        .map(|e| e.to_string())
                        .collect::<Vec<_>>()
                        .join("; "),
                )
            })?;
            let err_codes: Vec<String> = lenient
                .errors
                .iter()
                .map(|e| e.code.as_str().to_string())
                .collect();
            parsed_matches.push((v, p, bytes, lenient.note, err_codes, lenient.warnings));
        }

        // If `path` without `vault` matched distinct IDs across multiple vaults -> E_AMBIGUOUS_PATH
        if path_opt.is_some() && vault_opt.is_none() {
            let distinct_ids: HashSet<&str> = parsed_matches
                .iter()
                .map(|x| x.3.envelope.id.as_str())
                .collect();
            if distinct_ids.len() > 1 {
                return Err(MindError::new(
                    ErrorCode::EAmbiguousPath,
                    "path matched different document IDs in multiple vaults",
                )
                .with_hint("specify `vault` or read by `id`"));
            }
        }

        let arb = arbitrate_same_id(&self.config, parsed_matches, |x| {
            (&x.0.name, &x.1, &x.3.etag, &x.3.envelope.updated_at)
        })
        .unwrap();

        let (winner_vault, rel_path, raw_bytes, note, validation_errors, mut warnings) = arb.winner;
        let shadowed = arb.shadowed;
        merge_warnings(&mut warnings, arb.warnings);

        // If both `id` and `path` were supplied, verify they refer to the same document
        if let Some(req_id) = id_opt
            && note.envelope.id != req_id
        {
            return Err(MindError::new(
                ErrorCode::EAmbiguousPath,
                format!(
                    "provided id '{req_id}' does not match document at '{rel_path}' (id '{}')",
                    note.envelope.id
                ),
            ));
        }

        // Truncate body / raw on UTF-8 char boundary while keeping FULL-file ETag
        let (body_out, body_trunc) = truncate_utf8(&note.body, max_bytes);
        let (raw_out, raw_trunc) = if include_raw {
            let raw_str = String::from_utf8_lossy(&raw_bytes);
            let (s, t) = truncate_utf8(&raw_str, max_bytes);
            (Some(s), t)
        } else {
            (None, false)
        };
        let truncated = body_trunc || raw_trunc;
        if truncated {
            warnings.push(WarningCode::WTruncated);
        }

        // Supersession metadata & warnings
        let superseded_json = if note.envelope.status == DocStatus::Superseded {
            warnings.push(WarningCode::WSuperseded);
            let sb = note.payload.superseded_by().map(String::from);
            let sa = note.payload.superseded_at().map(String::from);
            // Check for dangling chain
            if let Ok((all_decs, _, _)) =
                self.collect_federated_docs(None, Some(note.envelope.doc_type), None, None)
            {
                let nodes: Vec<SupersessionNode> = all_decs
                    .iter()
                    .map(|d| SupersessionNode {
                        id: d.id.clone(),
                        vault: d.vault.clone(),
                        path: d.path.clone(),
                        doc_type: d.doc_type,
                        status: d.status,
                        superseded_by: d
                            .frontmatter_json
                            .get("superseded_by")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                        superseded_at: d
                            .frontmatter_json
                            .get("superseded_at")
                            .and_then(|v| v.as_str())
                            .map(String::from),
                    })
                    .collect();
                if let Ok((_, dw)) = resolve_effective_target(&nodes, &note.envelope.id) {
                    merge_warnings(&mut warnings, dw);
                }
            }
            json!({
                "superseded_by": sb,
                "superseded_at": sa,
            })
        } else {
            Value::Null
        };

        // Resolve links across all readable vaults
        let all_candidates = self.all_federated_link_candidates()?;
        let mounted = self.mounted_vault_names();
        let resolved_links: Vec<_> = extract_all_links(&note, &mounted)
            .into_iter()
            .map(|l| resolve_link(&l, &winner_vault.name, &all_candidates))
            .collect();

        let mut data = json!({
            "id": note.envelope.id,
            "type": note.envelope.doc_type.as_str(),
            "title": note.envelope.title,
            "project": note.envelope.project,
            "status": note.envelope.status.as_str(),
            "vault": winner_vault.name,
            "path": rel_path,
            "etag": note.etag,
            "revision": note.envelope.revision,
            "created_at": note.envelope.created_at,
            "updated_at": note.envelope.updated_at,
            "author": note.envelope.author,
            "author_model": note.envelope.author_model,
            "frontmatter": note.frontmatter_json,
            "body": body_out,
            "truncated": truncated,
            "superseded": superseded_json,
            "links": resolved_links,
            "validation_errors": validation_errors,
        });
        if let Some(raw_s) = raw_out {
            data.as_object_mut()
                .unwrap()
                .insert("raw".to_string(), Value::String(raw_s));
        }

        Ok(ok_envelope(
            data,
            Some(&winner_vault.name),
            Some(&note.etag),
            Some(note.envelope.revision),
            &warnings,
            &shadowed,
        ))
    }

    fn all_federated_link_candidates(&mut self) -> Result<Vec<LinkCandidate>, MindError> {
        let vaults = self.enabled_vaults(None)?;
        let mut out = Vec::new();
        for (order, v) in vaults.iter().enumerate() {
            let idx = self.ensure_index(&v.name)?;
            for mut c in idx.all_link_candidates()? {
                if check_scope(v, &c.path, ScopeAccess::Read, ToolKind::Content, false).is_ok() {
                    c.priority = v.effective_priority();
                    c.order = order;
                    out.push(c);
                }
            }
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // 5. mind_checkpoint
    // -------------------------------------------------------------------------
    fn tool_checkpoint(&mut self, args: &Value) -> Result<Value, MindError> {
        let project = args["project"].as_str().unwrap();
        let vault_opt = args.get("vault").and_then(|v| v.as_str());
        let expected_etag = args.get("expected_etag").and_then(|v| v.as_str());
        let current_state = args["current_state"].as_str().unwrap().to_string();
        let dry_run = args
            .get("dry_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let idempotency_key = args.get("idempotency_key").and_then(|v| v.as_str());
        let model = self.effective_model(args.get("model").and_then(|v| v.as_str()));
        let actor = self.effective_actor();

        let vault =
            resolve_write_vault(&self.config, DocType::Handoff, project, vault_opt)?.clone();
        let vault_root = PathBuf::from(&vault.path);
        let rel_path = format!("handoffs/{project}.md");
        let now = Utc::now();
        let now_str = format_rfc3339_utc(now);

        // Idempotency check FIRST (before ETag check per MCP_CONTRACT §2.5)
        if !dry_run
            && let Some(key) = idempotency_key
            && let Some(cached) = load_idempotency(&vault_root, "mind_checkpoint", key, now)
        {
            return Ok(cached);
        }

        let backend = self.backend_for(&vault)?;
        let scope_outcome = check_scope(
            &vault,
            &rel_path,
            ScopeAccess::Write,
            ToolKind::Content,
            backend.capabilities().proposal_branches,
        )?;

        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        let ctx = self.repo_ctx(&vault, &model);
        let mut warnings = Vec::new();

        // Pull before write
        if !dry_run && self.config.sync.pull_before_write {
            self.pull_or_isolate(&*backend, &ctx, &mut warnings)?;
        }

        let target_abs = verify_no_symlink_escape(&vault_root, &rel_path)?;
        let existing_bytes = if target_abs.is_file() {
            Some(fs::read(&target_abs).map_err(|e| {
                MindError::new(ErrorCode::EInternal, format!("failed to read handoff: {e}"))
            })?)
        } else {
            None
        };

        // ETag optimistic locking verification
        let existing_note = match (&existing_bytes, expected_etag) {
            (None, None) => None,
            (Some(bytes), None) => {
                let cur_etag = compute_etag(bytes);
                let parsed = parse_note_lenient(&rel_path, bytes).ok();
                return Err(MindError::new(
                    ErrorCode::EEtagMismatch,
                    "handoff already exists; expected_etag was null",
                )
                .with_hint(format!(
                    "call mind_read for {rel_path} to obtain current etag, then retry"
                ))
                .with_details(json!({
                    "vault": vault.name,
                    "path": rel_path,
                    "exists": true,
                    "expected_etag": Value::Null,
                    "current_etag": cur_etag,
                    "current_revision": parsed.as_ref().map(|p| p.note.envelope.revision),
                    "updated_by": parsed.as_ref().map(|p| format!("{}/{}", p.note.envelope.author, p.note.envelope.author_model)),
                    "updated_at": parsed.as_ref().map(|p| p.note.envelope.updated_at.clone()),
                })));
            }
            (None, Some(exp)) => {
                return Err(MindError::new(
                    ErrorCode::EEtagMismatch,
                    "handoff does not exist; pass expected_etag: null to create",
                )
                .with_details(json!({
                    "vault": vault.name,
                    "path": rel_path,
                    "exists": false,
                    "expected_etag": exp,
                    "current_etag": Value::Null,
                })));
            }
            (Some(bytes), Some(exp)) => {
                let cur_etag = compute_etag(bytes);
                let parsed = parse_note_lenient(&rel_path, bytes).ok();
                if cur_etag != exp {
                    return Err(MindError::new(
                        ErrorCode::EEtagMismatch,
                        "handoff was modified since it was read",
                    )
                    .with_hint(format!(
                        "call mind_read for {rel_path} to obtain the latest etag, then retry"
                    ))
                    .with_details(json!({
                        "vault": vault.name,
                        "path": rel_path,
                        "exists": true,
                        "expected_etag": exp,
                        "current_etag": cur_etag,
                        "current_revision": parsed.as_ref().map(|p| p.note.envelope.revision),
                        "updated_by": parsed.as_ref().map(|p| format!("{}/{}", p.note.envelope.author, p.note.envelope.author_model)),
                        "updated_at": parsed.as_ref().map(|p| p.note.envelope.updated_at.clone()),
                    })));
                }
                parsed.map(|p| p.note)
            }
        };

        // Parse typed fields (full-snapshot replacement semantics)
        let next_actions: Vec<NextAction> =
            serde_json::from_value(args["next_actions"].clone()).unwrap_or_default();
        let blockers: Vec<Blocker> = args
            .get("blockers")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let artifacts: Vec<Artifact> = args
            .get("artifacts")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let verified: Vec<String> = args
            .get("verified")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let open_questions: Vec<String> = args
            .get("open_questions")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let branch: Option<String> = args
            .get("branch")
            .and_then(|v| v.as_str())
            .map(String::from);
        let session_refs: Vec<String> = args
            .get("session_refs")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let created = existing_bytes.is_none();
        let (created_at, revision, status) = if let Some(prev) = &existing_note {
            let st = if prev.envelope.status == DocStatus::Archived {
                warnings.push(WarningCode::WReactivated);
                DocStatus::Active
            } else {
                prev.envelope.status
            };
            (
                prev.envelope.created_at.clone(),
                prev.envelope.revision + 1,
                st,
            )
        } else {
            (now_str.clone(), 1, DocStatus::Active)
        };

        let handoff_fields = HandoffFields {
            current_state,
            next_actions,
            branch,
            artifacts,
            blockers,
            verified,
            open_questions,
            session_refs,
        };
        let envelope = CommonEnvelope {
            schema_version: SCHEMA_VERSION,
            id: format!("handoff-{project}"),
            doc_type: DocType::Handoff,
            title: format!("{project} Handoff"),
            status,
            project: Some(project.to_string()),
            created_at,
            updated_at: now_str,
            revision,
            author: actor,
            author_model: model,
            tags: existing_note
                .as_ref()
                .map(|n| n.envelope.tags.clone())
                .unwrap_or_default(),
        };
        let payload = NotePayload::Handoff(handoff_fields.clone());
        let body = render_handoff_body(&handoff_fields);
        let serialized = serialize_note(&envelope, &payload, None, &body)
            .map_err(|e| MindError::new(ErrorCode::ESchemaInvalid, e.message))?;

        // Plaintext secret guard
        if let Some(rule) = detect_plaintext_secret_in_slice([serialized.as_str()]) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!("plaintext secret pattern detected ({rule}); write blocked"),
            )
            .with_hint("remove plaintext credentials or store them under secrets/ (M2)"));
        }

        // Strict schema validation
        if let Err(errs) = validate_note(&rel_path, serialized.as_bytes()) {
            return Err(schema_validation_error(&errs));
        }

        let new_etag = compute_etag(serialized.as_bytes());
        if dry_run {
            let data = json!({
                "id": envelope.id,
                "vault": vault.name,
                "path": rel_path,
                "etag": new_etag,
                "revision": revision,
                "created": created,
                "committed": false,
                "pending_sync": false,
                "sync": {
                    "backend": backend.name(),
                    "state": "clean",
                    "conflict_branch": Value::Null,
                },
                "dry_run": true,
                "valid": true,
            });
            return Ok(ok_envelope(
                data,
                Some(&vault.name),
                Some(&new_etag),
                Some(revision),
                &warnings,
                &[],
            ));
        }

        // Atomic write
        write_atomic(&target_abs, serialized.as_bytes())?;

        // Sharded commit + push with retries (or proposal branch when `proposal_required` matches)
        let op_id = random_op_id();
        let (committed, pending_sync, sync_state, proposal_branch, proposal_info) = if scope_outcome
            == ScopeOutcome::ProposalRequired
        {
            let ts_br = Utc::now().format("%Y%m%d-%H%M").to_string();
            let prop_br = format!(
                "{}{}-{}",
                self.config.sync.proposal_branch_prefix, envelope.author, ts_br
            );
            let commit_req = CommitRequest {
                paths: vec![PathBuf::from(&rel_path)],
                message: format!("proposal({project}): update handoff rev {revision}"),
                op_id,
                actor: ctx.actor.clone(),
            };
            let cb = backend
                .commit_proposal(&ctx, &commit_req, &prop_br)
                .map_err(map_proposal_sync_error)?;
            let pending = !cb.pushed;
            if pending {
                push_warning(&mut warnings, WarningCode::WSyncPending);
            }
            let co = load_vault_codeowners(&vault_root);
            let info = build_proposal_info(
                project,
                &format!("update handoff-{project} rev {revision}"),
                &cb.name,
                &vault.branch,
                vault.remote.as_deref(),
                vec![rel_path.clone()],
                &envelope.author,
                &envelope.author_model,
                &handoff_fields.current_state,
                co.as_deref(),
            );
            (
                true,
                pending,
                if pending { "pending" } else { "clean" }.to_string(),
                Some(cb.name),
                Some(info),
            )
        } else {
            if let Ok(idx) = self.ensure_index(&vault.name) {
                let _ = idx.index_file(&rel_path);
            }
            let commit_req = CommitRequest {
                paths: vec![PathBuf::from(&rel_path)],
                message: format!("handoff({project}): update checkpoint rev {revision}"),
                op_id,
                actor: ctx.actor.clone(),
            };
            let (c, p, s) = self.commit_and_push(&*backend, &ctx, &commit_req, &mut warnings)?;
            (c, p, s, None, None)
        };

        let mut data = json!({
            "id": envelope.id,
            "vault": vault.name,
            "path": rel_path,
            "etag": new_etag,
            "revision": revision,
            "created": created,
            "committed": committed,
            "pending_sync": pending_sync,
            "sync": {
                "backend": backend.name(),
                "state": sync_state,
                "conflict_branch": Value::Null,
            },
            "dry_run": false,
        });
        if let Some(pb) = proposal_branch {
            let map = data.as_object_mut().unwrap();
            map.insert("proposal_branch".into(), json!(pb));
            map.insert("merged".into(), json!(false));
            map.insert("proposal".into(), json!(proposal_info));
        }

        let env_json = ok_envelope(
            data,
            Some(&vault.name),
            Some(&new_etag),
            Some(revision),
            &warnings,
            &[],
        );

        if let Some(key) = idempotency_key {
            let _ = save_idempotency(&vault_root, "mind_checkpoint", key, &env_json, now);
        }
        Ok(env_json)
    }

    // -------------------------------------------------------------------------
    // 6. mind_log_session
    // -------------------------------------------------------------------------
    fn tool_log_session(&mut self, args: &Value) -> Result<Value, MindError> {
        let project = args["project"].as_str().unwrap();
        let vault_opt = args.get("vault").and_then(|v| v.as_str());
        let user = args["user"].as_str().unwrap().to_string();
        let model = args["model"].as_str().unwrap().to_string();
        let client = args["client"].as_str().unwrap().to_string();
        let summary = args["summary"].as_str().unwrap().to_string();
        let idempotency_key = args.get("idempotency_key").and_then(|v| v.as_str());

        let key_decisions: Vec<String> = args
            .get("key_decisions")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let artifacts: Vec<Artifact> = args
            .get("artifacts")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let open_questions: Vec<String> = args
            .get("open_questions")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let next_actions: Vec<String> = args
            .get("next_actions")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let transcript_ref: Option<TranscriptRef> = args.get("transcript_ref").and_then(|v| {
            if v.is_null() {
                None
            } else {
                serde_json::from_value(v.clone()).ok()
            }
        });
        let tags: Vec<String> = args
            .get("tags")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let now = Utc::now();
        let ts_str = args
            .get("ts")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| format_rfc3339_utc(now));
        let (ym, ts_compact) = session_ts_parts(&ts_str).ok_or_else(|| {
            MindError::new(
                ErrorCode::EInvalidArgument,
                "invalid ts RFC 3339 UTC format",
            )
        })?;

        let vault =
            resolve_write_vault(&self.config, DocType::Session, project, vault_opt)?.clone();
        let vault_root = PathBuf::from(&vault.path);

        // Idempotency check FIRST
        if let Some(key) = idempotency_key
            && let Some(cached) = load_idempotency(&vault_root, "mind_log_session", key, now)
        {
            return Ok(cached);
        }

        let backend = self.backend_for(&vault)?;
        // Scope check against sessions/<YYYY-MM>/...
        let probe_path = format!("sessions/{ym}/{ts_compact}-{user}-{model}-0000.md");
        let _scope = check_scope(
            &vault,
            &probe_path,
            ScopeAccess::Write,
            ToolKind::Content,
            backend.capabilities().proposal_branches,
        )?;

        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        let ctx = RepoCtx {
            vault: VaultId(vault.name.clone()),
            path: vault_root.clone(),
            remote: vault.remote.clone(),
            branch: vault.branch.clone(),
            actor: Actor {
                user: user.clone(),
                model: model.clone(),
            },
        };
        let mut warnings = Vec::new();

        if self.config.sync.pull_before_write {
            self.pull_or_isolate(&*backend, &ctx, &mut warnings)?;
        }

        // Generate non-colliding 4-hex shortid (append-only, NEVER overwrite existing file!)
        let mut chosen = None;
        for _ in 0..8 {
            let sid = random_shortid();
            let stem = format!("{ts_compact}-{user}-{model}-{sid}");
            let rel = format!("sessions/{ym}/{stem}.md");
            if !vault_root.join(&rel).exists() {
                chosen = Some((format!("sess-{stem}"), rel));
                break;
            }
        }
        let (doc_id, rel_path) = chosen.ok_or_else(|| {
            MindError::new(
                ErrorCode::EInternal,
                "failed to allocate unique session shortid after 8 attempts",
            )
        })?;

        let session_fields = SessionFields {
            ts: ts_str.clone(),
            user: user.clone(),
            model: model.clone(),
            client,
            summary: summary.clone(),
            key_decisions,
            artifacts,
            open_questions,
            next_actions,
            transcript_ref,
        };
        let title_summary: String = summary.chars().take(80).collect();
        let envelope = CommonEnvelope {
            schema_version: SCHEMA_VERSION,
            id: doc_id.clone(),
            doc_type: DocType::Session,
            title: format!("Session {project}: {title_summary}"),
            status: DocStatus::Active,
            project: Some(project.to_string()),
            created_at: ts_str.clone(),
            updated_at: ts_str,
            revision: 1,
            author: user,
            author_model: model,
            tags,
        };

        let body = render_session_body(&session_fields);
        let serialized = serialize_note(
            &envelope,
            &NotePayload::Session(session_fields),
            None,
            &body,
        )
        .map_err(|e| MindError::new(ErrorCode::ESchemaInvalid, e.message))?;

        let total_bytes = serialized.len();
        let body_bytes = body.len();

        // Hard lightweight redline (fail-closed BEFORE writing)
        if total_bytes > SESSION_MAX_BYTES || body_bytes > SESSION_MAX_BODY_BYTES {
            return Err(MindError::new(
                ErrorCode::ESessionTooLarge,
                format!(
                    "session exceeds lightweight limits (bytes={total_bytes}/{SESSION_MAX_BYTES}, body_bytes={body_bytes}/{SESSION_MAX_BODY_BYTES})"
                ),
            )
            .with_hint("trim session summary and store raw transcripts via transcript_ref")
            .with_details(json!({
                "bytes": total_bytes,
                "body_bytes": body_bytes,
                "limit_bytes": SESSION_MAX_BYTES,
                "body_limit_bytes": SESSION_MAX_BODY_BYTES,
            })));
        }
        if total_bytes >= SESSION_WARN_BYTES {
            warnings.push(WarningCode::WSessionLarge);
        }

        // Plaintext secret guard
        if let Some(rule) = detect_plaintext_secret_in_slice([serialized.as_str()]) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!("plaintext secret pattern detected ({rule}); session write blocked"),
            ));
        }

        // Strict schema validation
        if let Err(errs) = validate_note(&rel_path, serialized.as_bytes()) {
            return Err(schema_validation_error(&errs));
        }

        let target_abs = verify_no_symlink_escape(&vault_root, &rel_path)?;
        write_atomic(&target_abs, serialized.as_bytes())?;
        if let Ok(idx) = self.ensure_index(&vault.name) {
            let _ = idx.index_file(&rel_path);
        }

        let new_etag = compute_etag(serialized.as_bytes());
        let commit_summary: String = summary.chars().take(55).collect();
        let commit_req = CommitRequest {
            paths: vec![PathBuf::from(&rel_path)],
            message: format!("session({project}): {commit_summary}"),
            op_id: random_op_id(),
            actor: ctx.actor.clone(),
        };
        let (committed, pending_sync, sync_state) =
            self.commit_and_push(&*backend, &ctx, &commit_req, &mut warnings)?;

        let data = json!({
            "id": doc_id,
            "vault": vault.name,
            "path": rel_path,
            "etag": new_etag,
            "revision": 1,
            "created": true,
            "committed": committed,
            "pending_sync": pending_sync,
            "sync": {
                "backend": backend.name(),
                "state": sync_state,
                "conflict_branch": Value::Null,
            },
            "bytes": total_bytes,
            "limit_bytes": SESSION_MAX_BYTES,
            "body_bytes": body_bytes,
        });

        let env_json = ok_envelope(
            data,
            Some(&vault.name),
            Some(&new_etag),
            Some(1),
            &warnings,
            &[],
        );

        if let Some(key) = idempotency_key {
            let _ = save_idempotency(&vault_root, "mind_log_session", key, &env_json, now);
        }
        Ok(env_json)
    }

    // -------------------------------------------------------------------------
    // 7. mind_propose_decision
    // -------------------------------------------------------------------------
    fn tool_propose_decision(&mut self, args: &Value) -> Result<Value, MindError> {
        let project = args["project"].as_str().unwrap();
        let vault_opt = args.get("vault").and_then(|v| v.as_str());
        let title = args["title"].as_str().unwrap().to_string();
        let decision = args["decision"].as_str().unwrap().to_string();
        let context = args["context"].as_str().unwrap().to_string();
        let consequences = args["consequences"].as_str().unwrap().to_string();
        let idempotency_key = args.get("idempotency_key").and_then(|v| v.as_str());
        let model = self.effective_model(args.get("model").and_then(|v| v.as_str()));
        let actor = self.effective_actor();

        let alternatives: Vec<Alternative> = args
            .get("alternatives")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let supersedes: Vec<String> = args
            .get("supersedes")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let supersedes_expected_etags: HashMap<String, String> = args
            .get("supersedes_expected_etags")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let mut deciders: Vec<String> = args
            .get("deciders")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if deciders.is_empty() {
            deciders.push(actor.clone());
        }
        let tags: Vec<String> = args
            .get("tags")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let now = Utc::now();
        let now_str = format_rfc3339_utc(now);
        let decided_at = args
            .get("decided_at")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| now_str.clone());

        let vault =
            resolve_write_vault(&self.config, DocType::Decision, project, vault_opt)?.clone();
        let vault_root = PathBuf::from(&vault.path);

        // Idempotency check FIRST
        if let Some(key) = idempotency_key
            && let Some(cached) = load_idempotency(&vault_root, "mind_propose_decision", key, now)
        {
            return Ok(cached);
        }

        let backend = self.backend_for(&vault)?;
        let slug = slugify_title(&title, 48);
        let probe_path = format!("decisions/ADR-0001-{slug}.md");
        let scope_outcome = check_scope(
            &vault,
            &probe_path,
            ScopeAccess::Write,
            ToolKind::Content,
            backend.capabilities().proposal_branches,
        )?;

        let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
        // Crash recovery for any prior interrupted supersession
        let _ = recover_journals(&vault_root)?;

        let ctx = self.repo_ctx(&vault, &model);
        let mut warnings = Vec::new();
        if self.config.sync.pull_before_write {
            self.pull_or_isolate(&*backend, &ctx, &mut warnings)?;
        }

        // Plaintext secret guard early
        if let Some(rule) = detect_plaintext_secret_in_slice([
            title.as_str(),
            decision.as_str(),
            context.as_str(),
            consequences.as_str(),
        ]) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!("plaintext secret pattern detected ({rule}); decision blocked"),
            ));
        }

        // Scan target vault decisions directory directly for accurate monotonic ADR number & exact ETags
        let (max_adr, existing_in_vault, all_nodes) = self.scan_vault_decisions(&vault)?;

        // Check other vaults for cross-vault supersede detection
        let mut other_vault_ids = HashMap::new();
        for other in self.enabled_vaults(None)? {
            if other.name == vault.name {
                continue;
            }
            if let Ok(idx) = self.ensure_index(&other.name) {
                for sid in &supersedes {
                    if idx.get_by_id(sid)?.is_some() {
                        other_vault_ids.insert(sid.clone(), other.name.clone());
                    }
                }
            }
        }

        let next_num = max_adr + 1;
        if next_num > 9999 {
            return Err(MindError::new(
                ErrorCode::EInternal,
                "ADR numbering limit (9999) exceeded",
            ));
        }
        let new_adr_id = format_adr_id(next_num);

        // Prepare & validate all superseded targets (fail-closed before writing anything!)
        let prepared_targets = prepare_supersession_targets(
            &vault.name,
            &new_adr_id,
            &decided_at,
            &now_str,
            &supersedes,
            &supersedes_expected_etags,
            &existing_in_vault,
            &other_vault_ids,
            &all_nodes,
        )?;

        // Check if any superseded target has a shadowed copy in another vault
        for sid in &supersedes {
            if other_vault_ids.contains_key(sid) {
                warnings.push(WarningCode::WShadowedDiverged);
                break;
            }
        }

        let new_rel_path = format!("decisions/{new_adr_id}-{slug}.md");
        let decision_fields = DecisionFields {
            decided_at: decided_at.clone(),
            deciders,
            decision: decision.clone(),
            context,
            consequences,
            alternatives,
            supersedes: supersedes.clone(),
            superseded_by: None,
            superseded_at: None,
        };
        let envelope = CommonEnvelope {
            schema_version: SCHEMA_VERSION,
            id: new_adr_id.clone(),
            doc_type: DocType::Decision,
            title: title.clone(),
            status: DocStatus::Active,
            project: Some(project.to_string()),
            created_at: decided_at.clone(),
            updated_at: now_str,
            revision: 1,
            author: actor.clone(),
            author_model: model,
            tags,
        };

        let body = render_decision_body(&decision_fields);
        let new_content = serialize_note(
            &envelope,
            &NotePayload::Decision(decision_fields),
            None,
            &body,
        )
        .map_err(|e| MindError::new(ErrorCode::ESchemaInvalid, e.message))?;

        if let Some(rule) = detect_plaintext_secret_in_slice([new_content.as_str()]) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!("plaintext secret pattern detected ({rule})"),
            ));
        }
        if let Err(errs) = validate_note(&new_rel_path, new_content.as_bytes()) {
            return Err(schema_validation_error(&errs));
        }

        let new_etag = compute_etag(new_content.as_bytes());
        let op_id = random_op_id();

        // Write journal before multi-file mutation (VAULT_SPEC §3.7)
        let journal = SupersessionJournal {
            op_id: op_id.clone(),
            vault: vault.name.clone(),
            new_adr_id: new_adr_id.clone(),
            new_adr_path: new_rel_path.clone(),
            new_adr_content: new_content.clone(),
            new_adr_etag: new_etag.clone(),
            updates: prepared_targets
                .iter()
                .map(|t| JournalTargetUpdate {
                    id: t.id.clone(),
                    path: t.path.clone(),
                    old_etag: t.old_etag.clone(),
                    new_content: t.new_content.clone(),
                    new_etag: t.new_etag.clone(),
                })
                .collect(),
        };
        let journal_path = write_journal(&vault_root, &journal)?;

        // Write new ADR FIRST, then update each superseded ADR atomically
        let new_abs = verify_no_symlink_escape(&vault_root, &new_rel_path)?;
        write_atomic(&new_abs, new_content.as_bytes())?;
        for t in &prepared_targets {
            let t_abs = verify_no_symlink_escape(&vault_root, &t.path)?;
            write_atomic(&t_abs, t.new_content.as_bytes())?;
        }
        remove_journal(&journal_path);

        // Build single sharded commit containing new ADR + all superseded ADRs
        let mut commit_paths = vec![PathBuf::from(&new_rel_path)];
        for t in &prepared_targets {
            commit_paths.push(PathBuf::from(&t.path));
        }
        let short_title: String = title.chars().take(50).collect();

        let (committed, pending_sync, sync_state, proposal_branch, merged, proposal_info) =
            if scope_outcome == ScopeOutcome::ProposalRequired {
                let ts_br = Utc::now().format("%Y%m%d-%H%M").to_string();
                let prop_br = format!(
                    "{}{}-{}",
                    self.config.sync.proposal_branch_prefix, actor, ts_br
                );
                let changed_str: Vec<String> = commit_paths
                    .iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect();
                let commit_req = CommitRequest {
                    paths: commit_paths,
                    message: format!("proposal({project}): {new_adr_id} {short_title}"),
                    op_id,
                    actor: ctx.actor.clone(),
                };
                let cb = backend
                    .commit_proposal(&ctx, &commit_req, &prop_br)
                    .map_err(map_proposal_sync_error)?;
                let pending = !cb.pushed;
                if pending {
                    warnings.push(WarningCode::WSyncPending);
                }
                let co = load_vault_codeowners(&vault_root);
                let mut details = format!("Decision: {decision}");
                if !supersedes.is_empty() {
                    details.push_str(&format!("\nSupersedes: {}", supersedes.join(", ")));
                }
                let info = build_proposal_info(
                    project,
                    &format!("{new_adr_id} {short_title}"),
                    &cb.name,
                    &vault.branch,
                    vault.remote.as_deref(),
                    changed_str,
                    &actor,
                    &ctx.actor.model,
                    &details,
                    co.as_deref(),
                );
                (
                    true,
                    pending,
                    if pending { "pending" } else { "clean" }.to_string(),
                    Some(cb.name),
                    false,
                    Some(info),
                )
            } else {
                // Direct write: update local index now
                if let Ok(idx) = self.ensure_index(&vault.name) {
                    let _ = idx.index_file(&new_rel_path);
                    for t in &prepared_targets {
                        let _ = idx.index_file(&t.path);
                    }
                }
                let commit_req = CommitRequest {
                    paths: commit_paths,
                    message: format!("decision({project}): {new_adr_id} {short_title}"),
                    op_id,
                    actor: ctx.actor.clone(),
                };
                let (c, p, s) =
                    self.commit_and_push(&*backend, &ctx, &commit_req, &mut warnings)?;
                (c, p, s, None, true, None)
            };

        let sup_out: Vec<Value> = prepared_targets
            .iter()
            .map(|t| {
                json!({
                    "id": t.id,
                    "path": t.path,
                    "etag": t.new_etag,
                    "revision": t.new_revision,
                    "status": "superseded",
                    "superseded_by": new_adr_id,
                })
            })
            .collect();

        let mut data = json!({
            "decision": {
                "id": new_adr_id,
                "vault": vault.name,
                "path": new_rel_path,
                "etag": new_etag,
                "revision": 1,
                "status": "active",
                "decided_at": decided_at,
                "supersedes": supersedes,
            },
            "superseded": sup_out,
            "committed": committed,
            "proposal_branch": proposal_branch,
            "merged": merged,
            "pending_sync": pending_sync,
            "sync": {
                "backend": backend.name(),
                "state": sync_state,
                "conflict_branch": Value::Null,
            },
        });
        if let Some(info) = proposal_info {
            data.as_object_mut()
                .unwrap()
                .insert("proposal".into(), json!(info));
        }

        let env_json = ok_envelope(
            data,
            Some(&vault.name),
            Some(&new_etag),
            Some(1),
            &warnings,
            &[],
        );

        if let Some(key) = idempotency_key {
            let _ = save_idempotency(&vault_root, "mind_propose_decision", key, &env_json, now);
        }
        Ok(env_json)
    }

    fn scan_vault_decisions(&self, vault: &VaultConfig) -> Result<DecisionScan, MindError> {
        let dec_dir = Path::new(&vault.path).join("decisions");
        let mut max_num = 0u32;
        let mut by_id = HashMap::new();
        let mut nodes = Vec::new();

        if !dec_dir.is_dir() {
            return Ok((max_num, by_id, nodes));
        }

        let entries = fs::read_dir(&dec_dir).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to scan decisions dir: {e}"),
            )
        })?;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("md") {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let rel = format!("decisions/{fname}");
            let Ok(bytes) = fs::read(&path) else { continue };
            let Ok(lenient) = parse_note_lenient(&rel, &bytes) else {
                continue;
            };
            let note = lenient.note;
            if let Some(n) = parse_adr_number(&note.envelope.id)
                && n > max_num
            {
                max_num = n;
            }
            nodes.push(SupersessionNode {
                id: note.envelope.id.clone(),
                vault: vault.name.clone(),
                path: rel.clone(),
                doc_type: note.envelope.doc_type,
                status: note.envelope.status,
                superseded_by: note.payload.superseded_by().map(String::from),
                superseded_at: note.payload.superseded_at().map(String::from),
            });
            by_id.insert(note.envelope.id.clone(), (rel, note));
        }
        Ok((max_num, by_id, nodes))
    }

    // -------------------------------------------------------------------------
    // 8. mind_secret_list
    // -------------------------------------------------------------------------
    fn tool_secret_list(&mut self, args: &Value) -> Result<Value, MindError> {
        let vault_opt = args.get("vault").and_then(|v| v.as_str());
        let scope_opt = args.get("scope").and_then(|v| v.as_str());
        let project_opt = args.get("project").and_then(|v| v.as_str());
        let include_unavailable = args
            .get("include_unavailable")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut vaults = self.enabled_vaults(vault_opt)?;
        if let Some(sc) = scope_opt {
            vaults.retain(|v| v.kind.as_str() == sc);
        }
        if let Some(proj) = project_opt {
            vaults.retain(|v| v.matches_project(proj));
        }

        let mut any_initialized = false;
        let mut all_secrets = Vec::new();
        let mut warnings = Vec::new();

        for v in &vaults {
            // Check vault read/deny scope for secrets metadata tool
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
                &*self.key_checker,
            )?;
            if out.initialized {
                any_initialized = true;
            }
            all_secrets.extend(out.secrets);
            merge_warnings(&mut warnings, out.warnings);
        }

        let count = all_secrets.len();
        let data = json!({
            "initialized": any_initialized,
            "secrets": all_secrets,
            "count": count,
        });

        Ok(ok_envelope(data, vault_opt, None, None, &warnings, &[]))
    }

    // -------------------------------------------------------------------------
    // Sync helpers (pull/isolate, commit+push with rebase retries, offline fallback)
    // -------------------------------------------------------------------------
    pub(crate) fn pull_or_isolate(
        &self,
        backend: &dyn SyncBackend,
        ctx: &RepoCtx,
        warnings: &mut Vec<WarningCode>,
    ) -> Result<(), MindError> {
        match backend.pull(ctx) {
            Ok(_) => Ok(()),
            Err(SyncError::RemoteUnavailable(_))
            | Err(SyncError::AuthFailed(_))
            | Err(SyncError::RuntimeUnavailable(_)) => {
                push_warning(warnings, WarningCode::WOffline);
                Ok(())
            }
            Err(SyncError::Conflict(info)) => {
                let iso = backend.isolate_conflict(ctx, &info).map_err(|e| {
                    MindError::new(
                        ErrorCode::ESyncConflict,
                        format!("rebase conflict and isolation failed: {e}"),
                    )
                })?;
                Err(MindError::new(
                    ErrorCode::ESyncConflict,
                    format!(
                        "sync conflict isolated to branch '{}'; working branch reset to remote",
                        iso.name
                    ),
                )
                .with_hint(format!(
                    "inspect branch '{}' to merge or discard local changes, then retry",
                    iso.name
                ))
                .with_details(json!({
                    "conflict_branch": iso.name,
                    "commit": iso.commit,
                    "pushed": iso.pushed,
                    "remote": info.remote,
                    "paths": info.paths.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
                })))
            }
            Err(SyncError::NotARepo(_)) => {
                push_warning(warnings, WarningCode::WOffline);
                Ok(())
            }
            Err(e) => Err(MindError::new(ErrorCode::EInternal, e.to_string())),
        }
    }

    pub(crate) fn commit_and_push(
        &self,
        backend: &dyn SyncBackend,
        ctx: &RepoCtx,
        req: &CommitRequest,
        warnings: &mut Vec<WarningCode>,
    ) -> Result<(bool, bool, String), MindError> {
        if backend.name() == "none" {
            return Ok((false, false, "clean".to_string()));
        }

        // Local sharded commit
        let committed = match backend.commit(ctx, req) {
            Ok(_) => true,
            Err(SyncError::RuntimeUnavailable(_)) | Err(SyncError::NotARepo(_)) => {
                push_warning(warnings, WarningCode::WSyncPending);
                return Ok((false, true, "pending".to_string()));
            }
            Err(SyncError::SecretGuardBlocked {
                path,
                rule,
                is_secret_file,
            }) => {
                return Err(MindError::new(
                    if is_secret_file {
                        ErrorCode::EPlaintextSecretValue
                    } else {
                        ErrorCode::EPlaintextSecret
                    },
                    format!("pre-commit secret guard blocked '{path}' (rule: {rule})"),
                )
                .with_hint("remove plaintext credentials or store them via `onemind secret set`"));
            }
            Err(e) => return Err(MindError::new(ErrorCode::EInternal, e.to_string())),
        };

        if !self.config.sync.push_after_commit || ctx.remote.is_none() {
            return Ok((committed, false, "clean".to_string()));
        }

        // Push with fetch+rebase retries on non-fast-forward rejection
        let retries = self.config.sync.rebase_retries.max(1);
        for attempt in 0..retries {
            match backend.push(ctx) {
                Ok(rep) if rep.pushed => {
                    return Ok((committed, false, "clean".to_string()));
                }
                Ok(_) => {
                    // Push rejected (non-fast-forward): fetch+rebase and retry
                    if attempt + 1 < retries {
                        self.pull_or_isolate(backend, ctx, warnings)?;
                    } else {
                        push_warning(warnings, WarningCode::WSyncPending);
                        return Ok((committed, true, "ahead".to_string()));
                    }
                }
                Err(SyncError::RemoteUnavailable(_))
                | Err(SyncError::AuthFailed(_))
                | Err(SyncError::RuntimeUnavailable(_)) => {
                    push_warning(warnings, WarningCode::WOffline);
                    return Ok((committed, true, "offline".to_string()));
                }
                Err(e) => {
                    push_warning(warnings, WarningCode::WSyncPending);
                    let _ = e;
                    return Ok((committed, true, "pending".to_string()));
                }
            }
        }

        push_warning(warnings, WarningCode::WSyncPending);
        Ok((committed, true, "ahead".to_string()))
    }

    // -------------------------------------------------------------------------
    // CLI Operations: status, sync, init
    // -------------------------------------------------------------------------
    pub fn cli_status(&mut self, filter_vault: Option<&str>) -> Result<Value, MindError> {
        let vaults = self.enabled_vaults(filter_vault)?;
        let model = self.effective_model(None);
        let mut items = Vec::new();
        for v in &vaults {
            let idx = self.ensure_index(&v.name)?;
            let (doc_count, err_count) = idx.counts()?;
            let errors = idx.list_errors()?;
            let backend = self.backend_for(v)?;
            let ctx = self.repo_ctx(v, &model);
            let sync_status = match backend.status(&ctx) {
                Ok(s) => json!({
                    "backend": backend.name(),
                    "state": s.state.as_str(),
                    "head": s.head,
                    "remote_head": s.remote_head,
                    "pending_files": s.pending_files.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
                }),
                Err(e) => json!({
                    "backend": backend.name(),
                    "state": SyncState::Offline.as_str(),
                    "error": e.to_string(),
                }),
            };
            // Non-destructive plaintext secret audit per MCP_CONTRACT §6.2 (reports W_PLAINTEXT_SECRET without editing files)
            let mut plaintext_warnings = Vec::new();
            let vroot = PathBuf::from(&v.path);
            for rel in crate::m2::collect_vault_text_files(&vroot) {
                if mind_core::scope::is_secret_path(&rel) {
                    continue;
                }
                if let Ok(content) = fs::read_to_string(vroot.join(&rel))
                    && let Some(rule) = detect_plaintext_secret(&content)
                {
                    plaintext_warnings.push(json!({
                        "code": WarningCode::WPlaintextSecret.as_str(),
                        "path": rel,
                        "rule": rule,
                    }));
                }
            }
            items.push(json!({
                "name": v.name,
                "kind": v.kind.as_str(),
                "path": v.path,
                "priority": v.effective_priority(),
                "indexed_docs": doc_count,
                "validation_errors": err_count,
                "error_details": errors,
                "plaintext_secret_warnings": plaintext_warnings,
                "sync": sync_status,
            }));
        }
        Ok(json!({
            "actor": self.effective_actor(),
            "vaults": items,
        }))
    }

    pub fn cli_sync(&mut self, filter_vault: Option<&str>) -> Result<Value, MindError> {
        let vaults = self.enabled_vaults(filter_vault)?;
        let model = self.effective_model(None);
        let mut results = Vec::new();
        for v in &vaults {
            let backend = self.backend_for(v)?;
            let ctx = self.repo_ctx(v, &model);
            let vault_root = PathBuf::from(&v.path);
            let _lock = VaultLock::acquire(&vault_root, self.config.general.lock_timeout_ms)?;
            let _ = recover_journals(&vault_root)?;

            match backend.sync(&ctx) {
                Ok(rep) => {
                    if let Ok(idx) = self.ensure_index(&v.name) {
                        let _ = idx.sync_incremental();
                    }
                    results.push(json!({
                        "vault": v.name,
                        "ok": true,
                        "pending": rep.pending,
                        "fast_forwarded": rep.pull.as_ref().map(|p| p.fast_forwarded).unwrap_or(false),
                        "rebased": rep.pull.as_ref().map(|p| p.rebased).unwrap_or(false),
                        "pushed": rep.push.as_ref().map(|p| p.pushed).unwrap_or(false),
                    }));
                }
                Err(SyncError::Conflict(info)) => {
                    let iso = backend
                        .isolate_conflict(&ctx, &info)
                        .map_err(|e| MindError::new(ErrorCode::ESyncConflict, e.to_string()))?;
                    return Err(MindError::new(
                        ErrorCode::ESyncConflict,
                        format!("conflict in vault '{}' isolated to '{}'", v.name, iso.name),
                    )
                    .with_details(json!({
                        "vault": v.name,
                        "conflict_branch": iso.name,
                        "commit": iso.commit,
                        "pushed": iso.pushed,
                    })));
                }
                Err(e) => {
                    return Err(MindError::new(
                        ErrorCode::ESyncFailed,
                        format!("sync failed for vault '{}': {e}", v.name),
                    ));
                }
            }
        }
        Ok(json!({ "synced": results }))
    }
}

/// Initialize a new One-Mind Vault on disk + Git repo (without auto-push).
pub fn init_vault_dir(
    path: &Path,
    name: &str,
    branch: &str,
    remote: Option<&str>,
    actor: &str,
) -> Result<(), MindError> {
    let created = scaffold_vault_dirs(path, name)?;
    let refs: Vec<&str> = created.iter().map(|s| s.as_str()).collect();
    let git = GitBackend::default();
    let email = format!("{actor}@onemind.local");
    let _ = git.init_repo(path, branch, remote, actor, &email, &refs);
    Ok(())
}

/// Helper to create or append a vault mount entry into `onemind.toml`.
pub fn mount_vault_in_config(
    config_path: &Path,
    vault: VaultConfig,
    default_actor: &str,
) -> Result<OneMindConfig, MindError> {
    let home = std::env::var("HOME").ok();
    let mut cfg = if config_path.is_file() {
        let raw = fs::read_to_string(config_path).map_err(|e| {
            MindError::new(
                ErrorCode::EConfigInvalid,
                format!("read config failed: {e}"),
            )
        })?;
        mind_core::config::parse_config(&raw, home.as_deref())?
    } else {
        OneMindConfig {
            version: 1,
            general: mind_core::config::GeneralConfig {
                actor: default_actor.to_string(),
                ..Default::default()
            },
            sync: Default::default(),
            vaults: Vec::new(),
            routing: Default::default(),
            embedding: Default::default(),
            archive: Default::default(),
            a2a: Default::default(),
        }
    };

    if cfg.vaults.iter().any(|v| v.name == vault.name) {
        return Err(MindError::new(
            ErrorCode::EConfigInvalid,
            format!("vault '{}' is already mounted", vault.name),
        ));
    }
    cfg.vaults.push(vault);
    let toml_str = toml::to_string_pretty(&cfg).map_err(|e| {
        MindError::new(
            ErrorCode::EConfigInvalid,
            format!("serialize config failed: {e}"),
        )
    })?;
    // Re-validate before writing
    let validated = mind_core::config::parse_config(&toml_str, home.as_deref())?;
    write_atomic(config_path, toml_str.as_bytes())?;
    Ok(validated)
}

pub fn ok_envelope(
    data: Value,
    vault: Option<&str>,
    etag: Option<&str>,
    revision: Option<u64>,
    warnings: &[WarningCode],
    shadowed: &[ShadowedCopy],
) -> Value {
    let mut meta = serde_json::Map::new();
    meta.insert(
        "contract_version".to_string(),
        Value::String(CONTRACT_VERSION.to_string()),
    );
    meta.insert(
        "vault".to_string(),
        vault
            .map(|v| Value::String(v.to_string()))
            .unwrap_or(Value::Null),
    );
    if let Some(e) = etag {
        meta.insert("etag".to_string(), Value::String(e.to_string()));
    }
    if let Some(r) = revision {
        meta.insert("revision".to_string(), json!(r));
    }
    meta.insert(
        "warnings".to_string(),
        json!(warnings.iter().map(|w| w.as_str()).collect::<Vec<_>>()),
    );
    meta.insert("shadowed".to_string(), json!(shadowed));

    json!({
        "ok": true,
        "data": data,
        "meta": Value::Object(meta),
    })
}

pub fn err_envelope(err: &MindError) -> Value {
    json!({
        "ok": false,
        "error": err.to_error_json(),
    })
}

fn push_warning(warnings: &mut Vec<WarningCode>, w: WarningCode) {
    if !warnings.contains(&w) {
        warnings.push(w);
    }
}

fn merge_warnings(dst: &mut Vec<WarningCode>, src: Vec<WarningCode>) {
    for w in src {
        push_warning(dst, w);
    }
}

pub(crate) fn schema_validation_error(errs: &[mind_core::error::ValidationError]) -> MindError {
    let first_code = errs
        .first()
        .map(|e| e.code.as_str())
        .unwrap_or("E_SCHEMA_INVALID");
    let msg = errs
        .iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    MindError::new(ErrorCode::ESchemaInvalid, msg)
        .with_details(json!({ "validation_code": first_code }))
}

/// Read `CODEOWNERS` from standard Git repository locations (`CODEOWNERS`, `.github/CODEOWNERS`, `docs/CODEOWNERS`).
pub(crate) fn load_vault_codeowners(vault_root: &Path) -> Option<String> {
    for rel in ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"] {
        let p = vault_root.join(rel);
        if p.is_file()
            && let Ok(s) = fs::read_to_string(&p)
        {
            return Some(s);
        }
    }
    None
}

fn map_proposal_sync_error(e: SyncError) -> MindError {
    match e {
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
            format!("pre-commit secret guard blocked '{path}' (rule: {rule})"),
        )
        .with_hint("remove plaintext credentials or store them via `onemind secret set`"),
        other => MindError::new(ErrorCode::EInternal, other.to_string()),
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

#[allow(dead_code)]
fn _use_unused_imports() {
    let _ = (ActionPriority::P0, VaultKind::Personal, vault_rank);
}
