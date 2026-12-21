use mind_core::error::{ErrorCode, MindError};
use mind_core::etag::sha256_hex;
use mind_core::id::has_known_id_prefix;
use mind_core::schema::{DocStatus, DocType};
use mind_core::scope::{is_private_path, is_secret_path, normalize_rel_path};
use mind_core::tokens::is_cjk;
use mind_core::validate::parse_note_lenient;
use mind_core::wikilink::{LinkCandidate, extract_all_links, is_restricted_target, resolve_link};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use walkdir::WalkDir;

const INDEX_SCHEMA_VERSION: &str = "1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SearchMode {
    Fts,
    Graph,
    Hybrid,
}

impl SearchMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fts => "fts",
            Self::Graph => "graph",
            Self::Hybrid => "hybrid",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedDoc {
    pub id: String,
    pub doc_type: DocType,
    pub vault: String,
    pub path: String,
    pub title: String,
    pub project: Option<String>,
    pub status: DocStatus,
    pub created_at: String,
    pub updated_at: String,
    pub revision: u64,
    pub author: String,
    pub author_model: String,
    pub etag: String,
    pub tags: Vec<String>,
    pub frontmatter_json: serde_json::Value,
    pub body: String,
    pub validation_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedLink {
    pub src_path: String,
    pub src_id: String,
    pub raw: String,
    pub target: String,
    pub target_vault: Option<String>,
    pub resolved_id: Option<String>,
    pub resolved_path: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub id: String,
    #[serde(rename = "type")]
    pub doc_type: DocType,
    pub vault: String,
    pub path: String,
    pub title: String,
    pub project: Option<String>,
    pub status: DocStatus,
    pub snippet: Option<String>,
    pub score: f64,
    pub updated_at: String,
    pub etag: String,
    pub matched_by: String, // "fts" | "graph" | "hybrid"
}

#[derive(Debug, Clone)]
pub struct SearchQuery {
    pub query: String,
    pub types: Option<Vec<DocType>>,
    pub project: Option<String>,
    pub statuses: Vec<DocStatus>,
    pub limit: usize,
    pub offset: usize,
    pub mode: SearchMode,
    pub depth: usize,
    pub snippet: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RebuildStats {
    pub indexed: usize,
    pub errors: usize,
    pub links: usize,
}

/// Local derived SQLite FTS5 + Wikilinks graph index for a single Vault.
/// Stored at `<vault_root>/.onemind/index.db`, rebuildable from Markdown at any time.
pub struct VaultIndex {
    vault_name: String,
    vault_root: PathBuf,
    db_path: PathBuf,
    conn: Connection,
    mounted_vaults: HashSet<String>,
}

impl VaultIndex {
    /// Open or create `<vault_root>/.onemind/index.db`.
    pub fn open(
        vault_name: impl Into<String>,
        vault_root: impl AsRef<Path>,
        mounted_vaults: HashSet<String>,
    ) -> Result<Self, MindError> {
        let vault_name = vault_name.into();
        let vault_root = vault_root.as_ref().to_path_buf();
        let onemind_dir = vault_root.join(".onemind");
        fs::create_dir_all(&onemind_dir).map_err(|e| {
            MindError::new(
                ErrorCode::EIndexUnavailable,
                format!("failed to create .onemind dir: {e}"),
            )
        })?;
        let db_path = onemind_dir.join("index.db");
        let conn = Connection::open(&db_path).map_err(|e| {
            MindError::new(
                ErrorCode::EIndexUnavailable,
                format!("failed to open index.db: {e}"),
            )
        })?;
        init_schema(&conn)?;
        Ok(Self {
            vault_name,
            vault_root,
            db_path,
            conn,
            mounted_vaults,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn vault_root(&self) -> &Path {
        &self.vault_root
    }

    pub fn vault_name(&self) -> &str {
        &self.vault_name
    }

    /// Check if index has never been built (empty meta or missing fingerprint).
    pub fn is_empty_index(&self) -> bool {
        let fp: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'fingerprint'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        fp.is_none()
    }

    pub fn fingerprint(&self) -> String {
        self.conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'fingerprint'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None)
            .unwrap_or_else(|| "empty".to_string())
    }

    /// Delete and rebuild the entire SQLite index from Markdown files in a single transaction.
    pub fn rebuild_all(&mut self) -> Result<RebuildStats, MindError> {
        let canonical_root = fs::canonicalize(&self.vault_root).map_err(|e| {
            MindError::new(
                ErrorCode::EIndexUnavailable,
                format!("failed to canonicalize vault root: {e}"),
            )
        })?;

        let tx = self.conn.transaction().map_err(idx_err)?;
        tx.execute_batch(
            "DELETE FROM docs;
             DELETE FROM docs_fts;
             DELETE FROM links;
             DELETE FROM errors;",
        )
        .map_err(idx_err)?;

        let mut stats = RebuildStats::default();
        let mut candidates: Vec<LinkCandidate> = Vec::new();
        let mut raw_links: Vec<(String, String, mind_core::wikilink::ExtractedLink)> = Vec::new();
        let mut seen_ids: HashMap<String, String> = HashMap::new();
        let mut fp_acc = String::new();

        {
            let mut insert_doc = tx
                .prepare(
                    "INSERT INTO docs (
                        path, id, doc_type, title, project, status, created_at, updated_at,
                        revision, author, author_model, etag, tags_json, frontmatter_json,
                        body, mtime_ns, size_bytes, validation_errors_json, has_errors
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                )
                .map_err(idx_err)?;
            let mut insert_fts = tx
                .prepare(
                    "INSERT INTO docs_fts (rowid, id, path, title, body, tags, cjk_tokens)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(idx_err)?;
            let mut insert_err = tx
                .prepare("INSERT OR REPLACE INTO errors (path, errors_json) VALUES (?1, ?2)")
                .map_err(idx_err)?;

            let dirs = ["goals", "decisions", "handoffs", "sessions", "knowledge"];
            for dir in dirs {
                let dir_path = self.vault_root.join(dir);
                if !dir_path.is_dir() {
                    continue;
                }
                for entry in WalkDir::new(&dir_path).follow_links(false) {
                    let Ok(entry) = entry else { continue };
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let abs_path = entry.path();
                    if abs_path.extension().and_then(|s| s.to_str()) != Some("md") {
                        continue;
                    }
                    let Ok(canon_file) = fs::canonicalize(abs_path) else {
                        continue;
                    };
                    if !canon_file.starts_with(&canonical_root) {
                        continue;
                    }
                    let Ok(rel) = abs_path.strip_prefix(&self.vault_root) else {
                        continue;
                    };
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    if is_index_excluded(&rel_str) {
                        continue;
                    }

                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    let mtime_ns = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos() as i64)
                        .unwrap_or(0);
                    let size_bytes = meta.len() as i64;

                    let Ok(bytes) = fs::read(abs_path) else {
                        continue;
                    };

                    match parse_note_lenient(&rel_str, &bytes) {
                        Ok(parsed) => {
                            let note = parsed.note;
                            let mut err_codes: Vec<String> = parsed
                                .errors
                                .iter()
                                .map(|e| e.code.as_str().to_string())
                                .collect();
                            if seen_ids
                                .insert(note.envelope.id.clone(), rel_str.clone())
                                .is_some()
                            {
                                err_codes.push(ErrorCode::EDuplicateId.as_str().to_string());
                            }
                            if !err_codes.is_empty() {
                                let ej = serde_json::to_string(&err_codes).unwrap_or_default();
                                let _ = insert_err.execute(params![rel_str, ej]);
                                stats.errors += 1;
                            }

                            let tags_json =
                                serde_json::to_string(&note.envelope.tags).unwrap_or_default();
                            let fm_json =
                                serde_json::to_string(&note.frontmatter_json).unwrap_or_default();
                            let errs_json = serde_json::to_string(&err_codes).unwrap_or_default();
                            let has_errors: i64 = i64::from(!err_codes.is_empty());

                            insert_doc
                                .execute(params![
                                    rel_str,
                                    note.envelope.id,
                                    note.envelope.doc_type.as_str(),
                                    note.envelope.title,
                                    note.envelope.project,
                                    note.envelope.status.as_str(),
                                    note.envelope.created_at,
                                    note.envelope.updated_at,
                                    note.envelope.revision as i64,
                                    note.envelope.author,
                                    note.envelope.author_model,
                                    note.etag,
                                    tags_json,
                                    fm_json,
                                    note.body,
                                    mtime_ns,
                                    size_bytes,
                                    errs_json,
                                    has_errors,
                                ])
                                .map_err(idx_err)?;
                            let rowid = tx.last_insert_rowid();

                            let summary_text = extract_summary_text(&note);
                            let tags_text = note.envelope.tags.join(" ");
                            let cjk_tokens = cjk_tokenize_for_index(&format!(
                                "{} {} {} {}",
                                note.envelope.title, summary_text, tags_text, note.body
                            ));

                            insert_fts
                                .execute(params![
                                    rowid,
                                    note.envelope.id,
                                    rel_str,
                                    note.envelope.title,
                                    format!("{summary_text}\n{}", note.body),
                                    tags_text,
                                    cjk_tokens,
                                ])
                                .map_err(idx_err)?;

                            candidates.push(LinkCandidate {
                                vault: self.vault_name.clone(),
                                id: note.envelope.id.clone(),
                                path: rel_str.clone(),
                                priority: 100,
                                order: 0,
                            });

                            for l in extract_all_links(&note, &self.mounted_vaults) {
                                raw_links.push((rel_str.clone(), note.envelope.id.clone(), l));
                            }

                            fp_acc.push_str(&note.etag);
                            stats.indexed += 1;
                        }
                        Err(errs) => {
                            let codes: Vec<String> =
                                errs.iter().map(|e| e.code.as_str().to_string()).collect();
                            let ej = serde_json::to_string(&codes).unwrap_or_default();
                            let _ = insert_err.execute(params![rel_str, ej]);
                            stats.errors += 1;
                        }
                    }
                }
            }
        }

        // Resolve and insert links
        {
            let mut insert_link = tx
                .prepare(
                    "INSERT INTO links (
                        src_path, src_id, raw, target, target_vault, resolved_id, resolved_path, status
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .map_err(idx_err)?;
            for (src_path, src_id, link) in raw_links {
                let res = resolve_link(&link, &self.vault_name, &candidates);
                insert_link
                    .execute(params![
                        src_path,
                        src_id,
                        res.raw,
                        res.target,
                        res.vault,
                        res.resolved_id,
                        res.resolved_path,
                        res.status,
                    ])
                    .map_err(idx_err)?;
                stats.links += 1;
            }
        }

        let fp = sha256_hex(fp_acc.as_bytes());
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('fingerprint', ?1)",
            params![fp],
        )
        .map_err(idx_err)?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?1)",
            params![INDEX_SCHEMA_VERSION],
        )
        .map_err(idx_err)?;

        tx.commit().map_err(idx_err)?;
        Ok(stats)
    }

    /// Incrementally index or update a single Vault-relative file.
    pub fn index_file(&mut self, rel_path: &str) -> Result<(), MindError> {
        let Ok(norm) = normalize_rel_path(rel_path) else {
            return Ok(());
        };
        if is_index_excluded(&norm) || !norm.ends_with(".md") {
            return Ok(());
        }
        let abs = self.vault_root.join(&norm);
        if !abs.is_file() {
            return self.remove_file(&norm);
        }
        let canonical_root = fs::canonicalize(&self.vault_root).map_err(|e| {
            MindError::new(
                ErrorCode::EIndexUnavailable,
                format!("canonicalize root failed: {e}"),
            )
        })?;
        let Ok(canon_file) = fs::canonicalize(&abs) else {
            return Ok(());
        };
        if !canon_file.starts_with(&canonical_root) {
            return Ok(());
        }

        let meta = fs::metadata(&abs).map_err(|e| {
            MindError::new(ErrorCode::EIndexUnavailable, format!("stat failed: {e}"))
        })?;
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let size_bytes = meta.len() as i64;
        let bytes = fs::read(&abs).map_err(|e| {
            MindError::new(ErrorCode::EIndexUnavailable, format!("read failed: {e}"))
        })?;

        let candidates = self.all_link_candidates()?;
        let tx = self.conn.transaction().map_err(idx_err)?;
        tx.execute("DELETE FROM docs WHERE path = ?1", params![norm])
            .map_err(idx_err)?;
        tx.execute("DELETE FROM docs_fts WHERE path = ?1", params![norm])
            .map_err(idx_err)?;
        tx.execute("DELETE FROM links WHERE src_path = ?1", params![norm])
            .map_err(idx_err)?;
        tx.execute("DELETE FROM errors WHERE path = ?1", params![norm])
            .map_err(idx_err)?;

        match parse_note_lenient(&norm, &bytes) {
            Ok(parsed) => {
                let note = parsed.note;
                let err_codes: Vec<String> = parsed
                    .errors
                    .iter()
                    .map(|e| e.code.as_str().to_string())
                    .collect();
                if !err_codes.is_empty() {
                    let ej = serde_json::to_string(&err_codes).unwrap_or_default();
                    tx.execute(
                        "INSERT OR REPLACE INTO errors (path, errors_json) VALUES (?1, ?2)",
                        params![norm, ej],
                    )
                    .map_err(idx_err)?;
                }

                let tags_json = serde_json::to_string(&note.envelope.tags).unwrap_or_default();
                let fm_json = serde_json::to_string(&note.frontmatter_json).unwrap_or_default();
                let errs_json = serde_json::to_string(&err_codes).unwrap_or_default();
                let has_errors: i64 = i64::from(!err_codes.is_empty());

                tx.execute(
                    "INSERT INTO docs (
                        path, id, doc_type, title, project, status, created_at, updated_at,
                        revision, author, author_model, etag, tags_json, frontmatter_json,
                        body, mtime_ns, size_bytes, validation_errors_json, has_errors
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                    params![
                        norm,
                        note.envelope.id,
                        note.envelope.doc_type.as_str(),
                        note.envelope.title,
                        note.envelope.project,
                        note.envelope.status.as_str(),
                        note.envelope.created_at,
                        note.envelope.updated_at,
                        note.envelope.revision as i64,
                        note.envelope.author,
                        note.envelope.author_model,
                        note.etag,
                        tags_json,
                        fm_json,
                        note.body,
                        mtime_ns,
                        size_bytes,
                        errs_json,
                        has_errors,
                    ],
                )
                .map_err(idx_err)?;
                let rowid = tx.last_insert_rowid();

                let summary_text = extract_summary_text(&note);
                let tags_text = note.envelope.tags.join(" ");
                let cjk_tokens = cjk_tokenize_for_index(&format!(
                    "{} {} {} {}",
                    note.envelope.title, summary_text, tags_text, note.body
                ));
                tx.execute(
                    "INSERT INTO docs_fts (rowid, id, path, title, body, tags, cjk_tokens)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        rowid,
                        note.envelope.id,
                        norm,
                        note.envelope.title,
                        format!("{summary_text}\n{}", note.body),
                        tags_text,
                        cjk_tokens,
                    ],
                )
                .map_err(idx_err)?;

                let mut all_cands = candidates;
                all_cands.retain(|c| c.path != norm);
                all_cands.push(LinkCandidate {
                    vault: self.vault_name.clone(),
                    id: note.envelope.id.clone(),
                    path: norm.clone(),
                    priority: 100,
                    order: 0,
                });

                for l in extract_all_links(&note, &self.mounted_vaults) {
                    let res = resolve_link(&l, &self.vault_name, &all_cands);
                    tx.execute(
                        "INSERT INTO links (
                            src_path, src_id, raw, target, target_vault, resolved_id, resolved_path, status
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            norm,
                            note.envelope.id,
                            res.raw,
                            res.target,
                            res.vault,
                            res.resolved_id,
                            res.resolved_path,
                            res.status,
                        ],
                    )
                    .map_err(idx_err)?;
                }
            }
            Err(errs) => {
                let codes: Vec<String> = errs.iter().map(|e| e.code.as_str().to_string()).collect();
                let ej = serde_json::to_string(&codes).unwrap_or_default();
                tx.execute(
                    "INSERT OR REPLACE INTO errors (path, errors_json) VALUES (?1, ?2)",
                    params![norm, ej],
                )
                .map_err(idx_err)?;
            }
        }

        // Update fingerprint cleanly
        let fp = compute_db_fingerprint(&tx)?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('fingerprint', ?1)",
            params![fp],
        )
        .map_err(idx_err)?;
        tx.commit().map_err(idx_err)?;
        Ok(())
    }

    pub fn remove_file(&mut self, rel_path: &str) -> Result<(), MindError> {
        let tx = self.conn.transaction().map_err(idx_err)?;
        tx.execute("DELETE FROM docs WHERE path = ?1", params![rel_path])
            .map_err(idx_err)?;
        tx.execute("DELETE FROM docs_fts WHERE path = ?1", params![rel_path])
            .map_err(idx_err)?;
        tx.execute("DELETE FROM links WHERE src_path = ?1", params![rel_path])
            .map_err(idx_err)?;
        tx.execute("DELETE FROM errors WHERE path = ?1", params![rel_path])
            .map_err(idx_err)?;
        let fp = compute_db_fingerprint(&tx)?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('fingerprint', ?1)",
            params![fp],
        )
        .map_err(idx_err)?;
        tx.commit().map_err(idx_err)?;
        Ok(())
    }

    /// Incrementally synchronize filesystem changes (new/modified/deleted `.md` files).
    pub fn sync_incremental(&mut self) -> Result<usize, MindError> {
        if self.is_empty_index() {
            let stats = self.rebuild_all()?;
            return Ok(stats.indexed);
        }

        let mut known: HashMap<String, (i64, i64)> = HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT path, mtime_ns, size_bytes FROM docs")
                .map_err(idx_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .map_err(idx_err)?;
            for row in rows.flatten() {
                known.insert(row.0, (row.1, row.2));
            }
        }

        let mut seen = HashSet::new();
        let mut to_update = Vec::new();
        let dirs = ["goals", "decisions", "handoffs", "sessions", "knowledge"];
        for dir in dirs {
            let dir_path = self.vault_root.join(dir);
            if !dir_path.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&dir_path)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) != Some("md") {
                    continue;
                }
                let Ok(rel) = p.strip_prefix(&self.vault_root) else {
                    continue;
                };
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if is_index_excluded(&rel_str) {
                    continue;
                }
                seen.insert(rel_str.clone());
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or(0);
                let size_bytes = meta.len() as i64;
                if known.get(&rel_str) != Some(&(mtime_ns, size_bytes)) {
                    to_update.push(rel_str);
                }
            }
        }

        let to_remove: Vec<String> = known
            .keys()
            .filter(|k| !seen.contains(*k))
            .cloned()
            .collect();

        let changes = to_update.len() + to_remove.len();
        for p in to_remove {
            self.remove_file(&p)?;
        }
        for p in to_update {
            self.index_file(&p)?;
        }
        Ok(changes)
    }

    /// Count indexed documents and errors.
    pub fn counts(&self) -> Result<(usize, usize), MindError> {
        let docs: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM docs", [], |r| r.get(0))
            .map_err(idx_err)?;
        let errs: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM errors", [], |r| r.get(0))
            .map_err(idx_err)?;
        Ok((docs as usize, errs as usize))
    }

    pub fn list_errors(&self) -> Result<Vec<(String, Vec<String>)>, MindError> {
        let mut stmt = self
            .conn
            .prepare("SELECT path, errors_json FROM errors ORDER BY path")
            .map_err(idx_err)?;
        let rows = stmt
            .query_map([], |r| {
                let p: String = r.get(0)?;
                let ej: String = r.get(1)?;
                let codes: Vec<String> = serde_json::from_str(&ej).unwrap_or_default();
                Ok((p, codes))
            })
            .map_err(idx_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(idx_err)?);
        }
        Ok(out)
    }

    pub fn all_link_candidates(&self) -> Result<Vec<LinkCandidate>, MindError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, path FROM docs")
            .map_err(idx_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LinkCandidate {
                    vault: self.vault_name.clone(),
                    id: r.get(0)?,
                    path: r.get(1)?,
                    priority: 100,
                    order: 0,
                })
            })
            .map_err(idx_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(idx_err)?);
        }
        Ok(out)
    }

    pub fn get_by_id(&self, id: &str) -> Result<Option<IndexedDoc>, MindError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, doc_type, path, title, project, status, created_at, updated_at,
                        revision, author, author_model, etag, tags_json, frontmatter_json,
                        body, validation_errors_json
                 FROM docs WHERE id = ?1 LIMIT 1",
            )
            .map_err(idx_err)?;
        stmt.query_row(params![id], |r| row_to_doc(&self.vault_name, r))
            .optional()
            .map_err(idx_err)
    }

    pub fn get_by_path(&self, path: &str) -> Result<Option<IndexedDoc>, MindError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, doc_type, path, title, project, status, created_at, updated_at,
                        revision, author, author_model, etag, tags_json, frontmatter_json,
                        body, validation_errors_json
                 FROM docs WHERE path = ?1 LIMIT 1",
            )
            .map_err(idx_err)?;
        stmt.query_row(params![path], |r| row_to_doc(&self.vault_name, r))
            .optional()
            .map_err(idx_err)
    }

    pub fn list_docs(
        &self,
        doc_type: Option<DocType>,
        project: Option<&str>,
        statuses: Option<&[DocStatus]>,
    ) -> Result<Vec<IndexedDoc>, MindError> {
        let mut sql = String::from(
            "SELECT id, doc_type, path, title, project, status, created_at, updated_at,
                    revision, author, author_model, etag, tags_json, frontmatter_json,
                    body, validation_errors_json
             FROM docs WHERE 1=1",
        );
        let mut binds: Vec<String> = Vec::new();
        if let Some(dt) = doc_type {
            binds.push(dt.as_str().to_string());
            sql.push_str(&format!(" AND doc_type = ?{}", binds.len()));
        }
        if let Some(proj) = project {
            binds.push(proj.to_string());
            sql.push_str(&format!(
                " AND (project = ?{} OR project = '*')",
                binds.len()
            ));
        }
        if let Some(sts) = statuses
            && !sts.is_empty()
        {
            let placeholders: Vec<String> = sts
                .iter()
                .map(|s| {
                    binds.push(s.as_str().to_string());
                    format!("?{}", binds.len())
                })
                .collect();
            sql.push_str(&format!(" AND status IN ({})", placeholders.join(",")));
        }
        sql.push_str(" ORDER BY updated_at DESC");

        let mut stmt = self.conn.prepare(&sql).map_err(idx_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds.iter()), |r| {
                row_to_doc(&self.vault_name, r)
            })
            .map_err(idx_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(idx_err)?);
        }
        Ok(out)
    }

    pub fn links_for_doc(&self, src_path: &str) -> Result<Vec<IndexedLink>, MindError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT src_path, src_id, raw, target, target_vault, resolved_id, resolved_path, status
                 FROM links WHERE src_path = ?1",
            )
            .map_err(idx_err)?;
        let rows = stmt
            .query_map(params![src_path], |r| {
                Ok(IndexedLink {
                    src_path: r.get(0)?,
                    src_id: r.get(1)?,
                    raw: r.get(2)?,
                    target: r.get(3)?,
                    target_vault: r.get(4)?,
                    resolved_id: r.get(5)?,
                    resolved_path: r.get(6)?,
                    status: r.get(7)?,
                })
            })
            .map_err(idx_err)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(idx_err)?);
        }
        Ok(out)
    }

    /// Execute search (`fts`, `graph`, or `hybrid`) within this Vault.
    pub fn search(&self, q: &SearchQuery) -> Result<Vec<SearchHit>, MindError> {
        match q.mode {
            SearchMode::Fts => self.search_fts(q),
            SearchMode::Graph => self.search_graph(q),
            SearchMode::Hybrid => self.search_hybrid(q),
        }
    }

    fn search_fts(&self, q: &SearchQuery) -> Result<Vec<SearchHit>, MindError> {
        let fts_match = rewrite_fts_query(&q.query);
        let mut sql = String::from(
            "SELECT d.id, d.doc_type, d.path, d.title, d.project, d.status,
                    d.body, d.updated_at, d.etag, docs_fts.rank AS rank
             FROM docs_fts
             JOIN docs d ON d.rowid = docs_fts.rowid
             WHERE docs_fts MATCH ?1
               AND d.has_errors = 0",
        );
        let mut binds: Vec<String> = vec![fts_match];

        if let Some(types) = &q.types
            && !types.is_empty()
        {
            let ph: Vec<String> = types
                .iter()
                .map(|t| {
                    binds.push(t.as_str().to_string());
                    format!("?{}", binds.len())
                })
                .collect();
            sql.push_str(&format!(" AND d.doc_type IN ({})", ph.join(",")));
        }

        if let Some(proj) = &q.project {
            binds.push(proj.clone());
            sql.push_str(&format!(
                " AND (d.project = ?{} OR d.project = '*')",
                binds.len()
            ));
        }

        if !q.statuses.is_empty() {
            let ph: Vec<String> = q
                .statuses
                .iter()
                .map(|s| {
                    binds.push(s.as_str().to_string());
                    format!("?{}", binds.len())
                })
                .collect();
            sql.push_str(&format!(" AND d.status IN ({})", ph.join(",")));
        }

        // Native FTS5 rank ordering lets SQLite skip reading non-top-K rows and avoids full-table sort
        let fetch_limit = (q.offset + q.limit).clamp(1, 500);
        sql.push_str(&format!(" ORDER BY docs_fts.rank LIMIT {fetch_limit}"));

        let mut stmt = self.conn.prepare(&sql).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("fts5") || msg.contains("syntax error") {
                MindError::new(
                    ErrorCode::EInvalidArgument,
                    format!("invalid FTS5 query syntax: {msg}"),
                )
                .with_details(json!({ "reason": "fts_syntax" }))
            } else {
                idx_err(e)
            }
        })?;

        let rows_res = stmt.query_map(rusqlite::params_from_iter(binds.iter()), |r| {
            let id: String = r.get(0)?;
            let dt_str: String = r.get(1)?;
            let path: String = r.get(2)?;
            let title: String = r.get(3)?;
            let project: Option<String> = r.get(4)?;
            let status_str: String = r.get(5)?;
            let body: String = r.get(6)?;
            let updated_at: String = r.get(7)?;
            let etag: String = r.get(8)?;
            let bm25_rank: f64 = r.get(9)?;
            Ok((
                id, dt_str, path, title, project, status_str, body, updated_at, etag, bm25_rank,
            ))
        });

        let rows = match rows_res {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                return Err(MindError::new(
                    ErrorCode::EInvalidArgument,
                    format!("FTS5 query error: {msg}"),
                )
                .with_details(json!({ "reason": "fts_syntax" })));
            }
        };

        let mut out = Vec::new();
        for row in rows {
            let (id, dt_str, path, title, project, status_str, body, updated_at, etag, bm25_rank) =
                row.map_err(|e| {
                    MindError::new(
                        ErrorCode::EInvalidArgument,
                        format!("FTS5 query execution error: {e}"),
                    )
                    .with_details(json!({ "reason": "fts_syntax" }))
                })?;

            // Hard safety filter
            if is_index_excluded(&path) {
                continue;
            }
            let doc_type = parse_doc_type(&dt_str);
            let status = parse_doc_status(&status_str);
            // Convert SQLite negative BM25 into positive higher-is-better score
            let score = (-bm25_rank).max(0.0001);
            let snippet = if q.snippet {
                Some(make_snippet(&title, &body, &q.query))
            } else {
                None
            };
            out.push(SearchHit {
                id,
                doc_type,
                vault: self.vault_name.clone(),
                path,
                title,
                project,
                status,
                snippet,
                score,
                updated_at,
                etag,
                matched_by: "fts".to_string(),
            });
        }

        Ok(out)
    }

    fn search_graph(&self, q: &SearchQuery) -> Result<Vec<SearchHit>, MindError> {
        // Resolve seed node by id or path
        let seed_doc = if has_known_id_prefix(&q.query) {
            self.get_by_id(&q.query)?
        } else {
            let p = if q.query.ends_with(".md") {
                q.query.clone()
            } else {
                format!("{}.md", q.query)
            };
            self.get_by_path(&p)?
                .or(self.get_by_path(&q.query)?)
                .or(self.get_by_id(&q.query)?)
        };

        let Some(seed) = seed_doc else {
            return Err(MindError::new(
                ErrorCode::ENotFound,
                format!(
                    "graph target '{}' not found in vault '{}'",
                    q.query, self.vault_name
                ),
            ));
        };

        let max_depth = q.depth.clamp(1, 2);
        let mut visited: HashMap<String, usize> = HashMap::new();
        visited.insert(seed.id.clone(), 0);
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        queue.push_back((seed.id.clone(), 0));

        while let Some((cur_id, dist)) = queue.pop_front() {
            if dist >= max_depth {
                continue;
            }
            let neighbors = self.direct_neighbors(&cur_id)?;
            for nid in neighbors {
                if !visited.contains_key(&nid) {
                    visited.insert(nid.clone(), dist + 1);
                    queue.push_back((nid, dist + 1));
                }
            }
        }

        visited.remove(&seed.id);
        let mut hits = Vec::new();
        for (nid, dist) in visited {
            let Some(doc) = self.get_by_id(&nid)? else {
                continue;
            };
            if !matches_filters(&doc, q) {
                continue;
            }
            let score = 1.0 / (dist as f64);
            let snippet = if q.snippet {
                Some(make_snippet(&doc.title, &doc.body, ""))
            } else {
                None
            };
            hits.push(SearchHit {
                id: doc.id,
                doc_type: doc.doc_type,
                vault: self.vault_name.clone(),
                path: doc.path,
                title: doc.title,
                project: doc.project,
                status: doc.status,
                snippet,
                score,
                updated_at: doc.updated_at,
                etag: doc.etag,
                matched_by: "graph".to_string(),
            });
        }

        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
        });
        Ok(hits)
    }

    fn search_hybrid(&self, q: &SearchQuery) -> Result<Vec<SearchHit>, MindError> {
        let fts_hits = self.search_fts(q)?;
        let mut by_id: HashMap<String, SearchHit> = HashMap::new();
        for mut h in fts_hits {
            h.matched_by = "fts".to_string();
            by_id.insert(h.id.clone(), h);
        }

        // Batch-expand 1-hop neighbors of top FTS hits in 2 queries (no N+1)
        let seed_scores: HashMap<String, f64> = by_id
            .values()
            .take(20)
            .map(|h| (h.id.clone(), h.score))
            .collect();
        if !seed_scores.is_empty() {
            let seed_ids: Vec<String> = seed_scores.keys().cloned().collect();
            let ph: Vec<String> = (1..=seed_ids.len()).map(|i| format!("?{i}")).collect();
            let in_clause = ph.join(",");

            let mut neighbor_parent_score: HashMap<String, f64> = HashMap::new();
            let mut collect_edges = |sql: &str| -> Result<(), MindError> {
                let mut stmt = self.conn.prepare(sql).map_err(idx_err)?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(seed_ids.iter()), |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })
                    .map_err(idx_err)?;
                for row in rows.flatten() {
                    let (seed, neighbor) = row;
                    if seed == neighbor {
                        continue;
                    }
                    if let Some(&ps) = seed_scores.get(&seed) {
                        let entry = neighbor_parent_score.entry(neighbor).or_insert(0.0);
                        if ps > *entry {
                            *entry = ps;
                        }
                    }
                }
                Ok(())
            };

            collect_edges(&format!(
                "SELECT src_id, resolved_id FROM links WHERE status = 'resolved' AND resolved_id IS NOT NULL AND src_id IN ({in_clause})"
            ))?;
            collect_edges(&format!(
                "SELECT resolved_id, src_id FROM links WHERE status = 'resolved' AND resolved_id IN ({in_clause})"
            ))?;

            let mut to_fetch: Vec<(String, f64)> = Vec::new();
            for (nid, ps) in neighbor_parent_score {
                if let Some(existing) = by_id.get_mut(&nid) {
                    existing.matched_by = "hybrid".to_string();
                    existing.score += ps * 0.25;
                } else {
                    to_fetch.push((nid, ps));
                }
            }

            if !to_fetch.is_empty() {
                let fetch_ids: Vec<String> = to_fetch.iter().map(|(id, _)| id.clone()).collect();
                let score_map: HashMap<String, f64> = to_fetch.into_iter().collect();
                let ph2: Vec<String> = (1..=fetch_ids.len()).map(|i| format!("?{i}")).collect();
                let sql = format!(
                    "SELECT id, doc_type, path, title, project, status, created_at, updated_at,
                            revision, author, author_model, etag, tags_json, frontmatter_json,
                            body, validation_errors_json
                     FROM docs WHERE has_errors = 0 AND id IN ({})",
                    ph2.join(",")
                );
                let mut stmt = self.conn.prepare(&sql).map_err(idx_err)?;
                let rows = stmt
                    .query_map(rusqlite::params_from_iter(fetch_ids.iter()), |r| {
                        row_to_doc(&self.vault_name, r)
                    })
                    .map_err(idx_err)?;
                for doc in rows.flatten() {
                    if !matches_filters(&doc, q) {
                        continue;
                    }
                    let ps = score_map.get(&doc.id).copied().unwrap_or(0.5);
                    let snippet = if q.snippet {
                        Some(make_snippet(&doc.title, &doc.body, &q.query))
                    } else {
                        None
                    };
                    by_id.insert(
                        doc.id.clone(),
                        SearchHit {
                            id: doc.id,
                            doc_type: doc.doc_type,
                            vault: self.vault_name.clone(),
                            path: doc.path,
                            title: doc.title,
                            project: doc.project,
                            status: doc.status,
                            snippet,
                            score: ps * 0.5,
                            updated_at: doc.updated_at,
                            etag: doc.etag,
                            matched_by: "graph".to_string(),
                        },
                    );
                }
            }
        }

        let mut out: Vec<SearchHit> = by_id.into_values().collect();
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
        });
        Ok(out)
    }

    /// Return 1-hop outgoing + incoming resolved neighbor IDs for `doc_id`.
    pub fn direct_neighbors(&self, doc_id: &str) -> Result<Vec<String>, MindError> {
        let mut neighbors = HashSet::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT resolved_id FROM links WHERE src_id = ?1 AND status = 'resolved' AND resolved_id IS NOT NULL",
                )
                .map_err(idx_err)?;
            let rows = stmt
                .query_map(params![doc_id], |r| r.get::<_, String>(0))
                .map_err(idx_err)?;
            for r in rows.flatten() {
                if r != doc_id {
                    neighbors.insert(r);
                }
            }
        }
        {
            let mut stmt = self
                .conn
                .prepare("SELECT src_id FROM links WHERE resolved_id = ?1 AND status = 'resolved'")
                .map_err(idx_err)?;
            let rows = stmt
                .query_map(params![doc_id], |r| r.get::<_, String>(0))
                .map_err(idx_err)?;
            for r in rows.flatten() {
                if r != doc_id {
                    neighbors.insert(r);
                }
            }
        }
        Ok(neighbors.into_iter().collect())
    }
}

fn matches_filters(doc: &IndexedDoc, q: &SearchQuery) -> bool {
    if !doc.validation_errors.is_empty() {
        return false;
    }
    if let Some(types) = &q.types
        && !types.contains(&doc.doc_type)
    {
        return false;
    }
    if let Some(proj) = &q.project {
        match doc.project.as_deref() {
            Some(p) if p == proj || p == "*" => {}
            _ => return false,
        }
    }
    q.statuses.is_empty() || q.statuses.contains(&doc.status)
}

fn extract_summary_text(note: &mind_core::schema::ParsedNote) -> String {
    match &note.payload {
        mind_core::schema::NotePayload::Goal(g) => g.north_star.clone(),
        mind_core::schema::NotePayload::Decision(d) => d.decision.clone(),
        mind_core::schema::NotePayload::Handoff(h) => h.current_state.clone(),
        mind_core::schema::NotePayload::Session(s) => s.summary.clone(),
        mind_core::schema::NotePayload::Knowledge(k) => k.summary.clone(),
    }
}

fn is_index_excluded(rel_path: &str) -> bool {
    is_private_path(rel_path)
        || is_secret_path(rel_path)
        || is_restricted_target(rel_path)
        || rel_path.starts_with(".onemind/")
        || rel_path.starts_with(".git/")
        || rel_path.starts_with(".obsidian/")
}

fn init_schema(conn: &Connection) -> Result<(), MindError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -16000;
         PRAGMA mmap_size = 67108864;

         CREATE TABLE IF NOT EXISTS meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS docs (
             path TEXT NOT NULL UNIQUE,
             id TEXT NOT NULL,
             doc_type TEXT NOT NULL,
             title TEXT NOT NULL,
             project TEXT,
             status TEXT NOT NULL,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL,
             revision INTEGER NOT NULL,
             author TEXT NOT NULL,
             author_model TEXT NOT NULL,
             etag TEXT NOT NULL,
             tags_json TEXT NOT NULL,
             frontmatter_json TEXT NOT NULL,
             body TEXT NOT NULL,
             mtime_ns INTEGER NOT NULL,
             size_bytes INTEGER NOT NULL,
             validation_errors_json TEXT NOT NULL,
             has_errors INTEGER NOT NULL DEFAULT 0
         );

         CREATE INDEX IF NOT EXISTS idx_docs_id ON docs(id);
         CREATE INDEX IF NOT EXISTS idx_docs_type ON docs(doc_type);
         CREATE INDEX IF NOT EXISTS idx_docs_project ON docs(project);
         CREATE INDEX IF NOT EXISTS idx_docs_status ON docs(status);
         CREATE INDEX IF NOT EXISTS idx_docs_updated ON docs(updated_at DESC);

         CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(
             id UNINDEXED,
             path UNINDEXED,
             title,
             body,
             tags,
             cjk_tokens,
             tokenize = 'unicode61'
         );

         CREATE TABLE IF NOT EXISTS links (
             src_path TEXT NOT NULL,
             src_id TEXT NOT NULL,
             raw TEXT NOT NULL,
             target TEXT NOT NULL,
             target_vault TEXT,
             resolved_id TEXT,
             resolved_path TEXT,
             status TEXT NOT NULL
         );

         CREATE INDEX IF NOT EXISTS idx_links_src_id ON links(src_id);
         CREATE INDEX IF NOT EXISTS idx_links_src_path ON links(src_path);
         CREATE INDEX IF NOT EXISTS idx_links_resolved_id ON links(resolved_id);

         CREATE TABLE IF NOT EXISTS errors (
             path TEXT PRIMARY KEY,
             errors_json TEXT NOT NULL
         );",
    )
    .map_err(idx_err)
}

fn compute_db_fingerprint(tx: &rusqlite::Transaction<'_>) -> Result<String, MindError> {
    let mut stmt = tx
        .prepare("SELECT etag FROM docs ORDER BY path")
        .map_err(idx_err)?;
    let mut acc = String::new();
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(idx_err)?;
    for r in rows.flatten() {
        acc.push_str(&r);
    }
    Ok(sha256_hex(acc.as_bytes()))
}

fn row_to_doc(vault_name: &str, r: &rusqlite::Row<'_>) -> rusqlite::Result<IndexedDoc> {
    let dt_str: String = r.get(1)?;
    let status_str: String = r.get(5)?;
    let tags_json: String = r.get(12)?;
    let fm_json: String = r.get(13)?;
    let errs_json: String = r.get(15)?;
    Ok(IndexedDoc {
        id: r.get(0)?,
        doc_type: parse_doc_type(&dt_str),
        vault: vault_name.to_string(),
        path: r.get(2)?,
        title: r.get(3)?,
        project: r.get(4)?,
        status: parse_doc_status(&status_str),
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
        revision: r.get::<_, i64>(8)?.max(1) as u64,
        author: r.get(9)?,
        author_model: r.get(10)?,
        etag: r.get(11)?,
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        frontmatter_json: serde_json::from_str(&fm_json).unwrap_or(serde_json::Value::Null),
        body: r.get(14)?,
        validation_errors: serde_json::from_str(&errs_json).unwrap_or_default(),
    })
}

fn parse_doc_type(s: &str) -> DocType {
    match s {
        "goal" => DocType::Goal,
        "decision" => DocType::Decision,
        "handoff" => DocType::Handoff,
        "session" => DocType::Session,
        _ => DocType::Knowledge,
    }
}

fn parse_doc_status(s: &str) -> DocStatus {
    match s {
        "active" => DocStatus::Active,
        "draft" => DocStatus::Draft,
        "superseded" => DocStatus::Superseded,
        _ => DocStatus::Archived,
    }
}

fn idx_err(e: rusqlite::Error) -> MindError {
    MindError::new(
        ErrorCode::EIndexUnavailable,
        format!("SQLite index error: {e}"),
    )
    .with_hint("delete .onemind/index.db to trigger full rebuild")
}

/// Produce space-separated CJK unigrams and bigrams for FTS5 `cjk_tokens` column
/// so Chinese/Japanese/Korean queries match cleanly under `unicode61`.
pub fn cjk_tokenize_for_index(text: &str) -> String {
    let mut out = String::new();
    let mut run: Vec<char> = Vec::new();
    let flush = |run: &mut Vec<char>, out: &mut String| {
        if run.is_empty() {
            return;
        }
        for &c in run.iter() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push(c);
        }
        for w in run.windows(2) {
            out.push(' ');
            out.push(w[0]);
            out.push(w[1]);
        }
        run.clear();
    };
    for ch in text.chars() {
        if is_cjk(ch) {
            run.push(ch);
        } else {
            flush(&mut run, &mut out);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// Rewrite FTS5 query so contiguous CJK runs are tokenized into bigrams/unigrams
/// while preserving ASCII FTS5 syntax (`"phrase"`, `OR`, `NOT`, `prefix*`).
pub fn rewrite_fts_query(query: &str) -> String {
    if !query.chars().any(is_cjk) {
        return query.to_string();
    }
    let mut out = String::with_capacity(query.len() * 2);
    let mut cjk_run: Vec<char> = Vec::new();
    let flush = |run: &mut Vec<char>, out: &mut String| {
        if run.is_empty() {
            return;
        }
        if run.len() == 1 {
            out.push(run[0]);
        } else {
            // Emit space-separated bigrams (AND-ed by FTS5) so e.g. 跨模型 -> 跨模 模型
            let mut first = true;
            for w in run.windows(2) {
                if !first {
                    out.push(' ');
                }
                first = false;
                out.push(w[0]);
                out.push(w[1]);
            }
        }
        run.clear();
    };

    for ch in query.chars() {
        if is_cjk(ch) {
            cjk_run.push(ch);
        } else {
            flush(&mut cjk_run, &mut out);
            out.push(ch);
        }
    }
    flush(&mut cjk_run, &mut out);
    out
}

/// Generate an HTML-escaped `<mark>` snippet ≤ 300 chars around query terms.
fn make_snippet(title: &str, body: &str, query: &str) -> String {
    let source = if body.trim().is_empty() { title } else { body };
    let clean = source.replace('\n', " ");
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|t| t.trim_matches(|c| c == '"' || c == '*' || c == '(' || c == ')'))
        .filter(|t| !t.is_empty() && !matches!(*t, "OR" | "AND" | "NOT"))
        .map(|t| t.to_lowercase())
        .collect();

    // Find earliest match byte position
    let lower = clean.to_lowercase();
    let match_pos = terms
        .iter()
        .filter_map(|t| lower.find(t.as_str()))
        .min()
        .unwrap_or(0);

    // Slice a window of chars around match_pos (up to ~240 chars before escaping/marks)
    let chars: Vec<(usize, char)> = clean.char_indices().collect();
    let center_char = chars.iter().position(|(b, _)| *b >= match_pos).unwrap_or(0);
    let start_char = center_char.saturating_sub(40);
    let end_char = (start_char + 220).min(chars.len());

    let start_byte = chars.get(start_char).map(|(b, _)| *b).unwrap_or(0);
    let end_byte = if end_char < chars.len() {
        chars[end_char].0
    } else {
        clean.len()
    };

    let slice = &clean[start_byte..end_byte];
    let mut escaped = escape_html(slice);

    // Highlight first occurrence of each term (case-insensitive)
    for term in &terms {
        if term.len() < 2 && !term.chars().any(is_cjk) {
            continue;
        }
        let esc_term = escape_html(term);
        let lower_esc = escaped.to_lowercase();
        if let Some(idx) = lower_esc.find(&esc_term) {
            let end = idx + esc_term.len();
            if escaped.is_char_boundary(idx) && escaped.is_char_boundary(end) {
                let matched = escaped[idx..end].to_string();
                escaped.replace_range(idx..end, &format!("<mark>{matched}</mark>"));
            }
        }
    }

    // Clamp final snippet to ≤ 300 chars safely
    if escaped.chars().count() > 300 {
        escaped.chars().take(297).collect::<String>() + "..."
    } else {
        escaped
    }
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_note(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    #[test]
    fn rebuild_search_cjk_graph_and_privacy_exclusion() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        write_note(
            root,
            "goals/one-mind.md",
            "---\nschema_version: 1\nid: goal-one-mind\ntype: goal\ntitle: One-Mind 目标\nstatus: active\nproject: one-mind\ncreated_at: 2026-12-21T09:00:00Z\nupdated_at: 2026-12-21T09:00:00Z\nrevision: 1\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: [one-mind]\nnorth_star: 跨模型三秒续跑\nowner: dick\nmilestones: []\nnon_goals: []\n---\n\n详见 [[ADR-0001]] 和 [[private/secret]].\n",
        );
        write_note(
            root,
            "decisions/ADR-0001-rust-fts5.md",
            "---\nschema_version: 1\nid: ADR-0001\ntype: decision\ntitle: 采用 Rust 和 SQLite FTS5\nstatus: active\nproject: one-mind\ncreated_at: 2026-12-21T09:10:00Z\nupdated_at: 2026-12-21T09:10:00Z\nrevision: 1\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: [rust, fts5]\ndecided_at: 2026-12-21T09:10:00Z\ndeciders: [dick]\ndecision: 使用 Rust 单二进制与 SQLite FTS5 索引\ncontext: 需要轻快离线检索\nconsequences: 毫秒级查询\nsupersedes: []\n---\n\n支持跨模型续跑。\n",
        );
        // Must NEVER be indexed!
        write_note(root, "private/secret.md", "TOP SECRET PRIVATE DIARY\n");
        write_note(
            root,
            "secrets/github.enc.yaml",
            "handle: secret://v/github\n",
        );

        let mut idx = VaultIndex::open("team", root, HashSet::from(["team".into()])).unwrap();
        let stats = idx.rebuild_all().unwrap();
        assert_eq!(stats.indexed, 2);

        // CJK FTS5 search
        let hits = idx
            .search(&SearchQuery {
                query: "跨模型".into(),
                types: None,
                project: None,
                statuses: vec![DocStatus::Active],
                limit: 10,
                offset: 0,
                mode: SearchMode::Fts,
                depth: 1,
                snippet: true,
            })
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().any(|h| h.id == "ADR-0001"));
        assert!(hits.iter().any(|h| h.id == "goal-one-mind"));

        // Private content MUST NOT be found
        let priv_hits = idx
            .search(&SearchQuery {
                query: "TOP SECRET".into(),
                types: None,
                project: None,
                statuses: vec![DocStatus::Active],
                limit: 10,
                offset: 0,
                mode: SearchMode::Fts,
                depth: 1,
                snippet: true,
            })
            .unwrap();
        assert!(priv_hits.is_empty());

        // Graph 1-hop search from goal-one-mind finds ADR-0001
        let graph_hits = idx
            .search(&SearchQuery {
                query: "goal-one-mind".into(),
                types: None,
                project: None,
                statuses: vec![DocStatus::Active],
                limit: 10,
                offset: 0,
                mode: SearchMode::Graph,
                depth: 1,
                snippet: true,
            })
            .unwrap();
        assert_eq!(graph_hits.len(), 1);
        assert_eq!(graph_hits[0].id, "ADR-0001");

        // Delete index.db and rebuild from scratch
        drop(idx);
        fs::remove_file(root.join(".onemind/index.db")).unwrap();
        let mut idx2 = VaultIndex::open("team", root, HashSet::from(["team".into()])).unwrap();
        let stats2 = idx2.rebuild_all().unwrap();
        assert_eq!(stats2.indexed, 2);
    }
}
