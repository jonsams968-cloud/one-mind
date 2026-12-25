use crate::SCHEMA_VERSION;
use crate::error::{ErrorCode, MindError};
use crate::id::{is_valid_slug, parse_rfc3339_utc, slugify_title};
use crate::schema::{
    Artifact, CommonEnvelope, DocStatus, DocType, KnowledgeConfidence, KnowledgeFields,
    NotePayload, ParsedNote, SessionFields, serialize_note,
};
use crate::secret_guard::detect_plaintext_secret_in_slice;
use crate::validate::validate_note;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Lightweight descriptor of an existing `knowledge/` note, used to guarantee
/// consolidation NEVER overwrites human-curated notes and remains idempotent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingKnowledgeInfo {
    pub slug: String,
    pub path: String,
    pub status: DocStatus,
    pub author_model: String,
    pub tags: Vec<String>,
    pub sources: Vec<String>,
}

impl ExistingKnowledgeInfo {
    /// Returns true if this note is a machine-generated consolidation draft that has NOT been promoted.
    pub fn is_unpromoted_consolidation_draft(&self) -> bool {
        self.status == DocStatus::Draft
            && self.author_model != "human"
            && self.tags.iter().any(|t| t == "consolidation-draft")
    }
}

/// Input session record for pure consolidation.
#[derive(Debug, Clone)]
pub struct ConsolidationSession {
    pub vault: String,
    pub path: String,
    pub note: ParsedNote,
    pub fields: SessionFields,
}

/// Options controlling `consolidate_sessions`.
#[derive(Debug, Clone)]
pub struct ConsolidateOptions {
    pub project_filter: Option<String>,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub min_sessions: usize,
    pub actor: String,
    pub model: String,
    pub now_rfc3339: String,
    pub date_stamp: String, // YYYYMMDD for non-colliding draft suffixes
}

/// A single generated Obsidian `knowledge/` draft ready for atomic write.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedKnowledgeDraft {
    pub id: String,
    pub slug: String,
    pub path: String,
    pub project: String,
    pub topic: String,
    pub title: String,
    pub summary: String,
    pub confidence: KnowledgeConfidence,
    pub sources: Vec<String>,
    pub markdown: String,
    pub renamed_from: Option<String>,
}

/// Skipped topic cluster (e.g., already consolidated with identical sources or below min_sessions).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedCluster {
    pub project: String,
    pub topic: String,
    pub reason: String,
    pub existing_path: Option<String>,
    pub session_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsolidatePlan {
    pub scanned_sessions: usize,
    pub matched_sessions: usize,
    pub drafts: Vec<GeneratedKnowledgeDraft>,
    pub skipped: Vec<SkippedCluster>,
}

/// Pure, deterministic session consolidation planner.
/// Scans sessions within `[since, until]`, groups by `(project, topic)`, deduplicates
/// decisions/questions/actions/artifacts, and produces valid Obsidian Markdown `knowledge/`
/// drafts (`status: draft`) WITHOUT EVER overwriting existing human-curated notes.
pub fn plan_consolidation(
    sessions: &[ConsolidationSession],
    existing_knowledge: &[ExistingKnowledgeInfo],
    opts: &ConsolidateOptions,
) -> Result<ConsolidatePlan, MindError> {
    let scanned_sessions = sessions.len();
    let mut matched_sessions = 0usize;

    // Group matching active sessions in time window by `(project, topic_slug)`
    let mut groups: BTreeMap<(String, String), Vec<&ConsolidationSession>> = BTreeMap::new();

    for s in sessions {
        if s.note.envelope.status != DocStatus::Active {
            continue;
        }
        let Some(proj) = s.note.envelope.project.as_deref() else {
            continue;
        };
        if let Some(pf) = opts.project_filter.as_deref()
            && proj != pf
        {
            continue;
        }
        let Some(ts) = parse_rfc3339_utc(&s.fields.ts) else {
            continue;
        };
        if ts < opts.since || ts > opts.until {
            continue;
        }

        matched_sessions += 1;
        let topic = infer_topic_slug(proj, &s.note.envelope.tags, &s.fields.summary);
        groups.entry((proj.to_string(), topic)).or_default().push(s);
    }

    let mut occupied_slugs: HashSet<String> =
        existing_knowledge.iter().map(|k| k.slug.clone()).collect();
    let existing_by_slug: BTreeMap<&str, &ExistingKnowledgeInfo> = existing_knowledge
        .iter()
        .map(|k| (k.slug.as_str(), k))
        .collect();

    let mut drafts = Vec::new();
    let mut skipped = Vec::new();

    for ((project, topic), mut cluster) in groups {
        if cluster.len() < opts.min_sessions.max(1) {
            skipped.push(SkippedCluster {
                project,
                topic,
                reason: "below_min_sessions".to_string(),
                existing_path: None,
                session_count: cluster.len(),
            });
            continue;
        }

        // Deterministic chronological order
        cluster.sort_by(|a, b| {
            a.fields
                .ts
                .cmp(&b.fields.ts)
                .then_with(|| a.note.envelope.id.cmp(&b.note.envelope.id))
        });

        let mut sources: Vec<String> = cluster.iter().map(|s| s.note.envelope.id.clone()).collect();
        sources.sort();
        sources.dedup();

        // Check idempotency: if ANY existing knowledge note already covers the exact same source set
        // (or is a superset for the same topic), skip regenerating duplicate drafts!
        let source_set: HashSet<&str> = sources.iter().map(String::as_str).collect();
        if let Some(dup) = existing_knowledge.iter().find(|ek| {
            !ek.sources.is_empty()
                && ek.sources.len() == source_set.len()
                && ek.sources.iter().all(|s| source_set.contains(s.as_str()))
        }) {
            skipped.push(SkippedCluster {
                project,
                topic,
                reason: "already_consolidated".to_string(),
                existing_path: Some(dup.path.clone()),
                session_count: cluster.len(),
            });
            continue;
        }

        // Deduplicate key_decisions, open_questions, next_actions, artifacts
        let key_decisions = dedup_strings(
            cluster
                .iter()
                .flat_map(|s| s.fields.key_decisions.iter().map(String::as_str)),
        );
        let open_questions = dedup_strings(
            cluster
                .iter()
                .flat_map(|s| s.fields.open_questions.iter().map(String::as_str)),
        );
        let next_actions = dedup_strings(
            cluster
                .iter()
                .flat_map(|s| s.fields.next_actions.iter().map(String::as_str)),
        );
        let artifacts = dedup_artifacts(cluster.iter().flat_map(|s| s.fields.artifacts.iter()));
        let summaries = dedup_strings(cluster.iter().map(|s| s.fields.summary.as_str()));

        // Determine non-colliding valid slug (≤ 48 chars) that NEVER overwrites any existing note
        let base_slug = build_base_slug(&project, &topic);
        let (final_slug, renamed_from) = if existing_by_slug.contains_key(base_slug.as_str())
            || occupied_slugs.contains(&base_slug)
        {
            let alloc = allocate_non_colliding_slug(&base_slug, &opts.date_stamp, &occupied_slugs);
            (alloc, Some(base_slug))
        } else {
            (base_slug, None)
        };
        occupied_slugs.insert(final_slug.clone());

        let doc_id = format!("know-{final_slug}");
        let rel_path = format!("knowledge/{final_slug}.md");

        let title = clamp_chars(&format!("Draft Knowledge ({project} / {topic})"), 200);
        let summary_raw = if summaries.len() == 1 {
            format!(
                "Consolidated from 1 session on topic '{topic}': {}",
                summaries[0]
            )
        } else {
            format!(
                "Consolidated from {} sessions on topic '{topic}': {}",
                cluster.len(),
                summaries.join(" | ")
            )
        };
        let summary = clamp_chars(&summary_raw, 300);

        let confidence = if cluster.len() >= 2 {
            KnowledgeConfidence::Medium
        } else {
            KnowledgeConfidence::Low
        };

        let mut tags = vec!["consolidation-draft".to_string()];
        if is_valid_slug(&project) && project.len() <= 32 && !tags.contains(&project) {
            tags.push(project.clone());
        }
        if is_valid_slug(&topic) && topic.len() <= 32 && !tags.contains(&topic) {
            tags.push(topic.clone());
        }

        let envelope = CommonEnvelope {
            schema_version: SCHEMA_VERSION,
            id: doc_id.clone(),
            doc_type: DocType::Knowledge,
            title: title.clone(),
            status: DocStatus::Draft,
            project: Some(project.clone()),
            created_at: opts.now_rfc3339.clone(),
            updated_at: opts.now_rfc3339.clone(),
            revision: 1,
            author: opts.actor.clone(),
            author_model: opts.model.clone(),
            tags,
        };
        let kfields = KnowledgeFields {
            slug: final_slug.clone(),
            summary: summary.clone(),
            confidence,
            sources: sources.clone(),
            superseded_by: None,
            superseded_at: None,
        };

        let body = render_consolidation_body(
            &project,
            &topic,
            &cluster,
            &summaries,
            &key_decisions,
            &open_questions,
            &next_actions,
            &artifacts,
        );
        let markdown = serialize_note(&envelope, &NotePayload::Knowledge(kfields), None, &body)
            .map_err(|e| MindError::new(ErrorCode::ESchemaInvalid, e.message))?;

        // Fail-closed plaintext secret guard
        if let Some(rule) = detect_plaintext_secret_in_slice([markdown.as_str()]) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!(
                    "plaintext secret pattern ({rule}) detected while consolidating topic '{topic}'; aborted"
                ),
            ));
        }

        // Strict VAULT_SPEC schema validation
        if let Err(errs) = validate_note(&rel_path, markdown.as_bytes()) {
            let msg = errs
                .iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("consolidated draft failed validation: {msg}"),
            ));
        }

        drafts.push(GeneratedKnowledgeDraft {
            id: doc_id,
            slug: final_slug,
            path: rel_path,
            project,
            topic,
            title,
            summary,
            confidence,
            sources,
            markdown,
            renamed_from,
        });
    }

    Ok(ConsolidatePlan {
        scanned_sessions,
        matched_sessions,
        drafts,
        skipped,
    })
}

fn infer_topic_slug(project: &str, tags: &[String], summary: &str) -> String {
    // Prefer the first specific topic tag (ignoring project name and generic meta tags)
    let ignored = ["session", "notes", "wip", "daily", "consolidation-draft"];
    for t in tags {
        let lt = t.trim().to_lowercase();
        if lt != project && !ignored.contains(&lt.as_str()) && is_valid_slug(&lt) {
            return lt;
        }
    }
    // Otherwise derive a concise topic slug from the summary's leading meaningful tokens
    let stop: HashSet<&str> = [
        "the", "and", "for", "with", "from", "that", "this", "into", "over", "about", "using",
        "session", "update", "updated", "added", "fixed", "finish", "finished", "work", "on", "in",
        "to", "of", "a", "an",
    ]
    .into_iter()
    .collect();

    let mut tokens = Vec::new();
    for word in summary.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        let w = word.trim_matches('-').to_lowercase();
        if w.len() >= 3 && !stop.contains(w.as_str()) {
            tokens.push(w);
            if tokens.len() >= 3 {
                break;
            }
        }
    }
    if !tokens.is_empty() {
        let joined = tokens.join("-");
        let s = slugify_title(&joined, 28);
        if is_valid_slug(&s) {
            return s;
        }
    }
    "digest".to_string()
}

fn build_base_slug(project: &str, topic: &str) -> String {
    let raw = if topic == project {
        format!("{project}-digest")
    } else {
        format!("{project}-{topic}")
    };
    slugify_title(&raw, 48)
}

fn allocate_non_colliding_slug(base: &str, date_stamp: &str, occupied: &HashSet<String>) -> String {
    let prefix_max = 48usize.saturating_sub(date_stamp.len() + 7); // "-draft-" + date_stamp
    let prefix = base.chars().take(prefix_max).collect::<String>();
    let prefix = prefix.trim_end_matches('-');
    let first = format!("{prefix}-draft-{date_stamp}");
    if !occupied.contains(&first) && is_valid_slug(&first) {
        return first;
    }
    for i in 2..=999 {
        let suffix = format!("-draft-{date_stamp}-{i}");
        let pmax = 48usize.saturating_sub(suffix.len());
        let p = base.chars().take(pmax).collect::<String>();
        let p = p.trim_end_matches('-');
        let cand = format!("{p}{suffix}");
        if !occupied.contains(&cand) && is_valid_slug(&cand) {
            return cand;
        }
    }
    format!("draft-{date_stamp}")
}

fn dedup_strings<'a, I: IntoIterator<Item = &'a str>>(items: I) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = trimmed
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        if seen.insert(norm) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn dedup_artifacts<'a, I: IntoIterator<Item = &'a Artifact>>(items: I) -> Vec<Artifact> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for a in items {
        let key = format!("{}|{}", a.kind.as_str(), a.reference.trim());
        if seen.insert(key) {
            out.push(a.clone());
        }
    }
    out
}

fn clamp_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

#[allow(clippy::too_many_arguments)]
fn render_consolidation_body(
    project: &str,
    topic: &str,
    cluster: &[&ConsolidationSession],
    summaries: &[String],
    key_decisions: &[String],
    open_questions: &[String],
    next_actions: &[String],
    artifacts: &[Artifact],
) -> String {
    let mut out = String::new();
    out.push_str("> [!info] Consolidation Draft\n");
    out.push_str(&format!(
        "> Automatically synthesized from {} session(s) for `{project}` / `{topic}`.\n",
        cluster.len()
    ));
    out.push_str(
        "> Review in Obsidian, edit as needed, and change `status: draft` to `status: active` to promote.\n\n",
    );

    out.push_str("## Summary\n");
    for s in summaries {
        out.push_str(&format!("- {s}\n"));
    }

    out.push_str("\n## Consolidated Key Decisions\n");
    if key_decisions.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for d in key_decisions {
            out.push_str(&format!("- {d}\n"));
        }
    }

    out.push_str("\n## Open Questions\n");
    if open_questions.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for q in open_questions {
            out.push_str(&format!("- {q}\n"));
        }
    }

    out.push_str("\n## Follow-up Actions\n");
    if next_actions.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for a in next_actions {
            out.push_str(&format!("- [ ] {a}\n"));
        }
    }

    if !artifacts.is_empty() {
        out.push_str("\n## Referenced Artifacts\n");
        for a in artifacts {
            out.push_str(&format!(
                "- [{}] {}: {}\n",
                a.kind.as_str(),
                a.label,
                a.reference
            ));
        }
    }

    out.push_str("\n## Source Sessions\n");
    for s in cluster {
        out.push_str(&format!(
            "- [[{}]] ({}, {}/{}) — {}\n",
            s.note.envelope.id, s.fields.ts, s.fields.user, s.fields.model, s.fields.summary
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etag::compute_etag;
    use serde_json::Map;

    fn make_session(
        id_suffix: &str,
        ts: &str,
        tags: Vec<&str>,
        summary: &str,
        decisions: Vec<&str>,
        questions: Vec<&str>,
    ) -> ConsolidationSession {
        let id = format!("sess-20261225-1000-dick-claude-opus-4-6-{id_suffix}");
        let path = format!("sessions/2026-12/20261225-1000-dick-claude-opus-4-6-{id_suffix}.md");
        let fields = SessionFields {
            ts: ts.to_string(),
            user: "dick".into(),
            model: "claude-opus-4-6".into(),
            client: "claude-code".into(),
            summary: summary.into(),
            key_decisions: decisions.into_iter().map(String::from).collect(),
            artifacts: vec![],
            open_questions: questions.into_iter().map(String::from).collect(),
            next_actions: vec!["Verify in CI".into()],
            transcript_ref: None,
        };
        let env = CommonEnvelope {
            schema_version: 1,
            id,
            doc_type: DocType::Session,
            title: "Session".into(),
            status: DocStatus::Active,
            project: Some("one-mind".into()),
            created_at: ts.into(),
            updated_at: ts.into(),
            revision: 1,
            author: "dick".into(),
            author_model: "claude-opus-4-6".into(),
            tags: tags.into_iter().map(String::from).collect(),
        };
        ConsolidationSession {
            vault: "team".into(),
            path,
            note: ParsedNote {
                envelope: env,
                payload: NotePayload::Session(fields.clone()),
                frontmatter_json: Map::new(),
                unknown_fields: vec![],
                body: String::new(),
                etag: compute_etag(b"x"),
            },
            fields,
        }
    }

    #[test]
    fn groups_deduplicates_and_never_overwrites_curated_notes() {
        let s1 = make_session(
            "aaaa",
            "2026-12-24T10:00:00Z",
            vec!["one-mind", "security"],
            "Designed SOPS+age vault format",
            vec!["Use AES256_GCM with age recipients"],
            vec!["Should rotate auto-commit?"],
        );
        let s2 = make_session(
            "bbbb",
            "2026-12-25T10:00:00Z",
            vec!["one-mind", "security"],
            "Implemented SecretBroker redaction",
            vec![
                "use aes256_gcm with age recipients", // duplicate differing only in case
                "Scrub stdout and stderr in broker",
            ],
            vec!["Should rotate auto-commit?"],
        );
        // Existing human-curated note with the EXACT same base slug `one-mind-security`!
        let existing = vec![ExistingKnowledgeInfo {
            slug: "one-mind-security".into(),
            path: "knowledge/one-mind-security.md".into(),
            status: DocStatus::Active,
            author_model: "human".into(),
            tags: vec!["security".into()],
            sources: vec![],
        }];

        let opts = ConsolidateOptions {
            project_filter: None,
            since: parse_rfc3339_utc("2026-12-20T00:00:00Z").unwrap(),
            until: parse_rfc3339_utc("2026-12-26T00:00:00Z").unwrap(),
            min_sessions: 1,
            actor: "dick".into(),
            model: "onemind-consolidate".into(),
            now_rfc3339: "2026-12-25T15:00:00Z".into(),
            date_stamp: "20261225".into(),
        };

        let plan = plan_consolidation(&[s1, s2], &existing, &opts).unwrap();
        assert_eq!(plan.drafts.len(), 1);
        let d = &plan.drafts[0];
        // Must NOT collide with human-curated `knowledge/one-mind-security.md`!
        assert_ne!(d.slug, "one-mind-security");
        assert_eq!(d.renamed_from.as_deref(), Some("one-mind-security"));
        assert!(d.slug.contains("draft-20261225"));
        assert_eq!(d.sources.len(), 2);
        assert_eq!(d.confidence, KnowledgeConfidence::Medium);
        assert!(d.markdown.contains("status: draft"));
        assert!(
            d.markdown
                .contains("[[sess-20261225-1000-dick-claude-opus-4-6-aaaa]]")
        );
        // Deduplicated decisions: only 2 bullets, not 3
        assert!(d.markdown.contains("Use AES256_GCM with age recipients"));
        assert!(d.markdown.contains("Scrub stdout and stderr in broker"));
        assert!(!d.markdown.contains("use aes256_gcm with age recipients"));
    }
}
