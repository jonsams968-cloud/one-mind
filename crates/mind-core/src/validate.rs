use crate::error::{ErrorCode, ValidationError, WarningCode};
use crate::id::{
    expected_session_stem, is_valid_action_or_blocker_id, is_valid_client, is_valid_date,
    is_valid_milestone_id, is_valid_model_slug, is_valid_sha256_hex, is_valid_shortid,
    is_valid_slug, is_valid_tag, is_valid_user_slug, parse_adr_number, parse_rfc3339_utc,
    session_ts_parts,
};
use crate::schema::{DocStatus, DocType, NotePayload, ParsedNote, parse_raw_note};
use crate::{SCHEMA_VERSION, SESSION_MAX_BODY_BYTES, SESSION_MAX_BYTES};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct LenientParse {
    pub note: ParsedNote,
    pub errors: Vec<ValidationError>,
    pub warnings: Vec<WarningCode>,
}

/// Strict validator entry point per VAULT_SPEC §5:
/// `mind-core::validate::validate_note(path, bytes) -> Result<ParsedNote, Vec<ValidationError>>`
pub fn validate_note(rel_path: &str, bytes: &[u8]) -> Result<ParsedNote, Vec<ValidationError>> {
    let mut errors = Vec::new();
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => {
            return Err(vec![ValidationError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid UTF-8: {e}"),
            )]);
        }
    };

    if text.contains("\r\n") {
        errors.push(ValidationError::new(
            ErrorCode::ESchemaInvalid,
            "CRLF line endings are forbidden; use LF",
        ));
    }
    if !text.ends_with('\n') {
        errors.push(ValidationError::new(
            ErrorCode::ESchemaInvalid,
            "file must end with a trailing LF newline",
        ));
    }

    let note = match parse_raw_note(bytes) {
        Ok(n) => n,
        Err(e) => {
            errors.push(e);
            return Err(errors);
        }
    };

    validate_parsed_note(rel_path, bytes.len(), &note, &mut errors);

    if errors.is_empty() {
        Ok(note)
    } else {
        Err(errors)
    }
}

/// Read-path fault-tolerant parser: returns the parsed note (if structurally parseable)
/// along with any semantic validation errors and warnings.
pub fn parse_note_lenient(
    rel_path: &str,
    bytes: &[u8],
) -> Result<LenientParse, Vec<ValidationError>> {
    let note = parse_raw_note(bytes).map_err(|e| vec![e])?;
    let mut errors = Vec::new();
    validate_parsed_note(rel_path, bytes.len(), &note, &mut errors);
    let mut warnings = Vec::new();
    if !note.unknown_fields.is_empty() {
        warnings.push(WarningCode::WUnknownField);
    }
    Ok(LenientParse {
        note,
        errors,
        warnings,
    })
}

fn validate_parsed_note(
    rel_path: &str,
    total_bytes: usize,
    note: &ParsedNote,
    errors: &mut Vec<ValidationError>,
) {
    let env = &note.envelope;

    if env.schema_version != SCHEMA_VERSION {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "schema_version",
            format!("expected {SCHEMA_VERSION}, got {}", env.schema_version),
        ));
    }

    let title_chars = env.title.chars().count();
    if title_chars == 0 || title_chars > 200 {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "title",
            "title must be 1..=200 chars",
        ));
    }

    if !env.doc_type.allowed_status(env.status) {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "status",
            format!(
                "status '{}' is not allowed for type '{}'",
                env.status.as_str(),
                env.doc_type.as_str()
            ),
        ));
    }

    // Directory <-> type correspondence
    match DocType::from_dir(rel_path) {
        Some(expected_type) if expected_type != env.doc_type => {
            errors.push(ValidationError::with_field(
                ErrorCode::EFilenameIdMismatch,
                "type",
                format!(
                    "path '{}' implies type '{}', but frontmatter has '{}'",
                    rel_path,
                    expected_type.as_str(),
                    env.doc_type.as_str()
                ),
            ));
        }
        None => {
            errors.push(ValidationError::with_field(
                ErrorCode::ESchemaInvalid,
                "path",
                format!("path '{rel_path}' is outside standard Vault note directories"),
            ));
        }
        _ => {}
    }

    // Project field rules
    match env.doc_type {
        DocType::Goal | DocType::Handoff | DocType::Session => match env.project.as_deref() {
            Some(p) if is_valid_slug(p) => {}
            _ => errors.push(ValidationError::with_field(
                ErrorCode::ESchemaInvalid,
                "project",
                "project must be a valid non-wildcard slug",
            )),
        },
        DocType::Decision => match env.project.as_deref() {
            Some("*") => {}
            Some(p) if is_valid_slug(p) => {}
            _ => errors.push(ValidationError::with_field(
                ErrorCode::ESchemaInvalid,
                "project",
                "decision project must be a valid slug or '*'",
            )),
        },
        DocType::Knowledge => match env.project.as_deref() {
            None | Some("*") => {}
            Some(p) if is_valid_slug(p) => {}
            _ => errors.push(ValidationError::with_field(
                ErrorCode::ESchemaInvalid,
                "project",
                "knowledge project must be a valid slug, '*', or null",
            )),
        },
    }

    // Timestamps
    let created = parse_rfc3339_utc(&env.created_at);
    if created.is_none() {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "created_at",
            "must be RFC 3339 UTC second precision",
        ));
    }
    let updated = parse_rfc3339_utc(&env.updated_at);
    if updated.is_none() {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "updated_at",
            "must be RFC 3339 UTC second precision",
        ));
    }
    if let (Some(c), Some(u)) = (created, updated)
        && u < c
    {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "updated_at",
            "updated_at must be >= created_at",
        ));
    }

    if env.revision < 1 {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "revision",
            "revision must be >= 1",
        ));
    }

    if !is_valid_user_slug(&env.author) {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "author",
            "invalid user slug",
        ));
    }

    if !is_valid_model_slug(&env.author_model) {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "author_model",
            "invalid model slug",
        ));
    }

    if env.tags.len() > 20 {
        errors.push(ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            "tags",
            "at most 20 tags allowed",
        ));
    }
    for tag in &env.tags {
        if !is_valid_tag(tag) {
            errors.push(ValidationError::with_field(
                ErrorCode::ESchemaInvalid,
                "tags",
                format!("invalid tag '{tag}'"),
            ));
        }
    }

    // Supersession fields check for status == superseded
    if env.status == DocStatus::Superseded
        && (note.payload.superseded_by().is_none() || note.payload.superseded_at().is_none())
    {
        errors.push(ValidationError::with_field(
            ErrorCode::EMissingSupersededBy,
            "superseded_by",
            "superseded document must specify both superseded_by and superseded_at",
        ));
    }

    // Type-specific & filename<->ID validations
    match &note.payload {
        NotePayload::Goal(g) => {
            if let Some(proj) = env.project.as_deref() {
                let expected_id = format!("goal-{proj}");
                let expected_path = format!("goals/{proj}.md");
                if env.id != expected_id || rel_path != expected_path {
                    errors.push(ValidationError::with_field(
                        ErrorCode::EFilenameIdMismatch,
                        "id",
                        format!("expected id '{expected_id}' at '{expected_path}'"),
                    ));
                }
            }
            let ns_len = g.north_star.chars().count();
            if ns_len == 0 || ns_len > 280 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "north_star",
                    "north_star must be 1..=280 chars",
                ));
            }
            if !is_valid_user_slug(&g.owner) {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "owner",
                    "invalid owner user slug",
                ));
            }
            let mut m_ids = HashSet::new();
            for m in &g.milestones {
                if !is_valid_milestone_id(&m.id) || !m_ids.insert(&m.id) {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "milestones",
                        format!("invalid or duplicate milestone id '{}'", m.id),
                    ));
                }
                if m.title.is_empty() || m.title.chars().count() > 120 {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "milestones",
                        "milestone title must be 1..=120 chars",
                    ));
                }
                if let Some(due) = &m.due
                    && !is_valid_date(due)
                {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "milestones.due",
                        "due date must be YYYY-MM-DD",
                    ));
                }
            }
            for ng in &g.non_goals {
                if ng.chars().count() > 280 {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "non_goals",
                        "non_goal entry exceeds 280 chars",
                    ));
                }
            }
            for c in &g.constraints {
                if c.chars().count() > 280 {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "constraints",
                        "constraint entry exceeds 280 chars",
                    ));
                }
            }
        }
        NotePayload::Decision(d) => {
            if parse_adr_number(&env.id).is_none() {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "id",
                    "decision id must match ADR-NNNN (0001..9999)",
                ));
            }
            // Filename must be decisions/<id>-<slug>.md
            let fname = rel_path.strip_prefix("decisions/").unwrap_or("");
            let valid_fname = fname
                .strip_suffix(".md")
                .and_then(|stem| stem.strip_prefix(&format!("{}-", env.id)))
                .is_some_and(is_valid_slug);
            if !valid_fname {
                errors.push(ValidationError::with_field(
                    ErrorCode::EFilenameIdMismatch,
                    "path",
                    format!(
                        "decision filename '{rel_path}' must be decisions/{}-<slug>.md",
                        env.id
                    ),
                ));
            }
            let decided = parse_rfc3339_utc(&d.decided_at);
            if decided.is_none() {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "decided_at",
                    "must be RFC 3339 UTC second precision",
                ));
            }
            if d.deciders.is_empty() || d.deciders.len() > 20 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "deciders",
                    "deciders must have 1..=20 user slugs",
                ));
            }
            for dec in &d.deciders {
                if !is_valid_user_slug(dec) {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "deciders",
                        format!("invalid decider slug '{dec}'"),
                    ));
                }
            }
            let dec_len = d.decision.chars().count();
            if dec_len == 0 || dec_len > 1000 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "decision",
                    "decision must be 1..=1000 chars",
                ));
            }
            let ctx_len = d.context.chars().count();
            if ctx_len == 0 || ctx_len > 8000 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "context",
                    "context must be 1..=8000 chars",
                ));
            }
            let con_len = d.consequences.chars().count();
            if con_len == 0 || con_len > 8000 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "consequences",
                    "consequences must be 1..=8000 chars",
                ));
            }
            if d.alternatives.len() > 20 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "alternatives",
                    "at most 20 alternatives allowed",
                ));
            }
            for alt in &d.alternatives {
                if alt.option.is_empty()
                    || alt.option.chars().count() > 500
                    || alt.why_rejected.is_empty()
                    || alt.why_rejected.chars().count() > 1000
                {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "alternatives",
                        "alternative option/why_rejected out of bounds",
                    ));
                }
            }
            if d.supersedes.len() > 20 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "supersedes",
                    "at most 20 supersedes entries allowed",
                ));
            }
            for s_id in &d.supersedes {
                if parse_adr_number(s_id).is_none() {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESupersessionTargetInvalid,
                        "supersedes",
                        format!("invalid ADR id '{s_id}'"),
                    ));
                }
            }
            if let Some(sb) = &d.superseded_by
                && parse_adr_number(sb).is_none()
            {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "superseded_by",
                    format!("invalid ADR id '{sb}'"),
                ));
            }
            if let Some(sa) = &d.superseded_at {
                match parse_rfc3339_utc(sa) {
                    None => errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "superseded_at",
                        "invalid RFC 3339 UTC timestamp",
                    )),
                    Some(sa_dt) => {
                        if let Some(dec_dt) = decided
                            && sa_dt < dec_dt
                        {
                            errors.push(ValidationError::with_field(
                                ErrorCode::ESchemaInvalid,
                                "superseded_at",
                                "superseded_at must be >= decided_at",
                            ));
                        }
                    }
                }
            }
        }
        NotePayload::Handoff(h) => {
            if let Some(proj) = env.project.as_deref() {
                let expected_id = format!("handoff-{proj}");
                let expected_path = format!("handoffs/{proj}.md");
                if env.id != expected_id || rel_path != expected_path {
                    errors.push(ValidationError::with_field(
                        ErrorCode::EFilenameIdMismatch,
                        "id",
                        format!("expected id '{expected_id}' at '{expected_path}'"),
                    ));
                }
            }
            let cs_len = h.current_state.chars().count();
            if cs_len == 0 || cs_len > 4000 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "current_state",
                    "current_state must be 1..=4000 chars",
                ));
            }
            if h.next_actions.len() > 20 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "next_actions",
                    "at most 20 next_actions allowed",
                ));
            }
            let mut a_ids = HashSet::new();
            for a in &h.next_actions {
                if !is_valid_action_or_blocker_id(&a.id) || !a_ids.insert(&a.id) {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "next_actions",
                        format!("invalid or duplicate next_action id '{}'", a.id),
                    ));
                }
                if a.action.is_empty() || a.action.chars().count() > 500 {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "next_actions",
                        "action must be 1..=500 chars",
                    ));
                }
                if let Some(owner) = &a.owner
                    && !is_valid_user_slug(owner)
                {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "next_actions.owner",
                        "invalid user slug",
                    ));
                }
            }
            if h.blockers.len() > 20 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "blockers",
                    "at most 20 blockers allowed",
                ));
            }
            let mut b_ids = HashSet::new();
            for b in &h.blockers {
                if !is_valid_action_or_blocker_id(&b.id) || !b_ids.insert(&b.id) {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "blockers",
                        format!("invalid or duplicate blocker id '{}'", b.id),
                    ));
                }
                if b.description.is_empty() || b.description.chars().count() > 500 {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "blockers",
                        "blocker description must be 1..=500 chars",
                    ));
                }
                if let Some(owner) = &b.owner
                    && !is_valid_user_slug(owner)
                {
                    errors.push(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        "blockers.owner",
                        "invalid user slug",
                    ));
                }
            }
            if let Some(br) = &h.branch
                && (br.is_empty() || br.chars().count() > 200)
            {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "branch",
                    "branch must be 1..=200 chars",
                ));
            }
            if h.artifacts.len() > 50
                || h.verified.len() > 50
                || h.open_questions.len() > 50
                || h.session_refs.len() > 20
            {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "handoff",
                    "array length limit exceeded",
                ));
            }
        }
        NotePayload::Session(s) => {
            if total_bytes > SESSION_MAX_BYTES || note.body.len() > SESSION_MAX_BODY_BYTES {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESessionTooLarge,
                    "session",
                    format!(
                        "session exceeds lightweight limits (bytes={total_bytes}/{SESSION_MAX_BYTES}, body={}/{SESSION_MAX_BODY_BYTES})",
                        note.body.len()
                    ),
                ));
            }
            if !is_valid_user_slug(&s.user) {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "user",
                    "invalid user slug",
                ));
            }
            if !is_valid_model_slug(&s.model) {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "model",
                    "invalid model slug",
                ));
            }
            if !is_valid_client(&s.client) {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "client",
                    "invalid client identifier",
                ));
            }
            let sum_len = s.summary.chars().count();
            if sum_len == 0 || sum_len > 500 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "summary",
                    "summary must be 1..=500 chars",
                ));
            }
            if let Some((ym, _)) = session_ts_parts(&s.ts) {
                // Verify id and path match <YYYY-MM>/<ts>-<user>-<model>-<shortid>.md
                let shortid_from_id = env.id.rsplit('-').next().unwrap_or("");
                if !is_valid_shortid(shortid_from_id) {
                    errors.push(ValidationError::with_field(
                        ErrorCode::EFilenameIdMismatch,
                        "id",
                        "session id must end with 4-hex shortid",
                    ));
                } else if let Some(expected_stem) =
                    expected_session_stem(&s.ts, &s.user, &s.model, shortid_from_id)
                {
                    let expected_id = format!("sess-{expected_stem}");
                    let expected_path = format!("sessions/{ym}/{expected_stem}.md");
                    if env.id != expected_id || rel_path != expected_path {
                        errors.push(ValidationError::with_field(
                            ErrorCode::EFilenameIdMismatch,
                            "path",
                            format!(
                                "session path/id mismatch: expected id '{expected_id}' at '{expected_path}'"
                            ),
                        ));
                    }
                }
            } else {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "ts",
                    "ts must be RFC 3339 UTC second precision",
                ));
            }
            if let Some(tr) = &s.transcript_ref
                && !is_valid_sha256_hex(&tr.sha256)
            {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "transcript_ref.sha256",
                    "invalid sha256 hex",
                ));
            }
        }
        NotePayload::Knowledge(k) => {
            if !is_valid_slug(&k.slug) {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "slug",
                    "invalid knowledge slug",
                ));
            } else {
                let expected_id = format!("know-{}", k.slug);
                let expected_path = format!("knowledge/{}.md", k.slug);
                if env.id != expected_id || rel_path != expected_path {
                    errors.push(ValidationError::with_field(
                        ErrorCode::EFilenameIdMismatch,
                        "id",
                        format!("expected id '{expected_id}' at '{expected_path}'"),
                    ));
                }
            }
            let sum_len = k.summary.chars().count();
            if sum_len == 0 || sum_len > 300 {
                errors.push(ValidationError::with_field(
                    ErrorCode::ESchemaInvalid,
                    "summary",
                    "knowledge summary must be 1..=300 chars",
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_GOAL: &str = "---\nschema_version: 1\nid: goal-one-mind\ntype: goal\ntitle: One-Mind Goal\nstatus: active\nproject: one-mind\ncreated_at: 2026-12-21T09:58:49Z\nupdated_at: 2026-12-21T09:58:49Z\nrevision: 1\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: [one-mind, m0]\nnorth_star: 3-second cross-model resume.\nowner: dick\nmilestones:\n  - id: M0\n    title: Spec Freeze\n    status: done\n    due: 2026-12-24\nnon_goals:\n  - No RPC\nconstraints:\n  - Fast\n---\n\nSee [[ADR-0001]].\n";

    #[test]
    fn validates_good_goal_and_rejects_bad_filename() {
        let note = validate_note("goals/one-mind.md", VALID_GOAL.as_bytes()).unwrap();
        assert_eq!(note.envelope.id, "goal-one-mind");

        let errs = validate_note("goals/other.md", VALID_GOAL.as_bytes()).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.code == ErrorCode::EFilenameIdMismatch)
        );
    }

    #[test]
    fn rejects_yaml_anchors_and_duplicate_keys() {
        let with_anchor = VALID_GOAL.replace("owner: dick", "owner: &a dick");
        let errs = validate_note("goals/one-mind.md", with_anchor.as_bytes()).unwrap_err();
        assert!(errs.iter().any(|e| e.code == ErrorCode::ESchemaInvalid));

        let with_dup = "---\nschema_version: 1\nid: goal-one-mind\nid: goal-one-mind\n---\n";
        let errs = validate_note("goals/one-mind.md", with_dup.as_bytes()).unwrap_err();
        assert!(errs.iter().any(|e| e.code == ErrorCode::ESchemaInvalid));
    }

    #[test]
    fn preserves_unknown_fields_with_warning() {
        let with_extra = VALID_GOAL.replace("owner: dick", "owner: dick\ncustom_ext: hello");
        let parsed = parse_note_lenient("goals/one-mind.md", with_extra.as_bytes()).unwrap();
        assert!(parsed.errors.is_empty());
        assert_eq!(parsed.note.unknown_fields, vec!["custom_ext"]);
        assert!(parsed.warnings.contains(&WarningCode::WUnknownField));
    }
}
