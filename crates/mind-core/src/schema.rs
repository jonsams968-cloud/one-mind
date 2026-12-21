use crate::error::{ErrorCode, ValidationError};
use crate::etag::compute_etag;
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DocType {
    Goal,
    Decision,
    Handoff,
    Session,
    Knowledge,
}

impl DocType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Goal => "goal",
            Self::Decision => "decision",
            Self::Handoff => "handoff",
            Self::Session => "session",
            Self::Knowledge => "knowledge",
        }
    }

    pub fn dir_prefix(&self) -> &'static str {
        match self {
            Self::Goal => "goals/",
            Self::Decision => "decisions/",
            Self::Handoff => "handoffs/",
            Self::Session => "sessions/",
            Self::Knowledge => "knowledge/",
        }
    }

    pub fn from_dir(rel_path: &str) -> Option<Self> {
        if rel_path.starts_with("goals/") {
            Some(Self::Goal)
        } else if rel_path.starts_with("decisions/") {
            Some(Self::Decision)
        } else if rel_path.starts_with("handoffs/") {
            Some(Self::Handoff)
        } else if rel_path.starts_with("sessions/") {
            Some(Self::Session)
        } else if rel_path.starts_with("knowledge/") {
            Some(Self::Knowledge)
        } else {
            None
        }
    }

    pub fn allowed_status(&self, status: DocStatus) -> bool {
        match self {
            Self::Goal | Self::Decision | Self::Knowledge => true,
            Self::Handoff | Self::Session => {
                matches!(status, DocStatus::Active | DocStatus::Archived)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DocStatus {
    Active,
    Draft,
    Superseded,
    Archived,
}

impl DocStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draft => "draft",
            Self::Superseded => "superseded",
            Self::Archived => "archived",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommonEnvelope {
    pub schema_version: u32,
    pub id: String,
    #[serde(rename = "type")]
    pub doc_type: DocType,
    pub title: String,
    pub status: DocStatus,
    pub project: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub revision: u64,
    pub author: String,
    pub author_model: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MilestoneStatus {
    Done,
    Active,
    Planned,
}

impl MilestoneStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Active => "active",
            Self::Planned => "planned",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Milestone {
    pub id: String,
    pub title: String,
    pub status: MilestoneStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalFields {
    pub north_star: String,
    pub owner: String,
    #[serde(default)]
    pub milestones: Vec<Milestone>,
    #[serde(default)]
    pub non_goals: Vec<String>,
    #[serde(default)]
    pub constraints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alternative {
    pub option: String,
    pub why_rejected: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionFields {
    pub decided_at: String,
    pub deciders: Vec<String>,
    pub decision: String,
    pub context: String,
    pub consequences: String,
    #[serde(default)]
    pub alternatives: Vec<Alternative>,
    #[serde(default)]
    pub supersedes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionPriority {
    P0,
    P1,
    P2,
}

impl ActionPriority {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::P0 => "P0",
            Self::P1 => "P1",
            Self::P2 => "P2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextAction {
    pub id: String,
    pub action: String,
    pub priority: ActionPriority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactKind {
    Pr,
    File,
    Branch,
    Url,
    Other,
}

impl ArtifactKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pr => "pr",
            Self::File => "file",
            Self::Branch => "branch",
            Self::Url => "url",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub label: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub kind: ArtifactKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocker {
    pub id: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffFields {
    pub current_state: String,
    #[serde(default)]
    pub next_actions: Vec<NextAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub blockers: Vec<Blocker>,
    #[serde(default)]
    pub verified: Vec<String>,
    #[serde(default)]
    pub open_questions: Vec<String>,
    #[serde(default)]
    pub session_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TranscriptStore {
    Local,
    S3,
    R2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptRef {
    pub store: TranscriptStore,
    pub uri: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFields {
    pub ts: String,
    pub user: String,
    pub model: String,
    pub client: String,
    pub summary: String,
    #[serde(default)]
    pub key_decisions: Vec<String>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub open_questions: Vec<String>,
    #[serde(default)]
    pub next_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_ref: Option<TranscriptRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KnowledgeConfidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeFields {
    pub slug: String,
    pub summary: String,
    pub confidence: KnowledgeConfidence,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum NotePayload {
    Goal(GoalFields),
    Decision(DecisionFields),
    Handoff(HandoffFields),
    Session(SessionFields),
    Knowledge(KnowledgeFields),
}

impl NotePayload {
    pub fn superseded_by(&self) -> Option<&str> {
        match self {
            Self::Goal(g) => g.superseded_by.as_deref(),
            Self::Decision(d) => d.superseded_by.as_deref(),
            Self::Knowledge(k) => k.superseded_by.as_deref(),
            Self::Handoff(_) | Self::Session(_) => None,
        }
    }

    pub fn superseded_at(&self) -> Option<&str> {
        match self {
            Self::Goal(g) => g.superseded_at.as_deref(),
            Self::Decision(d) => d.superseded_at.as_deref(),
            Self::Knowledge(k) => k.superseded_at.as_deref(),
            Self::Handoff(_) | Self::Session(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedNote {
    pub envelope: CommonEnvelope,
    pub payload: NotePayload,
    pub frontmatter_json: JsonMap<String, JsonValue>,
    pub unknown_fields: Vec<String>,
    pub body: String,
    pub etag: String,
}

/// Split raw UTF-8 markdown into `(yaml_frontmatter_str, body_str)`.
/// Enforces byte-0 `---\n` delimiter and checks for forbidden YAML 1.2 subset features
/// (anchors `&`, aliases `*`, custom tags `!`, duplicate top-level keys).
pub fn split_frontmatter(text: &str) -> Result<(&str, &str), ValidationError> {
    if text.starts_with('\u{feff}') {
        return Err(ValidationError::new(
            ErrorCode::ESchemaInvalid,
            "UTF-8 BOM is forbidden",
        ));
    }
    let rest = text.strip_prefix("---\n").ok_or_else(|| {
        ValidationError::new(
            ErrorCode::ESchemaInvalid,
            "frontmatter must begin at byte 0 with '---\\n'",
        )
    })?;
    // Find closing `---` on its own line
    let mut offset = 0usize;
    let mut closing_start = None;
    let mut body_start = None;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.strip_suffix('\n').unwrap_or(line);
        if trimmed == "---" {
            closing_start = Some(offset);
            body_start = Some(offset + line.len());
            break;
        }
        offset += line.len();
    }
    let (Some(cs), Some(bs)) = (closing_start, body_start) else {
        return Err(ValidationError::new(
            ErrorCode::ESchemaInvalid,
            "unterminated YAML frontmatter (missing closing '---')",
        ));
    };
    let yaml_str = &rest[..cs];
    let body = &rest[bs..];
    Ok((yaml_str, body))
}

/// Check YAML text for forbidden subset constructs (anchors, aliases, custom tags, duplicate top-level keys).
pub fn check_yaml_subset(yaml_str: &str) -> Result<(), ValidationError> {
    let mut top_keys: HashSet<String> = HashSet::new();
    let mut in_block_scalar = false;
    let mut block_indent = 0usize;

    for raw_line in yaml_str.lines() {
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if in_block_scalar {
            if indent > block_indent {
                continue;
            }
            in_block_scalar = false;
        }

        // Top-level key duplicate check
        if indent == 0 && !trimmed.starts_with('-') {
            if let Some(colon_idx) = trimmed.find(':') {
                let key = trimmed[..colon_idx].trim();
                if !key.is_empty() && !top_keys.insert(key.to_string()) {
                    return Err(ValidationError::with_field(
                        ErrorCode::ESchemaInvalid,
                        key,
                        format!("duplicate YAML key '{key}'"),
                    ));
                }
                let after = trimmed[colon_idx + 1..].trim();
                if after == "|"
                    || after == "|-"
                    || after == "|+"
                    || after == ">"
                    || after == ">-"
                    || after == ">+"
                {
                    in_block_scalar = true;
                    block_indent = indent;
                    continue;
                }
                check_yaml_value_tokens(after, key)?;
            }
        } else {
            // Check nested line for anchors/aliases/tags
            let after = if let Some(colon_idx) = trimmed.find(':') {
                let a = trimmed[colon_idx + 1..].trim();
                if a == "|" || a == "|-" || a == "|+" || a == ">" || a == ">-" || a == ">+" {
                    in_block_scalar = true;
                    block_indent = indent;
                    continue;
                }
                a
            } else if let Some(item) = trimmed.strip_prefix("- ") {
                item.trim()
            } else {
                trimmed
            };
            check_yaml_value_tokens(after, "frontmatter")?;
        }
    }
    Ok(())
}

fn check_yaml_value_tokens(val: &str, field: &str) -> Result<(), ValidationError> {
    if val.is_empty() {
        return Ok(());
    }
    // Quoted strings are always safe (e.g. `"*"` for wildcard project)
    if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
        || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
    {
        return Ok(());
    }
    // Unquoted `*` alone is a YAML alias attempt unless quoted; check `&`, `*`, `!`
    if let Some(first) = val.chars().next() {
        if first == '&' {
            return Err(ValidationError::with_field(
                ErrorCode::ESchemaInvalid,
                field,
                "YAML anchors (&) are forbidden",
            ));
        }
        if first == '*' {
            return Err(ValidationError::with_field(
                ErrorCode::ESchemaInvalid,
                field,
                "YAML aliases (*) are forbidden (quote wildcard as \"*\")",
            ));
        }
        if first == '!' {
            return Err(ValidationError::with_field(
                ErrorCode::ESchemaInvalid,
                field,
                "YAML custom tags (!) are forbidden",
            ));
        }
    }
    Ok(())
}

/// Known keys for each note type, used to detect unknown extra fields (W_UNKNOWN_FIELD).
pub fn known_keys_for_type(doc_type: DocType) -> &'static [&'static str] {
    match doc_type {
        DocType::Goal => &[
            "schema_version",
            "id",
            "type",
            "title",
            "status",
            "project",
            "created_at",
            "updated_at",
            "revision",
            "author",
            "author_model",
            "tags",
            "north_star",
            "owner",
            "milestones",
            "non_goals",
            "constraints",
            "superseded_by",
            "superseded_at",
        ],
        DocType::Decision => &[
            "schema_version",
            "id",
            "type",
            "title",
            "status",
            "project",
            "created_at",
            "updated_at",
            "revision",
            "author",
            "author_model",
            "tags",
            "decided_at",
            "deciders",
            "decision",
            "context",
            "consequences",
            "alternatives",
            "supersedes",
            "superseded_by",
            "superseded_at",
        ],
        DocType::Handoff => &[
            "schema_version",
            "id",
            "type",
            "title",
            "status",
            "project",
            "created_at",
            "updated_at",
            "revision",
            "author",
            "author_model",
            "tags",
            "current_state",
            "next_actions",
            "branch",
            "artifacts",
            "blockers",
            "verified",
            "open_questions",
            "session_refs",
        ],
        DocType::Session => &[
            "schema_version",
            "id",
            "type",
            "title",
            "status",
            "project",
            "created_at",
            "updated_at",
            "revision",
            "author",
            "author_model",
            "tags",
            "ts",
            "user",
            "model",
            "client",
            "summary",
            "key_decisions",
            "artifacts",
            "open_questions",
            "next_actions",
            "transcript_ref",
        ],
        DocType::Knowledge => &[
            "schema_version",
            "id",
            "type",
            "title",
            "status",
            "project",
            "created_at",
            "updated_at",
            "revision",
            "author",
            "author_model",
            "tags",
            "slug",
            "summary",
            "confidence",
            "sources",
            "superseded_by",
            "superseded_at",
        ],
    }
}

/// Convert a `serde_yaml::Value` into `serde_json::Value` safely.
pub fn yaml_to_json(v: &serde_yaml::Value) -> Result<JsonValue, ValidationError> {
    serde_json::to_value(v).map_err(|e| {
        ValidationError::new(
            ErrorCode::ESchemaInvalid,
            format!("frontmatter conversion error: {e}"),
        )
    })
}

/// Parse raw bytes into a `ParsedNote` (structural parsing without full semantic validation).
pub fn parse_raw_note(bytes: &[u8]) -> Result<ParsedNote, ValidationError> {
    let text = std::str::from_utf8(bytes).map_err(|e| {
        ValidationError::new(ErrorCode::ESchemaInvalid, format!("invalid UTF-8: {e}"))
    })?;
    let (yaml_str, body) = split_frontmatter(text)?;
    check_yaml_subset(yaml_str)?;

    let yaml_val: serde_yaml::Value = serde_yaml::from_str(yaml_str).map_err(|e| {
        ValidationError::new(ErrorCode::ESchemaInvalid, format!("YAML parse error: {e}"))
    })?;
    let json_val = yaml_to_json(&yaml_val)?;
    let fm_map = json_val.as_object().cloned().ok_or_else(|| {
        ValidationError::new(
            ErrorCode::ESchemaInvalid,
            "frontmatter must be a YAML mapping",
        )
    })?;

    let envelope: CommonEnvelope = serde_json::from_value(JsonValue::Object(fm_map.clone()))
        .map_err(|e| {
            ValidationError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid common envelope: {e}"),
            )
        })?;

    let payload = match envelope.doc_type {
        DocType::Goal => NotePayload::Goal(
            serde_json::from_value(JsonValue::Object(fm_map.clone())).map_err(|e| {
                ValidationError::new(
                    ErrorCode::ESchemaInvalid,
                    format!("invalid goal fields: {e}"),
                )
            })?,
        ),
        DocType::Decision => NotePayload::Decision(
            serde_json::from_value(JsonValue::Object(fm_map.clone())).map_err(|e| {
                ValidationError::new(
                    ErrorCode::ESchemaInvalid,
                    format!("invalid decision fields: {e}"),
                )
            })?,
        ),
        DocType::Handoff => NotePayload::Handoff(
            serde_json::from_value(JsonValue::Object(fm_map.clone())).map_err(|e| {
                ValidationError::new(
                    ErrorCode::ESchemaInvalid,
                    format!("invalid handoff fields: {e}"),
                )
            })?,
        ),
        DocType::Session => NotePayload::Session(
            serde_json::from_value(JsonValue::Object(fm_map.clone())).map_err(|e| {
                ValidationError::new(
                    ErrorCode::ESchemaInvalid,
                    format!("invalid session fields: {e}"),
                )
            })?,
        ),
        DocType::Knowledge => NotePayload::Knowledge(
            serde_json::from_value(JsonValue::Object(fm_map.clone())).map_err(|e| {
                ValidationError::new(
                    ErrorCode::ESchemaInvalid,
                    format!("invalid knowledge fields: {e}"),
                )
            })?,
        ),
    };

    let known: HashSet<&str> = known_keys_for_type(envelope.doc_type)
        .iter()
        .copied()
        .collect();
    let mut unknown_fields: Vec<String> = fm_map
        .keys()
        .filter(|k| !known.contains(k.as_str()))
        .cloned()
        .collect();
    unknown_fields.sort();

    let etag = compute_etag(bytes);

    Ok(ParsedNote {
        envelope,
        payload,
        frontmatter_json: fm_map,
        unknown_fields,
        body: body.to_string(),
        etag,
    })
}

/// Serialize a `ParsedNote` (or constructed envelope + payload + extra fields + body)
/// into canonical UTF-8 Markdown with LF line endings and trailing newline.
pub fn serialize_note(
    envelope: &CommonEnvelope,
    payload: &NotePayload,
    extra_fields: Option<&JsonMap<String, JsonValue>>,
    body: &str,
) -> Result<String, ValidationError> {
    let mut map = serde_yaml::Mapping::new();

    // Common envelope in deterministic canonical order
    insert_yaml(&mut map, "schema_version", &envelope.schema_version)?;
    insert_yaml(&mut map, "id", &envelope.id)?;
    insert_yaml(&mut map, "type", &envelope.doc_type)?;
    insert_yaml(&mut map, "title", &envelope.title)?;
    insert_yaml(&mut map, "status", &envelope.status)?;
    insert_yaml(&mut map, "project", &envelope.project)?;
    insert_yaml(&mut map, "created_at", &envelope.created_at)?;
    insert_yaml(&mut map, "updated_at", &envelope.updated_at)?;
    insert_yaml(&mut map, "revision", &envelope.revision)?;
    insert_yaml(&mut map, "author", &envelope.author)?;
    insert_yaml(&mut map, "author_model", &envelope.author_model)?;
    insert_yaml(&mut map, "tags", &envelope.tags)?;

    match payload {
        NotePayload::Goal(g) => {
            insert_yaml(&mut map, "north_star", &g.north_star)?;
            insert_yaml(&mut map, "owner", &g.owner)?;
            insert_yaml(&mut map, "milestones", &g.milestones)?;
            insert_yaml(&mut map, "non_goals", &g.non_goals)?;
            insert_yaml(&mut map, "constraints", &g.constraints)?;
            if let Some(sb) = &g.superseded_by {
                insert_yaml(&mut map, "superseded_by", sb)?;
            }
            if let Some(sa) = &g.superseded_at {
                insert_yaml(&mut map, "superseded_at", sa)?;
            }
        }
        NotePayload::Decision(d) => {
            insert_yaml(&mut map, "decided_at", &d.decided_at)?;
            insert_yaml(&mut map, "deciders", &d.deciders)?;
            insert_yaml(&mut map, "decision", &d.decision)?;
            insert_yaml(&mut map, "context", &d.context)?;
            insert_yaml(&mut map, "consequences", &d.consequences)?;
            insert_yaml(&mut map, "alternatives", &d.alternatives)?;
            insert_yaml(&mut map, "supersedes", &d.supersedes)?;
            if let Some(sb) = &d.superseded_by {
                insert_yaml(&mut map, "superseded_by", sb)?;
            }
            if let Some(sa) = &d.superseded_at {
                insert_yaml(&mut map, "superseded_at", sa)?;
            }
        }
        NotePayload::Handoff(h) => {
            insert_yaml(&mut map, "current_state", &h.current_state)?;
            insert_yaml(&mut map, "next_actions", &h.next_actions)?;
            if let Some(br) = &h.branch {
                insert_yaml(&mut map, "branch", br)?;
            }
            insert_yaml(&mut map, "artifacts", &h.artifacts)?;
            insert_yaml(&mut map, "blockers", &h.blockers)?;
            insert_yaml(&mut map, "verified", &h.verified)?;
            insert_yaml(&mut map, "open_questions", &h.open_questions)?;
            insert_yaml(&mut map, "session_refs", &h.session_refs)?;
        }
        NotePayload::Session(s) => {
            insert_yaml(&mut map, "ts", &s.ts)?;
            insert_yaml(&mut map, "user", &s.user)?;
            insert_yaml(&mut map, "model", &s.model)?;
            insert_yaml(&mut map, "client", &s.client)?;
            insert_yaml(&mut map, "summary", &s.summary)?;
            insert_yaml(&mut map, "key_decisions", &s.key_decisions)?;
            insert_yaml(&mut map, "artifacts", &s.artifacts)?;
            insert_yaml(&mut map, "open_questions", &s.open_questions)?;
            insert_yaml(&mut map, "next_actions", &s.next_actions)?;
            if let Some(tr) = &s.transcript_ref {
                insert_yaml(&mut map, "transcript_ref", tr)?;
            }
        }
        NotePayload::Knowledge(k) => {
            insert_yaml(&mut map, "slug", &k.slug)?;
            insert_yaml(&mut map, "summary", &k.summary)?;
            insert_yaml(&mut map, "confidence", &k.confidence)?;
            insert_yaml(&mut map, "sources", &k.sources)?;
            if let Some(sb) = &k.superseded_by {
                insert_yaml(&mut map, "superseded_by", sb)?;
            }
            if let Some(sa) = &k.superseded_at {
                insert_yaml(&mut map, "superseded_at", sa)?;
            }
        }
    }

    // Preserve unknown extra fields if provided (forward compatibility)
    if let Some(extras) = extra_fields {
        let known: HashSet<&str> = known_keys_for_type(envelope.doc_type)
            .iter()
            .copied()
            .collect();
        let mut extra_keys: Vec<&String> = extras
            .keys()
            .filter(|k| !known.contains(k.as_str()))
            .collect();
        extra_keys.sort();
        for k in extra_keys {
            if let Some(val) = extras.get(k) {
                insert_yaml(&mut map, k, val)?;
            }
        }
    }

    let yaml_body = serde_yaml::to_string(&serde_yaml::Value::Mapping(map)).map_err(|e| {
        ValidationError::new(
            ErrorCode::ESchemaInvalid,
            format!("YAML serialize error: {e}"),
        )
    })?;

    // Normalize line endings to LF
    let yaml_clean = yaml_body.replace("\r\n", "\n");
    let body_clean = body.replace("\r\n", "\n");

    let mut out = String::with_capacity(yaml_clean.len() + body_clean.len() + 16);
    out.push_str("---\n");
    out.push_str(&yaml_clean);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("---\n");
    if !body_clean.is_empty() {
        if !body_clean.starts_with('\n') {
            out.push('\n');
        }
        out.push_str(&body_clean);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

fn insert_yaml<T: Serialize>(
    map: &mut serde_yaml::Mapping,
    key: &str,
    val: &T,
) -> Result<(), ValidationError> {
    let yv = serde_yaml::to_value(val).map_err(|e| {
        ValidationError::with_field(
            ErrorCode::ESchemaInvalid,
            key,
            format!("YAML value error: {e}"),
        )
    })?;
    map.insert(serde_yaml::Value::String(key.to_string()), yv);
    Ok(())
}

/// Render standard Markdown body for a Session note per VAULT_SPEC §4.4 & MCP_CONTRACT §4.6.
pub fn render_session_body(s: &SessionFields) -> String {
    let mut out = String::new();
    out.push_str("## Summary\n");
    out.push_str(&s.summary);
    out.push_str("\n\n## Key Decisions\n");
    if s.key_decisions.is_empty() {
        out.push_str("- （无）\n");
    } else {
        for item in &s.key_decisions {
            out.push_str("- ");
            out.push_str(item);
            out.push('\n');
        }
    }
    out.push_str("\n## Artifacts\n");
    if s.artifacts.is_empty() {
        out.push_str("- （无）\n");
    } else {
        for a in &s.artifacts {
            out.push_str(&format!(
                "- {} ({}): {}\n",
                a.label,
                a.kind.as_str(),
                a.reference
            ));
        }
    }
    out.push_str("\n## Open Questions\n");
    if s.open_questions.is_empty() {
        out.push_str("- （无）\n");
    } else {
        for q in &s.open_questions {
            out.push_str("- ");
            out.push_str(q);
            out.push('\n');
        }
    }
    out.push_str("\n## Next Actions\n");
    if s.next_actions.is_empty() {
        out.push_str("- （无）\n");
    } else {
        for a in &s.next_actions {
            out.push_str("- ");
            out.push_str(a);
            out.push('\n');
        }
    }
    out
}

/// Render standard Markdown body for an ADR Decision note per VAULT_SPEC §4.2.
pub fn render_decision_body(d: &DecisionFields) -> String {
    let mut out = String::new();
    out.push_str("## Context\n\n");
    out.push_str(&d.context);
    out.push_str("\n\n## Decision\n\n");
    out.push_str(&d.decision);
    out.push_str("\n\n## Consequences\n\n");
    out.push_str(&d.consequences);
    if !d.alternatives.is_empty() {
        out.push_str("\n\n## Alternatives\n\n");
        for alt in &d.alternatives {
            out.push_str(&format!("- **{}**: {}\n", alt.option, alt.why_rejected));
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Render standard Markdown body for a Handoff note.
pub fn render_handoff_body(h: &HandoffFields) -> String {
    let mut out = String::new();
    out.push_str("## Current State\n\n");
    out.push_str(&h.current_state);
    out.push_str("\n\n## Next Actions\n\n");
    if h.next_actions.is_empty() {
        out.push_str("- （无）\n");
    } else {
        for a in &h.next_actions {
            if let Some(owner) = &a.owner {
                out.push_str(&format!(
                    "- [{}] {}: {} (@{})\n",
                    a.priority.as_str(),
                    a.id,
                    a.action,
                    owner
                ));
            } else {
                out.push_str(&format!(
                    "- [{}] {}: {}\n",
                    a.priority.as_str(),
                    a.id,
                    a.action
                ));
            }
        }
    }
    if !h.blockers.is_empty() {
        out.push_str("\n## Blockers\n\n");
        for b in &h.blockers {
            out.push_str(&format!("- {}: {}\n", b.id, b.description));
        }
    }
    out
}
