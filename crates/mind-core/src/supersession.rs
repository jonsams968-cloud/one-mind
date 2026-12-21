use crate::MAX_SUPERSESSION_CHAIN;
use crate::error::{ErrorCode, MindError, WarningCode};
use crate::schema::{DocStatus, DocType, NotePayload, ParsedNote, serialize_note};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct SupersessionNode {
    pub id: String,
    pub vault: String,
    pub path: String,
    pub doc_type: DocType,
    pub status: DocStatus,
    pub superseded_by: Option<String>,
    pub superseded_at: Option<String>,
}

/// Validate the existing `superseded_by` graph for cycles or chains > MAX_SUPERSESSION_CHAIN.
pub fn validate_supersession_graph(
    nodes: &[SupersessionNode],
) -> Result<Vec<WarningCode>, MindError> {
    let by_id: HashMap<&str, &SupersessionNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut warnings = Vec::new();
    let mut saw_dangling = false;

    for node in nodes {
        if node.superseded_by.is_none() {
            continue;
        }
        let mut visited = HashSet::new();
        visited.insert(node.id.as_str());
        let mut cur = node.superseded_by.as_deref();
        let mut steps = 0usize;

        while let Some(next_id) = cur {
            steps += 1;
            if steps > MAX_SUPERSESSION_CHAIN || !visited.insert(next_id) {
                return Err(MindError::new(
                    ErrorCode::ESupersessionCycle,
                    format!(
                        "supersession cycle or chain > {MAX_SUPERSESSION_CHAIN} detected starting at '{}'",
                        node.id
                    ),
                )
                .with_hint("fix superseded_by pointers manually in the Vault"));
            }
            match by_id.get(next_id) {
                Some(next_node) => {
                    if next_node.superseded_by.is_none() {
                        if next_node.status != DocStatus::Active {
                            saw_dangling = true;
                        }
                        break;
                    }
                    cur = next_node.superseded_by.as_deref();
                }
                None => {
                    saw_dangling = true;
                    break;
                }
            }
        }
    }

    if saw_dangling {
        warnings.push(WarningCode::WDanglingSupersession);
    }
    Ok(warnings)
}

/// Resolve the terminal active ID of a supersession chain starting at `start_id`.
/// Returns `(terminal_id_if_active, warnings)`.
pub fn resolve_effective_target(
    nodes: &[SupersessionNode],
    start_id: &str,
) -> Result<(Option<String>, Vec<WarningCode>), MindError> {
    let by_id: HashMap<&str, &SupersessionNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut visited = HashSet::new();
    let mut cur_id = start_id;
    let mut steps = 0usize;

    loop {
        if !visited.insert(cur_id) || steps > MAX_SUPERSESSION_CHAIN {
            return Err(MindError::new(
                ErrorCode::ESupersessionCycle,
                format!("supersession cycle detected at '{cur_id}'"),
            ));
        }
        let Some(node) = by_id.get(cur_id) else {
            return Ok((None, vec![WarningCode::WDanglingSupersession]));
        };
        if let Some(next_id) = node.superseded_by.as_deref() {
            steps += 1;
            cur_id = next_id;
        } else if node.status == DocStatus::Active {
            return Ok((Some(node.id.clone()), vec![]));
        } else {
            return Ok((None, vec![WarningCode::WDanglingSupersession]));
        }
    }
}

/// Journal record written to `.onemind/journal/<op-id>.json` before multi-file supersession writes
/// per VAULT_SPEC §3.7 for crash recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupersessionJournal {
    pub op_id: String,
    pub vault: String,
    pub new_adr_id: String,
    pub new_adr_path: String,
    pub new_adr_content: String,
    pub new_adr_etag: String,
    pub updates: Vec<JournalTargetUpdate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalTargetUpdate {
    pub id: String,
    pub path: String,
    pub old_etag: String,
    pub new_content: String,
    pub new_etag: String,
}

/// Prepared update for a superseded target decision.
#[derive(Debug, Clone)]
pub struct PreparedSupersededTarget {
    pub id: String,
    pub path: String,
    pub old_etag: String,
    pub new_content: String,
    pub new_etag: String,
    pub new_revision: u64,
}

/// Validate all supersession targets and prepare their updated Markdown bytes
/// (marking `status: superseded`, `superseded_by`, `superseded_at`, `updated_at`, `revision + 1`).
#[allow(clippy::too_many_arguments)]
pub fn prepare_supersession_targets(
    target_vault: &str,
    new_adr_id: &str,
    decided_at: &str,
    now_rfc3339: &str,
    supersedes_ids: &[String],
    expected_etags: &HashMap<String, String>,
    existing_in_vault: &HashMap<String, (String, ParsedNote)>, // id -> (rel_path, ParsedNote)
    other_vault_ids: &HashMap<String, String>,                 // id -> vault_name
    all_nodes: &[SupersessionNode],
) -> Result<Vec<PreparedSupersededTarget>, MindError> {
    if supersedes_ids.is_empty() {
        return Ok(Vec::new());
    }

    // First validate existing graph has no cycles
    validate_supersession_graph(all_nodes)?;

    // Ensure every superseded ID has an expected_etag
    for sid in supersedes_ids {
        if !expected_etags.contains_key(sid) {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("missing expected_etag for superseded decision '{sid}'"),
            )
            .with_details(json!({ "reason": "missing_expected_etag", "id": sid }))
            .with_hint("provide supersedes_expected_etags for every id in supersedes"));
        }
    }

    let mut etag_mismatches = Vec::new();
    let mut prepared = Vec::new();

    for sid in supersedes_ids {
        let Some((rel_path, note)) = existing_in_vault.get(sid) else {
            if let Some(other_v) = other_vault_ids.get(sid) {
                return Err(MindError::new(
                    ErrorCode::ECrossVaultSupersede,
                    format!(
                        "decision '{sid}' resides in vault '{other_v}', not target vault '{target_vault}'"
                    ),
                )
                .with_hint(format!(
                    "pass vault: \"{other_v}\" to supersede within the same vault"
                )));
            }
            return Err(MindError::new(
                ErrorCode::ENotFound,
                format!("superseded decision '{sid}' not found in vault '{target_vault}'"),
            ));
        };

        if note.envelope.doc_type != DocType::Decision {
            return Err(MindError::new(
                ErrorCode::ESupersessionTargetInvalid,
                format!("target '{sid}' is not a decision"),
            ));
        }

        if note.envelope.status != DocStatus::Active || note.payload.superseded_by().is_some() {
            return Err(MindError::new(
                ErrorCode::ESupersededAlready,
                format!(
                    "decision '{sid}' is already {} and cannot be superseded",
                    note.envelope.status.as_str()
                ),
            )
            .with_hint("read the latest active decision instead"));
        }

        let expected = &expected_etags[sid];
        if note.etag != *expected {
            etag_mismatches.push(json!({
                "id": sid,
                "path": rel_path,
                "expected_etag": expected,
                "current_etag": note.etag,
                "current_revision": note.envelope.revision,
            }));
            continue;
        }

        // Build updated note preserving all other fields & unknown fields
        let mut updated_env = note.envelope.clone();
        updated_env.status = DocStatus::Superseded;
        updated_env.updated_at = now_rfc3339.to_string();
        updated_env.revision += 1;

        let mut updated_payload = note.payload.clone();
        if let NotePayload::Decision(ref mut df) = updated_payload {
            df.superseded_by = Some(new_adr_id.to_string());
            df.superseded_at = Some(decided_at.to_string());
        }

        let new_content = serialize_note(
            &updated_env,
            &updated_payload,
            Some(&note.frontmatter_json),
            &note.body,
        )
        .map_err(|e| MindError::new(ErrorCode::ESchemaInvalid, e.message))?;

        let new_etag = crate::etag::compute_etag(new_content.as_bytes());
        prepared.push(PreparedSupersededTarget {
            id: sid.clone(),
            path: rel_path.clone(),
            old_etag: note.etag.clone(),
            new_content,
            new_etag,
            new_revision: updated_env.revision,
        });
    }

    if !etag_mismatches.is_empty() {
        return Err(MindError::new(
            ErrorCode::EEtagMismatch,
            "one or more superseded decisions changed since they were read",
        )
        .with_details(json!({ "targets": etag_mismatches }))
        .with_hint("re-read target decisions with mind_read and retry"));
    }

    Ok(prepared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cycle_and_dangling() {
        let cyclic = vec![
            SupersessionNode {
                id: "ADR-0001".into(),
                vault: "team".into(),
                path: "decisions/ADR-0001-a.md".into(),
                doc_type: DocType::Decision,
                status: DocStatus::Superseded,
                superseded_by: Some("ADR-0002".into()),
                superseded_at: Some("2026-12-21T10:00:00Z".into()),
            },
            SupersessionNode {
                id: "ADR-0002".into(),
                vault: "team".into(),
                path: "decisions/ADR-0002-b.md".into(),
                doc_type: DocType::Decision,
                status: DocStatus::Superseded,
                superseded_by: Some("ADR-0001".into()),
                superseded_at: Some("2026-12-21T10:01:00Z".into()),
            },
        ];
        assert_eq!(
            validate_supersession_graph(&cyclic).unwrap_err().code,
            ErrorCode::ESupersessionCycle
        );

        let dangling = vec![SupersessionNode {
            id: "ADR-0001".into(),
            vault: "team".into(),
            path: "decisions/ADR-0001-a.md".into(),
            doc_type: DocType::Decision,
            status: DocStatus::Superseded,
            superseded_by: Some("ADR-9999".into()),
            superseded_at: Some("2026-12-21T10:00:00Z".into()),
        }];
        let w = validate_supersession_graph(&dangling).unwrap();
        assert!(w.contains(&WarningCode::WDanglingSupersession));
    }
}
