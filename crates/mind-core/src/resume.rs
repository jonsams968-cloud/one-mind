use crate::error::{ErrorCode, MindError, WarningCode};
use crate::schema::{
    DecisionFields, DocStatus, GoalFields, HandoffFields, KnowledgeConfidence, KnowledgeFields,
    MilestoneStatus, ParsedNote, SessionFields,
};
use crate::tokens::estimate_tokens;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone)]
pub struct VaultDoc<T> {
    pub vault: String,
    pub path: String,
    pub note: ParsedNote,
    pub fields: T,
    /// Optional relevance boost score (e.g. from `focus` matching) within the same tier.
    pub focus_score: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DroppedItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    pub kind: String,
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeSection {
    pub tier: String,
    pub kind: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    pub tokens: usize,
    pub included: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlignOutput {
    pub project: String,
    pub goal: serde_json::Value,
    pub decisions: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_decisions: Option<Vec<serde_json::Value>>,
    pub superseded_excluded: usize,
    pub token_estimate: usize,
    pub truncated: bool,
    pub dropped: Vec<DroppedItem>,
}

/// Build `mind_align` output per MCP_CONTRACT §4.1.
#[allow(clippy::too_many_arguments)]
pub fn build_align(
    project: &str,
    goal: Option<&VaultDoc<GoalFields>>,
    mut active_decisions: Vec<VaultDoc<DecisionFields>>,
    superseded_decisions: Vec<VaultDoc<DecisionFields>>,
    draft_decisions: Vec<VaultDoc<DecisionFields>>,
    max_tokens: usize,
    include_superseded: bool,
    include_drafts: bool,
) -> Result<(AlignOutput, Vec<WarningCode>), MindError> {
    let Some(goal_doc) = goal else {
        return Err(MindError::new(
            ErrorCode::ENotFound,
            format!("no active goal found for project '{project}'"),
        )
        .with_hint(format!("create goals/{project}.md")));
    };

    let mut warnings = Vec::new();
    if !draft_decisions.is_empty() && !include_drafts {
        warnings.push(WarningCode::WDraftExcluded);
    }

    // Sort active decisions by decided_at descending
    active_decisions.sort_by(|a, b| b.fields.decided_at.cmp(&a.fields.decided_at));

    let goal_json = json!({
        "id": goal_doc.note.envelope.id,
        "vault": goal_doc.vault,
        "path": goal_doc.path,
        "title": goal_doc.note.envelope.title,
        "north_star": goal_doc.fields.north_star,
        "owner": goal_doc.fields.owner,
        "milestones": goal_doc.fields.milestones,
        "non_goals": goal_doc.fields.non_goals,
        "constraints": goal_doc.fields.constraints,
        "status": goal_doc.note.envelope.status.as_str(),
        "etag": goal_doc.note.etag,
        "revision": goal_doc.note.envelope.revision,
        "updated_at": goal_doc.note.envelope.updated_at,
    });

    // P0: goal core
    let p0_text = render_goal_p0(&goal_doc.fields);
    let p0_tokens = estimate_tokens(&p0_text);
    if p0_tokens > max_tokens {
        return Err(MindError::new(
            ErrorCode::EBudgetTooSmall,
            "max_tokens is smaller than the P0 goal core",
        )
        .with_hint(format!("raise max_tokens to at least {p0_tokens}"))
        .with_details(json!({ "min_tokens": p0_tokens, "max_tokens": max_tokens })));
    }

    // P1: decisions — drop oldest first if over budget
    let mut kept_decisions: Vec<VaultDoc<DecisionFields>> = active_decisions;
    let mut dropped = Vec::new();
    let mut current_tokens = p0_tokens
        + kept_decisions
            .iter()
            .map(|d| estimate_tokens(&render_decision_entry(d)))
            .sum::<usize>();

    while current_tokens > max_tokens && !kept_decisions.is_empty() {
        let removed = kept_decisions.pop().unwrap();
        let dt = estimate_tokens(&render_decision_entry(&removed));
        current_tokens = current_tokens.saturating_sub(dt);
        dropped.push(DroppedItem {
            tier: None,
            kind: "decision".to_string(),
            id: removed.note.envelope.id,
            reason: "budget".to_string(),
        });
    }

    let mut decisions_json: Vec<serde_json::Value> = kept_decisions
        .iter()
        .map(|d| {
            json!({
                "id": d.note.envelope.id,
                "vault": d.vault,
                "path": d.path,
                "title": d.note.envelope.title,
                "decision": d.fields.decision,
                "decided_at": d.fields.decided_at,
                "deciders": d.fields.deciders,
                "supersedes": d.fields.supersedes,
                "etag": d.note.etag,
                "revision": d.note.envelope.revision,
            })
        })
        .collect();

    let superseded_excluded = if include_superseded {
        for sd in &superseded_decisions {
            decisions_json.push(json!({
                "id": sd.note.envelope.id,
                "vault": sd.vault,
                "path": sd.path,
                "title": sd.note.envelope.title,
                "decision": sd.fields.decision,
                "decided_at": sd.fields.decided_at,
                "deciders": sd.fields.deciders,
                "supersedes": sd.fields.supersedes,
                "status": sd.note.envelope.status.as_str(),
                "superseded_by": sd.fields.superseded_by,
                "superseded": true,
                "etag": sd.note.etag,
                "revision": sd.note.envelope.revision,
            }));
        }
        0
    } else {
        superseded_decisions.len()
    };

    let draft_out = if include_drafts {
        Some(
            draft_decisions
                .iter()
                .map(|d| {
                    json!({
                        "id": d.note.envelope.id,
                        "vault": d.vault,
                        "path": d.path,
                        "title": d.note.envelope.title,
                        "decision": d.fields.decision,
                        "decided_at": d.fields.decided_at,
                        "deciders": d.fields.deciders,
                        "supersedes": d.fields.supersedes,
                        "status": "draft",
                        "etag": d.note.etag,
                        "revision": d.note.envelope.revision,
                    })
                })
                .collect(),
        )
    } else {
        None
    };

    let truncated = !dropped.is_empty();
    Ok((
        AlignOutput {
            project: project.to_string(),
            goal: goal_json,
            decisions: decisions_json,
            draft_decisions: draft_out,
            superseded_excluded,
            token_estimate: current_tokens,
            truncated,
            dropped,
        },
        warnings,
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeHandoffMeta {
    pub id: String,
    pub vault: String,
    pub path: String,
    pub etag: String,
    pub revision: u64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeOutput {
    pub project: String,
    pub pack: String,
    pub sections: Vec<ResumeSection>,
    pub dropped: Vec<DroppedItem>,
    pub tokens_estimate: usize,
    pub max_tokens: usize,
    pub truncated: bool,
    pub handoff: Option<ResumeHandoffMeta>,
    pub generated_at: String,
}

#[allow(clippy::too_many_arguments)]
pub fn build_resume(
    project: &str,
    goal: Option<&VaultDoc<GoalFields>>,
    handoff: Option<&VaultDoc<HandoffFields>>,
    mut active_decisions: Vec<VaultDoc<DecisionFields>>,
    superseded_decisions: Vec<VaultDoc<DecisionFields>>,
    mut sessions: Vec<VaultDoc<SessionFields>>,
    mut knowledge: Vec<VaultDoc<KnowledgeFields>>,
    max_tokens: usize,
    session_limit: usize,
    include_superseded: bool,
    has_drafts: bool,
    generated_at: &str,
) -> Result<(ResumeOutput, Vec<WarningCode>), MindError> {
    let mut warnings = Vec::new();
    if goal.is_none() && handoff.is_none() && active_decisions.is_empty() {
        return Err(MindError::new(
            ErrorCode::ENotFound,
            format!("no goal, handoff, or active decisions found for project '{project}'"),
        )
        .with_hint(format!(
            "create goals/{project}.md or handoffs/{project}.md"
        )));
    }
    if goal.is_none() {
        warnings.push(WarningCode::WNoGoal);
    }
    if handoff.is_none() {
        warnings.push(WarningCode::WNoHandoff);
    }
    if has_drafts {
        warnings.push(WarningCode::WDraftExcluded);
    }

    // Sort within each tier: focus_score desc, then recency desc
    active_decisions.sort_by(|a, b| {
        b.focus_score
            .cmp(&a.focus_score)
            .then_with(|| b.fields.decided_at.cmp(&a.fields.decided_at))
    });
    sessions.sort_by(|a, b| {
        b.focus_score
            .cmp(&a.focus_score)
            .then_with(|| b.fields.ts.cmp(&a.fields.ts))
    });
    sessions.truncate(session_limit);

    // Knowledge: active only, confidence != low prioritized, then focus_score desc, updated_at desc, max 5
    knowledge.retain(|k| k.note.envelope.status == DocStatus::Active);
    knowledge.sort_by(|a, b| {
        let ca = usize::from(a.fields.confidence != KnowledgeConfidence::Low);
        let cb = usize::from(b.fields.confidence != KnowledgeConfidence::Low);
        cb.cmp(&ca)
            .then_with(|| b.focus_score.cmp(&a.focus_score))
            .then_with(|| b.note.envelope.updated_at.cmp(&a.note.envelope.updated_at))
    });
    knowledge.truncate(5);

    // State flags for P1 handoff optional fields
    let mut keep_current_state = handoff.is_some();
    let mut keep_open_questions = handoff.is_some_and(|h| !h.fields.open_questions.is_empty());
    let mut keep_verified = handoff.is_some_and(|h| !h.fields.verified.is_empty());
    let mut keep_artifacts = handoff.is_some_and(|h| !h.fields.artifacts.is_empty());

    let mut kept_decisions = active_decisions;
    let mut kept_sessions = sessions;
    let mut kept_knowledge = knowledge;
    let mut kept_superseded = if include_superseded {
        superseded_decisions
    } else {
        Vec::new()
    };

    // First verify P0 alone fits!
    let p0_only_pack = render_pack(
        project,
        generated_at,
        max_tokens,
        true,
        goal,
        handoff,
        false,
        false,
        false,
        false,
        &[],
        &[],
        &[],
        &[],
    );
    let min_tokens = estimate_tokens(&p0_only_pack);
    if min_tokens > max_tokens {
        return Err(MindError::new(
            ErrorCode::EBudgetTooSmall,
            "max_tokens is smaller than the P0 core sections",
        )
        .with_hint(format!("raise max_tokens to at least {min_tokens}"))
        .with_details(json!({ "min_tokens": min_tokens, "max_tokens": max_tokens })));
    }

    let mut dropped: Vec<DroppedItem> = Vec::new();

    // Helper to estimate full pack under current inclusion state
    let current_estimate = |truncated: bool,
                            keep_cs: bool,
                            keep_oq: bool,
                            keep_ver: bool,
                            keep_art: bool,
                            decs: &[VaultDoc<DecisionFields>],
                            sups: &[VaultDoc<DecisionFields>],
                            sess: &[VaultDoc<SessionFields>],
                            knows: &[VaultDoc<KnowledgeFields>]|
     -> usize {
        let pack = render_pack(
            project,
            generated_at,
            max_tokens,
            truncated,
            goal,
            handoff,
            keep_cs,
            keep_oq,
            keep_ver,
            keep_art,
            decs,
            sups,
            sess,
            knows,
        );
        estimate_tokens(&pack)
    };

    // Trim strictly in MCP_CONTRACT §4.2 order:
    // 0. Non-active superseded notes (if include_superseded)
    // 1. P3: knowledge tail-first
    // 2. P2: sessions oldest-first (tail of sorted list)
    // 3. P1: oldest decisions -> artifacts -> verified -> open_questions -> current_state
    loop {
        let truncated = !dropped.is_empty();
        let est = current_estimate(
            truncated,
            keep_current_state,
            keep_open_questions,
            keep_verified,
            keep_artifacts,
            &kept_decisions,
            &kept_superseded,
            &kept_sessions,
            &kept_knowledge,
        );
        if est <= max_tokens {
            break;
        }

        if let Some(s) = kept_superseded.pop() {
            dropped.push(DroppedItem {
                tier: Some("P3".into()),
                kind: "superseded_decision".into(),
                id: s.note.envelope.id,
                reason: "budget".into(),
            });
        } else if let Some(k) = kept_knowledge.pop() {
            dropped.push(DroppedItem {
                tier: Some("P3".into()),
                kind: "knowledge".into(),
                id: k.note.envelope.id,
                reason: "budget".into(),
            });
        } else if let Some(s) = kept_sessions.pop() {
            dropped.push(DroppedItem {
                tier: Some("P2".into()),
                kind: "session".into(),
                id: s.note.envelope.id,
                reason: "budget".into(),
            });
        } else if let Some(d) = kept_decisions.pop() {
            dropped.push(DroppedItem {
                tier: Some("P1".into()),
                kind: "decision".into(),
                id: d.note.envelope.id,
                reason: "budget".into(),
            });
        } else if keep_artifacts {
            keep_artifacts = false;
            dropped.push(DroppedItem {
                tier: Some("P1".into()),
                kind: "handoff_artifacts".into(),
                id: handoff.unwrap().note.envelope.id.clone(),
                reason: "budget".into(),
            });
        } else if keep_verified {
            keep_verified = false;
            dropped.push(DroppedItem {
                tier: Some("P1".into()),
                kind: "handoff_verified".into(),
                id: handoff.unwrap().note.envelope.id.clone(),
                reason: "budget".into(),
            });
        } else if keep_open_questions {
            keep_open_questions = false;
            dropped.push(DroppedItem {
                tier: Some("P1".into()),
                kind: "handoff_open_questions".into(),
                id: handoff.unwrap().note.envelope.id.clone(),
                reason: "budget".into(),
            });
        } else if keep_current_state {
            keep_current_state = false;
            dropped.push(DroppedItem {
                tier: Some("P1".into()),
                kind: "handoff_current_state".into(),
                id: handoff.unwrap().note.envelope.id.clone(),
                reason: "budget".into(),
            });
        } else {
            // Already verified P0 fits; guard against infinite loop
            break;
        }
    }

    let truncated = !dropped.is_empty();
    let pack = render_pack(
        project,
        generated_at,
        max_tokens,
        truncated,
        goal,
        handoff,
        keep_current_state,
        keep_open_questions,
        keep_verified,
        keep_artifacts,
        &kept_decisions,
        &kept_superseded,
        &kept_sessions,
        &kept_knowledge,
    );
    let tokens_estimate = estimate_tokens(&pack);

    // Build sections metadata matching what is in `pack`
    let mut sections = Vec::new();
    if let Some(g) = goal {
        sections.push(ResumeSection {
            tier: "P0".into(),
            kind: "goal".into(),
            id: g.note.envelope.id.clone(),
            vault: Some(g.vault.clone()),
            tokens: estimate_tokens(&render_goal_p0(&g.fields)),
            included: true,
            reason: None,
        });
    }
    for d in &kept_decisions {
        sections.push(ResumeSection {
            tier: "P1".into(),
            kind: "decision".into(),
            id: d.note.envelope.id.clone(),
            vault: Some(d.vault.clone()),
            tokens: estimate_tokens(&render_decision_entry(d)),
            included: true,
            reason: None,
        });
    }
    if let Some(h) = handoff {
        sections.push(ResumeSection {
            tier: "P0".into(),
            kind: "handoff_core".into(),
            id: h.note.envelope.id.clone(),
            vault: Some(h.vault.clone()),
            tokens: estimate_tokens(&render_handoff_p0(&h.fields)),
            included: true,
            reason: None,
        });
        sections.push(ResumeSection {
            tier: "P1".into(),
            kind: "handoff_details".into(),
            id: h.note.envelope.id.clone(),
            vault: Some(h.vault.clone()),
            tokens: estimate_tokens(&render_handoff_p1(
                &h.fields,
                keep_current_state,
                keep_open_questions,
                keep_verified,
                keep_artifacts,
            )),
            included: keep_current_state || keep_open_questions || keep_verified || keep_artifacts,
            reason: if !keep_current_state {
                Some("budget".into())
            } else {
                None
            },
        });
    }
    for s in &kept_sessions {
        sections.push(ResumeSection {
            tier: "P2".into(),
            kind: "session".into(),
            id: s.note.envelope.id.clone(),
            vault: Some(s.vault.clone()),
            tokens: estimate_tokens(&render_session_entry(s)),
            included: true,
            reason: None,
        });
    }
    for k in &kept_knowledge {
        sections.push(ResumeSection {
            tier: "P3".into(),
            kind: "knowledge".into(),
            id: k.note.envelope.id.clone(),
            vault: Some(k.vault.clone()),
            tokens: estimate_tokens(&render_knowledge_entry(k)),
            included: true,
            reason: None,
        });
    }
    for d in &dropped {
        sections.push(ResumeSection {
            tier: d.tier.clone().unwrap_or_else(|| "P3".into()),
            kind: d.kind.clone(),
            id: d.id.clone(),
            vault: None,
            tokens: 0,
            included: false,
            reason: Some(d.reason.clone()),
        });
    }

    let handoff_meta = handoff.map(|h| ResumeHandoffMeta {
        id: h.note.envelope.id.clone(),
        vault: h.vault.clone(),
        path: h.path.clone(),
        etag: h.note.etag.clone(),
        revision: h.note.envelope.revision,
        updated_at: h.note.envelope.updated_at.clone(),
    });

    Ok((
        ResumeOutput {
            project: project.to_string(),
            pack,
            sections,
            dropped,
            tokens_estimate,
            max_tokens,
            truncated,
            handoff: handoff_meta,
            generated_at: generated_at.to_string(),
        },
        warnings,
    ))
}

fn render_goal_p0(g: &GoalFields) -> String {
    let mut out = String::from("## 1. Goal\n");
    out.push_str(&format!("- north_star: {}\n", g.north_star));
    let active_ms: Vec<String> = g
        .milestones
        .iter()
        .filter(|m| m.status != MilestoneStatus::Done)
        .map(|m| match &m.due {
            Some(due) => format!(
                "{} ({}, due {}) [{}]",
                m.id,
                m.title,
                due,
                m.status.as_str()
            ),
            None => format!("{} ({}) [{}]", m.id, m.title, m.status.as_str()),
        })
        .collect();
    if !active_ms.is_empty() {
        out.push_str(&format!("- active milestones: {}\n", active_ms.join("; ")));
    }
    if !g.non_goals.is_empty() {
        out.push_str(&format!("- non_goals: {}\n", g.non_goals.join("; ")));
    }
    if !g.constraints.is_empty() {
        out.push_str(&format!("- constraints: {}\n", g.constraints.join("; ")));
    }
    out
}

fn render_decision_entry(d: &VaultDoc<DecisionFields>) -> String {
    let mut out = format!("### {} — {}\n", d.note.envelope.id, d.note.envelope.title);
    out.push_str(&format!(
        "- decided_at: {} | decision: {}\n",
        d.fields.decided_at, d.fields.decision
    ));
    if !d.fields.supersedes.is_empty() {
        out.push_str(&format!(
            "- supersedes: {}\n",
            d.fields.supersedes.join(", ")
        ));
    }
    out
}

fn render_handoff_p0(h: &HandoffFields) -> String {
    let mut out = String::new();
    if !h.blockers.is_empty() {
        let items: Vec<String> = h
            .blockers
            .iter()
            .map(|b| format!("{}: {}", b.id, b.description))
            .collect();
        out.push_str(&format!("- blockers: {}\n", items.join("; ")));
    }
    if !h.next_actions.is_empty() {
        let items: Vec<String> = h
            .next_actions
            .iter()
            .map(|a| format!("[{}] {}: {}", a.priority.as_str(), a.id, a.action))
            .collect();
        out.push_str(&format!("- next_actions: {}\n", items.join("; ")));
    }
    out
}

fn render_handoff_p1(
    h: &HandoffFields,
    keep_cs: bool,
    keep_oq: bool,
    keep_ver: bool,
    keep_art: bool,
) -> String {
    let mut out = String::new();
    if keep_cs {
        out.push_str(&format!("- current_state: {}\n", h.current_state));
    } else {
        out.push_str("- current_state: (omitted)\n");
    }
    if let Some(br) = &h.branch {
        out.push_str(&format!("- branch: {br}\n"));
    }
    if keep_ver && !h.verified.is_empty() {
        out.push_str(&format!("- verified: {}\n", h.verified.join("; ")));
    }
    if keep_art && !h.artifacts.is_empty() {
        let items: Vec<String> = h
            .artifacts
            .iter()
            .map(|a| format!("{} ({})", a.label, a.reference))
            .collect();
        out.push_str(&format!("- artifacts: {}\n", items.join("; ")));
    }
    if keep_oq && !h.open_questions.is_empty() {
        out.push_str(&format!(
            "- open_questions: {}\n",
            h.open_questions.join("; ")
        ));
    }
    out
}

fn render_session_entry(s: &VaultDoc<SessionFields>) -> String {
    let mut out = format!(
        "### {} ({}, {}/{})\n",
        s.note.envelope.id, s.fields.ts, s.fields.user, s.fields.model
    );
    out.push_str(&format!("- summary: {}\n", s.fields.summary));
    if !s.fields.key_decisions.is_empty() {
        out.push_str(&format!(
            "- key_decisions: {}\n",
            s.fields.key_decisions.join("; ")
        ));
    }
    if !s.fields.next_actions.is_empty() {
        out.push_str(&format!(
            "- next_actions: {}\n",
            s.fields.next_actions.join("; ")
        ));
    }
    out
}

fn render_knowledge_entry(k: &VaultDoc<KnowledgeFields>) -> String {
    format!(
        "### {} — {}\n- summary: {}\n",
        k.note.envelope.id, k.note.envelope.title, k.fields.summary
    )
}

#[allow(clippy::too_many_arguments)]
fn render_pack(
    project: &str,
    generated_at: &str,
    max_tokens: usize,
    truncated: bool,
    goal: Option<&VaultDoc<GoalFields>>,
    handoff: Option<&VaultDoc<HandoffFields>>,
    keep_cs: bool,
    keep_oq: bool,
    keep_ver: bool,
    keep_art: bool,
    decisions: &[VaultDoc<DecisionFields>],
    superseded_decisions: &[VaultDoc<DecisionFields>],
    sessions: &[VaultDoc<SessionFields>],
    knowledge: &[VaultDoc<KnowledgeFields>],
) -> String {
    let mut body = String::new();
    if let Some(g) = goal {
        body.push('\n');
        body.push_str(&render_goal_p0(&g.fields));
    }
    if !decisions.is_empty() {
        body.push_str("\n## 2. Active Decisions\n");
        for d in decisions {
            body.push_str(&render_decision_entry(d));
        }
    }
    if let Some(h) = handoff {
        body.push_str("\n## 3. Current Handoff\n");
        body.push_str(&render_handoff_p1(
            &h.fields, keep_cs, keep_oq, keep_ver, keep_art,
        ));
        body.push_str(&render_handoff_p0(&h.fields));
    }
    if !sessions.is_empty() {
        body.push_str("\n## 4. Recent Sessions\n");
        for s in sessions {
            body.push_str(&render_session_entry(s));
        }
    }
    if !knowledge.is_empty() {
        body.push_str("\n## 5. Related Knowledge\n");
        for k in knowledge {
            body.push_str(&render_knowledge_entry(k));
        }
    }
    if !superseded_decisions.is_empty() {
        body.push_str("\n## Superseded Decisions (Non-Active)\n");
        for sd in superseded_decisions {
            body.push_str(&format!(
                "- {} (superseded_by: {}): {}\n",
                sd.note.envelope.id,
                sd.fields.superseded_by.as_deref().unwrap_or("unknown"),
                sd.note.envelope.title
            ));
        }
    }

    // Two-pass header so `tokens: <est>/<max_tokens>` reflects exact final token count
    let make_header = |tok: usize| {
        format!(
            "# Resume: {project}\n> generated_at: {generated_at} | tokens: {tok}/{max_tokens} | truncated: {truncated}\n"
        )
    };
    let approx = estimate_tokens(&make_header(max_tokens)) + estimate_tokens(&body);
    let mut full = make_header(approx);
    full.push_str(&body);
    let exact = estimate_tokens(&full);
    let mut final_out = make_header(exact);
    final_out.push_str(&body);
    final_out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{
        ActionPriority, CommonEnvelope, DocType, Milestone, NextAction, NotePayload,
    };

    fn dummy_goal() -> VaultDoc<GoalFields> {
        let fields = GoalFields {
            north_star: "让任意模型在 3 秒内续跑".into(),
            owner: "dick".into(),
            milestones: vec![Milestone {
                id: "M1".into(),
                title: "Rust MVP".into(),
                status: MilestoneStatus::Active,
                due: None,
            }],
            non_goals: vec!["No RPC".into()],
            constraints: vec!["Fast".into()],
            superseded_by: None,
            superseded_at: None,
        };
        VaultDoc {
            vault: "team".into(),
            path: "goals/one-mind.md".into(),
            note: ParsedNote {
                envelope: CommonEnvelope {
                    schema_version: 1,
                    id: "goal-one-mind".into(),
                    doc_type: DocType::Goal,
                    title: "One-Mind".into(),
                    status: DocStatus::Active,
                    project: Some("one-mind".into()),
                    created_at: "2026-12-21T00:00:00Z".into(),
                    updated_at: "2026-12-21T00:00:00Z".into(),
                    revision: 1,
                    author: "dick".into(),
                    author_model: "claude-opus-4-6".into(),
                    tags: vec![],
                },
                payload: NotePayload::Goal(fields.clone()),
                frontmatter_json: Default::default(),
                unknown_fields: vec![],
                body: String::new(),
                etag: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .into(),
            },
            fields,
            focus_score: 0,
        }
    }

    fn dummy_handoff() -> VaultDoc<HandoffFields> {
        let fields = HandoffFields {
            current_state: "Implemented mind-core and passing unit tests.".into(),
            next_actions: vec![NextAction {
                id: "N1".into(),
                action: "Implement mind-index".into(),
                priority: ActionPriority::P0,
                owner: Some("dick".into()),
            }],
            branch: Some("main".into()),
            artifacts: vec![],
            blockers: vec![],
            verified: vec!["cargo test green".into()],
            open_questions: vec![],
            session_refs: vec![],
        };
        VaultDoc {
            vault: "proj".into(),
            path: "handoffs/one-mind.md".into(),
            note: ParsedNote {
                envelope: CommonEnvelope {
                    schema_version: 1,
                    id: "handoff-one-mind".into(),
                    doc_type: DocType::Handoff,
                    title: "Handoff".into(),
                    status: DocStatus::Active,
                    project: Some("one-mind".into()),
                    created_at: "2026-12-21T00:00:00Z".into(),
                    updated_at: "2026-12-21T00:00:00Z".into(),
                    revision: 1,
                    author: "dick".into(),
                    author_model: "claude-opus-4-6".into(),
                    tags: vec![],
                },
                payload: NotePayload::Handoff(fields.clone()),
                frontmatter_json: Default::default(),
                unknown_fields: vec![],
                body: String::new(),
                etag: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .into(),
            },
            fields,
            focus_score: 0,
        }
    }

    #[test]
    fn resume_budget_and_p0_guard() {
        let g = dummy_goal();
        let h = dummy_handoff();
        let (out, warnings) = build_resume(
            "one-mind",
            Some(&g),
            Some(&h),
            vec![],
            vec![],
            vec![],
            vec![],
            2000,
            5,
            false,
            false,
            "2026-12-21T10:00:00Z",
        )
        .unwrap();
        assert!(warnings.is_empty());
        assert!(!out.truncated);
        assert_eq!(out.tokens_estimate, estimate_tokens(&out.pack));
        assert!(out.tokens_estimate <= 2000);

        // Tiny budget fails with E_BUDGET_TOO_SMALL and exact min_tokens
        let err = build_resume(
            "one-mind",
            Some(&g),
            Some(&h),
            vec![],
            vec![],
            vec![],
            vec![],
            10,
            5,
            false,
            false,
            "2026-12-21T10:00:00Z",
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::EBudgetTooSmall);
        assert!(err.details["min_tokens"].as_u64().unwrap() > 10);
    }
}
