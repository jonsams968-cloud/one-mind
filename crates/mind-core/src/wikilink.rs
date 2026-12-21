use crate::id::has_known_id_prefix;
use crate::schema::{NotePayload, ParsedNote};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedLink {
    pub raw: String,
    pub target: String,
    pub explicit_vault: Option<String>,
    pub clean_target: String,
    pub from_field: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLink {
    pub raw: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    pub status: String, // "resolved" | "unresolved"
}

fn wikilink_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[\[([^\[\]\n]+)\]\]").unwrap())
}

/// Extract `[[Wikilinks]]` from CommonMark body per VAULT_SPEC §3.6:
/// supports `[[target]]`, `[[target|alias]]`, `[[target#heading]]`, `[[target#^block]]`.
pub fn extract_body_links(body: &str, mounted_vaults: &HashSet<String>) -> Vec<ExtractedLink> {
    let mut out = Vec::new();
    for caps in wikilink_re().captures_iter(body) {
        let raw = caps.get(0).unwrap().as_str().to_string();
        let inner = caps.get(1).unwrap().as_str().trim();
        if inner.is_empty() {
            continue;
        }
        // Strip alias `|...` then heading/block `#...`
        let before_alias = inner.split('|').next().unwrap_or("").trim();
        let target = before_alias.split('#').next().unwrap_or("").trim();
        if target.is_empty() {
            continue;
        }
        let (explicit_vault, clean_target) = parse_vault_prefix(target, mounted_vaults);
        out.push(ExtractedLink {
            raw,
            target: target.to_string(),
            explicit_vault,
            clean_target,
            from_field: None,
        });
    }
    out
}

/// Extract links from both body `[[Wikilinks]]` and structured Frontmatter fields
/// (`supersedes`, `superseded_by`, `sources`, `session_refs`) per VAULT_SPEC §3.6.
pub fn extract_all_links(
    note: &ParsedNote,
    mounted_vaults: &HashSet<String>,
) -> Vec<ExtractedLink> {
    let mut links = extract_body_links(&note.body, mounted_vaults);
    let mut push_field = |field: &str, target: &str| {
        if target.is_empty() {
            return;
        }
        let (explicit_vault, clean_target) = parse_vault_prefix(target, mounted_vaults);
        links.push(ExtractedLink {
            raw: target.to_string(),
            target: target.to_string(),
            explicit_vault,
            clean_target,
            from_field: Some(field.to_string()),
        });
    };

    match &note.payload {
        NotePayload::Decision(d) => {
            for s in &d.supersedes {
                push_field("supersedes", s);
            }
            if let Some(sb) = &d.superseded_by {
                push_field("superseded_by", sb);
            }
        }
        NotePayload::Handoff(h) => {
            for sr in &h.session_refs {
                push_field("session_refs", sr);
            }
        }
        NotePayload::Knowledge(k) => {
            for src in &k.sources {
                push_field("sources", src);
            }
            if let Some(sb) = &k.superseded_by {
                push_field("superseded_by", sb);
            }
        }
        NotePayload::Goal(g) => {
            if let Some(sb) = &g.superseded_by {
                push_field("superseded_by", sb);
            }
        }
        NotePayload::Session(_) => {}
    }

    links
}

fn parse_vault_prefix(target: &str, mounted_vaults: &HashSet<String>) -> (Option<String>, String) {
    if let Some((prefix, rest)) = target.split_once(':')
        && mounted_vaults.contains(prefix)
        && !rest.is_empty()
    {
        return (Some(prefix.to_string()), rest.to_string());
    }
    (None, target.to_string())
}

/// Check if a link target points at `private/**` or `secrets/**` (must never be resolved).
pub fn is_restricted_target(clean_target: &str) -> bool {
    let t = clean_target.trim_start_matches('/');
    t == "private"
        || t.starts_with("private/")
        || t == "secrets"
        || t.starts_with("secrets/")
        || t.ends_with(".enc.yaml")
}

/// Candidate entry for resolving links across vaults.
#[derive(Debug, Clone)]
pub struct LinkCandidate {
    pub vault: String,
    pub id: String,
    pub path: String,
    pub priority: i32,
    pub order: usize,
}

/// Resolve an `ExtractedLink` using VAULT_SPEC §3.6 rules:
/// 1. Never resolve restricted (`private/**` / `secrets/**`)
/// 2. Explicit `<vault>:` > current vault > federated priority order
/// 3. Known ID prefix -> match by `id`; otherwise match by relative path (with optional `.md`)
/// 4. Multiple distinct `id`s matched in same scope -> `unresolved`
pub fn resolve_link(
    link: &ExtractedLink,
    current_vault: &str,
    candidates: &[LinkCandidate],
) -> ResolvedLink {
    if is_restricted_target(&link.clean_target) {
        return unresolved(link);
    }

    let by_id = has_known_id_prefix(&link.clean_target);
    let target_with_md = if link.clean_target.ends_with(".md") {
        link.clean_target.clone()
    } else {
        format!("{}.md", link.clean_target)
    };

    let matches_candidate = |c: &LinkCandidate| -> bool {
        if is_restricted_target(&c.path) {
            return false;
        }
        if by_id {
            c.id == link.clean_target
        } else {
            c.path == target_with_md || c.path == link.clean_target
        }
    };

    // Scope 1: explicit vault
    if let Some(ev) = &link.explicit_vault {
        let hits: Vec<&LinkCandidate> = candidates
            .iter()
            .filter(|c| c.vault == *ev && matches_candidate(c))
            .collect();
        return pick_winner(link, hits);
    }

    // Scope 2: current vault
    let local_hits: Vec<&LinkCandidate> = candidates
        .iter()
        .filter(|c| c.vault == current_vault && matches_candidate(c))
        .collect();
    if !local_hits.is_empty() {
        return pick_winner(link, local_hits);
    }

    // Scope 3: all readable vaults by federated priority
    let global_hits: Vec<&LinkCandidate> =
        candidates.iter().filter(|c| matches_candidate(c)).collect();
    pick_winner(link, global_hits)
}

fn pick_winner(link: &ExtractedLink, mut hits: Vec<&LinkCandidate>) -> ResolvedLink {
    if hits.is_empty() {
        return unresolved(link);
    }
    let distinct_ids: HashSet<&str> = hits.iter().map(|c| c.id.as_str()).collect();
    if distinct_ids.len() > 1 {
        return unresolved(link);
    }
    hits.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.order.cmp(&b.order))
            .then_with(|| a.vault.cmp(&b.vault))
    });
    let w = hits[0];
    ResolvedLink {
        raw: link.raw.clone(),
        target: link.target.clone(),
        vault: Some(w.vault.clone()),
        resolved_id: Some(w.id.clone()),
        resolved_path: Some(w.path.clone()),
        status: "resolved".to_string(),
    }
}

fn unresolved(link: &ExtractedLink) -> ResolvedLink {
    ResolvedLink {
        raw: link.raw.clone(),
        target: link.target.clone(),
        vault: link.explicit_vault.clone(),
        resolved_id: None,
        resolved_path: None,
        status: "unresolved".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_resolves_links() {
        let vaults: HashSet<String> = ["personal", "team"].into_iter().map(String::from).collect();
        let links = extract_body_links(
            "See [[ADR-0001|Decision 1]], [[team:decisions/ADR-0002#Context]], and [[private/secret]].",
            &vaults,
        );
        assert_eq!(links.len(), 3);
        assert_eq!(links[0].clean_target, "ADR-0001");
        assert_eq!(links[1].explicit_vault.as_deref(), Some("team"));
        assert_eq!(links[1].clean_target, "decisions/ADR-0002");

        let cands = vec![
            LinkCandidate {
                vault: "team".into(),
                id: "ADR-0001".into(),
                path: "decisions/ADR-0001-rust.md".into(),
                priority: 200,
                order: 0,
            },
            LinkCandidate {
                vault: "team".into(),
                id: "ADR-0002".into(),
                path: "decisions/ADR-0002.md".into(),
                priority: 200,
                order: 0,
            },
            LinkCandidate {
                vault: "personal".into(),
                id: "priv-1".into(),
                path: "private/secret.md".into(),
                priority: 100,
                order: 1,
            },
        ];

        let r0 = resolve_link(&links[0], "personal", &cands);
        assert_eq!(r0.status, "resolved");
        assert_eq!(r0.resolved_id.as_deref(), Some("ADR-0001"));

        let r2 = resolve_link(&links[2], "personal", &cands);
        assert_eq!(r2.status, "unresolved");
    }
}
