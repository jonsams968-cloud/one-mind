use crate::error::{ErrorCode, MindError};
use globset::GlobBuilder;
use serde::{Deserialize, Serialize};

/// A single parsed rule from a `CODEOWNERS` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeownersRule {
    pub pattern: String,
    pub owners: Vec<String>,
}

/// Structured PR proposal information emitted when a write hits `proposal_required`.
/// Purely local/lexical — never calls any Git hosting vendor API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalInfo {
    pub branch: String,
    pub base_branch: String,
    pub title: String,
    pub body: String,
    pub changed_paths: Vec<String>,
    pub reviewers: Vec<String>,
    pub compare_url: Option<String>,
}

/// Parse a standard GitHub/GitLab/Forgejo/Gitea `CODEOWNERS` file.
/// Lines starting with `#` or blank lines are ignored.
pub fn parse_codeowners(content: &str) -> Vec<CodeownersRule> {
    let mut rules = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pattern) = parts.next() else {
            continue;
        };
        let owners: Vec<String> = parts
            .take_while(|tok| !tok.starts_with('#'))
            .map(String::from)
            .collect();
        if !owners.is_empty() {
            rules.push(CodeownersRule {
                pattern: pattern.to_string(),
                owners,
            });
        }
    }
    rules
}

/// Match Vault-relative POSIX paths against `CODEOWNERS` rules.
/// Per standard CODEOWNERS semantics, the LAST matching rule wins for each file.
/// Returns deduplicated owners in deterministic order.
pub fn match_codeowners(rules: &[CodeownersRule], rel_paths: &[String]) -> Vec<String> {
    let mut reviewers = Vec::new();
    for rel in rel_paths {
        let mut matched: Option<&[String]> = None;
        for rule in rules {
            if codeowners_pattern_matches(&rule.pattern, rel) {
                matched = Some(&rule.owners);
            }
        }
        if let Some(owners) = matched {
            for o in owners {
                if !reviewers.contains(o) {
                    reviewers.push(o.clone());
                }
            }
        }
    }
    reviewers
}

fn codeowners_pattern_matches(pattern: &str, rel_path: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" || pat == "/**" {
        return true;
    }

    // Anchored directory rule like `/goals/` or `goals/`
    if pat.ends_with('/') {
        let dir = pat.trim_start_matches('/');
        if pat.starts_with('/') {
            return rel_path.starts_with(dir);
        }
        return rel_path.starts_with(dir) || rel_path.contains(&format!("/{dir}"));
    }

    // Anchored path rule like `/decisions/**` or `/.sops.yaml`
    let glob_pat = if let Some(stripped) = pat.strip_prefix('/') {
        stripped.to_string()
    } else if pat.contains('/') {
        pat.to_string()
    } else {
        format!("**/{pat}")
    };

    if let Ok(g) = GlobBuilder::new(&glob_pat).literal_separator(true).build()
        && g.compile_matcher().is_match(rel_path)
    {
        return true;
    }
    // Also match directory prefix without trailing slash (e.g. `/goals` matches `goals/foo.md`)
    let no_lead = pat.trim_start_matches('/');
    rel_path == no_lead || rel_path.starts_with(&format!("{no_lead}/"))
}

/// Derive a best-effort compare/PR URL purely lexically from standard Git remote URLs
/// (GitHub, GitLab, Forgejo, Gitea). Never makes network requests or vendor API calls.
pub fn derive_compare_url(
    remote_url: Option<&str>,
    base_branch: &str,
    proposal_branch: &str,
) -> Option<String> {
    let raw = remote_url?.trim();
    if raw.is_empty() || raw.starts_with('/') || raw.starts_with("file://") {
        return None;
    }

    let (host, repo_path) = if let Some(rest) = raw.strip_prefix("git@") {
        let (h, p) = rest.split_once(':')?;
        (h.to_string(), p.trim_end_matches(".git").to_string())
    } else {
        let rest = raw
            .strip_prefix("https://")
            .or_else(|| raw.strip_prefix("http://"))
            .or_else(|| raw.strip_prefix("ssh://git@"))?;
        let (h, p) = rest.split_once('/')?;
        (h.to_string(), p.trim_end_matches(".git").to_string())
    };

    if host.is_empty() || repo_path.is_empty() {
        return None;
    }

    let host_lower = host.to_lowercase();
    if host_lower.contains("gitlab") {
        Some(format!(
            "https://{host}/{repo_path}/-/merge_requests/new?merge_request[source_branch]={proposal_branch}&merge_request[target_branch]={base_branch}"
        ))
    } else {
        // GitHub, Gitea, Forgejo all support `/compare/<base>...<head>`
        Some(format!(
            "https://{host}/{repo_path}/compare/{base_branch}...{proposal_branch}"
        ))
    }
}

/// Build a standardized PR proposal payload for protected directory mutations (`goals/`, `decisions/`, etc.).
#[allow(clippy::too_many_arguments)]
pub fn build_proposal_info(
    project: &str,
    summary_title: &str,
    proposal_branch: &str,
    base_branch: &str,
    remote_url: Option<&str>,
    changed_paths: Vec<String>,
    actor: &str,
    model: &str,
    details_markdown: &str,
    codeowners_content: Option<&str>,
) -> ProposalInfo {
    let reviewers = codeowners_content
        .map(parse_codeowners)
        .map(|rules| match_codeowners(&rules, &changed_paths))
        .unwrap_or_default();

    let compare_url = derive_compare_url(remote_url, base_branch, proposal_branch);
    let title = format!("proposal({project}): {summary_title}");

    let mut body = String::new();
    body.push_str(&format!("## Proposal: {summary_title}\n\n"));
    body.push_str(&format!("- **Project**: `{project}`\n"));
    body.push_str(&format!("- **Actor**: `{actor}/{model}`\n"));
    body.push_str(&format!(
        "- **Branch**: `{proposal_branch}` → `{base_branch}`\n"
    ));
    if !reviewers.is_empty() {
        body.push_str(&format!("- **CODEOWNERS**: {}\n", reviewers.join(", ")));
    }
    body.push_str("\n### Changed Files\n");
    for p in &changed_paths {
        body.push_str(&format!("- `{p}`\n"));
    }
    if !details_markdown.trim().is_empty() {
        body.push_str("\n### Summary\n");
        body.push_str(details_markdown.trim());
        body.push('\n');
    }
    body.push_str(
        "\n### Review Checklist\n- [ ] Aligned with project north star and non-goals\n- [ ] Validated Obsidian Markdown frontmatter & wikilinks\n- [ ] Zero plaintext credentials in diff\n",
    );

    ProposalInfo {
        branch: proposal_branch.to_string(),
        base_branch: base_branch.to_string(),
        title,
        body,
        changed_paths,
        reviewers,
        compare_url,
    }
}

/// Render a default team/project `CODEOWNERS` template protecting consensus & secret directories.
pub fn render_codeowners_template(owners: &[String]) -> Result<String, MindError> {
    if owners.is_empty() {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            "at least one owner is required for CODEOWNERS",
        ));
    }
    let owner_list = owners.join(" ");
    Ok(format!(
        "# One-Mind Consensus & Security CODEOWNERS\n\
# Protected consensus directories (configure proposal_required = [\"goals/**\", \"decisions/**\"])\n\
/goals/ {owner_list}\n\
/decisions/ {owner_list}\n\
\n\
# Encrypted secret zone (SOPS + age)\n\
/.sops.yaml {owner_list}\n\
/secrets/ {owner_list}\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_codeowners_last_rule_wins() {
        let raw = r#"
# Default owners
* @org/all

# Consensus directories
/goals/ @dick @alice
/decisions/ @dick @architects
/decisions/ADR-0001* @security-lead
"#;
        let rules = parse_codeowners(raw);
        assert_eq!(rules.len(), 4);

        let rev1 = match_codeowners(&rules, &["decisions/ADR-0002-sync.md".into()]);
        assert_eq!(rev1, vec!["@dick", "@architects"]);

        let rev2 = match_codeowners(&rules, &["decisions/ADR-0001-init.md".into()]);
        assert_eq!(rev2, vec!["@security-lead"]);

        let rev3 = match_codeowners(
            &rules,
            &[
                "goals/one-mind.md".into(),
                "decisions/ADR-0002-sync.md".into(),
            ],
        );
        assert_eq!(rev3, vec!["@dick", "@alice", "@architects"]);
    }

    #[test]
    fn derives_compare_urls_lexically_for_standard_forges() {
        assert_eq!(
            derive_compare_url(
                Some("git@github.com:org/team-vault.git"),
                "main",
                "proposal/dick-20261225-1000"
            ),
            Some(
                "https://github.com/org/team-vault/compare/main...proposal/dick-20261225-1000"
                    .to_string()
            )
        );
        assert_eq!(
            derive_compare_url(
                Some("https://gitlab.example.com/org/vault.git"),
                "main",
                "proposal/dick-1"
            ),
            Some(
                "https://gitlab.example.com/org/vault/-/merge_requests/new?merge_request[source_branch]=proposal/dick-1&merge_request[target_branch]=main"
                    .to_string()
            )
        );
        assert_eq!(
            derive_compare_url(Some("/tmp/bare.git"), "main", "proposal/dick-1"),
            None
        );
    }
}
