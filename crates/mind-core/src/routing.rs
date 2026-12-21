use crate::config::{OneMindConfig, VaultConfig, VaultKind};
use crate::error::{ErrorCode, MindError, WarningCode};
use crate::schema::DocType;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowedCopy {
    pub vault: String,
    pub path: String,
    pub etag: String,
    pub updated_at: String,
}

/// Deterministic write routing per FEDERATION_AND_SYNC §3.2 (fail-closed, no fallback on explicit/rule match).
pub fn resolve_write_vault<'a>(
    cfg: &'a OneMindConfig,
    doc_type: DocType,
    project: &str,
    explicit_vault: Option<&str>,
) -> Result<&'a VaultConfig, MindError> {
    let target_prefix = doc_type.dir_prefix();

    // 1. Explicit vault — highest priority, no fallback
    if let Some(vname) = explicit_vault {
        let vault = cfg
            .vaults
            .iter()
            .find(|v| v.name == vname && v.enabled)
            .ok_or_else(|| {
                MindError::new(
                    ErrorCode::EVaultNotFound,
                    format!("vault '{vname}' is not mounted or disabled"),
                )
            })?;
        return Ok(vault);
    }

    // 2. Routing rules in declaration order
    for rule in &cfg.routing.rules {
        if let Some(types) = &rule.match_type
            && !types.contains(&doc_type)
        {
            continue;
        }
        if let Some(rule_proj) = &rule.project
            && rule_proj != "*"
            && rule_proj != project
        {
            continue;
        }
        if let Some(prefix) = &rule.path_prefix
            && !target_prefix.starts_with(prefix.as_str())
        {
            continue;
        }
        let vault = cfg
            .vaults
            .iter()
            .find(|v| v.name == rule.vault && v.enabled)
            .ok_or_else(|| {
                MindError::new(
                    ErrorCode::EVaultNotFound,
                    format!(
                        "routing rule target vault '{}' is disabled or missing",
                        rule.vault
                    ),
                )
            })?;
        if !vault.matches_project(project) {
            return Err(MindError::new(
                ErrorCode::ERouteAmbiguous,
                format!(
                    "routing rule matched vault '{}' but its projects list does not include '{project}'",
                    vault.name
                ),
            )
            .with_hint("update [[routing.rules]] or vault.projects in onemind.toml"));
        }
        return Ok(vault);
    }

    // 3. Default routing tiers
    let tiers: &[VaultKind] = match doc_type {
        DocType::Session | DocType::Handoff => {
            &[VaultKind::Project, VaultKind::Team, VaultKind::Personal]
        }
        DocType::Decision | DocType::Goal | DocType::Knowledge => {
            &[VaultKind::Team, VaultKind::Project, VaultKind::Personal]
        }
    };

    for &kind in tiers {
        let matches: Vec<&VaultConfig> = cfg
            .vaults
            .iter()
            .filter(|v| v.enabled && v.kind == kind && v.matches_project(project))
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0]);
        }
        if matches.len() > 1 {
            return Err(MindError::new(
                ErrorCode::ERouteAmbiguous,
                format!(
                    "multiple {} vaults match project '{project}': {:?}",
                    kind.as_str(),
                    matches.iter().map(|v| &v.name).collect::<Vec<_>>()
                ),
            )
            .with_hint("add an explicit [[routing.rules]] entry or pass `vault`"));
        }
    }

    Err(MindError::new(
        ErrorCode::ERouteAmbiguous,
        format!(
            "no enabled vault matched write for type '{}' and project '{project}'",
            doc_type.as_str()
        ),
    )
    .with_hint("configure [[routing.rules]] or pass `vault` explicitly"))
}

/// Rank of a vault for federated conflict arbitration: higher `priority` wins,
/// tie-broken by earlier declaration `order`, then `name` lexicographically.
pub fn vault_rank(cfg: &OneMindConfig, vault_name: &str) -> (i32, std::cmp::Reverse<usize>) {
    for (idx, v) in cfg.vaults.iter().enumerate() {
        if v.name == vault_name {
            return (v.effective_priority(), std::cmp::Reverse(idx));
        }
    }
    (i32::MIN, std::cmp::Reverse(usize::MAX))
}

#[derive(Debug, Clone)]
pub struct ArbitrationResult<T> {
    pub winner: T,
    pub shadowed: Vec<ShadowedCopy>,
    pub warnings: Vec<WarningCode>,
}

/// Arbitrate multiple copies of the same document ID across vaults per FEDERATION_AND_SYNC §5.
/// `meta_fn` returns `(vault_name, path, etag, updated_at)`.
pub fn arbitrate_same_id<T, F>(
    cfg: &OneMindConfig,
    mut items: Vec<T>,
    meta_fn: F,
) -> Option<ArbitrationResult<T>>
where
    F: Fn(&T) -> (&str, &str, &str, &str),
{
    if items.is_empty() {
        return None;
    }
    items.sort_by(|a, b| {
        let (va, _, _, _) = meta_fn(a);
        let (vb, _, _, _) = meta_fn(b);
        vault_rank(cfg, vb)
            .cmp(&vault_rank(cfg, va))
            .then_with(|| va.cmp(vb))
    });

    let mut iter = items.into_iter();
    let winner = iter.next()?;
    let winner_etag = meta_fn(&winner).2.to_string();

    let mut shadowed = Vec::new();
    let mut diverged = false;
    for loser in iter {
        let (v, p, e, u) = meta_fn(&loser);
        if e != winner_etag {
            diverged = true;
        }
        shadowed.push(ShadowedCopy {
            vault: v.to_string(),
            path: p.to_string(),
            etag: e.to_string(),
            updated_at: u.to_string(),
        });
    }

    let mut warnings = Vec::new();
    if diverged {
        warnings.push(WarningCode::WShadowedDiverged);
    }

    Some(ArbitrationResult {
        winner,
        shadowed,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_config;

    fn sample_cfg() -> OneMindConfig {
        parse_config(
            r#"
version = 1
[[vaults]]
name = "personal"
kind = "personal"
path = "/tmp/p"
write = ["**"]

[[vaults]]
name = "team"
kind = "team"
path = "/tmp/t"
projects = ["one-mind"]
write = ["**"]

[[vaults]]
name = "proj"
kind = "project"
path = "/tmp/pr"
projects = ["one-mind"]
write = ["**"]
"#,
            None,
        )
        .unwrap()
    }

    #[test]
    fn default_routing_and_arbitration() {
        let cfg = sample_cfg();
        // Session routes to project > team > personal
        assert_eq!(
            resolve_write_vault(&cfg, DocType::Session, "one-mind", None)
                .unwrap()
                .name,
            "proj"
        );
        // Decision routes to team > project > personal
        assert_eq!(
            resolve_write_vault(&cfg, DocType::Decision, "one-mind", None)
                .unwrap()
                .name,
            "team"
        );
        // Unknown project falls back to personal
        assert_eq!(
            resolve_write_vault(&cfg, DocType::Session, "other", None)
                .unwrap()
                .name,
            "personal"
        );
        // Explicit vault overrides
        assert_eq!(
            resolve_write_vault(&cfg, DocType::Session, "one-mind", Some("personal"))
                .unwrap()
                .name,
            "personal"
        );

        // Arbitration: project (300) > team (200) > personal (100)
        let copies = vec![
            (
                "personal",
                "decisions/ADR-0001-a.md",
                "sha256:11",
                "2026-12-21T10:00:00Z",
            ),
            (
                "proj",
                "decisions/ADR-0001-a.md",
                "sha256:22",
                "2026-12-21T09:00:00Z",
            ),
        ];
        let res = arbitrate_same_id(&cfg, copies, |x| (x.0, x.1, x.2, x.3)).unwrap();
        assert_eq!(res.winner.0, "proj");
        assert_eq!(res.shadowed.len(), 1);
        assert!(res.warnings.contains(&WarningCode::WShadowedDiverged));
    }
}
