use crate::config::VaultConfig;
use crate::error::{ErrorCode, MindError};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeAccess {
    Read,
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    Content,
    SecretMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeOutcome {
    Allowed,
    ProposalRequired,
}

/// Normalize and validate a Vault-relative POSIX path per FEDERATION_AND_SYNC §4.2 step 1.
/// Rejects absolute paths, backslashes, `..`, `.`, empty segments, and NUL bytes.
pub fn normalize_rel_path(path: &str) -> Result<String, MindError> {
    if path.is_empty() || path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return Err(MindError::new(
            ErrorCode::EScopeDenied,
            format!("invalid or unsafe vault path '{path}'"),
        ));
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(MindError::new(
                ErrorCode::EScopeDenied,
                format!("path traversal or empty segment denied in '{path}'"),
            ));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

pub fn is_private_path(norm_path: &str) -> bool {
    norm_path == "private" || norm_path.starts_with("private/")
}

pub fn is_secret_path(norm_path: &str) -> bool {
    norm_path == "secrets" || norm_path.starts_with("secrets/") || norm_path.ends_with(".enc.yaml")
}

fn build_globset(patterns: &[String]) -> Result<GlobSet, MindError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = GlobBuilder::new(pat)
            .literal_separator(true)
            .build()
            .map_err(|e| {
                MindError::new(
                    ErrorCode::EConfigInvalid,
                    format!("invalid glob pattern '{pat}': {e}"),
                )
            })?;
        builder.add(glob);
    }
    builder.build().map_err(|e| {
        MindError::new(
            ErrorCode::EConfigInvalid,
            format!("failed to compile globset: {e}"),
        )
    })
}

/// Evaluate Scope & Permissions strictly following FEDERATION_AND_SYNC §4.2 order:
/// 1. Path normalization
/// 2. Hard deny (`private/**` -> `E_PRIVATE_DENIED`; `secrets/**` & `*.enc.yaml` for content tools -> `E_SECRET_EXPOSURE_BLOCKED`)
/// 3. Configured `deny` -> `E_SCOPE_DENIED`
/// 4. Configured `read` / `write` allowlist -> `E_SCOPE_DENIED`
/// 5. Configured `proposal_required` (on Write) -> `ProposalRequired` or `E_PROPOSAL_UNSUPPORTED`
pub fn check_scope(
    vault: &VaultConfig,
    rel_path: &str,
    access: ScopeAccess,
    tool_kind: ToolKind,
    supports_proposals: bool,
) -> Result<ScopeOutcome, MindError> {
    if !vault.enabled {
        return Err(MindError::new(
            ErrorCode::EVaultNotFound,
            format!("vault '{}' is disabled", vault.name),
        ));
    }

    // Step 1: Normalize
    let norm = normalize_rel_path(rel_path)?;

    // Step 2: Hard denials
    if is_private_path(&norm) {
        return Err(MindError::new(
            ErrorCode::EPrivateDenied,
            format!("access to private path '{norm}' is strictly forbidden for model tools"),
        )
        .with_hint("private/ content is human-only"));
    }

    if tool_kind == ToolKind::Content && is_secret_path(&norm) {
        return Err(MindError::new(
            ErrorCode::ESecretExposureBlocked,
            format!("content tools cannot access secret path '{norm}'"),
        )
        .with_hint("use mind_secret_list to inspect secret handles and metadata"));
    }

    // Step 3: Configured deny
    let deny_set = build_globset(&vault.deny)?;
    if deny_set.is_match(&norm) {
        return Err(MindError::new(
            ErrorCode::EScopeDenied,
            format!("path '{norm}' is denied by vault '{}'", vault.name),
        ));
    }

    // Step 4: Allowlist
    match access {
        ScopeAccess::Read => {
            let read_set = build_globset(&vault.read)?;
            if !read_set.is_match(&norm) {
                return Err(MindError::new(
                    ErrorCode::EScopeDenied,
                    format!(
                        "path '{norm}' is outside read scope of vault '{}'",
                        vault.name
                    ),
                ));
            }
            Ok(ScopeOutcome::Allowed)
        }
        ScopeAccess::Write => {
            let write_set = build_globset(&vault.write)?;
            if !write_set.is_match(&norm) {
                return Err(MindError::new(
                    ErrorCode::EScopeDenied,
                    format!(
                        "path '{norm}' is outside write scope of vault '{}'",
                        vault.name
                    ),
                ));
            }
            // Step 5: Proposal protection
            let prop_set = build_globset(&vault.proposal_required)?;
            if prop_set.is_match(&norm) {
                if supports_proposals {
                    Ok(ScopeOutcome::ProposalRequired)
                } else {
                    Err(MindError::new(
                        ErrorCode::EProposalUnsupported,
                        format!(
                            "path '{norm}' requires proposal branch, which the backend for vault '{}' does not support",
                            vault.name
                        ),
                    ))
                }
            } else {
                Ok(ScopeOutcome::Allowed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{VaultConfig, VaultKind};

    fn sample_vault() -> VaultConfig {
        VaultConfig {
            name: "team".into(),
            kind: VaultKind::Team,
            path: "/tmp/team".into(),
            remote: None,
            branch: "main".into(),
            backend: Some("git".into()),
            enabled: true,
            priority: None,
            projects: vec!["*".into()],
            read: vec!["**".into()],
            write: vec!["decisions/**".into(), "sessions/**".into()],
            deny: vec!["knowledge/internal/**".into()],
            proposal_required: vec!["decisions/**".into()],
        }
    }

    #[test]
    fn enforces_hard_denials_and_proposals() {
        let v = sample_vault();
        assert_eq!(
            check_scope(
                &v,
                "private/diary.md",
                ScopeAccess::Read,
                ToolKind::Content,
                true
            )
            .unwrap_err()
            .code,
            ErrorCode::EPrivateDenied
        );
        assert_eq!(
            check_scope(
                &v,
                "secrets/github.enc.yaml",
                ScopeAccess::Read,
                ToolKind::Content,
                true
            )
            .unwrap_err()
            .code,
            ErrorCode::ESecretExposureBlocked
        );
        // SecretMetadata tool can read secrets/*.enc.yaml if read scope permits
        assert_eq!(
            check_scope(
                &v,
                "secrets/github.enc.yaml",
                ScopeAccess::Read,
                ToolKind::SecretMetadata,
                true
            )
            .unwrap(),
            ScopeOutcome::Allowed
        );
        // Traversal rejected
        assert_eq!(
            check_scope(
                &v,
                "../etc/passwd",
                ScopeAccess::Read,
                ToolKind::Content,
                true
            )
            .unwrap_err()
            .code,
            ErrorCode::EScopeDenied
        );
        // Proposal required
        assert_eq!(
            check_scope(
                &v,
                "decisions/ADR-0001-test.md",
                ScopeAccess::Write,
                ToolKind::Content,
                true
            )
            .unwrap(),
            ScopeOutcome::ProposalRequired
        );
        assert_eq!(
            check_scope(
                &v,
                "decisions/ADR-0001-test.md",
                ScopeAccess::Write,
                ToolKind::Content,
                false
            )
            .unwrap_err()
            .code,
            ErrorCode::EProposalUnsupported
        );
    }
}
