use crate::error::{ErrorCode, MindError};
use crate::etag::{is_valid_etag, sha256_hex};
use crate::id::{
    is_valid_model_slug, is_valid_slug, is_valid_user_slug, is_valid_vault_name, parse_rfc3339_utc,
};
use crate::secret_guard::detect_plaintext_secret;
use globset::Glob;
use serde::{Deserialize, Serialize};

pub const A2A_POINTER_SCHEMA: &str = "onemind-a2a-pointer/v1";
pub const A2A_POINTER_MAX_BYTES: usize = 2048;

/// Compact, transport-agnostic cross-device handoff pointer packet for A2A-Link interop.
/// Strictly carries ONLY location & integrity metadata (`vault`, `project`, `handoff_id`,
/// `commit`, `etag`, `branch`, `remote`) — NEVER prose body content or plaintext secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneMindHandoffPointer {
    pub schema: String,
    pub pointer_id: String,
    pub vault: String,
    pub project: String,
    pub handoff_id: String,
    pub handoff_path: String,
    pub commit: String,
    pub etag: String,
    pub revision: u64,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    pub actor: String,
    pub model: String,
    pub created_at: String,
}

impl OneMindHandoffPointer {
    /// Validate every security & schema invariant on the pointer packet (fail-closed):
    /// - Exact schema tag `onemind-a2a-pointer/v1`
    /// - Valid vault/project/actor/model slugs
    /// - `handoff_id` and `handoff_path` strictly bound to `project`
    /// - Valid Git commit hex (7..=64 hex chars) and `sha256:<64hex>` ETag
    /// - Serialized size <= 2048 bytes (guarantees no large prose body)
    /// - Zero embedded remote credentials and zero plaintext secret patterns
    pub fn validate(&self) -> Result<(), MindError> {
        if self.schema != A2A_POINTER_SCHEMA {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!(
                    "invalid pointer schema '{}', expected '{A2A_POINTER_SCHEMA}'",
                    self.schema
                ),
            ));
        }
        if self.pointer_id.trim().is_empty() || self.pointer_id.len() > 128 {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                "pointer_id must be 1..=128 chars",
            ));
        }
        if !is_valid_vault_name(&self.vault) {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid vault name '{}' in pointer", self.vault),
            ));
        }
        if !is_valid_slug(&self.project) {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid project slug '{}' in pointer", self.project),
            ));
        }
        let expected_id = format!("handoff-{}", self.project);
        if self.handoff_id != expected_id {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!(
                    "pointer handoff_id '{}' does not match expected '{expected_id}'",
                    self.handoff_id
                ),
            ));
        }
        let expected_path = format!("handoffs/{}.md", self.project);
        if self.handoff_path != expected_path {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!(
                    "pointer handoff_path '{}' does not match expected '{expected_path}'",
                    self.handoff_path
                ),
            ));
        }
        if !(7..=64).contains(&self.commit.len())
            || !self.commit.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid git commit sha '{}' in pointer", self.commit),
            ));
        }
        if !is_valid_etag(&self.etag) {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid etag '{}' in pointer", self.etag),
            ));
        }
        if self.revision == 0 {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                "pointer revision must be >= 1",
            ));
        }
        if self.branch.trim().is_empty()
            || self.branch.len() > 200
            || self.branch.contains("..")
            || self.branch.contains('\n')
        {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid branch '{}' in pointer", self.branch),
            ));
        }
        if !is_valid_user_slug(&self.actor) {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid actor '{}' in pointer", self.actor),
            ));
        }
        if !is_valid_model_slug(&self.model) {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid model '{}' in pointer", self.model),
            ));
        }
        if parse_rfc3339_utc(&self.created_at).is_none() {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid RFC 3339 UTC created_at '{}'", self.created_at),
            ));
        }
        if let Some(rem) = &self.remote
            && has_embedded_url_credentials(rem)
        {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                "pointer remote URL must not embed credentials",
            ));
        }

        let serialized = serde_json::to_string(self).map_err(|e| {
            MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("pointer serialize failed: {e}"),
            )
        })?;
        if serialized.len() > A2A_POINTER_MAX_BYTES {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!(
                    "pointer payload exceeds compact limit ({} > {A2A_POINTER_MAX_BYTES} bytes)",
                    serialized.len()
                ),
            ));
        }
        if let Some(rule) = detect_plaintext_secret(&serialized) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!("pointer rejected: plaintext secret pattern detected ({rule})"),
            ));
        }
        Ok(())
    }
}

/// Strip embedded `user:pass@` or `token@` credentials from `http://` / `https://` / `ssh://` URLs
/// while preserving `git@host:org/repo.git` SCP-style SSH URLs and `file://` local paths.
pub fn sanitize_remote_url(raw: &str) -> String {
    let trimmed = raw.trim();
    for scheme in ["https://", "http://"] {
        if let Some(rest) = trimmed.strip_prefix(scheme) {
            let authority_end = rest.find('/').unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            if let Some(at_pos) = authority.rfind('@') {
                let host_part = &authority[at_pos + 1..];
                let path_part = &rest[authority_end..];
                return format!("{scheme}{host_part}{path_part}");
            }
        }
    }
    trimmed.to_string()
}

fn has_embedded_url_credentials(url: &str) -> bool {
    for scheme in ["https://", "http://"] {
        if let Some(rest) = url.strip_prefix(scheme) {
            let authority_end = rest.find('/').unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            if authority.contains('@') {
                return true;
            }
        }
    }
    false
}

/// Desensitized summary written to the verifiable A2A audit chain after (or on denial of)
/// `onemind run --secret <handle> -- <cmd>`. Contains ZERO plaintext secret values and
/// ZERO raw command arguments (only program basename + SHA-256 command fingerprint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretExecutionAuditSummary {
    pub handles: Vec<String>,
    pub program: String,
    pub command_fingerprint: String,
    pub decision: String, // "allow" | "deny"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub redacted_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub actor: String,
    pub occurred_at: String,
}

/// Compute a deterministic, non-reversible command fingerprint (`sha256:<64hex>`) over
/// the executable and its arguments so raw CLI arguments never leak into audit logs.
pub fn compute_command_fingerprint(program: &str, args: &[String]) -> String {
    let mut payload = String::new();
    payload.push_str(program);
    for a in args {
        payload.push('\0');
        payload.push_str(a);
    }
    format!("sha256:{}", sha256_hex(payload.as_bytes()))
}

/// Extract a safe basename for `program` (never full sensitive path if avoidable).
pub fn safe_program_name(program: &str) -> String {
    program
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

/// Check if a secret handle (`secret://<vault>/<name>`) matches any configured approval glob.
pub fn handle_requires_approval(handle: &str, patterns: &[String]) -> bool {
    for pat in patterns {
        if pat == handle {
            return true;
        }
        if let Ok(glob) = Glob::new(pat)
            && glob.compile_matcher().is_match(handle)
        {
            return true;
        }
    }
    false
}

/// Check whether an A2A-Link approval / pre-authorization `resource` or `data_scope`
/// explicitly covers a requested One-Mind secret handle (`secret://<vault>/<name>`).
pub fn approval_resource_matches_handle(approved_resource: &str, handle: &str) -> bool {
    let r = approved_resource.trim();
    if r.is_empty() {
        return false;
    }
    // 1. Direct exact match
    if r == handle {
        return true;
    }
    // 2. Glob match on `secret://...` (e.g., `secret://team/*`, `secret://team/prod-*`)
    if r.starts_with("secret://")
        && let Ok(glob) = Glob::new(r)
        && glob.compile_matcher().is_match(handle)
    {
        return true;
    }
    // 3. A2A URI form: `a2a://<org>/onemind/secret/<vault>/<name>` or `onemind://secret/<vault>/<name>`
    if let Some(rest) = handle.strip_prefix("secret://") {
        let suffix_exact = format!("/secret/{rest}");
        let suffix_plural = format!("/secrets/{rest}");
        if r.ends_with(&suffix_exact) || r.ends_with(&suffix_plural) {
            return true;
        }
        if let Some((vault, _)) = rest.split_once('/') {
            let vault_wild = format!("/secret/{vault}/*");
            let vault_wild_p = format!("/secrets/{vault}/*");
            if r.ends_with(&vault_wild) || r.ends_with(&vault_wild_p) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_validation_and_remote_sanitization() {
        assert_eq!(
            sanitize_remote_url("https://alice:ghp_secret@github.com/org/repo.git"),
            "https://github.com/org/repo.git"
        );
        assert_eq!(
            sanitize_remote_url("git@github.com:org/repo.git"),
            "git@github.com:org/repo.git"
        );

        let ptr = OneMindHandoffPointer {
            schema: A2A_POINTER_SCHEMA.into(),
            pointer_id: "ptr-1234abcd".into(),
            vault: "proj-one-mind".into(),
            project: "one-mind".into(),
            handoff_id: "handoff-one-mind".into(),
            handoff_path: "handoffs/one-mind.md".into(),
            commit: "d4f0e8a1234567890abcdef1234567890abcdef1".into(),
            etag: format!("sha256:{}", "a".repeat(64)),
            revision: 3,
            branch: "main".into(),
            remote: Some("https://github.com/org/vault.git".into()),
            actor: "dick".into(),
            model: "claude-opus-4-6".into(),
            created_at: "2026-12-25T15:30:00Z".into(),
        };
        assert!(ptr.validate().is_ok());

        // Embedded credential rejected
        let mut bad = ptr.clone();
        bad.remote = Some("https://user:pass@github.com/org/vault.git".into());
        assert_eq!(
            bad.validate().unwrap_err().code,
            ErrorCode::EPlaintextSecret
        );
    }

    #[test]
    fn handle_approval_policy_and_resource_matching() {
        let patterns = vec!["secret://team/prod-*".to_string()];
        assert!(handle_requires_approval("secret://team/prod-db", &patterns));
        assert!(!handle_requires_approval("secret://team/dev-db", &patterns));

        assert!(approval_resource_matches_handle(
            "secret://team/prod-db",
            "secret://team/prod-db"
        ));
        assert!(approval_resource_matches_handle(
            "secret://team/prod-*",
            "secret://team/prod-db"
        ));
        assert!(approval_resource_matches_handle(
            "a2a://org-a.local/onemind/secrets/team/prod-db",
            "secret://team/prod-db"
        ));
        assert!(!approval_resource_matches_handle(
            "secret://team/dev-db",
            "secret://team/prod-db"
        ));
    }
}
