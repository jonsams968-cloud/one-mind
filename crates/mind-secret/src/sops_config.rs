use crate::keys::parse_age_recipient;
use mind_core::error::{ErrorCode, MindError};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const DEFAULT_SECRET_PATH_REGEX: &str = r"^secrets/.*\.enc\.yaml$";
pub const DEFAULT_UNENCRYPTED_REGEX: &str = r"^(handle|purpose|owner|rotated_at|format)$";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SopsConfig {
    pub creation_rules: Vec<CreationRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreationRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unencrypted_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_groups: Vec<KeyGroup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyGroup {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub age: Vec<String>,
}

impl CreationRule {
    /// Extract all deduplicated `age1...` recipients declared in this creation rule.
    pub fn recipients(&self) -> Result<Vec<String>, MindError> {
        let mut out = Vec::new();
        if let Some(age_str) = &self.age {
            for tok in age_str.split(|c: char| c == ',' || c.is_whitespace()) {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                let parsed = parse_age_recipient(t)?;
                let canon = parsed.to_string();
                if !out.contains(&canon) {
                    out.push(canon);
                }
            }
        }
        for kg in &self.key_groups {
            for r in &kg.age {
                let t = r.trim();
                if t.is_empty() {
                    continue;
                }
                let parsed = parse_age_recipient(t)?;
                let canon = parsed.to_string();
                if !out.contains(&canon) {
                    out.push(canon);
                }
            }
        }
        Ok(out)
    }

    pub fn set_recipients(&mut self, recipients: &[String]) -> Result<(), MindError> {
        let mut canon = Vec::new();
        for r in recipients {
            let p = parse_age_recipient(r)?.to_string();
            if !canon.contains(&p) {
                canon.push(p);
            }
        }
        self.key_groups.clear();
        self.age = Some(canon.join(","));
        Ok(())
    }
}

impl SopsConfig {
    /// Create a standard One-Mind `.sops.yaml` with the given initial age recipients.
    pub fn new_default(recipients: &[String]) -> Result<Self, MindError> {
        if recipients.is_empty() {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                "at least one age recipient public key is required to initialize .sops.yaml",
            ));
        }
        let mut rule = CreationRule {
            path_regex: Some(DEFAULT_SECRET_PATH_REGEX.to_string()),
            unencrypted_regex: Some(DEFAULT_UNENCRYPTED_REGEX.to_string()),
            encrypted_regex: None,
            age: None,
            key_groups: Vec::new(),
        };
        rule.set_recipients(recipients)?;
        Ok(Self {
            creation_rules: vec![rule],
        })
    }

    pub fn load_from_vault(vault_root: &Path) -> Result<Self, MindError> {
        let path = vault_root.join(".sops.yaml");
        let raw = fs::read_to_string(&path).map_err(|e| {
            MindError::new(
                ErrorCode::ENotFound,
                format!("vault secret zone not initialized (missing .sops.yaml): {e}"),
            )
            .with_hint("run `onemind secret init --vault <vault> --recipient <age1...>` first")
        })?;
        Self::parse(&raw)
    }

    pub fn parse(yaml: &str) -> Result<Self, MindError> {
        let cfg: SopsConfig = serde_yaml::from_str(yaml).map_err(|e| {
            MindError::new(
                ErrorCode::EConfigInvalid,
                format!("failed to parse .sops.yaml: {e}"),
            )
        })?;
        // Validate every recipient in every rule
        for rule in &cfg.creation_rules {
            let _ = rule.recipients()?;
        }
        Ok(cfg)
    }

    pub fn to_yaml_string(&self) -> Result<String, MindError> {
        serde_yaml::to_string(self).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to serialize .sops.yaml: {e}"),
            )
        })
    }

    /// Match the first creation rule whose `path_regex` matches `rel_path` (exact SOPS semantics).
    pub fn recipients_for_path(&self, rel_path: &str) -> Result<Vec<String>, MindError> {
        for rule in &self.creation_rules {
            let matches = match &rule.path_regex {
                None => true,
                Some(pat) => {
                    let re = Regex::new(pat).map_err(|e| {
                        MindError::new(
                            ErrorCode::EConfigInvalid,
                            format!("invalid path_regex '{pat}' in .sops.yaml: {e}"),
                        )
                    })?;
                    re.is_match(rel_path)
                }
            };
            if matches {
                return rule.recipients();
            }
        }
        Err(MindError::new(
            ErrorCode::EConfigInvalid,
            format!("no matching creation_rule in .sops.yaml for '{rel_path}'"),
        ))
    }

    /// Grant a recipient either vault-wide (default catch-all rule) or for a specific secret file
    /// (`secrets/<secret_name>.enc.yaml`, inserted ahead of the catch-all rule for per-secret scoping).
    pub fn grant_recipient(
        &mut self,
        recipient: &str,
        secret_name: Option<&str>,
    ) -> Result<Vec<String>, MindError> {
        let canon = parse_age_recipient(recipient)?.to_string();

        if let Some(name) = secret_name {
            let specific_regex = format!(r"^secrets/{}\.enc\.yaml$", regex::escape(name));
            if let Some(rule) = self
                .creation_rules
                .iter_mut()
                .find(|r| r.path_regex.as_deref() == Some(specific_regex.as_str()))
            {
                let mut recs = rule.recipients()?;
                if !recs.contains(&canon) {
                    recs.push(canon);
                }
                rule.set_recipients(&recs)?;
                return Ok(recs);
            }
            // Fork from the current matching rule for this secret and place BEFORE catch-all
            let rel = format!("secrets/{name}.enc.yaml");
            let mut recs = self.recipients_for_path(&rel).unwrap_or_default();
            if !recs.contains(&canon) {
                recs.push(canon);
            }
            let mut new_rule = CreationRule {
                path_regex: Some(specific_regex),
                unencrypted_regex: Some(DEFAULT_UNENCRYPTED_REGEX.to_string()),
                encrypted_regex: None,
                age: None,
                key_groups: Vec::new(),
            };
            new_rule.set_recipients(&recs)?;
            self.creation_rules.insert(0, new_rule);
            return Ok(recs);
        }

        // Vault-wide grant: update default rule (and any existing specific rules? Only default rule so per-secret rules stay explicit,
        // unless there is only one rule). Let's add to default catch-all rule!
        let default_idx = self
            .creation_rules
            .iter()
            .position(|r| {
                r.path_regex.as_deref() == Some(DEFAULT_SECRET_PATH_REGEX) || r.path_regex.is_none()
            })
            .ok_or_else(|| {
                MindError::new(
                    ErrorCode::EConfigInvalid,
                    "no default creation_rule found in .sops.yaml",
                )
            })?;
        let mut recs = self.creation_rules[default_idx].recipients()?;
        if !recs.contains(&canon) {
            recs.push(canon);
        }
        self.creation_rules[default_idx].set_recipients(&recs)?;
        Ok(recs)
    }

    /// Revoke a recipient either for a specific secret or across rules in `.sops.yaml`.
    /// Fails closed if revoking would leave a rule with zero recipients (preventing lockout).
    pub fn revoke_recipient(
        &mut self,
        recipient: &str,
        secret_name: Option<&str>,
    ) -> Result<Vec<String>, MindError> {
        let canon = parse_age_recipient(recipient)?.to_string();

        if let Some(name) = secret_name {
            let specific_regex = format!(r"^secrets/{}\.enc\.yaml$", regex::escape(name));
            if let Some(rule) = self
                .creation_rules
                .iter_mut()
                .find(|r| r.path_regex.as_deref() == Some(specific_regex.as_str()))
            {
                let mut recs = rule.recipients()?;
                recs.retain(|r| r != &canon);
                if recs.is_empty() {
                    return Err(MindError::new(
                        ErrorCode::EInvalidArgument,
                        "cannot revoke the last remaining recipient for this secret",
                    ));
                }
                rule.set_recipients(&recs)?;
                return Ok(recs);
            }
            // Fork a secret-specific rule with `canon` removed
            let rel = format!("secrets/{name}.enc.yaml");
            let mut recs = self.recipients_for_path(&rel)?;
            recs.retain(|r| r != &canon);
            if recs.is_empty() {
                return Err(MindError::new(
                    ErrorCode::EInvalidArgument,
                    "cannot revoke the last remaining recipient for this secret",
                ));
            }
            let mut new_rule = CreationRule {
                path_regex: Some(specific_regex),
                unencrypted_regex: Some(DEFAULT_UNENCRYPTED_REGEX.to_string()),
                encrypted_regex: None,
                age: None,
                key_groups: Vec::new(),
            };
            new_rule.set_recipients(&recs)?;
            self.creation_rules.insert(0, new_rule);
            return Ok(recs);
        }

        // Vault-wide revoke: remove from every rule in `.sops.yaml` (fail-closed if any rule becomes empty)
        let mut updated_lists = Vec::with_capacity(self.creation_rules.len());
        for rule in &self.creation_rules {
            let mut recs = rule.recipients()?;
            recs.retain(|r| r != &canon);
            if recs.is_empty() {
                return Err(MindError::new(
                    ErrorCode::EInvalidArgument,
                    "cannot revoke the last remaining recipient from .sops.yaml",
                ));
            }
            updated_lists.push(recs);
        }
        for (rule, recs) in self.creation_rules.iter_mut().zip(updated_lists.iter()) {
            rule.set_recipients(recs)?;
        }
        Ok(updated_lists.last().cloned().unwrap_or_default())
    }
}
