use regex::Regex;
use std::sync::OnceLock;

struct GuardRule {
    name: &'static str,
    regex: Regex,
}

fn guard_rules() -> &'static [GuardRule] {
    static RULES: OnceLock<Vec<GuardRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            GuardRule {
                name: "pem_private_key",
                regex: Regex::new(
                    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
                )
                .unwrap(),
            },
            GuardRule {
                name: "age_secret_key",
                regex: Regex::new(r"AGE-SECRET-KEY-1[0-9A-Z]{20,}").unwrap(),
            },
            GuardRule {
                name: "github_token",
                regex: Regex::new(
                    r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})",
                )
                .unwrap(),
            },
            GuardRule {
                name: "openai_anthropic_key",
                regex: Regex::new(r"sk-[A-Za-z0-9_-]{20,}").unwrap(),
            },
            GuardRule {
                name: "aws_access_key",
                regex: Regex::new(r"(?:AKIA|ASIA)[0-9A-Z]{16}").unwrap(),
            },
            GuardRule {
                name: "cloud_archive_secret",
                regex: Regex::new(
                    r#"(?i)(?:aws|r2|s3)[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["']?[A-Za-z0-9+/=_-]{16,}"#,
                )
                .unwrap(),
            },
            GuardRule {
                name: "slack_token",
                regex: Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").unwrap(),
            },
            GuardRule {
                name: "generic_secret_assignment",
                regex: Regex::new(
                    r#"(?i)(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["']?[A-Za-z0-9+/=_-]{16,}"#,
                )
                .unwrap(),
            },
        ]
    })
}

fn secret_handle_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"secret://[a-z0-9][a-z0-9-]{0,31}/[a-z0-9-]+").unwrap())
}

/// Scan text for plaintext secret patterns per MCP_CONTRACT §6.2.
/// Returns the matched rule name (never the matched secret value!).
/// Ignores safe One-Mind handle references (`secret://<vault>/<name>`).
pub fn detect_plaintext_secret(text: &str) -> Option<&'static str> {
    let scrubbed = if text.contains("secret://") {
        std::borrow::Cow::Owned(
            secret_handle_re()
                .replace_all(text, "<handle>")
                .into_owned(),
        )
    } else {
        std::borrow::Cow::Borrowed(text)
    };
    for rule in guard_rules() {
        if rule.regex.is_match(&scrubbed) {
            return Some(rule.name);
        }
    }
    None
}

/// Scan multiple text slices; returns the first matched rule name if any.
pub fn detect_plaintext_secret_in_slice<'a, I>(texts: I) -> Option<&'static str>
where
    I: IntoIterator<Item = &'a str>,
{
    for text in texts {
        if let Some(rule) = detect_plaintext_secret(text) {
            return Some(rule);
        }
    }
    None
}

/// Validate an encrypted secret YAML file (`secrets/*.enc.yaml`) for pre-commit & write guards.
/// Rejects:
/// - Any `AGE-SECRET-KEY-1...` private key anywhere in the file
/// - Any non-empty plaintext value under `data:` that is NOT SOPS ciphertext `ENC[...]`
/// - Malformed YAML where `data` is present and not a mapping
pub fn validate_encrypted_secret_yaml(yaml_str: &str) -> Result<(), &'static str> {
    if yaml_str.contains("AGE-SECRET-KEY-1") {
        return Err("age_secret_key");
    }
    let val: serde_yaml::Value =
        serde_yaml::from_str(yaml_str).map_err(|_| "invalid_secret_yaml")?;
    let Some(map) = val.as_mapping() else {
        return Err("invalid_secret_yaml");
    };
    if let Some(data_val) = map.get(serde_yaml::Value::String("data".into())) {
        let Some(data_map) = data_val.as_mapping() else {
            return Err("invalid_secret_data_mapping");
        };
        for (_, v) in data_map {
            match v {
                serde_yaml::Value::Null => {}
                serde_yaml::Value::String(s) if s.is_empty() || s.starts_with("ENC[") => {}
                _ => return Err("plaintext_secret_value"),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_all_specified_patterns() {
        assert_eq!(
            detect_plaintext_secret("-----BEGIN OPENSSH PRIVATE KEY-----\nabc"),
            Some("pem_private_key")
        );
        assert_eq!(
            detect_plaintext_secret("key=AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQ"),
            Some("age_secret_key")
        );
        assert_eq!(
            detect_plaintext_secret(&format!("token: ghp_{}", "a".repeat(36))),
            Some("github_token")
        );
        assert_eq!(
            detect_plaintext_secret(&format!("sk-{}", "x".repeat(24))),
            Some("openai_anthropic_key")
        );
        assert_eq!(
            detect_plaintext_secret("AKIAIOSFODNN7EXAMPLE"),
            Some("aws_access_key")
        );
        assert_eq!(
            detect_plaintext_secret("xoxb-1234567890-abcdef"),
            Some("slack_token")
        );
        assert_eq!(
            detect_plaintext_secret("api_key = \"superSecretValue123456\""),
            Some("generic_secret_assignment")
        );
        assert_eq!(
            detect_plaintext_secret("Normal architecture note using secret://team/github-readonly"),
            None
        );
    }
}
