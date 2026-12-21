use mind_core::config::VaultKind;
use mind_core::error::{ErrorCode, MindError, WarningCode};
use mind_core::id::{is_valid_secret_name, parse_rfc3339_utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub use mind_core::secret_guard::{detect_plaintext_secret, detect_plaintext_secret_in_slice};

/// Zero-exposure secret metadata returned by `mind_secret_list`.
/// By design, this type contains NO secret values and NO `ENC[...]` ciphertexts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub handle: String,
    pub name: String,
    pub purpose: String,
    pub vault: String,
    pub kind: VaultKind,
    pub owner: String,
    pub rotated_at: String,
    pub format: String,
    pub available: bool,
    pub key_names: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SecretListOutput {
    pub initialized: bool,
    pub secrets: Vec<SecretMetadata>,
    pub warnings: Vec<WarningCode>,
}

/// Checks whether a local age private key matches a Vault's `.sops.yaml` recipients
/// WITHOUT decrypting any secret file.
pub trait KeyAvailabilityChecker: Send + Sync {
    fn is_available(&self, vault_root: &Path, secret_path: &Path) -> bool;
}

/// M1 default checker: checks for configured local age key file without decrypting.
#[derive(Debug, Default, Clone)]
pub struct DefaultKeyChecker;

impl KeyAvailabilityChecker for DefaultKeyChecker {
    fn is_available(&self, vault_root: &Path, _secret_path: &Path) -> bool {
        // M1 placeholder: only reports true if `.sops.yaml` exists AND an age key env/file is present.
        // Never opens or decrypts any secret payload.
        if !vault_root.join(".sops.yaml").is_file() {
            return false;
        }
        if let Ok(path) = std::env::var("ONEMIND_AGE_KEY_FILE") {
            return Path::new(&path).is_file();
        }
        false
    }
}

#[derive(Deserialize)]
struct RawSecretFile {
    handle: String,
    purpose: String,
    owner: String,
    rotated_at: String,
    format: String,
    #[serde(default)]
    data: BTreeMap<String, serde_yaml::Value>,
}

/// Inspect `secrets/*.enc.yaml` metadata in a single Vault.
/// Strictly enforces zero-exposure:
/// - Never decrypts values
/// - Rejects/skips any file where `data` contains a non-`ENC[...]` plaintext value
/// - Drops all `data` values immediately, returning only `key_names`
pub fn list_vault_secrets(
    vault_name: &str,
    vault_kind: VaultKind,
    vault_root: &Path,
    include_unavailable: bool,
    checker: &dyn KeyAvailabilityChecker,
) -> Result<SecretListOutput, MindError> {
    let secrets_dir = vault_root.join("secrets");
    let has_sops = vault_root.join(".sops.yaml").is_file();

    if !secrets_dir.is_dir() {
        return Ok(SecretListOutput {
            initialized: has_sops,
            secrets: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let entries = fs::read_dir(&secrets_dir).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to read secrets directory: {e}"),
        )
    })?;

    let mut enc_files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && let Some(fname) = path.file_name().and_then(|s| s.to_str())
            && fname.ends_with(".enc.yaml")
        {
            enc_files.push((fname.to_string(), path));
        }
    }
    enc_files.sort_by(|a, b| a.0.cmp(&b.0));

    let initialized = has_sops || !enc_files.is_empty();
    let mut secrets = Vec::new();
    let mut warnings = Vec::new();
    let mut any_unavailable = false;

    for (fname, path) in enc_files {
        let name = fname.trim_end_matches(".enc.yaml");
        if !is_valid_secret_name(name) {
            continue;
        }
        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let raw: RawSecretFile = match serde_yaml::from_str(&content) {
            Ok(r) => r,
            Err(_) => continue,
        };

        let expected_handle = format!("secret://{vault_name}/{name}");
        if raw.handle != expected_handle
            || parse_rfc3339_utc(&raw.rotated_at).is_none()
            || !matches!(raw.format.as_str(), "env" | "raw")
        {
            continue;
        }

        // Security check: every non-empty value in `data` MUST be SOPS ciphertext `ENC[...]`
        let mut has_plaintext_val = false;
        let mut key_names = Vec::with_capacity(raw.data.len());
        for (k, v) in raw.data {
            key_names.push(k);
            match v {
                serde_yaml::Value::Null => {}
                serde_yaml::Value::String(s) if s.is_empty() || s.starts_with("ENC[") => {}
                _ => {
                    has_plaintext_val = true;
                }
            }
            // Value `v` is dropped immediately here and NEVER stored or returned!
        }

        if has_plaintext_val {
            warnings.push(WarningCode::WPlaintextSecret);
            continue;
        }

        let available = checker.is_available(vault_root, &path);
        if !available {
            any_unavailable = true;
            if !include_unavailable {
                continue;
            }
        }

        secrets.push(SecretMetadata {
            handle: raw.handle,
            name: name.to_string(),
            purpose: raw.purpose,
            vault: vault_name.to_string(),
            kind: vault_kind,
            owner: raw.owner,
            rotated_at: raw.rotated_at,
            format: raw.format,
            available,
            key_names,
        });
    }

    if any_unavailable {
        warnings.push(WarningCode::WSecretKeyMissing);
    }

    Ok(SecretListOutput {
        initialized,
        secrets,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    struct CountingChecker {
        calls: AtomicUsize,
        available: bool,
    }

    impl KeyAvailabilityChecker for CountingChecker {
        fn is_available(&self, _vault_root: &Path, _secret_path: &Path) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.available
        }
    }

    #[test]
    fn uninitialized_and_zero_exposure_metadata() {
        let dir = TempDir::new().unwrap();
        let checker = CountingChecker {
            calls: AtomicUsize::new(0),
            available: true,
        };

        // Uninitialized returns initialized: false
        let out0 =
            list_vault_secrets("team", VaultKind::Team, dir.path(), false, &checker).unwrap();
        assert!(!out0.initialized);
        assert!(out0.secrets.is_empty());

        // Valid encrypted fixture: returns metadata + key_names, NEVER ciphertext or plaintext
        fs::create_dir_all(dir.path().join("secrets")).unwrap();
        fs::write(
            dir.path().join("secrets/github-readonly.enc.yaml"),
            "handle: secret://team/github-readonly\npurpose: Read-only GitHub token\nowner: dick\nrotated_at: 2026-12-21T00:00:00Z\nformat: env\ndata:\n  GITHUB_TOKEN: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n",
        )
        .unwrap();
        // Plaintext secret value must be skipped & warned!
        fs::write(
            dir.path().join("secrets/bad-plain.enc.yaml"),
            "handle: secret://team/bad-plain\npurpose: Bad\nowner: dick\nrotated_at: 2026-12-21T00:00:00Z\nformat: env\ndata:\n  API_KEY: plaintext_oops_12345\n",
        )
        .unwrap();

        let out1 = list_vault_secrets("team", VaultKind::Team, dir.path(), true, &checker).unwrap();
        assert!(out1.initialized);
        assert_eq!(out1.secrets.len(), 1);
        assert_eq!(out1.secrets[0].handle, "secret://team/github-readonly");
        assert_eq!(out1.secrets[0].key_names, vec!["GITHUB_TOKEN"]);
        assert!(out1.warnings.contains(&WarningCode::WPlaintextSecret));

        let json = serde_json::to_string(&out1.secrets).unwrap();
        assert!(!json.contains("ENC["));
        assert!(!json.contains("plaintext_oops"));
    }
}
