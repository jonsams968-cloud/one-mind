pub mod broker;
pub mod crypto;
pub mod keys;
pub mod sops_config;

use crate::crypto::extract_file_recipients;
use crate::keys::local_public_keys;
use crate::sops_config::SopsConfig;
use mind_core::config::VaultKind;
use mind_core::error::{ErrorCode, MindError, WarningCode};
use mind_core::id::{is_valid_secret_name, parse_rfc3339_utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub use mind_core::secret_guard::{
    detect_plaintext_secret, detect_plaintext_secret_in_slice, validate_encrypted_secret_yaml,
};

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

/// Checks whether a local age private key matches a secret's authorized recipients
/// WITHOUT decrypting any secret file.
pub trait KeyAvailabilityChecker: Send + Sync {
    fn is_available(&self, vault_root: &Path, secret_path: &Path) -> bool;
}

/// Real M2 zero-decryption availability checker:
/// Compares local age public keys (derived from `ONEMIND_AGE_KEY*` / `SOPS_AGE_KEY*` / default key files)
/// against `sops.age[].recipient` (or `.sops.yaml` fallback) WITHOUT ever decrypting any payload.
#[derive(Debug, Default, Clone)]
pub struct AgeKeyAvailabilityChecker {
    pub explicit_key_file: Option<PathBuf>,
}

impl AgeKeyAvailabilityChecker {
    pub fn new(explicit_key_file: Option<PathBuf>) -> Self {
        Self { explicit_key_file }
    }
}

impl KeyAvailabilityChecker for AgeKeyAvailabilityChecker {
    fn is_available(&self, vault_root: &Path, secret_path: &Path) -> bool {
        let local_pubs = local_public_keys(self.explicit_key_file.as_deref());
        if local_pubs.is_empty() {
            return false;
        }

        // First check explicit recipients embedded in the file's `sops.age[]` header (no decryption!)
        if let Ok(raw) = fs::read_to_string(secret_path) {
            let file_recipients = extract_file_recipients(&raw);
            if !file_recipients.is_empty() {
                return file_recipients.iter().any(|r| local_pubs.contains(r));
            }
        }

        // Fallback to `.sops.yaml` creation rule matching this path
        if let Ok(sops_cfg) = SopsConfig::load_from_vault(vault_root)
            && let Ok(rel) = secret_path.strip_prefix(vault_root)
        {
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if let Ok(recs) = sops_cfg.recipients_for_path(&rel_posix) {
                return recs.iter().any(|r| local_pubs.contains(r));
            }
        }
        false
    }
}

/// Backward-compatible alias for M1 callers.
pub type DefaultKeyChecker = AgeKeyAvailabilityChecker;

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
        if content.contains("AGE-SECRET-KEY-1") {
            warnings.push(WarningCode::WPlaintextSecret);
            continue;
        }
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
    use crate::crypto::{
        SecretFileMeta, decrypt_secret_file, encrypt_secret_file, reencrypt_secret_file,
    };
    use crate::keys::{generate_age_keypair, parse_identities_from_str, write_key_file_safely};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;
    use zeroize::Zeroizing;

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

        let out0 =
            list_vault_secrets("team", VaultKind::Team, dir.path(), false, &checker).unwrap();
        assert!(!out0.initialized);
        assert!(out0.secrets.is_empty());

        fs::create_dir_all(dir.path().join("secrets")).unwrap();
        fs::write(
            dir.path().join("secrets/github-readonly.enc.yaml"),
            "handle: secret://team/github-readonly\npurpose: Read-only GitHub token\nowner: dick\nrotated_at: 2026-12-21T00:00:00Z\nformat: env\ndata:\n  GITHUB_TOKEN: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n",
        )
        .unwrap();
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

    #[test]
    fn dual_member_sops_age_encrypt_grant_revoke_rotate_and_tamper_detection() {
        let alice = generate_age_keypair();
        let bob = generate_age_keypair();
        let alice_ids = parse_identities_from_str(&alice.secret_key).unwrap();
        let bob_ids = parse_identities_from_str(&bob.secret_key).unwrap();

        let meta = SecretFileMeta {
            handle: "secret://team/api-key".into(),
            purpose: "Shared API key".into(),
            owner: "alice".into(),
            rotated_at: "2026-12-25T10:00:00Z".into(),
            format: "env".into(),
        };
        let mut data = BTreeMap::new();
        data.insert(
            "API_TOKEN".into(),
            Zeroizing::new("sk-topsecret-value-1234567890".to_string()),
        );

        // 1. Encrypt ONLY for Alice
        let enc1 = encrypt_secret_file(
            &meta,
            &data,
            std::slice::from_ref(&alice.public_key),
            "2026-12-25T10:00:00Z",
        )
        .unwrap();
        assert!(!enc1.contains("sk-topsecret-value"));
        assert!(enc1.contains("ENC[AES256_GCM,"));
        assert!(enc1.contains(&alice.public_key));

        // Alice can decrypt, Bob CANNOT
        let dec_a = decrypt_secret_file(&enc1, &alice_ids).unwrap();
        assert_eq!(
            dec_a.data.get("API_TOKEN").unwrap().as_str(),
            "sk-topsecret-value-1234567890"
        );
        assert_eq!(
            decrypt_secret_file(&enc1, &bob_ids).unwrap_err().code,
            ErrorCode::EScopeDenied
        );

        // 2. Grant Bob
        let enc2 = reencrypt_secret_file(
            &enc1,
            &alice_ids,
            &[alice.public_key.clone(), bob.public_key.clone()],
            false,
            "2026-12-25T10:05:00Z",
            None,
        )
        .unwrap();
        let dec_b = decrypt_secret_file(&enc2, &bob_ids).unwrap();
        assert_eq!(
            dec_b.data.get("API_TOKEN").unwrap().as_str(),
            "sk-topsecret-value-1234567890"
        );

        // 3. Revoke Bob + Rotate DEK
        let enc3 = reencrypt_secret_file(
            &enc2,
            &alice_ids,
            std::slice::from_ref(&alice.public_key),
            true,
            "2026-12-25T10:10:00Z",
            None,
        )
        .unwrap();
        assert!(!enc3.contains(&bob.public_key));
        assert_eq!(
            decrypt_secret_file(&enc3, &bob_ids).unwrap_err().code,
            ErrorCode::EScopeDenied
        );
        let dec_a3 = decrypt_secret_file(&enc3, &alice_ids).unwrap();
        assert_eq!(dec_a3.meta.rotated_at, "2026-12-25T10:10:00Z");
        assert_eq!(
            dec_a3.data.get("API_TOKEN").unwrap().as_str(),
            "sk-topsecret-value-1234567890"
        );

        // 4. Tampering with metadata breaks SOPS MAC verification!
        let tampered = enc3.replace("Shared API key", "Tampered purpose");
        assert_eq!(
            decrypt_secret_file(&tampered, &alice_ids).unwrap_err().code,
            ErrorCode::ESchemaInvalid
        );

        // 5. Key file safety: refuses writing age private key inside vault directory
        let tmp = TempDir::new().unwrap();
        let vault = tmp.path().join("vault");
        fs::create_dir_all(&vault).unwrap();
        let err = write_key_file_safely(
            &vault.join("keys.txt"),
            &alice,
            std::slice::from_ref(&vault),
            "2026-12-25T10:00:00Z",
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::EPlaintextSecret);
    }
}
