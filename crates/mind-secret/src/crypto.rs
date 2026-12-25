use crate::keys::parse_age_recipient;
use crate::sops_config::DEFAULT_UNENCRYPTED_REGEX;
use aes_gcm::aead::consts::{U12, U32};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, KeyInit, Nonce};
use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::x25519;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use mind_core::error::{ErrorCode, MindError};
use mind_core::id::{is_valid_secret_name, is_valid_user_slug, parse_rfc3339_utc};
use mind_core::secret_guard::validate_encrypted_secret_yaml;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use zeroize::Zeroizing;

type Aes256Gcm32 = AesGcm<Aes256, U32>;
type Aes256Gcm12 = AesGcm<Aes256, U12>;

pub const SOPS_COMPAT_VERSION: &str = "3.9.0";

/// Plaintext metadata header for a secret file (`secrets/<name>.enc.yaml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFileMeta {
    pub handle: String,
    pub purpose: String,
    pub owner: String,
    pub rotated_at: String,
    pub format: String, // "env" | "raw"
}

/// Decrypted secret payload in memory.
/// Every value is `Zeroizing<String>` and `Debug` strictly redacts all values.
pub struct DecryptedSecret {
    pub meta: SecretFileMeta,
    pub data: BTreeMap<String, Zeroizing<String>>,
    pub recipients: Vec<String>,
}

impl std::fmt::Debug for DecryptedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&String> = self.data.keys().collect();
        f.debug_struct("DecryptedSecret")
            .field("meta", &self.meta)
            .field("key_names", &keys)
            .field("data", &"[REDACTED]")
            .field("recipients", &self.recipients)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SopsAgeEntry {
    pub recipient: String,
    pub enc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SopsMetadata {
    #[serde(default)]
    age: Vec<SopsAgeEntry>,
    #[serde(default)]
    lastmodified: String,
    #[serde(default)]
    mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unencrypted_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encrypted_regex: Option<String>,
    #[serde(default)]
    mac_only_encrypted: bool,
    #[serde(default)]
    version: String,
}

/// Extract recipient public keys (`age1...`) listed in `sops.age[].recipient` WITHOUT decrypting.
pub fn extract_file_recipients(yaml_str: &str) -> Vec<String> {
    let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(yaml_str) else {
        return Vec::new();
    };
    let Some(sops_val) = val
        .as_mapping()
        .and_then(|m| m.get(serde_yaml::Value::String("sops".into())))
    else {
        return Vec::new();
    };
    let Ok(meta) = serde_yaml::from_value::<SopsMetadata>(sops_val.clone()) else {
        return Vec::new();
    };
    meta.age.into_iter().map(|e| e.recipient).collect()
}

/// Validate metadata before encryption.
pub fn validate_secret_meta(
    meta: &SecretFileMeta,
    vault: &str,
    name: &str,
) -> Result<(), MindError> {
    if !is_valid_secret_name(name) {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            format!("invalid secret name '{name}'"),
        ));
    }
    let expected = format!("secret://{vault}/{name}");
    if meta.handle != expected {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            format!("secret handle '{}' must match '{expected}'", meta.handle),
        ));
    }
    if meta.purpose.is_empty() || meta.purpose.chars().count() > 200 {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            "secret purpose must be 1..=200 characters",
        ));
    }
    if !is_valid_user_slug(&meta.owner) {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            format!("invalid secret owner '{}'", meta.owner),
        ));
    }
    if parse_rfc3339_utc(&meta.rotated_at).is_none() {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            format!("invalid RFC 3339 UTC rotated_at '{}'", meta.rotated_at),
        ));
    }
    if !matches!(meta.format.as_str(), "env" | "raw") {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            format!(
                "invalid secret format '{}'; expected 'env' or 'raw'",
                meta.format
            ),
        ));
    }
    Ok(())
}

/// Encrypt a secret file using a brand-new random 32-byte AES-256-GCM DEK wrapped with `age`
/// for every authorized recipient, producing a SOPS v3 compatible YAML document.
pub fn encrypt_secret_file(
    meta: &SecretFileMeta,
    plaintext_data: &BTreeMap<String, Zeroizing<String>>,
    recipients: &[String],
    lastmodified_rfc3339: &str,
) -> Result<String, MindError> {
    let mut dek = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *dek);
    encrypt_secret_file_with_dek(meta, plaintext_data, recipients, lastmodified_rfc3339, &dek)
}

fn encrypt_secret_file_with_dek(
    meta: &SecretFileMeta,
    plaintext_data: &BTreeMap<String, Zeroizing<String>>,
    recipients: &[String],
    lastmodified_rfc3339: &str,
    dek: &[u8; 32],
) -> Result<String, MindError> {
    if recipients.is_empty() {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            "at least one age recipient is required to encrypt a secret",
        ));
    }

    // Wrap DEK for each recipient using armored age X25519
    let mut age_entries = Vec::with_capacity(recipients.len());
    let mut seen = Vec::new();
    for raw_r in recipients {
        let parsed = parse_age_recipient(raw_r)?;
        let canon = parsed.to_string();
        if seen.contains(&canon) {
            continue;
        }
        seen.push(canon.clone());
        let enc = age_encrypt_dek(&parsed, dek)?;
        age_entries.push(SopsAgeEntry {
            recipient: canon,
            enc,
        });
    }

    // Encrypt every value in `data` with SOPS AES-256-GCM (32-byte IV, AAD = "data:<key>:")
    let mut enc_data = BTreeMap::new();
    for (k, v) in plaintext_data {
        let aad = format!("data:{k}:");
        let enc_val = sops_aes_encrypt_str(dek, v.as_str(), aad.as_bytes())?;
        enc_data.insert(k.clone(), enc_val);
    }

    // Compute SOPS SHA-512 MAC over all plaintext leaf values in exact YAML output order:
    // handle, purpose, owner, rotated_at, format, data.<k>...
    let mut hasher = Sha512::new();
    hasher.update(meta.handle.as_bytes());
    hasher.update(meta.purpose.as_bytes());
    hasher.update(meta.owner.as_bytes());
    hasher.update(meta.rotated_at.as_bytes());
    hasher.update(meta.format.as_bytes());
    for v in plaintext_data.values() {
        hasher.update(v.as_bytes());
    }
    let mac_hex = to_upper_hex(&hasher.finalize());
    let enc_mac = sops_aes_encrypt_str(dek, &mac_hex, lastmodified_rfc3339.as_bytes())?;

    // Emit canonical, deterministic SOPS v3 YAML (quoting timestamps so Go/sops keeps them as strings!)
    let mut out = String::new();
    out.push_str(&format!("handle: {}\n", yaml_quote_if_needed(&meta.handle)));
    out.push_str(&format!(
        "purpose: {}\n",
        yaml_quote_if_needed(&meta.purpose)
    ));
    out.push_str(&format!("owner: {}\n", yaml_quote_if_needed(&meta.owner)));
    out.push_str(&format!("rotated_at: \"{}\"\n", meta.rotated_at));
    out.push_str(&format!("format: {}\n", meta.format));
    if enc_data.is_empty() {
        out.push_str("data: {}\n");
    } else {
        out.push_str("data:\n");
        for (k, enc_v) in &enc_data {
            out.push_str(&format!("    {k}: {enc_v}\n"));
        }
    }
    out.push_str("sops:\n");
    out.push_str("    age:\n");
    for entry in &age_entries {
        out.push_str(&format!("        - recipient: {}\n", entry.recipient));
        out.push_str("          enc: |\n");
        for line in entry.enc.lines() {
            out.push_str(&format!("            {line}\n"));
        }
    }
    out.push_str(&format!("    lastmodified: \"{lastmodified_rfc3339}\"\n"));
    out.push_str(&format!("    mac: {enc_mac}\n"));
    out.push_str(&format!(
        "    unencrypted_regex: {DEFAULT_UNENCRYPTED_REGEX}\n"
    ));
    out.push_str(&format!("    version: {SOPS_COMPAT_VERSION}\n"));

    // Final defense-in-depth self-check: ensure output passes encrypted YAML guard!
    if let Err(reason) = validate_encrypted_secret_yaml(&out) {
        return Err(MindError::new(
            ErrorCode::EPlaintextSecretValue,
            format!("encrypted secret self-check failed ({reason})"),
        ));
    }

    Ok(out)
}

/// Decrypt a SOPS + age encrypted YAML file (`secrets/<name>.enc.yaml`) in memory.
/// Strictly verifies:
/// - No plaintext secret values exist in `data`
/// - Caller holds an authorized age identity listed in `sops.age[]`
/// - Every encrypted value authenticates with its path AAD
/// - SOPS SHA-512 document MAC verifies cleanly (tamper detection)
pub fn decrypt_secret_file(
    yaml_str: &str,
    identities: &[x25519::Identity],
) -> Result<DecryptedSecret, MindError> {
    if let Err(reason) = validate_encrypted_secret_yaml(yaml_str) {
        return Err(MindError::new(
            ErrorCode::EPlaintextSecretValue,
            format!("secret file rejected before decryption ({reason})"),
        ));
    }
    if identities.is_empty() {
        return Err(MindError::new(
            ErrorCode::EScopeDenied,
            "no local age private keys found; cannot decrypt secret",
        )
        .with_hint("set ONEMIND_AGE_KEY_FILE / SOPS_AGE_KEY_FILE or pass --key-file"));
    }

    let root_val: serde_yaml::Value = serde_yaml::from_str(yaml_str).map_err(|e| {
        MindError::new(
            ErrorCode::ESchemaInvalid,
            format!("failed to parse secret YAML: {e}"),
        )
    })?;
    let root_map = root_val.as_mapping().ok_or_else(|| {
        MindError::new(
            ErrorCode::ESchemaInvalid,
            "secret YAML root must be a mapping",
        )
    })?;

    let sops_val = root_map
        .get(serde_yaml::Value::String("sops".into()))
        .ok_or_else(|| {
            MindError::new(
                ErrorCode::ESchemaInvalid,
                "missing 'sops' metadata section in encrypted secret file",
            )
        })?;
    let sops_meta: SopsMetadata = serde_yaml::from_value(sops_val.clone()).map_err(|e| {
        MindError::new(
            ErrorCode::ESchemaInvalid,
            format!("invalid 'sops' metadata section: {e}"),
        )
    })?;

    let dek = unwrap_dek_from_age_entries(&sops_meta.age, identities)?;

    let mut decrypted_data: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut mac_hasher = Sha512::new();

    // Walk top-level keys in exact YAML order for SOPS MAC computation
    for (k_val, v_val) in root_map {
        let Some(k_str) = k_val.as_str() else {
            continue;
        };
        if k_str == "sops" {
            continue;
        }
        if k_str == "data" {
            if let Some(dmap) = v_val.as_mapping() {
                for (dk_val, dv_val) in dmap {
                    let Some(dk_str) = dk_val.as_str() else {
                        continue;
                    };
                    match dv_val {
                        serde_yaml::Value::Null => {
                            decrypted_data
                                .insert(dk_str.to_string(), Zeroizing::new(String::new()));
                        }
                        serde_yaml::Value::String(s) if s.is_empty() => {
                            decrypted_data
                                .insert(dk_str.to_string(), Zeroizing::new(String::new()));
                        }
                        serde_yaml::Value::String(enc_str) if enc_str.starts_with("ENC[") => {
                            let aad = format!("data:{dk_str}:");
                            let plain = sops_aes_decrypt_str(&dek, enc_str, aad.as_bytes())?;
                            mac_hasher.update(plain.as_bytes());
                            decrypted_data.insert(dk_str.to_string(), plain);
                        }
                        _ => {
                            return Err(MindError::new(
                                ErrorCode::EPlaintextSecretValue,
                                format!("non-encrypted value found for key '{dk_str}'"),
                            ));
                        }
                    }
                }
            }
        } else {
            // Unencrypted metadata leaf (handle, purpose, owner, rotated_at, format, etc.)
            if !sops_meta.mac_only_encrypted {
                hash_yaml_leaves(v_val, &mut mac_hasher);
            }
        }
    }

    // Verify SOPS MAC if present
    if !sops_meta.mac.is_empty() {
        let expected_mac =
            sops_aes_decrypt_str(&dek, &sops_meta.mac, sops_meta.lastmodified.as_bytes())?;
        let computed_mac = to_upper_hex(&mac_hasher.finalize());
        if expected_mac.as_str() != computed_mac {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                "SOPS MAC verification failed; encrypted secret file may have been tampered with",
            ));
        }
    }

    let get_str = |key: &str| -> Result<String, MindError> {
        root_map
            .get(serde_yaml::Value::String(key.into()))
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| {
                MindError::new(
                    ErrorCode::ESchemaInvalid,
                    format!("missing required string field '{key}' in secret file"),
                )
            })
    };

    let meta = SecretFileMeta {
        handle: get_str("handle")?,
        purpose: get_str("purpose")?,
        owner: get_str("owner")?,
        rotated_at: get_str("rotated_at")?,
        format: get_str("format")?,
    };
    let recipients = sops_meta.age.into_iter().map(|e| e.recipient).collect();

    Ok(DecryptedSecret {
        meta,
        data: decrypted_data,
        recipients,
    })
}

/// Re-encrypt an existing secret file for an updated recipient list.
/// - When `rotate_dek == false` (e.g. `grant`): keeps existing `rotated_at` and re-wraps using current DEK
///   (re-emits cleanly with valid MAC).
/// - When `rotate_dek == true` (e.g. `rotate` / `revoke --rotate`): generates a brand-new random 32-byte DEK
///   and fresh IVs for every value, updating `rotated_at` so revoked keys AND old DEKs can never decrypt!
pub fn reencrypt_secret_file(
    yaml_str: &str,
    identities: &[x25519::Identity],
    new_recipients: &[String],
    rotate_dek: bool,
    now_rfc3339: &str,
    overrides: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<String, MindError> {
    let mut dec = decrypt_secret_file(yaml_str, identities)?;
    if let Some(ov) = overrides {
        for (k, v) in ov {
            dec.data.insert(k.clone(), v.clone());
        }
    }
    if rotate_dek {
        dec.meta.rotated_at = now_rfc3339.to_string();
        encrypt_secret_file(&dec.meta, &dec.data, new_recipients, now_rfc3339)
    } else {
        // Recover existing DEK so unchanged values could keep DEK, or re-encrypt with same DEK & fresh age wraps
        let root_val: serde_yaml::Value = serde_yaml::from_str(yaml_str).map_err(|e| {
            MindError::new(ErrorCode::ESchemaInvalid, format!("YAML parse error: {e}"))
        })?;
        let sops_val = root_val
            .as_mapping()
            .and_then(|m| m.get(serde_yaml::Value::String("sops".into())))
            .ok_or_else(|| MindError::new(ErrorCode::ESchemaInvalid, "missing sops metadata"))?;
        let sops_meta: SopsMetadata = serde_yaml::from_value(sops_val.clone()).map_err(|e| {
            MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("invalid sops metadata: {e}"),
            )
        })?;
        let dek = unwrap_dek_from_age_entries(&sops_meta.age, identities)?;
        encrypt_secret_file_with_dek(&dec.meta, &dec.data, new_recipients, now_rfc3339, &dek)
    }
}

fn age_encrypt_dek(recipient: &x25519::Recipient, dek: &[u8; 32]) -> Result<String, MindError> {
    let recipients: Vec<&dyn age::Recipient> = vec![recipient];
    let encryptor = age::Encryptor::with_recipients(recipients.into_iter()).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to initialize age encryptor: {e}"),
        )
    })?;
    let mut buf = Vec::new();
    let armored = ArmoredWriter::wrap_output(&mut buf, Format::AsciiArmor).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to initialize age armor writer: {e}"),
        )
    })?;
    let mut writer = encryptor.wrap_output(armored).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to wrap age encryption stream: {e}"),
        )
    })?;
    writer.write_all(dek).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to encrypt data key with age: {e}"),
        )
    })?;
    let armored_out = writer.finish().map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to finalize age encryption stream: {e}"),
        )
    })?;
    armored_out.finish().map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to finalize age armor output: {e}"),
        )
    })?;
    String::from_utf8(buf).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("non-UTF8 armored age ciphertext: {e}"),
        )
    })
}

fn unwrap_dek_from_age_entries(
    entries: &[SopsAgeEntry],
    identities: &[x25519::Identity],
) -> Result<Zeroizing<[u8; 32]>, MindError> {
    if entries.is_empty() {
        return Err(MindError::new(
            ErrorCode::ESchemaInvalid,
            "no age recipients present in sops metadata",
        ));
    }
    let id_refs: Vec<&dyn age::Identity> =
        identities.iter().map(|i| i as &dyn age::Identity).collect();

    for entry in entries {
        let reader = ArmoredReader::new(entry.enc.as_bytes());
        let Ok(decryptor) = age::Decryptor::new(reader) else {
            continue;
        };
        let Ok(mut stream) = decryptor.decrypt(id_refs.iter().copied()) else {
            continue;
        };
        let mut plain = Zeroizing::new(Vec::new());
        if stream.read_to_end(&mut plain).is_ok() && plain.len() == 32 {
            let mut dek = Zeroizing::new([0u8; 32]);
            dek.copy_from_slice(&plain);
            return Ok(dek);
        }
    }

    Err(MindError::new(
        ErrorCode::EScopeDenied,
        "none of the local age identities are authorized to decrypt this secret",
    )
    .with_hint("ask a vault owner to run `onemind secret grant --recipient <your-age-pubkey>`"))
}

/// Encrypt a UTF-8 string into SOPS format: `ENC[AES256_GCM,data:<b64>,iv:<b64>,tag:<b64>,type:str]`
fn sops_aes_encrypt_str(dek: &[u8; 32], plaintext: &str, aad: &[u8]) -> Result<String, MindError> {
    let cipher = Aes256Gcm32::new_from_slice(dek).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("AES-256-GCM key init error: {e}"),
        )
    })?;
    let mut iv = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut iv);
    let nonce = Nonce::<U32>::from_slice(&iv);

    let ct_and_tag = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad,
            },
        )
        .map_err(|_| MindError::new(ErrorCode::EInternal, "AES-256-GCM encryption failed"))?;

    if ct_and_tag.len() < 16 {
        return Err(MindError::new(
            ErrorCode::EInternal,
            "unexpected short AES-GCM output",
        ));
    }
    let split = ct_and_tag.len() - 16;
    let data_b64 = B64.encode(&ct_and_tag[..split]);
    let iv_b64 = B64.encode(iv);
    let tag_b64 = B64.encode(&ct_and_tag[split..]);
    Ok(format!(
        "ENC[AES256_GCM,data:{data_b64},iv:{iv_b64},tag:{tag_b64},type:str]"
    ))
}

/// Decrypt a SOPS `ENC[AES256_GCM,data:...,iv:...,tag:...,type:...]` string (supports 32-byte and 12-byte IV).
fn sops_aes_decrypt_str(
    dek: &[u8; 32],
    enc_str: &str,
    aad: &[u8],
) -> Result<Zeroizing<String>, MindError> {
    let inner = enc_str
        .strip_prefix("ENC[")
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| {
            MindError::new(
                ErrorCode::ESchemaInvalid,
                "malformed SOPS ENC[...] envelope",
            )
        })?;

    let mut parts = inner.split(',');
    let algo = parts.next().unwrap_or("");
    if algo != "AES256_GCM" {
        return Err(MindError::new(
            ErrorCode::ESchemaInvalid,
            format!("unsupported SOPS cipher '{algo}'"),
        ));
    }

    let mut data_b64: Option<&str> = None;
    let mut iv_b64: Option<&str> = None;
    let mut tag_b64: Option<&str> = None;

    for kv in parts {
        if let Some((k, v)) = kv.split_once(':') {
            match k {
                "data" => data_b64 = Some(v),
                "iv" => iv_b64 = Some(v),
                "tag" => tag_b64 = Some(v),
                _ => {}
            }
        }
    }

    let (Some(d), Some(i), Some(t)) = (data_b64, iv_b64, tag_b64) else {
        return Err(MindError::new(
            ErrorCode::ESchemaInvalid,
            "missing data/iv/tag in SOPS ENC[...] block",
        ));
    };

    let data = B64
        .decode(d)
        .map_err(|_| MindError::new(ErrorCode::ESchemaInvalid, "invalid base64 in SOPS data"))?;
    let iv = B64
        .decode(i)
        .map_err(|_| MindError::new(ErrorCode::ESchemaInvalid, "invalid base64 in SOPS iv"))?;
    let tag = B64
        .decode(t)
        .map_err(|_| MindError::new(ErrorCode::ESchemaInvalid, "invalid base64 in SOPS tag"))?;

    let mut combined = Vec::with_capacity(data.len() + tag.len());
    combined.extend_from_slice(&data);
    combined.extend_from_slice(&tag);

    let plain_bytes = match iv.len() {
        32 => {
            let cipher = Aes256Gcm32::new_from_slice(dek)
                .map_err(|_| MindError::new(ErrorCode::EInternal, "AES-256-GCM key init error"))?;
            cipher
                .decrypt(
                    Nonce::<U32>::from_slice(&iv),
                    Payload {
                        msg: &combined,
                        aad,
                    },
                )
                .map_err(|_| {
                    MindError::new(
                        ErrorCode::ESchemaInvalid,
                        "AES-256-GCM authentication failed (tampered ciphertext or wrong AAD)",
                    )
                })?
        }
        12 => {
            let cipher = Aes256Gcm12::new_from_slice(dek)
                .map_err(|_| MindError::new(ErrorCode::EInternal, "AES-256-GCM key init error"))?;
            cipher
                .decrypt(
                    Nonce::<U12>::from_slice(&iv),
                    Payload {
                        msg: &combined,
                        aad,
                    },
                )
                .map_err(|_| {
                    MindError::new(
                        ErrorCode::ESchemaInvalid,
                        "AES-256-GCM authentication failed (tampered ciphertext or wrong AAD)",
                    )
                })?
        }
        other => {
            return Err(MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("unsupported SOPS AES-GCM IV length {other}"),
            ));
        }
    };

    let plain_z = Zeroizing::new(plain_bytes);
    let s = String::from_utf8(plain_z.to_vec()).map_err(|_| {
        MindError::new(
            ErrorCode::ESchemaInvalid,
            "decrypted SOPS value is not valid UTF-8",
        )
    })?;
    Ok(Zeroizing::new(s))
}

fn hash_yaml_leaves(val: &serde_yaml::Value, hasher: &mut Sha512) {
    match val {
        serde_yaml::Value::Null => {}
        serde_yaml::Value::Bool(b) => hasher.update(if *b {
            b"true".as_slice()
        } else {
            b"false".as_slice()
        }),
        serde_yaml::Value::Number(n) => hasher.update(n.to_string().as_bytes()),
        serde_yaml::Value::String(s) => hasher.update(s.as_bytes()),
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                hash_yaml_leaves(item, hasher);
            }
        }
        serde_yaml::Value::Mapping(map) => {
            for (_, v) in map {
                hash_yaml_leaves(v, hasher);
            }
        }
        serde_yaml::Value::Tagged(t) => hash_yaml_leaves(&t.value, hasher),
    }
}

fn to_upper_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02X}");
    }
    s
}

fn yaml_quote_if_needed(s: &str) -> String {
    let needs_quote = s.is_empty()
        || s.contains('\n')
        || s.contains(':')
        || s.contains('#')
        || s.starts_with([
            ' ', '"', '\'', '&', '*', '!', '|', '>', '%', '@', '`', '[', '{',
        ])
        || s.ends_with(' ');
    if needs_quote {
        let escaped = s
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        format!("\"{escaped}\"")
    } else {
        s.to_string()
    }
}
