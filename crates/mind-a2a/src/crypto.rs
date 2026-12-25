use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature as DalekSignature, Signer, SigningKey, Verifier, VerifyingKey};
use mind_core::config::TrustedA2aKey;
use mind_core::error::{ErrorCode, MindError};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// A2A-Link compatible signature block (`a2a-protocol/v0.2.1` & `a2a-m2/v0.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A2aSignature {
    pub key_id: String,
    pub algorithm: String,
    pub value: String,
}

/// Generate a fresh Ed25519 keypair (primarily for audit signing or integration fixtures).
pub fn generate_ed25519_keypair() -> (SigningKey, VerifyingKey) {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    (signing, verifying)
}

/// Encode an Ed25519 verifying key in A2A-Link standard URL-safe base64 (no padding).
pub fn encode_public_key_b64url(vk: &VerifyingKey) -> String {
    URL_SAFE_NO_PAD.encode(vk.to_bytes())
}

/// RFC 8785 JSON Canonicalization Scheme (JCS) bytes matching `a2a-crypto::jcs_bytes`.
pub fn jcs_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, MindError> {
    serde_jcs::to_vec(value).map_err(|e| {
        MindError::new(
            ErrorCode::ESchemaInvalid,
            format!("JCS canonicalization failed: {e}"),
        )
    })
}

/// Compute A2A-Link canonical digest `"sha256:<base64url_no_pad>"` over JCS bytes.
pub fn sha256_jcs<T: Serialize>(value: &T) -> Result<String, MindError> {
    let bytes = jcs_bytes(value)?;
    let digest = Sha256::digest(&bytes);
    Ok(format!("sha256:{}", URL_SAFE_NO_PAD.encode(digest)))
}

/// Decode a base64url (no pad), standard base64, or hex byte string.
pub fn decode_key_or_sig_bytes(raw: &str) -> Result<Vec<u8>, MindError> {
    let s = raw.trim();
    // Try hex if exact 64 or 128 hex chars
    if (s.len() == 64 || s.len() == 128) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Vec::with_capacity(s.len() / 2);
        for pair in s.as_bytes().chunks_exact(2) {
            let hex_str = std::str::from_utf8(pair).unwrap();
            let byte = u8::from_str_radix(hex_str, 16).map_err(|_| {
                MindError::new(
                    ErrorCode::EScopeDenied,
                    "invalid hex bytes in key/signature",
                )
            })?;
            out.push(byte);
        }
        return Ok(out);
    }
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| STANDARD.decode(s))
        .map_err(|_| {
            MindError::new(
                ErrorCode::EScopeDenied,
                "invalid base64/hex encoding in key or signature",
            )
        })
}

pub fn parse_verifying_key(raw: &str) -> Result<VerifyingKey, MindError> {
    let bytes = decode_key_or_sig_bytes(raw)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        MindError::new(
            ErrorCode::EConfigInvalid,
            "Ed25519 verifying key must be exactly 32 bytes",
        )
    })?;
    VerifyingKey::from_bytes(&arr).map_err(|e| {
        MindError::new(
            ErrorCode::EConfigInvalid,
            format!("invalid Ed25519 key: {e}"),
        )
    })
}

/// Sign a JSON-serializable record using Ed25519 over RFC 8785 JCS after stripping `excluded_fields`
/// (identical to `a2a-identity-policy/src/support.rs`).
pub fn sign_jcs_record<T: Serialize>(
    record: &T,
    excluded_fields: &[&str],
    key_id: &str,
    signing_key: &SigningKey,
) -> Result<A2aSignature, MindError> {
    let mut val = serde_json::to_value(record)
        .map_err(|e| MindError::new(ErrorCode::ESchemaInvalid, format!("serialize error: {e}")))?;
    let obj = val.as_object_mut().ok_or_else(|| {
        MindError::new(
            ErrorCode::ESchemaInvalid,
            "signed record must be a JSON object",
        )
    })?;
    for f in excluded_fields {
        obj.remove(*f);
    }
    let canonical = jcs_bytes(&val)?;
    let sig = signing_key.sign(&canonical);
    Ok(A2aSignature {
        key_id: key_id.to_string(),
        algorithm: "Ed25519".to_string(),
        value: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
    })
}

/// Verify an A2A-Link Ed25519 signature over RFC 8785 JCS after stripping `excluded_fields`.
pub fn verify_jcs_record(
    record: &Value,
    signature: &A2aSignature,
    excluded_fields: &[&str],
    verifying_key: &VerifyingKey,
) -> Result<(), MindError> {
    if signature.algorithm != "Ed25519" {
        return Err(MindError::new(
            ErrorCode::EScopeDenied,
            format!(
                "unsupported signature algorithm '{}', expected Ed25519",
                signature.algorithm
            ),
        ));
    }
    let mut stripped = record.clone();
    let obj = stripped
        .as_object_mut()
        .ok_or_else(|| MindError::new(ErrorCode::ESchemaInvalid, "record must be a JSON object"))?;
    for f in excluded_fields {
        obj.remove(*f);
    }
    let sig_bytes = decode_key_or_sig_bytes(&signature.value)?;
    let dalek_sig = DalekSignature::from_slice(&sig_bytes).map_err(|_| {
        MindError::new(
            ErrorCode::EScopeDenied,
            "malformed Ed25519 signature length",
        )
    })?;
    let canonical = jcs_bytes(&stripped)?;
    verifying_key.verify(&canonical, &dalek_sig).map_err(|_| {
        MindError::new(
            ErrorCode::EScopeDenied,
            format!(
                "Ed25519 signature verification failed for key_id '{}'",
                signature.key_id
            ),
        )
    })
}

/// Trusted Ed25519 verifying keyring with optional organization isolation
/// (compatible with A2A-Link `StaticGenesis`, `PeerBundle`, and One-Mind `[[a2a.trusted_keys]]`).
#[derive(Debug, Clone, Default)]
pub struct TrustedKeyring {
    by_key_id: BTreeMap<String, VerifyingKey>,
    by_org: BTreeMap<String, BTreeMap<String, VerifyingKey>>,
}

impl TrustedKeyring {
    pub fn is_empty(&self) -> bool {
        self.by_key_id.is_empty() && self.by_org.is_empty()
    }

    pub fn insert(&mut self, org_id: Option<&str>, key_id: &str, key: VerifyingKey) {
        self.by_key_id.insert(key_id.to_string(), key);
        if let Some(org) = org_id
            && !org.is_empty()
        {
            self.by_org
                .entry(org.to_string())
                .or_default()
                .insert(key_id.to_string(), key);
        }
    }

    pub fn load_config_entries(&mut self, entries: &[TrustedA2aKey]) -> Result<(), MindError> {
        for e in entries {
            let vk = parse_verifying_key(&e.public_key)?;
            self.insert(e.org_id.as_deref(), &e.key_id, vk);
        }
        Ok(())
    }

    /// Load trusted keys from a JSON file. Supports:
    /// 1. Array of `{ key_id, org_id?, public_key }`
    /// 2. Object `{ "keys": [ ... ] }`
    /// 3. A2A-Link `StaticGenesis` (`{ "organizations": [{ "org_id", "root_keys": [...] }] }`)
    /// 4. A2A-Link `PeerBundle` (`{ "org_id", "signing_key_id", "signing_public_key" }` or `{ "org_public_key" }`)
    pub fn load_json_file(&mut self, path: &Path) -> Result<usize, MindError> {
        let raw = fs::read_to_string(path).map_err(|e| {
            MindError::new(
                ErrorCode::EConfigInvalid,
                format!("failed to read trusted keys file '{}': {e}", path.display()),
            )
        })?;
        self.load_json_str(&raw)
    }

    pub fn load_json_str(&mut self, raw: &str) -> Result<usize, MindError> {
        let val: Value = serde_json::from_str(raw).map_err(|e| {
            MindError::new(
                ErrorCode::EConfigInvalid,
                format!("invalid trusted keys JSON: {e}"),
            )
        })?;
        let mut added = 0usize;

        if let Some(arr) = val.as_array() {
            for item in arr {
                added += self.load_single_key_obj(item, None)?;
            }
            return Ok(added);
        }

        if let Some(obj) = val.as_object() {
            if let Some(keys) = obj.get("keys").and_then(|v| v.as_array()) {
                for item in keys {
                    added += self.load_single_key_obj(item, None)?;
                }
            }
            if let Some(orgs) = obj.get("organizations").and_then(|v| v.as_array()) {
                for org in orgs {
                    let org_id = org.get("org_id").and_then(|v| v.as_str());
                    if let Some(root_keys) = org.get("root_keys").and_then(|v| v.as_array()) {
                        for rk in root_keys {
                            if rk.get("status").and_then(|v| v.as_str()) == Some("revoked") {
                                continue;
                            }
                            added += self.load_single_key_obj(rk, org_id)?;
                        }
                    }
                }
            }
            // A2A-Link PeerBundle format
            if let Some(org_id) = obj.get("org_id").and_then(|v| v.as_str()) {
                if let (Some(kid), Some(pk)) = (
                    obj.get("signing_key_id").and_then(|v| v.as_str()),
                    obj.get("signing_public_key").and_then(|v| v.as_str()),
                ) {
                    self.insert(Some(org_id), kid, parse_verifying_key(pk)?);
                    added += 1;
                }
                if let (Some(kid), Some(pk)) = (
                    obj.get("org_key_id").and_then(|v| v.as_str()),
                    obj.get("org_public_key").and_then(|v| v.as_str()),
                ) {
                    self.insert(Some(org_id), kid, parse_verifying_key(pk)?);
                    added += 1;
                }
            }
            if obj.contains_key("key_id") && obj.contains_key("public_key") {
                added += self.load_single_key_obj(&val, None)?;
            }
        }

        Ok(added)
    }

    fn load_single_key_obj(
        &mut self,
        item: &Value,
        default_org: Option<&str>,
    ) -> Result<usize, MindError> {
        let Some(key_id) = item.get("key_id").and_then(|v| v.as_str()) else {
            return Ok(0);
        };
        let Some(pub_str) = item.get("public_key").and_then(|v| v.as_str()) else {
            return Ok(0);
        };
        if let Some(alg) = item.get("algorithm").and_then(|v| v.as_str())
            && alg != "Ed25519"
        {
            return Ok(0);
        }
        let org_id = item.get("org_id").and_then(|v| v.as_str()).or(default_org);
        let vk = parse_verifying_key(pub_str)?;
        self.insert(org_id, key_id, vk);
        Ok(1)
    }

    /// Resolve a trusted verifying key, enforcing org isolation when `expected_org` has registered keys.
    pub fn resolve(
        &self,
        expected_org: Option<&str>,
        key_id: &str,
    ) -> Result<&VerifyingKey, MindError> {
        if let Some(org) = expected_org
            && !org.is_empty()
            && let Some(org_keys) = self.by_org.get(org)
        {
            return org_keys.get(key_id).ok_or_else(|| {
                MindError::new(
                    ErrorCode::EScopeDenied,
                    format!("key_id '{key_id}' is not authorized for org '{org}'"),
                )
            });
        }
        // If another org owns this key_id exclusively, prevent cross-org authority confusion
        if let Some(org) = expected_org
            && !org.is_empty()
            && self
                .by_org
                .iter()
                .any(|(other_org, keys)| other_org != org && keys.contains_key(key_id))
        {
            return Err(MindError::new(
                ErrorCode::EScopeDenied,
                format!("cross-org key authority denied for key_id '{key_id}' under org '{org}'"),
            ));
        }
        self.by_key_id.get(key_id).ok_or_else(|| {
            MindError::new(
                ErrorCode::EScopeDenied,
                format!("untrusted signing key_id '{key_id}'"),
            )
        })
    }
}
