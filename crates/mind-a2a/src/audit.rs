use crate::crypto::{A2aSignature, TrustedKeyring, sha256_jcs, sign_jcs_record, verify_jcs_record};
use ed25519_dalek::SigningKey;
use mind_core::a2a::SecretExecutionAuditSummary;
use mind_core::error::{ErrorCode, MindError};
use mind_core::secret_guard::detect_plaintext_secret;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub const AUDIT_RECORD_TYPE: &str = "OneMindSecretAuditEvent";
pub const AUDIT_CATALOG_VERSION: &str = "a2a-audit/v0.2.1";

/// Tamper-evident hash-chained audit entry aligned with A2A-Link's `previous_event_hash` +
/// `event_payload_hash` + optional Ed25519 signature over RFC 8785 JCS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OneMindAuditEntry {
    pub record_type: String,
    pub catalog_version: String,
    pub event_id: String,
    pub event_name: String,
    pub occurred_at: String,
    pub event_payload_hash: String,
    pub previous_event_hash: Option<String>,
    pub summary: SecretExecutionAuditSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<A2aSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    pub events: usize,
    pub verified: bool,
    pub signatures_verified: usize,
    pub last_event_hash: Option<String>,
}

/// Append a desensitized secret execution audit record to the hash-chained JSONL ledger.
/// Hard invariant: rejects any entry whose serialized payload matches a plaintext secret pattern.
pub fn append_audit_entry(
    log_path: &Path,
    summary: SecretExecutionAuditSummary,
    signing: Option<(&str, &SigningKey)>,
) -> Result<(OneMindAuditEntry, String), MindError> {
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to create audit log dir: {e}"),
            )
        })?;
    }

    // Read existing tail hash (validating the existing chain isn't corrupted before appending)
    let (prev_hash, seq) = if log_path.is_file() {
        let rep = verify_audit_chain(log_path, None)?;
        (rep.last_event_hash, rep.events + 1)
    } else {
        (None, 1)
    };

    let event_payload_hash = sha256_jcs(&summary)?;
    let event_name = if summary.decision == "allow" {
        "onemind.secret_broker.executed".to_string()
    } else {
        "onemind.secret_broker.denied".to_string()
    };

    let mut entry = OneMindAuditEntry {
        record_type: AUDIT_RECORD_TYPE.to_string(),
        catalog_version: AUDIT_CATALOG_VERSION.to_string(),
        event_id: format!("evt-{seq:06}-{}", &event_payload_hash[7..15]),
        event_name,
        occurred_at: summary.occurred_at.clone(),
        event_payload_hash,
        previous_event_hash: prev_hash,
        summary,
        signature: None,
    };

    if let Some((key_id, sk)) = signing {
        let sig = sign_jcs_record(&entry, &["signature"], key_id, sk)?;
        entry.signature = Some(sig);
    }

    let line = serde_json::to_string(&entry).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to serialize audit entry: {e}"),
        )
    })?;

    // Defense-in-depth: NEVER allow plaintext secrets into the audit ledger!
    if let Some(rule) = detect_plaintext_secret(&line) {
        return Err(MindError::new(
            ErrorCode::EPlaintextSecret,
            format!("refused to write audit entry containing plaintext secret ({rule})"),
        ));
    }

    let entry_hash = sha256_jcs(&entry)?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to open audit log '{}': {e}", log_path.display()),
            )
        })?;
    writeln!(file, "{line}").map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to append audit entry: {e}"),
        )
    })?;
    file.sync_all().map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to fsync audit log: {e}"),
        )
    })?;

    Ok((entry, entry_hash))
}

/// Verify the entire audit chain (`previous_event_hash`, `event_payload_hash`, zero plaintext secrets,
/// and Ed25519 signatures when present and a keyring is provided).
pub fn verify_audit_chain(
    log_path: &Path,
    keyring: Option<&TrustedKeyring>,
) -> Result<AuditVerifyReport, MindError> {
    if !log_path.is_file() {
        return Ok(AuditVerifyReport {
            events: 0,
            verified: true,
            signatures_verified: 0,
            last_event_hash: None,
        });
    }

    let text = fs::read_to_string(log_path).map_err(|e| {
        MindError::new(
            ErrorCode::EInternal,
            format!("failed to read audit log '{}': {e}", log_path.display()),
        )
    })?;

    let mut previous: Option<String> = None;
    let mut events = 0usize;
    let mut signatures_verified = 0usize;

    for (idx, line) in text.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        if let Some(rule) = detect_plaintext_secret(line) {
            return Err(MindError::new(
                ErrorCode::EPlaintextSecret,
                format!("audit event #{idx} contains plaintext secret pattern ({rule})"),
            ));
        }

        let entry: OneMindAuditEntry = serde_json::from_str(line).map_err(|e| {
            MindError::new(
                ErrorCode::ESchemaInvalid,
                format!("corrupted audit entry at line {}: {e}", idx + 1),
            )
        })?;

        if entry.previous_event_hash != previous {
            return Err(MindError::new(
                ErrorCode::EScopeDenied,
                format!("audit chain broken at event #{idx}: previous_event_hash mismatch"),
            )
            .with_details(json!({
                "event_index": idx,
                "expected_previous": previous,
                "actual_previous": entry.previous_event_hash,
            })));
        }

        let expected_payload_hash = sha256_jcs(&entry.summary)?;
        if entry.event_payload_hash != expected_payload_hash {
            return Err(MindError::new(
                ErrorCode::EScopeDenied,
                format!("audit event #{idx} payload hash mismatch (tampered summary)"),
            )
            .with_details(json!({ "event_index": idx })));
        }

        if let Some(sig) = &entry.signature
            && let Some(kr) = keyring
        {
            let vk = kr.resolve(None, &sig.key_id)?;
            let val = serde_json::to_value(&entry).unwrap();
            verify_jcs_record(&val, sig, &["signature"], vk)?;
            signatures_verified += 1;
        }

        previous = Some(sha256_jcs(&entry)?);
        events += 1;
    }

    Ok(AuditVerifyReport {
        events,
        verified: true,
        signatures_verified,
        last_event_hash: previous,
    })
}
