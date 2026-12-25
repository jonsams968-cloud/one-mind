use crate::crypto::{A2aSignature, TrustedKeyring, sha256_jcs, verify_jcs_record};
use chrono::{DateTime, Utc};
use mind_core::a2a::approval_resource_matches_handle;
use mind_core::error::{ErrorCode, MindError};
use mind_core::id::parse_rfc3339_utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Result of a verified A2A-Link approval / bounded pre-authorization credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedApproval {
    pub approval_id: String,
    pub kind: String, // "BoundedPreAuthorization" | "ApprovalRecord"
    pub issuer: String,
    pub resource: String,
    pub expires_at: String,
    pub digest: String,
}

fn deny(reason: &'static str, msg: impl Into<String>) -> MindError {
    MindError::new(ErrorCode::EScopeDenied, msg.into())
        .with_hint("obtain a fresh, properly signed A2A-Link BoundedPreAuthorization or ApprovalRecord covering the requested secret handle(s)")
        .with_details(json!({ "reason": reason }))
}

fn parse_sig_field(
    obj: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<A2aSignature, MindError> {
    let val = obj.get(field).ok_or_else(|| {
        deny(
            "a2a_approval_invalid_signature",
            format!("missing signature field '{field}'"),
        )
    })?;
    let sig: A2aSignature = serde_json::from_value(val.clone()).map_err(|e| {
        deny(
            "a2a_approval_invalid_signature",
            format!("malformed signature field '{field}': {e}"),
        )
    })?;
    if sig.key_id.trim().is_empty() || sig.value.trim().is_empty() {
        return Err(deny(
            "a2a_approval_invalid_signature",
            format!("empty key_id or signature value in '{field}'"),
        ));
    }
    Ok(sig)
}

fn parse_time_or_deny(raw: &str, field: &str) -> Result<DateTime<Utc>, MindError> {
    if let Some(dt) = parse_rfc3339_utc(raw) {
        return Ok(dt);
    }
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| {
            deny(
                "a2a_approval_malformed",
                format!("invalid RFC 3339 timestamp in '{field}'"),
            )
        })
}

/// Fail-closed cryptographic verification of an A2A-Link approval or `BoundedPreAuthorization`
/// credential BEFORE decrypting any secret or running any subprocess.
///
/// Supports:
/// - A2A-Link `BoundedPreAuthorization` (`spec_version == "a2a-m2/v0.2"`, dual Ed25519 signatures)
/// - A2A-Link `ApprovalRecord` (`record_type == "ApprovalRecord"`, `decision == "approve"`, Ed25519 human signature)
pub fn verify_approval_json(
    raw_json: &str,
    required_handles: &[String],
    keyring: &TrustedKeyring,
    now: DateTime<Utc>,
) -> Result<VerifiedApproval, MindError> {
    if keyring.is_empty() {
        return Err(deny(
            "a2a_approval_untrusted_key",
            "no trusted A2A Ed25519 verifying keys configured (fail-closed)",
        ));
    }

    let val: Value = serde_json::from_str(raw_json).map_err(|e| {
        deny(
            "a2a_approval_malformed",
            format!("invalid approval JSON: {e}"),
        )
    })?;
    let obj = val.as_object().ok_or_else(|| {
        deny(
            "a2a_approval_malformed",
            "approval document must be a JSON object",
        )
    })?;

    let record_type = obj
        .get("record_type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            deny(
                "a2a_approval_malformed",
                "missing record_type in A2A approval",
            )
        })?;

    match record_type {
        "BoundedPreAuthorization" => {
            verify_bounded_preauth(&val, obj, required_handles, keyring, now)
        }
        "ApprovalRecord" => verify_approval_record(&val, obj, required_handles, keyring, now),
        other => Err(deny(
            "a2a_approval_malformed",
            format!(
                "unsupported A2A approval record_type '{other}'; expected BoundedPreAuthorization or ApprovalRecord"
            ),
        )),
    }
}

fn verify_bounded_preauth(
    val: &Value,
    obj: &serde_json::Map<String, Value>,
    required_handles: &[String],
    keyring: &TrustedKeyring,
    now: DateTime<Utc>,
) -> Result<VerifiedApproval, MindError> {
    let spec_version = obj
        .get("spec_version")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if spec_version != "a2a-m2/v0.2" {
        return Err(deny(
            "a2a_approval_malformed",
            format!("unexpected BoundedPreAuthorization spec_version '{spec_version}'"),
        ));
    }

    let preauth_id = obj
        .get("preauth_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| deny("a2a_approval_malformed", "missing preauth_id"))?;

    let max_uses = obj.get("max_uses").and_then(|v| v.as_u64()).unwrap_or(0);
    if max_uses == 0 {
        return Err(deny(
            "a2a_approval_denied",
            "BoundedPreAuthorization max_uses must be >= 1",
        ));
    }

    let approval_refs = obj
        .get("approval_refs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| deny("a2a_approval_malformed", "missing approval_refs array"))?;
    if approval_refs.len() < 2 {
        return Err(deny(
            "a2a_approval_denied",
            "BoundedPreAuthorization requires at least 2 dual-control approval_refs",
        ));
    }

    let not_before_str = obj
        .get("not_before")
        .and_then(|v| v.as_str())
        .ok_or_else(|| deny("a2a_approval_malformed", "missing not_before"))?;
    let expires_at_str = obj
        .get("expires_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| deny("a2a_approval_malformed", "missing expires_at"))?;

    let not_before = parse_time_or_deny(not_before_str, "not_before")?;
    let expires_at = parse_time_or_deny(expires_at_str, "expires_at")?;
    if now < not_before {
        return Err(deny(
            "a2a_approval_not_yet_valid",
            format!("BoundedPreAuthorization '{preauth_id}' is not valid before {not_before_str}"),
        ));
    }
    if now >= expires_at {
        return Err(deny(
            "a2a_approval_expired",
            format!("BoundedPreAuthorization '{preauth_id}' expired at {expires_at_str}"),
        ));
    }

    // Scope check: every requested secret handle must be covered by `resource` or `per_task_caps.data_scope`
    let resource = obj.get("resource").and_then(|v| v.as_str()).unwrap_or("");
    let data_scope = obj
        .get("per_task_caps")
        .and_then(|v| v.get("data_scope"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    for handle in required_handles {
        let covered = approval_resource_matches_handle(resource, handle)
            || approval_resource_matches_handle(data_scope, handle);
        if !covered {
            return Err(deny(
                "a2a_approval_scope_mismatch",
                format!(
                    "BoundedPreAuthorization '{preauth_id}' (resource='{resource}', data_scope='{data_scope}') does not cover handle '{handle}'"
                ),
            ));
        }
    }

    // Verify dual Ed25519 signatures over JCS (excluding both signature fields per a2a-m2/v0.2)
    let issuer_org = obj
        .get("issuer")
        .and_then(|v| v.get("org_id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| deny("a2a_approval_malformed", "missing issuer.org_id"))?;
    let resource_org = obj
        .get("resource_org_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| deny("a2a_approval_malformed", "missing resource_org_id"))?;

    let issuer_sig = parse_sig_field(obj, "issuer_signature")?;
    let resource_sig = parse_sig_field(obj, "resource_org_signature")?;

    let issuer_vk = keyring
        .resolve(Some(issuer_org), &issuer_sig.key_id)
        .map_err(|e| deny("a2a_approval_untrusted_key", e.message))?;
    let resource_vk = keyring
        .resolve(Some(resource_org), &resource_sig.key_id)
        .map_err(|e| deny("a2a_approval_untrusted_key", e.message))?;

    let excluded = ["issuer_signature", "resource_org_signature"];
    verify_jcs_record(val, &issuer_sig, &excluded, issuer_vk).map_err(|e| {
        deny(
            "a2a_approval_invalid_signature",
            format!("issuer_signature invalid: {}", e.message),
        )
    })?;
    verify_jcs_record(val, &resource_sig, &excluded, resource_vk).map_err(|e| {
        deny(
            "a2a_approval_invalid_signature",
            format!("resource_org_signature invalid: {}", e.message),
        )
    })?;

    let digest = sha256_jcs(val)?;
    Ok(VerifiedApproval {
        approval_id: preauth_id.to_string(),
        kind: "BoundedPreAuthorization".to_string(),
        issuer: format!("{issuer_org}/{resource_org}"),
        resource: if !resource.is_empty() {
            resource.to_string()
        } else {
            data_scope.to_string()
        },
        expires_at: expires_at_str.to_string(),
        digest,
    })
}

fn verify_approval_record(
    val: &Value,
    obj: &serde_json::Map<String, Value>,
    required_handles: &[String],
    keyring: &TrustedKeyring,
    now: DateTime<Utc>,
) -> Result<VerifiedApproval, MindError> {
    let approval_id = obj
        .get("approval_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| deny("a2a_approval_malformed", "missing approval_id"))?;

    let decision = obj.get("decision").and_then(|v| v.as_str()).unwrap_or("");
    if decision != "approve" {
        return Err(deny(
            "a2a_approval_denied",
            format!("ApprovalRecord '{approval_id}' decision is '{decision}', expected 'approve'"),
        ));
    }

    let issued_at_str = obj
        .get("issued_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| deny("a2a_approval_malformed", "missing issued_at"))?;
    let expires_at_str = obj
        .get("expires_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| deny("a2a_approval_malformed", "missing expires_at"))?;

    let issued_at = parse_time_or_deny(issued_at_str, "issued_at")?;
    let expires_at = parse_time_or_deny(expires_at_str, "expires_at")?;
    if now < issued_at {
        return Err(deny(
            "a2a_approval_not_yet_valid",
            format!("ApprovalRecord '{approval_id}' issued_at is in the future"),
        ));
    }
    if now >= expires_at {
        return Err(deny(
            "a2a_approval_expired",
            format!("ApprovalRecord '{approval_id}' expired at {expires_at_str}"),
        ));
    }

    let data_scope = obj
        .get("constraints")
        .and_then(|v| v.get("data_scope"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    for handle in required_handles {
        if !approval_resource_matches_handle(data_scope, handle) {
            return Err(deny(
                "a2a_approval_scope_mismatch",
                format!(
                    "ApprovalRecord '{approval_id}' constraints.data_scope '{data_scope}' does not cover handle '{handle}'"
                ),
            ));
        }
    }

    let approver_org = obj
        .get("approver")
        .and_then(|v| v.get("org_id"))
        .and_then(|v| v.as_str());
    let approver_principal = obj
        .get("approver")
        .and_then(|v| v.get("principal_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let human_sig = parse_sig_field(obj, "human_signature")?;
    let vk = keyring
        .resolve(approver_org, &human_sig.key_id)
        .map_err(|e| deny("a2a_approval_untrusted_key", e.message))?;
    verify_jcs_record(val, &human_sig, &["human_signature"], vk).map_err(|e| {
        deny(
            "a2a_approval_invalid_signature",
            format!("human_signature invalid: {}", e.message),
        )
    })?;

    let digest = sha256_jcs(val)?;
    Ok(VerifiedApproval {
        approval_id: approval_id.to_string(),
        kind: "ApprovalRecord".to_string(),
        issuer: approver_principal.to_string(),
        resource: data_scope.to_string(),
        expires_at: expires_at_str.to_string(),
        digest,
    })
}
