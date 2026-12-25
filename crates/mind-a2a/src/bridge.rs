use mind_core::a2a::OneMindHandoffPointer;
use mind_core::error::{ErrorCode, MindError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;

/// Result of invoking the external `a2a-node` CLI bridge (optional; One-Mind runs standalone without it).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A2aNodeBridgeResult {
    pub invoked: bool,
    pub binary: String,
    pub exit_code: i32,
    pub response: Value,
}

/// Optional bridge: dispatch a validated compact `OneMindHandoffPointer` through `a2a-node call`.
#[allow(clippy::too_many_arguments)]
pub fn send_pointer_via_a2a_node(
    a2a_bin: &str,
    state_dir: Option<&Path>,
    capability: &str,
    operation: &str,
    resource: &str,
    relay: Option<&str>,
    peer: Option<&str>,
    allow_insecure_loopback: bool,
    pointer: &OneMindHandoffPointer,
) -> Result<A2aNodeBridgeResult, MindError> {
    pointer.validate()?;
    let params_json = serde_json::to_string(pointer).map_err(|e| {
        MindError::new(
            ErrorCode::ESchemaInvalid,
            format!("failed to serialize pointer: {e}"),
        )
    })?;

    let mut cmd = Command::new(a2a_bin);
    if let Some(sd) = state_dir {
        cmd.args(["--state-dir", &sd.to_string_lossy()]);
    }
    cmd.args([
        "call",
        "--capability",
        capability,
        "--operation",
        operation,
        "--resource",
        resource,
        "--params",
        &params_json,
    ]);
    if let Some(r) = relay {
        cmd.args(["--relay", r]);
    }
    if let Some(p) = peer {
        cmd.args(["--peer", p]);
    }
    if allow_insecure_loopback {
        cmd.arg("--allow-insecure-loopback");
    }

    let output = cmd.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            MindError::new(
                ErrorCode::EBackendUnsupported,
                format!("a2a-node binary '{a2a_bin}' not found on PATH"),
            )
            .with_hint(
                "install a2a-node (v0.3.0+) or omit --via-a2a-node to emit standalone pointer JSON",
            )
        } else {
            MindError::new(
                ErrorCode::ESyncFailed,
                format!("failed to invoke '{a2a_bin}': {e}"),
            )
        }
    })?;

    let code = output.status.code().unwrap_or(1);
    let stdout_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr_str = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if !output.status.success() {
        return Err(MindError::new(
            ErrorCode::ESyncFailed,
            format!("a2a-node call failed (exit {code}): {stderr_str}"),
        )
        .with_details(json!({ "exit_code": code, "stdout": stdout_str, "stderr": stderr_str })));
    }

    let parsed = serde_json::from_str::<Value>(&stdout_str)
        .unwrap_or_else(|_| json!({ "raw_stdout": stdout_str }));

    Ok(A2aNodeBridgeResult {
        invoked: true,
        binary: a2a_bin.to_string(),
        exit_code: code,
        response: parsed,
    })
}

/// Optional bridge: invoke `a2a-node [--state-dir <dir>] audit --verify`.
pub fn verify_a2a_node_audit(
    a2a_bin: &str,
    state_dir: Option<&Path>,
) -> Result<A2aNodeBridgeResult, MindError> {
    let mut cmd = Command::new(a2a_bin);
    if let Some(sd) = state_dir {
        cmd.args(["--state-dir", &sd.to_string_lossy()]);
    }
    cmd.args(["audit", "--verify"]);

    let output = cmd.output().map_err(|e| {
        MindError::new(
            ErrorCode::EBackendUnsupported,
            format!("failed to invoke '{a2a_bin} audit --verify': {e}"),
        )
    })?;

    let code = output.status.code().unwrap_or(1);
    let stdout_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr_str = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if !output.status.success() {
        return Err(MindError::new(
            ErrorCode::EScopeDenied,
            format!("a2a-node audit --verify failed (exit {code}): {stderr_str}"),
        ));
    }

    let parsed = serde_json::from_str::<Value>(&stdout_str)
        .unwrap_or_else(|_| json!({ "raw_stdout": stdout_str }));

    Ok(A2aNodeBridgeResult {
        invoked: true,
        binary: a2a_bin.to_string(),
        exit_code: code,
        response: parsed,
    })
}

#[cfg(test)]
mod tests {
    use crate::approval::verify_approval_json;
    use crate::audit::{append_audit_entry, verify_audit_chain};
    use crate::crypto::{TrustedKeyring, generate_ed25519_keypair, sign_jcs_record};
    use chrono::Utc;
    use mind_core::a2a::{SecretExecutionAuditSummary, compute_command_fingerprint};
    use serde_json::json;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn bounded_preauth_dual_signature_verification_and_fail_closed_cases() {
        let (issuer_sk, issuer_vk) = generate_ed25519_keypair();
        let (res_sk, res_vk) = generate_ed25519_keypair();

        let mut kr = TrustedKeyring::default();
        kr.insert(Some("org-caller"), "k-issuer-1", issuer_vk);
        kr.insert(Some("org-resource"), "k-res-1", res_vk);

        let mut preauth = json!({
            "record_type": "BoundedPreAuthorization",
            "spec_version": "a2a-m2/v0.2",
            "preauth_id": "preauth-prod-001",
            "mandate_hash": format!("sha256:{}", "a".repeat(64)),
            "network_id": "net-main",
            "constitution_hash": "sha256:const",
            "issuer": { "org_id": "org-caller", "harness_id": "h1", "instance_id": "i1" },
            "resource_org_id": "org-resource",
            "resource": "secret://team/prod-db",
            "holder": { "org_id": "org-caller", "principal_id": "dick", "harness_id": "h1", "instance_id": "i1", "key_epoch": 1 },
            "allowed_actions": ["read", "commit"],
            "risk_ceiling": "B",
            "risk_b_opt_in": true,
            "side_effect_ceiling": "reversible",
            "per_task_caps": {
                "max_cost": "10",
                "currency": "USD",
                "max_effect_count": 1,
                "rate_limit": { "count": 10, "window_seconds": 60 },
                "data_scope": "secret://team/prod-db",
                "regions": ["us-east-1"],
                "max_delegation_depth": 0
            },
            "aggregate_caps": { "cost": "100", "effect_count": 10, "affected_upper_bound": 10 },
            "approval_threshold": { "cost": "50", "effect_count": 5, "affected_upper_bound": 5 },
            "max_uses": 5,
            "not_before": "2026-01-01T00:00:00Z",
            "expires_at": "2027-12-31T23:59:59Z",
            "issued_at": "2026-12-25T00:00:00Z",
            "approval_refs": ["apr-1", "apr-2"],
            "dual_control_group_id": "dcg-1",
            "policy_hash": "sha256:pol",
            "revocation_epochs": {
                "caller_org": { "org_id": "org-caller", "epoch": 1 },
                "resource_org": { "org_id": "org-resource", "epoch": 1 }
            },
            "parent_capability_id": null,
            "delegation_depth": 0,
            "nonce": "n-12345"
        });

        let sig_issuer = sign_jcs_record(
            &preauth,
            &["issuer_signature", "resource_org_signature"],
            "k-issuer-1",
            &issuer_sk,
        )
        .unwrap();
        let sig_res = sign_jcs_record(
            &preauth,
            &["issuer_signature", "resource_org_signature"],
            "k-res-1",
            &res_sk,
        )
        .unwrap();
        preauth["issuer_signature"] = serde_json::to_value(sig_issuer).unwrap();
        preauth["resource_org_signature"] = serde_json::to_value(sig_res).unwrap();

        let raw = serde_json::to_string(&preauth).unwrap();
        let handles = vec!["secret://team/prod-db".to_string()];

        // 1. Valid verification succeeds
        let ok = verify_approval_json(&raw, &handles, &kr, Utc::now()).unwrap();
        assert_eq!(ok.approval_id, "preauth-prod-001");
        assert_eq!(ok.kind, "BoundedPreAuthorization");

        // 2. Scope mismatch -> fail closed
        let wrong_handles = vec!["secret://team/other-secret".to_string()];
        let err_scope = verify_approval_json(&raw, &wrong_handles, &kr, Utc::now()).unwrap_err();
        assert_eq!(err_scope.details["reason"], "a2a_approval_scope_mismatch");

        // 3. Tampered field invalidates Ed25519 signature -> fail closed
        let mut tampered = preauth.clone();
        tampered["max_uses"] = json!(999);
        let err_sig = verify_approval_json(
            &serde_json::to_string(&tampered).unwrap(),
            &handles,
            &kr,
            Utc::now(),
        )
        .unwrap_err();
        assert_eq!(err_sig.details["reason"], "a2a_approval_invalid_signature");

        // 4. Expired -> fail closed
        let future = Utc::now() + chrono::Duration::days(1000);
        let err_exp = verify_approval_json(&raw, &handles, &kr, future).unwrap_err();
        assert_eq!(err_exp.details["reason"], "a2a_approval_expired");
    }

    #[test]
    fn audit_chain_append_verify_and_tamper_detection() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("a2a-audit.jsonl");
        let (sk, vk) = generate_ed25519_keypair();
        let mut kr = TrustedKeyring::default();
        kr.insert(None, "audit-key-1", vk);

        let sum1 = SecretExecutionAuditSummary {
            handles: vec!["secret://team/prod-db".into()],
            program: "psql".into(),
            command_fingerprint: compute_command_fingerprint(
                "psql",
                &["-c".into(), "SELECT 1".into()],
            ),
            decision: "allow".into(),
            exit_code: Some(0),
            redacted_count: 1,
            approval_id: Some("preauth-prod-001".into()),
            approval_kind: Some("BoundedPreAuthorization".into()),
            reason: None,
            actor: "dick".into(),
            occurred_at: "2026-12-25T15:30:00Z".into(),
        };
        let sum2 = SecretExecutionAuditSummary {
            exit_code: Some(0),
            occurred_at: "2026-12-25T15:31:00Z".into(),
            ..sum1.clone()
        };

        append_audit_entry(&log_path, sum1, Some(("audit-key-1", &sk))).unwrap();
        append_audit_entry(&log_path, sum2, Some(("audit-key-1", &sk))).unwrap();

        let rep = verify_audit_chain(&log_path, Some(&kr)).unwrap();
        assert_eq!(rep.events, 2);
        assert_eq!(rep.signatures_verified, 2);
        assert!(rep.verified);

        // Tamper exit_code in log file -> verify MUST fail closed
        let content = fs::read_to_string(&log_path).unwrap();
        let tampered = content.replacen("\"exit_code\":0", "\"exit_code\":9", 1);
        fs::write(&log_path, tampered).unwrap();
        assert!(verify_audit_chain(&log_path, Some(&kr)).is_err());
    }
}
