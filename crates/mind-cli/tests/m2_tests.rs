use mind_cli::engine::{OneMindEngine, init_vault_dir};
use mind_cli::mcp::handle_jsonrpc_line;
use mind_core::config::parse_config;
use mind_core::validate::validate_note;
use mind_secret::keys::{generate_age_keypair, write_key_file_safely};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn run_git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn test_m2_01_dual_member_shared_team_vault_secret_lifecycle_and_broker() {
    let bin = env!("CARGO_BIN_EXE_onemind");
    let tmp = TempDir::new().unwrap();

    // Shared bare remote repo
    let bare = tmp.path().join("team-remote.git");
    fs::create_dir_all(&bare).unwrap();
    run_git(&bare, &["init", "--bare", "-b", "main"]);

    // Alice's workspace & key (outside vault)
    let alice_dir = tmp.path().join("alice");
    let alice_vault = alice_dir.join("team");
    let alice_cfg = alice_dir.join("onemind.toml");
    let alice_key = alice_dir.join("alice.age.key");
    fs::create_dir_all(&alice_dir).unwrap();

    // Bob's workspace & key (outside vault)
    let bob_dir = tmp.path().join("bob");
    let bob_vault = bob_dir.join("team");
    let bob_cfg = bob_dir.join("onemind.toml");
    let bob_key = bob_dir.join("bob.age.key");
    fs::create_dir_all(&bob_dir).unwrap();
    let bob_kp = generate_age_keypair();
    write_key_file_safely(&bob_key, &bob_kp, &[], "2026-12-25T10:00:00Z").unwrap();

    // 1. Alice initializes team vault with bare remote & pushes initial commit
    let st = Command::new(bin)
        .args([
            "--config",
            alice_cfg.to_str().unwrap(),
            "--actor",
            "alice",
            "init",
            alice_vault.to_str().unwrap(),
            "--name",
            "team",
            "--kind",
            "team",
            "--remote",
            bare.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());

    // 2. Alice initializes SOPS+age secret zone generating her keypair outside the vault + pre-commit hook
    let init_sec = Command::new(bin)
        .args([
            "--config",
            alice_cfg.to_str().unwrap(),
            "--actor",
            "alice",
            "secret",
            "init",
            "--vault",
            "team",
            "--generate-key",
            alice_key.to_str().unwrap(),
            "--install-hook",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        init_sec.status.success(),
        "secret init failed: {}",
        String::from_utf8_lossy(&init_sec.stderr)
    );
    let init_json: Value = serde_json::from_slice(&init_sec.stdout).unwrap();
    assert_eq!(init_json["ok"], true);
    assert_eq!(init_json["pre_commit_hook_installed"], true);
    assert!(alice_vault.join(".git/hooks/pre-commit").is_file());

    // 3. Alice stores two encrypted secrets (`api-key` and `billing-key`)
    let secret_val = "sk-supersecret-dualmember-9876543210";
    let billing_val = "ghp_BillingSecretToken1234567890abcdefghij";
    let set_api = Command::new(bin)
        .args([
            "--config",
            alice_cfg.to_str().unwrap(),
            "--actor",
            "alice",
            "secret",
            "set",
            "--vault",
            "team",
            "api-key",
            "--purpose",
            "Team inference API key",
            "--kv",
            &format!("API_TOKEN={secret_val}"),
            "--kv",
            "REGION=us-east-1",
            "--key-file",
            alice_key.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        set_api.status.success(),
        "secret set failed: {}",
        String::from_utf8_lossy(&set_api.stderr)
    );
    let set_api_json: Value = serde_json::from_slice(&set_api.stdout).unwrap();
    assert_eq!(set_api_json["handle"], "secret://team/api-key");
    assert_eq!(set_api_json["committed"], true);
    assert!(!String::from_utf8_lossy(&set_api.stdout).contains(secret_val));

    let set_billing = Command::new(bin)
        .args([
            "--config",
            alice_cfg.to_str().unwrap(),
            "--actor",
            "alice",
            "secret",
            "set",
            "--vault",
            "team",
            "billing-key",
            "--purpose",
            "Restricted billing token",
            "--kv",
            &format!("BILLING_TOKEN={billing_val}"),
            "--key-file",
            alice_key.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(set_billing.status.success());

    // 4. Bob clones the shared team vault and mounts it
    run_git(&bob_dir, &["clone", bare.to_str().unwrap(), "team"]);
    run_git(&bob_vault, &["config", "--local", "user.name", "bob"]);
    run_git(
        &bob_vault,
        &["config", "--local", "user.email", "bob@onemind.local"],
    );
    let mnt = Command::new(bin)
        .args([
            "--config",
            bob_cfg.to_str().unwrap(),
            "--actor",
            "bob",
            "mount",
            "--name",
            "team",
            "--kind",
            "team",
            "--path",
            bob_vault.to_str().unwrap(),
            "--remote",
            bare.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(mnt.success());

    // 5. BEFORE grant: Bob sees `available: false` (never plaintext) and CANNOT run with secret
    let bob_list_before = Command::new(bin)
        .args([
            "--config",
            bob_cfg.to_str().unwrap(),
            "secret",
            "list",
            "--include-unavailable",
            "--key-file",
            bob_key.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(bob_list_before.status.success());
    let bob_list_str = String::from_utf8_lossy(&bob_list_before.stdout);
    assert!(!bob_list_str.contains(secret_val));
    assert!(!bob_list_str.contains("ENC["));
    let bob_list_json: Value = serde_json::from_str(&bob_list_str).unwrap();
    assert_eq!(bob_list_json["count"], 2);
    assert_eq!(bob_list_json["secrets"][0]["available"], false);

    let bob_run_denied = Command::new(bin)
        .args([
            "--config",
            bob_cfg.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/api-key",
            "--key-file",
            bob_key.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "echo should-not-run",
        ])
        .output()
        .unwrap();
    assert!(!bob_run_denied.status.success());

    // 6. Alice grants Bob access ONLY to `api-key` (per-secret scoping!)
    let grant_api = Command::new(bin)
        .args([
            "--config",
            alice_cfg.to_str().unwrap(),
            "--actor",
            "alice",
            "secret",
            "grant",
            "--vault",
            "team",
            "--recipient",
            &bob_kp.public_key,
            "--secret",
            "api-key",
            "--key-file",
            alice_key.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        grant_api.status.success(),
        "grant failed: {}",
        String::from_utf8_lossy(&grant_api.stderr)
    );

    // Bob syncs
    let bob_sync = Command::new(bin)
        .args(["--config", bob_cfg.to_str().unwrap(), "sync"])
        .status()
        .unwrap();
    assert!(bob_sync.success());

    // Bob can see `api-key` as available=true and `billing-key` as available=false
    let bob_list_after = Command::new(bin)
        .args([
            "--config",
            bob_cfg.to_str().unwrap(),
            "secret",
            "list",
            "--include-unavailable",
            "--key-file",
            bob_key.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(bob_list_after.status.success());
    let bob_list_after_json: Value = serde_json::from_slice(&bob_list_after.stdout).unwrap();
    let api_entry = bob_list_after_json["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "api-key")
        .unwrap();
    let billing_entry = bob_list_after_json["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "billing-key")
        .unwrap();
    assert_eq!(api_entry["available"], true);
    assert_eq!(billing_entry["available"], false);

    // Bob runs `onemind run --secret secret://team/api-key` -> env var is injected AND stdout/stderr are redacted to `***`!
    let bob_run_ok = Command::new(bin)
        .args([
            "--config",
            bob_cfg.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/api-key",
            "--key-file",
            bob_key.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!(
                r#"test "$API_TOKEN" = "{secret_val}" && echo "OUT=$API_TOKEN REGION=$REGION" && echo "ERR=$API_TOKEN" >&2"#
            ),
        ])
        .output()
        .unwrap();
    assert!(
        bob_run_ok.status.success(),
        "bob run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&bob_run_ok.stdout),
        String::from_utf8_lossy(&bob_run_ok.stderr)
    );
    let stdout_s = String::from_utf8_lossy(&bob_run_ok.stdout);
    let stderr_s = String::from_utf8_lossy(&bob_run_ok.stderr);
    // Every encrypted value from `data` (both API_TOKEN and REGION) is scrubbed to `***`!
    assert!(
        stdout_s.contains("OUT=*** REGION=***"),
        "got stdout: {stdout_s}"
    );
    assert!(stderr_s.contains("ERR=***"), "got stderr: {stderr_s}");
    assert!(!stdout_s.contains(secret_val));
    assert!(!stdout_s.contains("us-east-1"));
    assert!(!stderr_s.contains(secret_val));

    // Bob STILL cannot decrypt `billing-key`
    let bob_billing_denied = Command::new(bin)
        .args([
            "--config",
            bob_cfg.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/billing-key",
            "--key-file",
            bob_key.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "echo no",
        ])
        .output()
        .unwrap();
    assert!(!bob_billing_denied.status.success());

    // 7. Alice revokes Bob from `api-key` AND rotates all data keys
    let revoke = Command::new(bin)
        .args([
            "--config",
            alice_cfg.to_str().unwrap(),
            "--actor",
            "alice",
            "secret",
            "revoke",
            "--vault",
            "team",
            "--recipient",
            &bob_kp.public_key,
            "--secret",
            "api-key",
            "--key-file",
            alice_key.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        revoke.status.success(),
        "revoke failed: {}",
        String::from_utf8_lossy(&revoke.stderr)
    );

    let rotate = Command::new(bin)
        .args([
            "--config",
            alice_cfg.to_str().unwrap(),
            "--actor",
            "alice",
            "secret",
            "rotate",
            "--vault",
            "team",
            "--all",
            "--key-file",
            alice_key.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        rotate.status.success(),
        "rotate failed: {}",
        String::from_utf8_lossy(&rotate.stderr)
    );

    // Bob syncs -> old key CANNOT decrypt `api-key` anymore!
    let bob_sync2 = Command::new(bin)
        .args(["--config", bob_cfg.to_str().unwrap(), "sync"])
        .status()
        .unwrap();
    assert!(bob_sync2.success());

    let bob_run_after_revoke = Command::new(bin)
        .args([
            "--config",
            bob_cfg.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/api-key",
            "--key-file",
            bob_key.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "echo no",
        ])
        .output()
        .unwrap();
    assert!(!bob_run_after_revoke.status.success());

    // Alice CAN still decrypt after rotation
    let alice_run_after_rotate = Command::new(bin)
        .args([
            "--config",
            alice_cfg.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/api-key",
            "--key-file",
            alice_key.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!(r#"test "$API_TOKEN" = "{secret_val}" && echo ok"#),
        ])
        .output()
        .unwrap();
    assert!(alice_run_after_rotate.status.success());
    assert_eq!(
        String::from_utf8_lossy(&alice_run_after_rotate.stdout).trim(),
        "ok"
    );

    // 8. Audit ENTIRE Git history of shared bare repo -> ZERO plaintext secrets or private keys!
    let full_history = run_git(&bare, &["log", "--all", "-p"]);
    assert!(!full_history.contains(secret_val));
    assert!(!full_history.contains(billing_val));
    assert!(!full_history.contains("AGE-SECRET-KEY-1"));
}

#[test]
fn test_m2_02_security_negative_tests_zero_exposure_and_guards() {
    let bin = env!("CARGO_BIN_EXE_onemind");
    let tmp = TempDir::new().unwrap();
    let vault_dir = tmp.path().join("team");
    let cfg_path = tmp.path().join("onemind.toml");
    let key_file = tmp.path().join("owner.age.key");

    let st = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--actor",
            "dick",
            "init",
            vault_dir.to_str().unwrap(),
            "--name",
            "team",
            "--kind",
            "team",
        ])
        .status()
        .unwrap();
    assert!(st.success());

    // Refuses saving private key inside the Vault directory!
    let bad_key_loc = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "secret",
            "init",
            "--vault",
            "team",
            "--generate-key",
            vault_dir.join("leak.key").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_key_loc.status.success());
    assert!(!vault_dir.join("leak.key").exists());

    // Valid secret init + set
    assert!(
        Command::new(bin)
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "secret",
                "init",
                "--vault",
                "team",
                "--generate-key",
                key_file.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let secret_token = "sk-never-leak-into-mcp-or-search-999999999";
    assert!(
        Command::new(bin)
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "secret",
                "set",
                "--vault",
                "team",
                "openai",
                "--purpose",
                "LLM API key",
                "--kv",
                &format!("OPENAI_API_KEY={secret_token}"),
                "--key-file",
                key_file.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // Load engine and run negative MCP security assertions
    let cfg_raw = fs::read_to_string(&cfg_path).unwrap();
    let mut engine = OneMindEngine::new(parse_config(&cfg_raw, None).unwrap());

    // mind_read on secrets/ -> E_SECRET_EXPOSURE_BLOCKED
    let r_read = engine.call_tool("mind_read", &json!({"path": "secrets/openai.enc.yaml"}));
    assert_eq!(r_read["ok"], false);
    assert_eq!(r_read["error"]["code"], "E_SECRET_EXPOSURE_BLOCKED");

    // mind_search for token, key name, or path -> zero results / blocked
    let r_search_val = engine.call_tool("mind_search", &json!({"query": "\"never-leak\""}));
    assert_eq!(r_search_val["ok"], true);
    assert_eq!(r_search_val["data"]["results"].as_array().unwrap().len(), 0);
    let r_search_key = engine.call_tool("mind_search", &json!({"query": "OPENAI_API_KEY"}));
    assert_eq!(r_search_key["ok"], true);
    assert_eq!(r_search_key["data"]["results"].as_array().unwrap().len(), 0);

    let r_search_path = engine.call_tool(
        "mind_search",
        &json!({"query": "secrets/openai.enc.yaml", "mode": "graph"}),
    );
    assert_eq!(r_search_path["ok"], false);
    assert_eq!(r_search_path["error"]["code"], "E_SECRET_EXPOSURE_BLOCKED");

    // mind_secret_list via MCP JSON-RPC -> returns handle & key_names, NEVER plaintext or ENC[...]
    let rpc: Value = serde_json::from_str(
        &handle_jsonrpc_line(
            &mut engine,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mind_secret_list","arguments":{"include_unavailable":true}}}"#,
        )
        .unwrap(),
    )
    .unwrap();
    let rpc_str = serde_json::to_string(&rpc).unwrap();
    assert!(!rpc_str.contains(secret_token));
    assert!(!rpc_str.contains("ENC["));
    assert!(!rpc_str.contains("AGE-SECRET-KEY-"));
    assert_eq!(
        rpc["result"]["structuredContent"]["data"]["secrets"][0]["handle"],
        "secret://team/openai"
    );
    assert_eq!(
        rpc["result"]["structuredContent"]["data"]["secrets"][0]["key_names"],
        json!(["OPENAI_API_KEY"])
    );

    // Plaintext secret write attempts into Markdown -> blocked across every write path!
    let bad_goal = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "goal",
            "set",
            "one-mind",
            "--title",
            "Bad Goal",
            "--north-star",
            "AWS key AKIAIOSFODNN7EXAMPLE leaked",
        ])
        .output()
        .unwrap();
    assert!(!bad_goal.status.success());
    assert!(!vault_dir.join("goals/one-mind.md").exists());

    // Manual file with plaintext secret -> `onemind secret guard` fails closed AND `onemind status` reports W_PLAINTEXT_SECRET
    fs::write(
        vault_dir.join("knowledge/oops.md"),
        format!("Leaked token: {secret_token}\n"),
    )
    .unwrap();
    let guard_fail = Command::new(bin)
        .args(["--config", cfg_path.to_str().unwrap(), "secret", "guard"])
        .output()
        .unwrap();
    assert!(!guard_fail.status.success());

    let status_out = Command::new(bin)
        .args(["--config", cfg_path.to_str().unwrap(), "status", "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let warnings = status_json["vaults"][0]["plaintext_secret_warnings"]
        .as_array()
        .unwrap();
    assert!(!warnings.is_empty());
    assert_eq!(warnings[0]["code"], "W_PLAINTEXT_SECRET");
}

#[test]
fn test_m2_03_protected_directories_proposal_branches_and_codeowners() {
    let bin = env!("CARGO_BIN_EXE_onemind");
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("team-remote.git");
    fs::create_dir_all(&bare).unwrap();
    run_git(&bare, &["init", "--bare", "-b", "main"]);

    let vault_dir = tmp.path().join("team");
    let cfg_path = tmp.path().join("onemind.toml");

    // Initialize team vault with protected goals/** & decisions/** + CODEOWNERS
    let st = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--actor",
            "dick",
            "init",
            vault_dir.to_str().unwrap(),
            "--name",
            "team",
            "--kind",
            "team",
            "--remote",
            bare.to_str().unwrap(),
            "--proposal-required",
            "goals/**",
            "--proposal-required",
            "decisions/**",
            "--codeowner",
            "@dick",
            "--codeowner",
            "@alice",
        ])
        .status()
        .unwrap();
    assert!(st.success());
    assert!(vault_dir.join("CODEOWNERS").is_file());

    // Push initial main branch so remote has main
    run_git(&vault_dir, &["push", "-u", "origin", "main"]);
    let main_head_before = run_git(&vault_dir, &["rev-parse", "HEAD"]);

    // 1. Write goal -> automatically creates proposal branch, leaves main untouched, emits PR metadata + CODEOWNERS
    let goal_out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--actor",
            "dick",
            "goal",
            "set",
            "one-mind",
            "--title",
            "One-Mind North Star",
            "--north-star",
            "Unified zero-exposure federated agent memory",
            "--milestone",
            "M2:active:Secret Broker and Governance:2026-12-31",
            "--non-goal",
            "No vendor-locked forge APIs",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        goal_out.status.success(),
        "goal set failed: {}",
        String::from_utf8_lossy(&goal_out.stderr)
    );
    let goal_json: Value = serde_json::from_slice(&goal_out.stdout).unwrap();
    assert_eq!(goal_json["merged"], false);
    let goal_branch = goal_json["proposal_branch"].as_str().unwrap();
    assert!(goal_branch.starts_with("proposal/dick-"));
    assert_eq!(
        goal_json["proposal"]["reviewers"],
        json!(["@dick", "@alice"])
    );
    assert!(
        goal_json["proposal"]["body"]
            .as_str()
            .unwrap()
            .contains("goals/one-mind.md")
    );
    // Main branch MUST be untouched!
    assert_eq!(
        run_git(&vault_dir, &["rev-parse", "HEAD"]),
        main_head_before
    );
    assert!(!vault_dir.join("goals/one-mind.md").exists());
    // Remote MUST have the proposal branch with goals/one-mind.md!
    let remote_branches = run_git(&bare, &["branch", "--list"]);
    assert!(remote_branches.contains(goal_branch));

    // 2. Propose decision via MCP -> also creates proposal branch with PR metadata & CODEOWNERS
    let cfg_raw = fs::read_to_string(&cfg_path).unwrap();
    let mut engine = OneMindEngine::new(parse_config(&cfg_raw, None).unwrap());
    let dec = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "title": "Require PR Review on Consensus Directories",
            "decision": "Protect goals/ and decisions/ via proposal branches and CODEOWNERS",
            "context": "Multi-member teams need human review before mutating shared goals or ADRs",
            "consequences": "Changes land on proposal/<actor>-<ts> branches for review"
        }),
    );
    assert_eq!(dec["ok"], true);
    assert_eq!(dec["data"]["merged"], false);
    let dec_branch = dec["data"]["proposal_branch"].as_str().unwrap();
    assert!(dec_branch.starts_with("proposal/dick-"));
    assert_eq!(
        dec["data"]["proposal"]["reviewers"],
        json!(["@dick", "@alice"])
    );
    assert_eq!(
        run_git(&vault_dir, &["rev-parse", "HEAD"]),
        main_head_before
    );
}

#[test]
fn test_m2_04_consolidate_sessions_into_obsidian_drafts_preserving_curated_notes() {
    let bin = env!("CARGO_BIN_EXE_onemind");
    let tmp = TempDir::new().unwrap();
    let vault_dir = tmp.path().join("team");
    let cfg_path = tmp.path().join("onemind.toml");

    init_vault_dir(&vault_dir, "team", "main", None, "dick").unwrap();
    let cfg_toml = format!(
        r#"
version = 1
[general]
actor = "dick"
[[vaults]]
name = "team"
kind = "team"
path = "{}"
branch = "main"
backend = "git"
projects = ["*"]
read = ["**"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
deny = ["private/**"]
"#,
        vault_dir.display()
    );
    fs::write(&cfg_path, &cfg_toml).unwrap();

    // Seed an existing HUMAN-CURATED knowledge note whose slug collides with `one-mind-security`!
    let curated_path = vault_dir.join("knowledge/one-mind-security.md");
    let curated_content = "---\nschema_version: 1\nid: know-one-mind-security\ntype: knowledge\ntitle: Curated Security Architecture\nstatus: active\nproject: one-mind\ncreated_at: 2026-12-20T09:00:00Z\nupdated_at: 2026-12-20T09:00:00Z\nrevision: 3\nauthor: dick\nauthor_model: human\ntags: [security]\nslug: one-mind-security\nsummary: Hand-curated security notes that MUST NEVER be overwritten.\nconfidence: high\nsources: []\n---\n\n## Human Curated Notes\n\nDo not touch this paragraph.\n";
    fs::write(&curated_path, curated_content).unwrap();

    // Seed 3 active recent sessions (2 on `security`, 1 on `sync`) + 1 old session outside 7d window
    let mut engine = OneMindEngine::new(parse_config(&cfg_toml, None).unwrap());
    let now = chrono::Utc::now();
    let recent1 = (now - chrono::Duration::days(1))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let recent2 = (now - chrono::Duration::hours(6))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let recent3 = (now - chrono::Duration::hours(2))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let old_ts = (now - chrono::Duration::days(30))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();

    for (ts, tag, summary, decs) in [
        (
            recent1.as_str(),
            "security",
            "Implemented native SOPS+age encryption",
            vec![
                "Use 32-byte IV AES-256-GCM",
                "Never put private keys in Git",
            ],
        ),
        (
            recent2.as_str(),
            "security",
            "Added SecretBroker stdout/stderr redaction",
            vec![
                "use 32-byte iv aes-256-gcm", // duplicate case variant
                "Scrub stdout and stderr across chunk boundaries",
            ],
        ),
        (
            recent3.as_str(),
            "sync",
            "Tested conflict branch isolation",
            vec!["Isolate conflicts to conflict/<actor>-<ts>"],
        ),
        (
            old_ts.as_str(),
            "legacy",
            "Very old session outside 7d window",
            vec!["Old decision"],
        ),
    ] {
        let r = engine.call_tool(
            "mind_log_session",
            &json!({
                "project": "one-mind",
                "user": "dick",
                "model": "claude-opus-4-6",
                "client": "claude-code",
                "summary": summary,
                "key_decisions": decs,
                "tags": ["one-mind", tag],
                "ts": ts
            }),
        );
        assert_eq!(r["ok"], true);
    }

    // Run `onemind consolidate --since 7d --json`
    let out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "consolidate",
            "--since",
            "7d",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "consolidate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json_out: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json_out["ok"], true);
    assert_eq!(json_out["matched_sessions"], 3); // old 30d session excluded!
    let drafts = json_out["drafts"].as_array().unwrap();
    assert_eq!(drafts.len(), 2);

    // 1. Human-curated note MUST be byte-for-byte untouched!
    assert_eq!(fs::read_to_string(&curated_path).unwrap(), curated_content);

    // 2. Security draft was allocated a non-colliding filename and passes VAULT_SPEC validation!
    let sec_draft = drafts.iter().find(|d| d["topic"] == "security").unwrap();
    assert_eq!(sec_draft["renamed_from"], "one-mind-security");
    assert_eq!(sec_draft["status"], "draft");
    assert_eq!(sec_draft["sources"].as_array().unwrap().len(), 2);
    let sec_rel = sec_draft["path"].as_str().unwrap();
    let sec_bytes = fs::read(vault_dir.join(sec_rel)).unwrap();
    validate_note(sec_rel, &sec_bytes).expect("consolidated draft must pass VAULT_SPEC validation");
    let sec_md = String::from_utf8(sec_bytes).unwrap();
    assert!(sec_md.contains("> [!info] Consolidation Draft"));
    assert!(sec_md.contains("[[sess-"));
    assert!(sec_md.contains("Use 32-byte IV AES-256-GCM"));
    assert!(sec_md.contains("Scrub stdout and stderr across chunk boundaries"));
    assert!(!sec_md.contains("use 32-byte iv aes-256-gcm")); // deduplicated!

    // 3. Re-running consolidate on the same sessions is idempotent (0 new drafts, 2 skipped)
    let out2 = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "consolidate",
            "--since",
            "7d",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let json_out2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(json_out2["drafts"].as_array().unwrap().len(), 0);
    assert_eq!(json_out2["skipped"].as_array().unwrap().len(), 2);
}
