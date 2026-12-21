use mind_cli::engine::{OneMindEngine, init_vault_dir};
use mind_cli::fs_util::{recover_journals, write_journal};
use mind_cli::mcp::handle_jsonrpc_line;
use mind_core::config::parse_config;
use mind_core::etag::compute_etag;
use mind_core::supersession::{JournalTargetUpdate, SupersessionJournal};
use mind_core::tokens::estimate_tokens;
use mind_secret::KeyAvailabilityChecker;
use mind_sync::{
    CommitReport, CommitRequest, ConflictBranch, ConflictInfo, PullReport, PushReport, RepoCtx,
    SyncBackend, SyncCapabilities, SyncError, SyncState, SyncStatus,
};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

fn make_single_vault_engine(tmp: &TempDir, backend: &str) -> (OneMindEngine, PathBuf) {
    let vault_dir = tmp.path().join("vault-team");
    init_vault_dir(&vault_dir, "team", "main", None, "dick").unwrap();
    let cfg_toml = format!(
        r#"
version = 1

[general]
actor = "dick"

[sync]
default_backend = "{backend}"
pull_before_write = true
push_after_commit = true

[[vaults]]
name = "team"
kind = "team"
path = "{}"
branch = "main"
backend = "{backend}"
projects = ["*"]
read = ["**"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
deny = ["private/**"]
"#,
        vault_dir.display()
    );
    let cfg = parse_config(&cfg_toml, None).unwrap();
    (OneMindEngine::new(cfg), vault_dir)
}

fn write_goal(vault_dir: &Path, project: &str) {
    let content = format!(
        "---\nschema_version: 1\nid: goal-{project}\ntype: goal\ntitle: {project} 项目目标\nstatus: active\nproject: {project}\ncreated_at: 2026-12-21T09:00:00Z\nupdated_at: 2026-12-21T09:00:00Z\nrevision: 1\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: [one-mind, m1]\nnorth_star: 让任意模型在 3 秒内接续同一份项目记忆与目标。\nowner: dick\nmilestones:\n  - id: M0\n    title: Spec Freeze\n    status: done\n  - id: M1\n    title: Rust MVP\n    status: active\nnon_goals:\n  - 不做远程 RPC 调度\nconstraints:\n  - 单二进制离线优先\n---\n\n详见 [[ADR-0001]] 和 [[know-arch-notes]].\n"
    );
    fs::create_dir_all(vault_dir.join("goals")).unwrap();
    fs::write(vault_dir.join(format!("goals/{project}.md")), content).unwrap();
}

#[test]
fn test_01_schema_validation_all_8_tools() {
    let tmp = TempDir::new().unwrap();
    let (mut engine, _) = make_single_vault_engine(&tmp, "none");

    // 1. Unknown field rejected on every tool (additionalProperties: false)
    let cases = vec![
        ("mind_align", json!({"project": "one-mind", "extra": 1})),
        ("mind_resume", json!({"project": "one-mind", "extra": 1})),
        ("mind_search", json!({"query": "test", "extra": 1})),
        ("mind_read", json!({"id": "ADR-0001", "extra": 1})),
        (
            "mind_checkpoint",
            json!({"project": "one-mind", "expected_etag": null, "current_state": "ok", "next_actions": [], "extra": 1}),
        ),
        (
            "mind_log_session",
            json!({"project": "one-mind", "user": "dick", "model": "claude-opus-4-6", "client": "claude-code", "summary": "ok", "extra": 1}),
        ),
        (
            "mind_propose_decision",
            json!({"project": "one-mind", "title": "Title", "decision": "d", "context": "c", "consequences": "q", "extra": 1}),
        ),
        ("mind_secret_list", json!({"reveal": true})),
        ("mind_secret_list", json!({"value": "x"})),
        ("mind_secret_list", json!({"handle": "secret://team/a"})),
    ];

    for (tool, args) in cases {
        let resp = engine.call_tool(tool, &args);
        assert_eq!(resp["ok"], false, "expected failure for {tool} with {args}");
        assert_eq!(
            resp["error"]["code"], "E_INVALID_ARGUMENT",
            "expected E_INVALID_ARGUMENT for {tool}"
        );
    }

    // Missing required fields & type mismatches
    assert_eq!(
        engine.call_tool("mind_align", &json!({}))["error"]["code"],
        "E_INVALID_ARGUMENT"
    );
    assert_eq!(
        engine.call_tool("mind_read", &json!({}))["error"]["code"],
        "E_INVALID_ARGUMENT"
    );
    assert_eq!(
        engine.call_tool(
            "mind_resume",
            &json!({"project": "one-mind", "max_tokens": "big"})
        )["error"]["code"],
        "E_INVALID_ARGUMENT"
    );
    assert_eq!(
        engine.call_tool(
            "mind_checkpoint",
            &json!({"project": "one-mind", "current_state": "ok", "next_actions": []})
        )["error"]["code"],
        "E_INVALID_ARGUMENT"
    );
}

#[test]
fn test_02_mcp_envelopes_and_protocol() {
    let tmp = TempDir::new().unwrap();
    let (mut engine, _) = make_single_vault_engine(&tmp, "none");

    // initialize
    let init_resp: Value = serde_json::from_str(
        &handle_jsonrpc_line(
            &mut engine,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "onemind");

    // notification produces None
    assert!(
        handle_jsonrpc_line(
            &mut engine,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .is_none()
    );

    // tools/list returns exact 8 tools in fixed order
    let list_resp: Value = serde_json::from_str(
        &handle_jsonrpc_line(
            &mut engine,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        )
        .unwrap(),
    )
    .unwrap();
    let names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "mind_align",
            "mind_resume",
            "mind_search",
            "mind_read",
            "mind_checkpoint",
            "mind_log_session",
            "mind_propose_decision",
            "mind_secret_list",
        ]
    );

    // Business error MUST NOT be JSON-RPC error; must have isError: true + structuredContent.ok == false
    let err_resp: Value = serde_json::from_str(
        &handle_jsonrpc_line(
            &mut engine,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mind_read","arguments":{"id":"ADR-9999"}}}"#,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(err_resp.get("error").is_none());
    assert_eq!(err_resp["result"]["isError"], true);
    assert_eq!(err_resp["result"]["structuredContent"]["ok"], false);
    assert_eq!(
        err_resp["result"]["structuredContent"]["error"]["code"],
        "E_NOT_FOUND"
    );

    // Unknown method returns JSON-RPC error -32601
    let unk_resp: Value = serde_json::from_str(
        &handle_jsonrpc_line(
            &mut engine,
            r#"{"jsonrpc":"2.0","id":4,"method":"unknown/method","params":{}}"#,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(unk_resp["error"]["code"], -32601);
}

#[test]
fn test_03_checkpoint_etag_optimistic_lock() {
    let tmp = TempDir::new().unwrap();
    let (mut engine, vault_dir) = make_single_vault_engine(&tmp, "git");

    // dry_run creates preview without writing disk
    let dry = engine.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": null,
            "current_state": "Dry run state",
            "next_actions": [{"id": "N1", "action": "test", "priority": "P0"}],
            "dry_run": true
        }),
    );
    assert_eq!(dry["ok"], true);
    assert_eq!(dry["data"]["dry_run"], true);
    assert!(!vault_dir.join("handoffs/one-mind.md").exists());

    // First creation with expected_etag: null
    let r1 = engine.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": null,
            "current_state": "Initial state",
            "next_actions": [{"id": "N1", "action": "Build M1", "priority": "P0"}],
            "verified": ["M0 spec done"],
            "open_questions": ["License choice"]
        }),
    );
    assert_eq!(r1["ok"], true);
    assert_eq!(r1["data"]["created"], true);
    assert_eq!(r1["data"]["revision"], 1);
    let etag1 = r1["data"]["etag"].as_str().unwrap().to_string();

    // Creating again with null -> E_ETAG_MISMATCH (exists: true)
    let r_dup = engine.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": null,
            "current_state": "Duplicate create",
            "next_actions": []
        }),
    );
    assert_eq!(r_dup["ok"], false);
    assert_eq!(r_dup["error"]["code"], "E_ETAG_MISMATCH");
    assert_eq!(r_dup["error"]["details"]["exists"], true);

    // Concurrent B updates with etag1 -> succeeds, revision = 2, omitted optional fields cleared
    let r2 = engine.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": etag1,
            "current_state": "Updated by Model B",
            "next_actions": [{"id": "N2", "action": "Run bench", "priority": "P0"}],
            "model": "gemini-2.5-pro"
        }),
    );
    assert_eq!(r2["ok"], true);
    assert_eq!(r2["data"]["revision"], 2);
    let etag2 = r2["data"]["etag"].as_str().unwrap().to_string();

    // Verify full-snapshot replacement cleared `verified` and `open_questions`
    let read_b = engine.call_tool("mind_read", &json!({"id": "handoff-one-mind"}));
    assert_eq!(read_b["data"]["frontmatter"]["verified"], json!([]));
    assert_eq!(read_b["data"]["frontmatter"]["open_questions"], json!([]));

    // Concurrent A tries with stale etag1 -> E_ETAG_MISMATCH, file keeps B's content
    let r_stale = engine.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": etag1,
            "current_state": "Stale overwrite from A",
            "next_actions": []
        }),
    );
    assert_eq!(r_stale["ok"], false);
    assert_eq!(r_stale["error"]["code"], "E_ETAG_MISMATCH");
    assert_eq!(r_stale["error"]["details"]["current_etag"], etag2);

    // Human edits file directly in Obsidian (bytes change, revision unchanged) -> etag2 fails!
    let handoff_path = vault_dir.join("handoffs/one-mind.md");
    let mut raw = fs::read_to_string(&handoff_path).unwrap();
    raw.push_str("\nHuman note added in Obsidian.\n");
    fs::write(&handoff_path, &raw).unwrap();

    let r_after_human = engine.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": etag2,
            "current_state": "Blind write after human edit",
            "next_actions": []
        }),
    );
    assert_eq!(r_after_human["ok"], false);
    assert_eq!(r_after_human["error"]["code"], "E_ETAG_MISMATCH");
}

#[test]
fn test_04_propose_decision_supersession_and_journal_recovery() {
    let tmp = TempDir::new().unwrap();
    let v1 = tmp.path().join("vault-team");
    let v2 = tmp.path().join("vault-personal");
    init_vault_dir(&v1, "team", "main", None, "dick").unwrap();
    init_vault_dir(&v2, "personal", "main", None, "dick").unwrap();

    let cfg_toml = format!(
        r#"
version = 1
[general]
actor = "dick"
[[vaults]]
name = "team"
kind = "team"
path = "{}"
projects = ["*"]
read = ["**"]
write = ["decisions/**"]
[[vaults]]
name = "personal"
kind = "personal"
path = "{}"
projects = ["*"]
read = ["**"]
write = ["decisions/**"]
"#,
        v1.display(),
        v2.display()
    );
    let mut engine = OneMindEngine::new(parse_config(&cfg_toml, None).unwrap());

    // Create ADR-0001 and ADR-0002 in team
    let d1 = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "vault": "team",
            "title": "Use GitHub API directly",
            "decision": "Call GitHub REST API",
            "context": "Initial idea",
            "consequences": "Vendor lock-in"
        }),
    );
    assert_eq!(d1["ok"], true);
    assert_eq!(d1["data"]["decision"]["id"], "ADR-0001");
    let etag1 = d1["data"]["decision"]["etag"].as_str().unwrap().to_string();

    let d2 = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "vault": "team",
            "title": "Store raw logs in Git",
            "decision": "Commit raw chat logs",
            "context": "Simple",
            "consequences": "Repo bloat"
        }),
    );
    assert_eq!(d2["ok"], true);
    assert_eq!(d2["data"]["decision"]["id"], "ADR-0002");
    let etag2 = d2["data"]["decision"]["etag"].as_str().unwrap().to_string();

    // Missing supersedes_expected_etags -> E_INVALID_ARGUMENT
    let bad_no_etag = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "vault": "team",
            "title": "Use standard Git + summaries",
            "decision": "Standard Git",
            "context": "Need portability",
            "consequences": "Portable",
            "supersedes": ["ADR-0001"]
        }),
    );
    assert_eq!(bad_no_etag["error"]["code"], "E_INVALID_ARGUMENT");

    // Cross-vault supersede -> E_CROSS_VAULT_SUPERSEDE
    let cross = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "vault": "personal",
            "title": "Cross vault supersede attempt",
            "decision": "Try cross",
            "context": "ctx",
            "consequences": "cons",
            "supersedes": ["ADR-0001"],
            "supersedes_expected_etags": {"ADR-0001": etag1}
        }),
    );
    assert_eq!(cross["error"]["code"], "E_CROSS_VAULT_SUPERSEDE");

    // Wrong ETag -> E_ETAG_MISMATCH, ADR-0003 NOT created!
    let wrong_etag = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "vault": "team",
            "title": "Wrong etag test",
            "decision": "d",
            "context": "c",
            "consequences": "q",
            "supersedes": ["ADR-0001"],
            "supersedes_expected_etags": {"ADR-0001": "sha256:0000000000000000000000000000000000000000000000000000000000000000"}
        }),
    );
    assert_eq!(wrong_etag["error"]["code"], "E_ETAG_MISMATCH");

    // Atomic supersession of BOTH ADR-0001 and ADR-0002 -> ADR-0003 in ONE Git commit!
    let d3 = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "vault": "team",
            "title": "Use standard Git and lightweight summaries",
            "decision": "Use standard Git protocol and 32 KiB summaries",
            "context": "Need fast portable sync",
            "consequences": "No vendor lock-in and fast clones",
            "supersedes": ["ADR-0001", "ADR-0002"],
            "supersedes_expected_etags": {
                "ADR-0001": etag1,
                "ADR-0002": etag2
            }
        }),
    );
    assert_eq!(d3["ok"], true);
    assert_eq!(d3["data"]["decision"]["id"], "ADR-0003");
    assert_eq!(d3["data"]["superseded"].as_array().unwrap().len(), 2);

    // Check latest Git commit contains all 3 decision files in ONE atomic commit!
    let show = Command::new("git")
        .current_dir(&v1)
        .args(["show", "--name-only", "--pretty=format:", "HEAD"])
        .output()
        .unwrap();
    let files: Vec<&str> = std::str::from_utf8(&show.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        files.len(),
        3,
        "expected 3 files in atomic supersession commit: {files:?}"
    );

    // Superseding already-superseded ADR-0001 -> E_SUPERSEDED_ALREADY
    let read1 = engine.call_tool("mind_read", &json!({"id": "ADR-0001"}));
    assert_eq!(read1["data"]["status"], "superseded");
    assert!(
        read1["meta"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "W_SUPERSEDED")
    );
    let new_etag1 = read1["data"]["etag"].as_str().unwrap();
    let dup_sup = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "vault": "team",
            "title": "Re-supersede ADR-0001",
            "decision": "d",
            "context": "c",
            "consequences": "q",
            "supersedes": ["ADR-0001"],
            "supersedes_expected_etags": {"ADR-0001": new_etag1}
        }),
    );
    assert_eq!(dup_sup["error"]["code"], "E_SUPERSEDED_ALREADY");

    // Crash injection journal recovery:
    // Case A: new ADR exists, old ADR was not yet written -> recover_journals rolls forward!
    let fake_new_path = "decisions/ADR-0099-crash.md";
    let fake_old_path = "decisions/ADR-0098-old.md";
    fs::write(v1.join(fake_new_path), "new adr\n").unwrap();
    fs::write(v1.join(fake_old_path), "old active\n").unwrap();
    let updated_old = "old superseded\n";
    let journal = SupersessionJournal {
        op_id: "op-crash-1".into(),
        vault: "team".into(),
        new_adr_id: "ADR-0099".into(),
        new_adr_path: fake_new_path.into(),
        new_adr_content: "new adr\n".into(),
        new_adr_etag: compute_etag(b"new adr\n"),
        updates: vec![JournalTargetUpdate {
            id: "ADR-0098".into(),
            path: fake_old_path.into(),
            old_etag: compute_etag(b"old active\n"),
            new_content: updated_old.into(),
            new_etag: compute_etag(updated_old.as_bytes()),
        }],
    };
    write_journal(&v1, &journal).unwrap();
    assert_eq!(recover_journals(&v1).unwrap(), 1);
    assert_eq!(
        fs::read_to_string(v1.join(fake_old_path)).unwrap(),
        updated_old
    );

    // Case B: new ADR did NOT land -> old ADR stays untouched!
    let fake_old_2 = "decisions/ADR-0097-old.md";
    fs::write(v1.join(fake_old_2), "still active\n").unwrap();
    let journal2 = SupersessionJournal {
        op_id: "op-crash-2".into(),
        vault: "team".into(),
        new_adr_id: "ADR-0100".into(),
        new_adr_path: "decisions/ADR-0100-never-landed.md".into(),
        new_adr_content: "missing\n".into(),
        new_adr_etag: compute_etag(b"missing\n"),
        updates: vec![JournalTargetUpdate {
            id: "ADR-0097".into(),
            path: fake_old_2.into(),
            old_etag: compute_etag(b"still active\n"),
            new_content: "must not apply\n".into(),
            new_etag: compute_etag(b"must not apply\n"),
        }],
    };
    write_journal(&v1, &journal2).unwrap();
    assert_eq!(recover_journals(&v1).unwrap(), 1);
    assert_eq!(
        fs::read_to_string(v1.join(fake_old_2)).unwrap(),
        "still active\n"
    );
}

#[test]
fn test_05_resume_budget_trimming_and_align() {
    let tmp = TempDir::new().unwrap();
    let (mut engine, vault_dir) = make_single_vault_engine(&tmp, "none");

    // Neither goal nor handoff -> E_NOT_FOUND
    let nf = engine.call_tool("mind_resume", &json!({"project": "one-mind"}));
    assert_eq!(nf["error"]["code"], "E_NOT_FOUND");

    // Create handoff only -> W_NO_GOAL
    engine.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": null,
            "current_state": "Working on SQLite FTS5 indexing and cross-model resume pack.",
            "next_actions": [{"id": "N1", "action": "Finish contract tests", "priority": "P0"}],
            "verified": ["mind-core tests green"],
            "open_questions": ["Should we add trigram?"]
        }),
    );
    let no_goal = engine.call_tool("mind_resume", &json!({"project": "one-mind"}));
    assert_eq!(no_goal["ok"], true);
    assert!(
        no_goal["meta"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "W_NO_GOAL")
    );

    // Add goal, active + superseded decisions, sessions, and knowledge
    write_goal(&vault_dir, "one-mind");
    let d1 = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "title": "Old Decision One",
            "decision": "Deprecated approach",
            "context": "Old context",
            "consequences": "Old consequences",
            "decided_at": "2026-12-19T10:00:00Z"
        }),
    );
    let etag1 = d1["data"]["decision"]["etag"].as_str().unwrap();
    engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "title": "Active Decision Two",
            "decision": "Use SQLite FTS5 + Wikilinks graph for fast offline search",
            "context": "Need <20ms on 10k docs",
            "consequences": "Single binary with bundled SQLite",
            "supersedes": ["ADR-0001"],
            "supersedes_expected_etags": {"ADR-0001": etag1},
            "decided_at": "2026-12-21T10:00:00Z"
        }),
    );

    for i in 0..3 {
        engine.call_tool(
            "mind_log_session",
            &json!({
                "project": "one-mind",
                "user": "dick",
                "model": "claude-opus-4-6",
                "client": "claude-code",
                "summary": format!("Session {i}: implemented chunk {i} with detailed verification notes."),
                "ts": format!("2026-12-21T1{i}:00:00Z")
            }),
        );
    }

    // Resume with large budget -> exact deterministic token formula, ADR-0001 filtered out
    let full = engine.call_tool(
        "mind_resume",
        &json!({"project": "one-mind", "max_tokens": 4000, "session_limit": 2}),
    );
    assert_eq!(full["ok"], true);
    let pack = full["data"]["pack"].as_str().unwrap();
    assert_eq!(
        full["data"]["tokens_estimate"].as_u64().unwrap() as usize,
        estimate_tokens(pack)
    );
    assert!(pack.contains("### ADR-0002"));
    assert!(!pack.contains("### ADR-0001"));
    assert!(!pack.contains("Old Decision One"));

    // include_superseded: true puts ADR-0001 in non-active section
    let with_sup = engine.call_tool(
        "mind_resume",
        &json!({"project": "one-mind", "max_tokens": 4000, "include_superseded": true}),
    );
    assert!(
        with_sup["data"]["pack"]
            .as_str()
            .unwrap()
            .contains("Superseded Decisions (Non-Active)")
    );
    assert!(
        with_sup["data"]["pack"]
            .as_str()
            .unwrap()
            .contains("ADR-0001")
    );

    // Tight budget trims lower tiers (P2 sessions before P1/P0)
    let tight = engine.call_tool(
        "mind_resume",
        &json!({"project": "one-mind", "max_tokens": 256}),
    );
    assert_eq!(tight["ok"], true);
    assert!(tight["data"]["tokens_estimate"].as_u64().unwrap() <= 256);
    assert_eq!(tight["data"]["truncated"], true);
    assert!(!tight["data"]["dropped"].as_array().unwrap().is_empty());

    // mind_align works & reports superseded_excluded == 1
    let align = engine.call_tool("mind_align", &json!({"project": "one-mind"}));
    assert_eq!(align["ok"], true);
    assert_eq!(align["data"]["superseded_excluded"], 1);
    assert_eq!(align["data"]["decisions"].as_array().unwrap().len(), 1);
}

#[test]
fn test_06_log_session_redlines_and_idempotency() {
    let tmp = TempDir::new().unwrap();
    let (mut engine, vault_dir) = make_single_vault_engine(&tmp, "none");

    // Two calls without idempotency key create two distinct files (append-only)
    let s1 = engine.call_tool(
        "mind_log_session",
        &json!({
            "project": "one-mind",
            "user": "dick",
            "model": "claude-opus-4-6",
            "client": "claude-code",
            "summary": "First session",
            "ts": "2026-12-21T17:20:00Z"
        }),
    );
    let s2 = engine.call_tool(
        "mind_log_session",
        &json!({
            "project": "one-mind",
            "user": "dick",
            "model": "claude-opus-4-6",
            "client": "claude-code",
            "summary": "Second session",
            "ts": "2026-12-21T17:20:00Z"
        }),
    );
    assert_eq!(s1["ok"], true);
    assert_eq!(s2["ok"], true);
    assert_ne!(s1["data"]["id"], s2["data"]["id"]);

    // With idempotency_key, repeated call returns exact same result
    let k1 = engine.call_tool(
        "mind_log_session",
        &json!({
            "project": "one-mind",
            "user": "dick",
            "model": "claude-opus-4-6",
            "client": "claude-code",
            "summary": "Idempotent session",
            "idempotency_key": "req-idem-001"
        }),
    );
    let k2 = engine.call_tool(
        "mind_log_session",
        &json!({
            "project": "one-mind",
            "user": "dick",
            "model": "claude-opus-4-6",
            "client": "claude-code",
            "summary": "Idempotent session",
            "idempotency_key": "req-idem-001"
        }),
    );
    assert_eq!(k1["data"]["id"], k2["data"]["id"]);
    assert_eq!(k1["data"]["etag"], k2["data"]["etag"]);

    // > 32 KiB session rejected fail-closed with E_SESSION_TOO_LARGE
    let big_items: Vec<String> = (0..50).map(|_| "x".repeat(490)).collect();
    let too_big = engine.call_tool(
        "mind_log_session",
        &json!({
            "project": "one-mind",
            "user": "dick",
            "model": "claude-opus-4-6",
            "client": "claude-code",
            "summary": "Oversized session",
            "key_decisions": big_items,
            "open_questions": big_items,
            "ts": "2026-12-21T18:00:00Z"
        }),
    );
    assert_eq!(too_big["ok"], false);
    assert_eq!(too_big["error"]["code"], "E_SESSION_TOO_LARGE");
    // Ensure no 1800 session file landed on disk
    let count_1800 = fs::read_dir(vault_dir.join("sessions/2026-12"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("20261221-1800"))
        .count();
    assert_eq!(count_1800, 0);

    // Plaintext secret patterns rejected with E_PLAINTEXT_SECRET
    for bad_text in [
        "-----BEGIN RSA PRIVATE KEY-----\nsecret",
        &format!("token ghp_{}", "a".repeat(36)),
        "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQ",
    ] {
        let resp = engine.call_tool(
            "mind_log_session",
            &json!({
                "project": "one-mind",
                "user": "dick",
                "model": "claude-opus-4-6",
                "client": "claude-code",
                "summary": bad_text
            }),
        );
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["error"]["code"], "E_PLAINTEXT_SECRET");
    }
}

#[test]
fn test_07_secret_list_zero_exposure() {
    struct MockChecker {
        calls: Arc<AtomicUsize>,
    }
    impl KeyAvailabilityChecker for MockChecker {
        fn is_available(&self, _: &Path, _: &Path) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            true
        }
    }

    let tmp = TempDir::new().unwrap();
    let (engine, vault_dir) = make_single_vault_engine(&tmp, "none");
    let calls = Arc::new(AtomicUsize::new(0));
    let mut engine = engine.with_key_checker(Arc::new(MockChecker {
        calls: calls.clone(),
    }));

    // Uninitialized -> initialized: false
    let r0 = engine.call_tool("mind_secret_list", &json!({}));
    assert_eq!(r0["ok"], true);
    assert_eq!(r0["data"]["initialized"], false);
    assert_eq!(r0["data"]["count"], 0);

    // Add valid encrypted secret + bad plaintext secret
    fs::create_dir_all(vault_dir.join("secrets")).unwrap();
    fs::write(
        vault_dir.join("secrets/github-readonly.enc.yaml"),
        "handle: secret://team/github-readonly\npurpose: Read-only token\nowner: dick\nrotated_at: 2026-12-21T00:00:00Z\nformat: env\ndata:\n  GITHUB_TOKEN: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\n",
    )
    .unwrap();
    fs::write(
        vault_dir.join("secrets/plain-leak.enc.yaml"),
        "handle: secret://team/plain-leak\npurpose: Leaked\nowner: dick\nrotated_at: 2026-12-21T00:00:00Z\nformat: env\ndata:\n  SECRET_KEY: plain_value_do_not_expose\n",
    )
    .unwrap();

    let r1 = engine.call_tool("mind_secret_list", &json!({}));
    assert_eq!(r1["ok"], true);
    assert_eq!(r1["data"]["initialized"], true);
    assert_eq!(r1["data"]["count"], 1);
    assert_eq!(
        r1["data"]["secrets"][0]["handle"],
        "secret://team/github-readonly"
    );
    assert_eq!(
        r1["data"]["secrets"][0]["key_names"],
        json!(["GITHUB_TOKEN"])
    );
    let raw_json = serde_json::to_string(&r1).unwrap();
    assert!(!raw_json.contains("ENC["));
    assert!(!raw_json.contains("plain_value_do_not_expose"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn test_08_scope_privacy_and_federated_arbitration() {
    let tmp = TempDir::new().unwrap();
    let vp = tmp.path().join("personal");
    let vt = tmp.path().join("team");
    let vpr = tmp.path().join("proj");
    init_vault_dir(&vp, "personal", "main", None, "dick").unwrap();
    init_vault_dir(&vt, "team", "main", None, "dick").unwrap();
    init_vault_dir(&vpr, "proj", "main", None, "dick").unwrap();

    // Put private & secret files in personal vault
    fs::create_dir_all(vp.join("private")).unwrap();
    fs::write(vp.join("private/diary.md"), "Secret diary\n").unwrap();
    fs::create_dir_all(vp.join("secrets")).unwrap();
    fs::write(
        vp.join("secrets/key.enc.yaml"),
        "handle: secret://personal/key\n",
    )
    .unwrap();

    // Put same ID `ADR-0001` in both `personal` and `proj` with different contents
    let adr_personal = "---\nschema_version: 1\nid: ADR-0001\ntype: decision\ntitle: Personal Version\nstatus: active\nproject: one-mind\ncreated_at: 2026-12-21T09:00:00Z\nupdated_at: 2026-12-21T12:00:00Z\nrevision: 2\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: []\ndecided_at: 2026-12-21T09:00:00Z\ndeciders: [dick]\ndecision: Personal decision\ncontext: ctx\nconsequences: cons\nsupersedes: []\n---\n\nPersonal body.\n";
    let adr_proj = "---\nschema_version: 1\nid: ADR-0001\ntype: decision\ntitle: Project Version\nstatus: active\nproject: one-mind\ncreated_at: 2026-12-21T09:00:00Z\nupdated_at: 2026-12-21T10:00:00Z\nrevision: 1\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: []\ndecided_at: 2026-12-21T09:00:00Z\ndeciders: [dick]\ndecision: Project authoritative decision\ncontext: ctx\nconsequences: cons\nsupersedes: []\n---\n\nProject body.\n";
    fs::write(vp.join("decisions/ADR-0001-a.md"), adr_personal).unwrap();
    fs::write(vpr.join("decisions/ADR-0001-a.md"), adr_proj).unwrap();

    let cfg_toml = format!(
        r#"
version = 1
[general]
actor = "dick"
[[vaults]]
name = "personal"
kind = "personal"
path = "{}"
backend = "none"
[[vaults]]
name = "team"
kind = "team"
path = "{}"
backend = "none"
[[vaults]]
name = "proj"
kind = "project"
path = "{}"
projects = ["one-mind"]
backend = "none"
"#,
        vp.display(),
        vt.display(),
        vpr.display()
    );
    let mut engine = OneMindEngine::new(parse_config(&cfg_toml, None).unwrap());

    // private/** -> E_PRIVATE_DENIED
    assert_eq!(
        engine.call_tool("mind_read", &json!({"path": "private/diary.md"}))["error"]["code"],
        "E_PRIVATE_DENIED"
    );
    assert_eq!(
        engine.call_tool(
            "mind_search",
            &json!({"query": "private/diary.md", "mode": "graph"})
        )["error"]["code"],
        "E_PRIVATE_DENIED"
    );

    // secrets/** -> E_SECRET_EXPOSURE_BLOCKED
    assert_eq!(
        engine.call_tool("mind_read", &json!({"path": "secrets/key.enc.yaml"}))["error"]["code"],
        "E_SECRET_EXPOSURE_BLOCKED"
    );

    // Priority arbitration: proj (300) beats personal (100) even though personal is newer!
    let r = engine.call_tool("mind_read", &json!({"id": "ADR-0001"}));
    assert_eq!(r["ok"], true);
    assert_eq!(r["data"]["vault"], "proj");
    assert_eq!(r["data"]["title"], "Project Version");
    assert_eq!(r["meta"]["shadowed"].as_array().unwrap().len(), 1);
    assert_eq!(r["meta"]["shadowed"][0]["vault"], "personal");
    assert!(
        r["meta"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "W_SHADOWED_DIVERGED")
    );

    // Truncated read still returns FULL file ETag
    let r_trunc = engine.call_tool(
        "mind_read",
        &json!({"id": "ADR-0001", "vault": "proj", "max_bytes": 256, "include_raw": true}),
    );
    assert_eq!(r_trunc["data"]["etag"], compute_etag(adr_proj.as_bytes()));
    assert_eq!(r_trunc["data"]["truncated"], true);

    // id + path mismatch -> E_AMBIGUOUS_PATH
    let r_mis = engine.call_tool(
        "mind_read",
        &json!({"id": "ADR-9999", "path": "decisions/ADR-0001-a.md", "vault": "proj"}),
    );
    assert_eq!(r_mis["error"]["code"], "E_AMBIGUOUS_PATH");
}

#[test]
fn test_09_search_fts_graph_hybrid_and_cursor() {
    let tmp = TempDir::new().unwrap();
    let (mut engine, vault_dir) = make_single_vault_engine(&tmp, "none");
    write_goal(&vault_dir, "one-mind");

    for i in 1..=5 {
        engine.call_tool(
            "mind_propose_decision",
            &json!({
                "project": "one-mind",
                "title": format!("Architecture Choice {i}"),
                "decision": format!("Use rust component {i} for federation"),
                "context": "Scalable federated memory",
                "consequences": "Clean modules"
            }),
        );
    }

    // Invalid FTS5 syntax -> E_INVALID_ARGUMENT (fts_syntax)
    let bad_fts = engine.call_tool("mind_search", &json!({"query": "\"unclosed quote"}));
    assert_eq!(bad_fts["ok"], false);
    assert_eq!(bad_fts["error"]["code"], "E_INVALID_ARGUMENT");
    assert_eq!(bad_fts["error"]["details"]["reason"], "fts_syntax");

    // Paginated FTS search
    let p1 = engine.call_tool(
        "mind_search",
        &json!({"query": "federation", "types": ["decision"], "limit": 2}),
    );
    assert_eq!(p1["ok"], true);
    assert_eq!(p1["data"]["results"].as_array().unwrap().len(), 2);
    let cursor = p1["data"]["next_cursor"].as_str().unwrap().to_string();

    let p2 = engine.call_tool(
        "mind_search",
        &json!({"query": "federation", "types": ["decision"], "limit": 2, "cursor": cursor}),
    );
    assert_eq!(p2["ok"], true);
    assert_eq!(p2["data"]["results"].as_array().unwrap().len(), 2);

    // Cursor mismatch when query changes
    let bad_cur = engine.call_tool(
        "mind_search",
        &json!({"query": "different", "types": ["decision"], "limit": 2, "cursor": cursor}),
    );
    assert_eq!(bad_cur["ok"], false);
    assert_eq!(bad_cur["error"]["code"], "E_INVALID_ARGUMENT");
    assert_eq!(bad_cur["error"]["details"]["reason"], "cursor_mismatch");

    // Graph mode & Hybrid mode
    let graph = engine.call_tool(
        "mind_search",
        &json!({"query": "goal-one-mind", "mode": "graph", "depth": 1}),
    );
    assert_eq!(graph["ok"], true);
    assert!(
        graph["data"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["id"] == "ADR-0001")
    );

    let hybrid = engine.call_tool("mind_search", &json!({"query": "目标", "mode": "hybrid"}));
    assert_eq!(hybrid["ok"], true);
    assert!(!hybrid["data"]["results"].as_array().unwrap().is_empty());
}

#[test]
fn test_10_mock_sync_backend_sharded_commits() {
    struct MockSync {
        committed_batches: Arc<Mutex<Vec<Vec<PathBuf>>>>,
    }
    impl SyncBackend for MockSync {
        fn name(&self) -> &'static str {
            "git"
        }
        fn capabilities(&self) -> SyncCapabilities {
            SyncCapabilities {
                rebase: true,
                proposal_branches: true,
                conflict_isolation: true,
                archive: false,
            }
        }
        fn status(&self, _: &RepoCtx) -> Result<SyncStatus, SyncError> {
            Ok(SyncStatus {
                state: SyncState::Clean,
                head: Some("abc".into()),
                remote_head: Some("abc".into()),
                pending_files: vec![],
            })
        }
        fn pull(&self, _: &RepoCtx) -> Result<PullReport, SyncError> {
            Ok(PullReport::default())
        }
        fn commit(&self, _: &RepoCtx, req: &CommitRequest) -> Result<CommitReport, SyncError> {
            self.committed_batches
                .lock()
                .unwrap()
                .push(req.paths.clone());
            Ok(CommitReport {
                commit: "deadbeef".into(),
                paths: req.paths.clone(),
            })
        }
        fn push(&self, _: &RepoCtx) -> Result<PushReport, SyncError> {
            Ok(PushReport {
                pushed: true,
                rejected_reason: None,
            })
        }
        fn isolate_conflict(
            &self,
            _: &RepoCtx,
            _: &ConflictInfo,
        ) -> Result<ConflictBranch, SyncError> {
            unreachable!()
        }
    }

    let tmp = TempDir::new().unwrap();
    let (engine, _) = make_single_vault_engine(&tmp, "git");
    let batches: Arc<Mutex<Vec<Vec<PathBuf>>>> = Arc::new(Mutex::new(Vec::new()));
    let b_clone = batches.clone();
    let mut engine = engine.with_backend_factory(Arc::new(move |_, _, _| {
        Some(Box::new(MockSync {
            committed_batches: b_clone.clone(),
        }))
    }));

    engine.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": null,
            "current_state": "Test sharded commit",
            "next_actions": []
        }),
    );
    engine.call_tool(
        "mind_log_session",
        &json!({
            "project": "one-mind",
            "user": "dick",
            "model": "claude-opus-4-6",
            "client": "claude-code",
            "summary": "Test sharded session"
        }),
    );

    let recorded = batches.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0], vec![PathBuf::from("handoffs/one-mind.md")]);
    assert_eq!(recorded[1].len(), 1);
    assert!(recorded[1][0].to_string_lossy().starts_with("sessions/"));
}

#[test]
fn test_11_offline_graceful_degradation() {
    let tmp = TempDir::new().unwrap();
    let vault_dir = tmp.path().join("vault-offline");
    let missing_remote = tmp.path().join("nonexistent-remote.git");
    init_vault_dir(
        &vault_dir,
        "team",
        "main",
        Some(missing_remote.to_str().unwrap()),
        "dick",
    )
    .unwrap();

    let cfg_toml = format!(
        r#"
version = 1
[general]
actor = "dick"
[[vaults]]
name = "team"
kind = "team"
path = "{}"
remote = "{}"
branch = "main"
backend = "git"
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
"#,
        vault_dir.display(),
        missing_remote.display()
    );
    let mut engine = OneMindEngine::new(parse_config(&cfg_toml, None).unwrap());

    // All 3 write tools succeed locally offline with pending_sync: true + W_OFFLINE
    let c = engine.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": null,
            "current_state": "Offline checkpoint",
            "next_actions": [{"id": "N1", "action": "Sync later", "priority": "P0"}]
        }),
    );
    assert_eq!(c["ok"], true);
    assert_eq!(c["data"]["pending_sync"], true);
    assert!(
        c["meta"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "W_OFFLINE")
    );

    let s = engine.call_tool(
        "mind_log_session",
        &json!({
            "project": "one-mind",
            "user": "dick",
            "model": "claude-opus-4-6",
            "client": "claude-code",
            "summary": "Offline session"
        }),
    );
    assert_eq!(s["ok"], true);
    assert_eq!(s["data"]["pending_sync"], true);

    let d = engine.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "title": "Offline ADR",
            "decision": "Keep working offline",
            "context": "No internet",
            "consequences": "Push when back online"
        }),
    );
    assert_eq!(d["ok"], true);
    assert_eq!(d["data"]["pending_sync"], true);

    // Bring remote online (init bare repo) and run `onemind sync` -> pushes everything cleanly!
    fs::create_dir_all(&missing_remote).unwrap();
    let st = Command::new("git")
        .current_dir(&missing_remote)
        .args(["init", "--bare", "-b", "main"])
        .status()
        .unwrap();
    assert!(st.success());

    let sync_out = engine.cli_sync(None).unwrap();
    assert_eq!(sync_out["synced"][0]["pushed"], true);
}

#[test]
fn test_12_e2e_multi_vault_cross_model_resume() {
    let tmp = TempDir::new().unwrap();
    let bare_team = tmp.path().join("bare-team.git");
    let bare_proj = tmp.path().join("bare-proj.git");
    for bare in [&bare_team, &bare_proj] {
        fs::create_dir_all(bare).unwrap();
        let st = Command::new("git")
            .current_dir(bare)
            .args(["init", "--bare", "-b", "main"])
            .status()
            .unwrap();
        assert!(st.success());
    }

    // Machine / Directory A (Model A: claude-opus-4-6)
    let dir_a_team = tmp.path().join("machine-a/team");
    let dir_a_proj = tmp.path().join("machine-a/proj-one-mind");
    init_vault_dir(
        &dir_a_team,
        "team",
        "main",
        Some(bare_team.to_str().unwrap()),
        "dick",
    )
    .unwrap();
    init_vault_dir(
        &dir_a_proj,
        "proj-one-mind",
        "main",
        Some(bare_proj.to_str().unwrap()),
        "dick",
    )
    .unwrap();

    // Seed goal in team vault & commit
    write_goal(&dir_a_team, "one-mind");
    let _ = Command::new("git")
        .current_dir(&dir_a_team)
        .args(["add", "goals/one-mind.md"])
        .status();
    let _ = Command::new("git")
        .current_dir(&dir_a_team)
        .args(["commit", "-m", "goal(one-mind): seed goal"])
        .status();

    let cfg_a_toml = format!(
        r#"
version = 1
[general]
actor = "dick"
[[vaults]]
name = "team"
kind = "team"
path = "{}"
remote = "{}"
branch = "main"
projects = ["one-mind"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
[[vaults]]
name = "proj-one-mind"
kind = "project"
path = "{}"
remote = "{}"
branch = "main"
projects = ["one-mind"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
"#,
        dir_a_team.display(),
        bare_team.display(),
        dir_a_proj.display(),
        bare_proj.display()
    );
    let mut engine_a = OneMindEngine::new(parse_config(&cfg_a_toml, None).unwrap())
        .with_model(Some("claude-opus-4-6".into()));

    // Model A records outdated ADR-0001, then supersedes with ADR-0002 (auto-routed to `team`!)
    let adr1 = engine_a.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "title": "Outdated Node.js Prototype",
            "decision": "Build prototype in Node.js",
            "context": "Early spike",
            "consequences": "Slow startup"
        }),
    );
    assert_eq!(adr1["ok"], true);
    assert_eq!(adr1["data"]["decision"]["vault"], "team");
    let adr1_etag = adr1["data"]["decision"]["etag"].as_str().unwrap();

    let adr2 = engine_a.call_tool(
        "mind_propose_decision",
        &json!({
            "project": "one-mind",
            "title": "Rust Single Binary onemind",
            "decision": "Adopt Rust workspace producing single binary onemind",
            "context": "Need <50ms cold start and <20ms 10k search",
            "consequences": "Zero runtime deps",
            "supersedes": ["ADR-0001"],
            "supersedes_expected_etags": {"ADR-0001": adr1_etag}
        }),
    );
    assert_eq!(adr2["ok"], true);
    assert_eq!(adr2["data"]["decision"]["id"], "ADR-0002");

    // Model A logs sharded session & checkpoint (auto-routed to `proj-one-mind`!)
    let sess = engine_a.call_tool(
        "mind_log_session",
        &json!({
            "project": "one-mind",
            "user": "dick",
            "model": "claude-opus-4-6",
            "client": "claude-code",
            "summary": "Finished mind-core, mind-index, mind-sync, and MCP server; ready for Gemini handoff.",
            "key_decisions": ["Adopted Rust single binary (ADR-0002)"]
        }),
    );
    assert_eq!(sess["ok"], true);
    assert_eq!(sess["data"]["vault"], "proj-one-mind");
    let sess_id = sess["data"]["id"].as_str().unwrap().to_string();

    let ckpt = engine_a.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "expected_etag": null,
            "current_state": "Model A completed M1 implementation and pushed to remote.",
            "next_actions": [{"id": "N1", "action": "Model B resumes and verifies benchmarks", "priority": "P0"}],
            "session_refs": [sess_id]
        }),
    );
    assert_eq!(ckpt["ok"], true);
    assert_eq!(ckpt["data"]["vault"], "proj-one-mind");
    assert_eq!(ckpt["data"]["pending_sync"], false);

    // Machine / Directory B (Model B: gemini-2.5-pro) clones both bare remotes fresh!
    let dir_b = tmp.path().join("machine-b");
    fs::create_dir_all(&dir_b).unwrap();
    assert!(
        Command::new("git")
            .current_dir(&dir_b)
            .args(["clone", bare_team.to_str().unwrap(), "team"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&dir_b)
            .args(["clone", bare_proj.to_str().unwrap(), "proj-one-mind"])
            .status()
            .unwrap()
            .success()
    );

    let cfg_b_toml = format!(
        r#"
version = 1
[general]
actor = "dick"
[[vaults]]
name = "team"
kind = "team"
path = "{}"
remote = "{}"
branch = "main"
projects = ["one-mind"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
[[vaults]]
name = "proj-one-mind"
kind = "project"
path = "{}"
remote = "{}"
branch = "main"
projects = ["one-mind"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
"#,
        dir_b.join("team").display(),
        bare_team.display(),
        dir_b.join("proj-one-mind").display(),
        bare_proj.display()
    );
    let mut engine_b = OneMindEngine::new(parse_config(&cfg_b_toml, None).unwrap())
        .with_model(Some("gemini-2.5-pro".into()));

    // Model B calls `mind_resume` over MCP JSON-RPC!
    let rpc_resp: Value = serde_json::from_str(
        &handle_jsonrpc_line(
            &mut engine_b,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"mind_resume","arguments":{"project":"one-mind","max_tokens":4000}}}"#,
        )
        .unwrap(),
    )
    .unwrap();

    let sc = &rpc_resp["result"]["structuredContent"];
    assert_eq!(sc["ok"], true);
    let pack = sc["data"]["pack"].as_str().unwrap();
    assert!(pack.contains("Model A completed M1 implementation"));
    assert!(pack.contains("Finished mind-core, mind-index, mind-sync"));
    assert!(pack.contains("ADR-0002"));
    assert!(
        !pack.contains("Outdated Node.js Prototype"),
        "superseded ADR-0001 must be filtered out of resume pack!"
    );
}

#[test]
fn test_13_fixtures_vault_mini_validates_cleanly() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixture_root = manifest_dir.join("../../fixtures/vault-mini");
    let files = [
        "goals/one-mind.md",
        "decisions/ADR-0001-initial-sync.md",
        "decisions/ADR-0002-git-pluggable-sync.md",
        "handoffs/one-mind.md",
        "sessions/2026-12/20261221-1000-dick-claude-opus-4-6-a1b2.md",
        "knowledge/federated-vault-design.md",
    ];
    for rel in files {
        let bytes = fs::read(fixture_root.join(rel))
            .unwrap_or_else(|e| panic!("failed to read fixture {rel}: {e}"));
        mind_core::validate::validate_note(rel, &bytes)
            .unwrap_or_else(|errs| panic!("fixture {rel} failed validation: {errs:?}"));
    }
}

#[test]
fn test_14_cli_binary_init_mount_status_search_resume_and_mcp_stdio() {
    use std::io::Write;
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_onemind");
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("onemind.toml");
    let v1 = tmp.path().join("v-personal");
    let v2 = tmp.path().join("v-team");

    // --version
    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let ver_str = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_str.contains("0.1.0") && ver_str.contains("contract 1.0.0"));

    // init personal vault
    let st = Command::new(bin)
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--actor",
            "dick",
            "init",
            v1.to_str().unwrap(),
            "--name",
            "personal",
            "--kind",
            "personal",
        ])
        .status()
        .unwrap();
    assert!(st.success());

    // init second vault with --no-mount then mount via `onemind mount`
    let st2 = Command::new(bin)
        .args([
            "--actor",
            "dick",
            "init",
            v2.to_str().unwrap(),
            "--name",
            "team",
            "--kind",
            "team",
            "--no-mount",
        ])
        .status()
        .unwrap();
    assert!(st2.success());

    let st3 = Command::new(bin)
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--actor",
            "dick",
            "mount",
            "--name",
            "team",
            "--kind",
            "team",
            "--path",
            v2.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st3.success());

    write_goal(&v2, "one-mind");

    // status
    let status_out = Command::new(bin)
        .args(["--config", cfg.to_str().unwrap(), "status", "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["vaults"].as_array().unwrap().len(), 2);

    // search
    let search_out = Command::new(bin)
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "search",
            "目标",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(search_out.status.success());
    let search_json: Value = serde_json::from_slice(&search_out.stdout).unwrap();
    assert_eq!(search_json["ok"], true);
    assert_eq!(search_json["data"]["results"][0]["id"], "goal-one-mind");

    // resume
    let resume_out = Command::new(bin)
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "resume",
            "one-mind",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(resume_out.status.success());
    let resume_json: Value = serde_json::from_slice(&resume_out.stdout).unwrap();
    assert_eq!(resume_json["ok"], true);

    // mcp over real stdio
    let mut child = Command::new(bin)
        .args(["--config", cfg.to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18"}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"mind_align","arguments":{{"project":"one-mind"}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let lines: Vec<&str> = std::str::from_utf8(&mcp_out.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines.len(), 2);
    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r2["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        r2["result"]["structuredContent"]["data"]["goal"]["id"],
        "goal-one-mind"
    );
}
