use mind_core::error::{ErrorCode, MindError};
use mind_core::etag::is_valid_etag;
use mind_core::id::{
    is_valid_action_or_blocker_id, is_valid_client, is_valid_model_slug, is_valid_sha256_hex,
    is_valid_slug, is_valid_tag, is_valid_user_slug, is_valid_vault_name, parse_adr_number,
    parse_rfc3339_utc,
};
use serde_json::{Value, json};
use std::collections::HashSet;

/// Return the MCP `tools/list` tool definitions in the exact fixed order specified by MCP_CONTRACT §1.
pub fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "mind_align",
            "title": "Align Project Goal & Active Decisions",
            "description": "Load the project's north star goal card and active architectural decisions.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "required": ["project"],
                "properties": {
                    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
                    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
                    "max_tokens": { "type": "integer", "minimum": 128, "maximum": 16000, "default": 2000 },
                    "include_superseded": { "type": "boolean", "default": false },
                    "include_drafts": { "type": "boolean", "default": false }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "mind_resume",
            "title": "Cross-Model Project Resume Pack",
            "description": "Assemble a token-budgeted resume context pack (goal, active decisions, handoff, recent sessions, related knowledge).",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "required": ["project"],
                "properties": {
                    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
                    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
                    "max_tokens": { "type": "integer", "minimum": 256, "maximum": 64000, "default": 4000 },
                    "session_limit": { "type": "integer", "minimum": 0, "maximum": 20, "default": 5 },
                    "focus": { "type": "string", "minLength": 1, "maxLength": 200 },
                    "include_superseded": { "type": "boolean", "default": false }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "mind_search",
            "title": "Federated FTS5, Vector & Graph Search",
            "description": "Search across mounted vaults using SQLite FTS5, local semantic vector embeddings, Wikilinks graph traversal, or RRF hybrid mode.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "required": ["query"],
                "properties": {
                    "query": { "type": "string", "minLength": 1, "maxLength": 512 },
                    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
                    "types": {
                        "type": "array", "minItems": 1, "uniqueItems": true,
                        "items": { "type": "string", "enum": ["goal", "decision", "handoff", "session", "knowledge"] }
                    },
                    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
                    "status": {
                        "type": "array", "minItems": 1, "uniqueItems": true,
                        "items": { "type": "string", "enum": ["active", "draft", "superseded", "archived"] },
                        "default": ["active"]
                    },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 },
                    "cursor": { "type": "string", "minLength": 1, "maxLength": 512 },
                    "mode": { "type": "string", "enum": ["fts", "graph", "vector", "hybrid"], "default": "fts" },
                    "depth": { "type": "integer", "minimum": 1, "maximum": 2, "default": 1 },
                    "snippet": { "type": "boolean", "default": true }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "mind_read",
            "title": "Read Document with ETag",
            "description": "Read a single Vault document by id or path, returning parsed frontmatter, body, links, and full-file ETag.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "anyOf": [ { "required": ["id"] }, { "required": ["path"] } ],
                "properties": {
                    "id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "path": { "type": "string", "minLength": 1, "maxLength": 512 },
                    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
                    "max_bytes": { "type": "integer", "minimum": 256, "maximum": 1048576, "default": 262144 },
                    "include_raw": { "type": "boolean", "default": false }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "mind_checkpoint",
            "title": "Update Project Handoff Checkpoint",
            "description": "Create or update handoffs/<project>.md with ETag optimistic locking (conflict fail-closed).",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "required": ["project", "expected_etag", "current_state", "next_actions"],
                "properties": {
                    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
                    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
                    "expected_etag": {
                        "anyOf": [
                            { "type": "null" },
                            { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" }
                        ]
                    },
                    "current_state": { "type": "string", "minLength": 1, "maxLength": 4000 },
                    "next_actions": {
                        "type": "array", "maxItems": 20,
                        "items": {
                            "type": "object", "additionalProperties": false,
                            "required": ["id", "action", "priority"],
                            "properties": {
                                "id": { "type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,15}$" },
                                "action": { "type": "string", "minLength": 1, "maxLength": 500 },
                                "priority": { "type": "string", "enum": ["P0", "P1", "P2"] },
                                "owner": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }
                            }
                        }
                    },
                    "blockers": {
                        "type": "array", "maxItems": 20,
                        "items": {
                            "type": "object", "additionalProperties": false,
                            "required": ["id", "description"],
                            "properties": {
                                "id": { "type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,15}$" },
                                "description": { "type": "string", "minLength": 1, "maxLength": 500 },
                                "owner": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }
                            }
                        }
                    },
                    "artifacts": {
                        "type": "array", "maxItems": 50,
                        "items": {
                            "type": "object", "additionalProperties": false,
                            "required": ["label", "ref", "kind"],
                            "properties": {
                                "label": { "type": "string", "minLength": 1, "maxLength": 120 },
                                "ref": { "type": "string", "minLength": 1, "maxLength": 1024 },
                                "kind": { "type": "string", "enum": ["pr", "file", "branch", "url", "other"] }
                            }
                        }
                    },
                    "verified": { "type": "array", "maxItems": 50, "items": { "type": "string", "minLength": 1, "maxLength": 500 } },
                    "open_questions": { "type": "array", "maxItems": 50, "items": { "type": "string", "minLength": 1, "maxLength": 500 } },
                    "branch": { "anyOf": [ { "type": "null" }, { "type": "string", "minLength": 1, "maxLength": 200 } ] },
                    "session_refs": { "type": "array", "maxItems": 20, "items": { "type": "string", "pattern": "^sess-[0-9]{8}-[0-9]{4}-[a-z0-9-]+-[a-z0-9._-]+-[0-9a-f]{4}$" } },
                    "model": { "type": "string", "pattern": "^[a-z0-9]+(?:[._-][a-z0-9]+)*$", "maxLength": 48 },
                    "dry_run": { "type": "boolean", "default": false },
                    "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "mind_log_session",
            "title": "Append Sharded Session Summary",
            "description": "Write an append-only sharded session summary note under sessions/YYYY-MM/.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "required": ["project", "summary", "user", "model", "client"],
                "properties": {
                    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
                    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
                    "user": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 },
                    "model": { "type": "string", "pattern": "^[a-z0-9]+(?:[._-][a-z0-9]+)*$", "maxLength": 48 },
                    "client": { "type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{0,47}$" },
                    "summary": { "type": "string", "minLength": 1, "maxLength": 500 },
                    "key_decisions": { "type": "array", "maxItems": 50, "items": { "type": "string", "minLength": 1, "maxLength": 500 }, "default": [] },
                    "artifacts": {
                        "type": "array", "maxItems": 50, "default": [],
                        "items": {
                            "type": "object", "additionalProperties": false,
                            "required": ["label", "ref", "kind"],
                            "properties": {
                                "label": { "type": "string", "minLength": 1, "maxLength": 120 },
                                "ref": { "type": "string", "minLength": 1, "maxLength": 1024 },
                                "kind": { "type": "string", "enum": ["pr", "file", "branch", "url", "other"] }
                            }
                        }
                    },
                    "open_questions": { "type": "array", "maxItems": 50, "items": { "type": "string", "minLength": 1, "maxLength": 500 }, "default": [] },
                    "next_actions": { "type": "array", "maxItems": 20, "items": { "type": "string", "minLength": 1, "maxLength": 300 }, "default": [] },
                    "transcript_ref": {
                        "anyOf": [
                            { "type": "null" },
                            {
                                "type": "object", "additionalProperties": false,
                                "required": ["store", "uri", "sha256", "bytes"],
                                "properties": {
                                    "store": { "type": "string", "enum": ["local", "s3", "r2"] },
                                    "uri": { "type": "string", "minLength": 1, "maxLength": 1024 },
                                    "sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
                                    "bytes": { "type": "integer", "minimum": 0 }
                                }
                            }
                        ]
                    },
                    "tags": { "type": "array", "maxItems": 20, "items": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }, "default": [] },
                    "ts": { "type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" },
                    "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "mind_propose_decision",
            "title": "Record ADR & Supersede Old Decisions",
            "description": "Create a new ADR and atomically mark superseded ADRs as superseded in a single Git commit.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "required": ["project", "title", "decision", "context", "consequences"],
                "properties": {
                    "project": { "anyOf": [ { "const": "*" }, { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 } ] },
                    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
                    "title": { "type": "string", "minLength": 3, "maxLength": 200 },
                    "decision": { "type": "string", "minLength": 1, "maxLength": 1000 },
                    "context": { "type": "string", "minLength": 1, "maxLength": 8000 },
                    "consequences": { "type": "string", "minLength": 1, "maxLength": 8000 },
                    "alternatives": {
                        "type": "array", "maxItems": 20, "default": [],
                        "items": {
                            "type": "object", "additionalProperties": false,
                            "required": ["option", "why_rejected"],
                            "properties": {
                                "option": { "type": "string", "minLength": 1, "maxLength": 500 },
                                "why_rejected": { "type": "string", "minLength": 1, "maxLength": 1000 }
                            }
                        }
                    },
                    "supersedes": { "type": "array", "maxItems": 20, "uniqueItems": true, "default": [], "items": { "type": "string", "pattern": "^ADR-[0-9]{4}$" } },
                    "supersedes_expected_etags": {
                        "type": "object", "default": {},
                        "additionalProperties": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" }
                    },
                    "deciders": { "type": "array", "maxItems": 20, "items": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }, "default": [] },
                    "tags": { "type": "array", "maxItems": 20, "items": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }, "default": [] },
                    "decided_at": { "type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" },
                    "model": { "type": "string", "pattern": "^[a-z0-9]+(?:[._-][a-z0-9]+)*$", "maxLength": 48 },
                    "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "mind_secret_list",
            "title": "List Secret Handles & Metadata",
            "description": "List available secret handles, purposes, and key names without ever decrypting or exposing values.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
                    "scope": { "type": "string", "enum": ["personal", "team", "project"] },
                    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
                    "include_unavailable": { "type": "boolean", "default": false }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
    ]
}

fn invalid_arg(msg: impl Into<String>, field: &str) -> MindError {
    MindError::new(ErrorCode::EInvalidArgument, msg.into()).with_details(json!({ "field": field }))
}

fn check_allowed_keys(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> Result<(), MindError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(invalid_arg(format!("unknown argument '{k}'"), k));
        }
    }
    Ok(())
}

fn check_opt_vault(obj: &serde_json::Map<String, Value>) -> Result<(), MindError> {
    if let Some(v) = obj.get("vault") {
        let s = v
            .as_str()
            .ok_or_else(|| invalid_arg("vault must be a string", "vault"))?;
        if !is_valid_vault_name(s) {
            return Err(invalid_arg("invalid vault name format", "vault"));
        }
    }
    Ok(())
}

fn check_opt_bool(obj: &serde_json::Map<String, Value>, field: &str) -> Result<(), MindError> {
    if let Some(v) = obj.get(field)
        && !v.is_boolean()
    {
        return Err(invalid_arg(format!("{field} must be a boolean"), field));
    }
    Ok(())
}

fn check_opt_int_range(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    min: i64,
    max: i64,
) -> Result<(), MindError> {
    if let Some(v) = obj.get(field) {
        let n = v
            .as_i64()
            .ok_or_else(|| invalid_arg(format!("{field} must be an integer"), field))?;
        if n < min || n > max {
            return Err(invalid_arg(
                format!("{field} must be between {min} and {max}"),
                field,
            ));
        }
    }
    Ok(())
}

fn check_opt_idempotency_key(obj: &serde_json::Map<String, Value>) -> Result<(), MindError> {
    if let Some(v) = obj.get("idempotency_key") {
        let s = v
            .as_str()
            .ok_or_else(|| invalid_arg("idempotency_key must be a string", "idempotency_key"))?;
        let len = s.chars().count();
        if len == 0 || len > 128 {
            return Err(invalid_arg(
                "idempotency_key length must be 1..=128",
                "idempotency_key",
            ));
        }
    }
    Ok(())
}

fn check_opt_model(obj: &serde_json::Map<String, Value>) -> Result<(), MindError> {
    if let Some(v) = obj.get("model") {
        let s = v
            .as_str()
            .ok_or_else(|| invalid_arg("model must be a string", "model"))?;
        if !is_valid_model_slug(s) {
            return Err(invalid_arg("invalid model slug", "model"));
        }
    }
    Ok(())
}

fn check_artifacts(val: &Value) -> Result<(), MindError> {
    let arr = val
        .as_array()
        .ok_or_else(|| invalid_arg("artifacts must be an array", "artifacts"))?;
    if arr.len() > 50 {
        return Err(invalid_arg("artifacts exceeds maxItems 50", "artifacts"));
    }
    for item in arr {
        let m = item
            .as_object()
            .ok_or_else(|| invalid_arg("artifact item must be an object", "artifacts"))?;
        check_allowed_keys(m, &["label", "ref", "kind"])?;
        let label = m
            .get("label")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_arg("artifact.label required string", "artifacts.label"))?;
        if label.is_empty() || label.chars().count() > 120 {
            return Err(invalid_arg(
                "artifact.label length 1..=120",
                "artifacts.label",
            ));
        }
        let r = m
            .get("ref")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_arg("artifact.ref required string", "artifacts.ref"))?;
        if r.is_empty() || r.chars().count() > 1024 {
            return Err(invalid_arg("artifact.ref length 1..=1024", "artifacts.ref"));
        }
        let k = m
            .get("kind")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_arg("artifact.kind required string", "artifacts.kind"))?;
        if !matches!(k, "pr" | "file" | "branch" | "url" | "other") {
            return Err(invalid_arg("invalid artifact.kind", "artifacts.kind"));
        }
    }
    Ok(())
}

fn check_string_array(
    val: &Value,
    field: &str,
    max_items: usize,
    max_len: usize,
) -> Result<(), MindError> {
    let arr = val
        .as_array()
        .ok_or_else(|| invalid_arg(format!("{field} must be an array"), field))?;
    if arr.len() > max_items {
        return Err(invalid_arg(
            format!("{field} exceeds maxItems {max_items}"),
            field,
        ));
    }
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| invalid_arg(format!("{field} elements must be strings"), field))?;
        if s.is_empty() || s.chars().count() > max_len {
            return Err(invalid_arg(
                format!("{field} element length must be 1..={max_len}"),
                field,
            ));
        }
    }
    Ok(())
}

/// Strictly validate tool arguments against MCP_CONTRACT §4 schemas (`additionalProperties: false`).
pub fn validate_tool_args(tool: &str, args: &Value) -> Result<(), MindError> {
    let obj = args
        .as_object()
        .ok_or_else(|| invalid_arg("arguments must be a JSON object", "arguments"))?;

    match tool {
        "mind_align" => {
            check_allowed_keys(
                obj,
                &[
                    "project",
                    "vault",
                    "max_tokens",
                    "include_superseded",
                    "include_drafts",
                ],
            )?;
            let proj = obj
                .get("project")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("project is required string", "project"))?;
            if !is_valid_slug(proj) {
                return Err(invalid_arg("invalid project slug", "project"));
            }
            check_opt_vault(obj)?;
            check_opt_int_range(obj, "max_tokens", 128, 16000)?;
            check_opt_bool(obj, "include_superseded")?;
            check_opt_bool(obj, "include_drafts")?;
        }
        "mind_resume" => {
            check_allowed_keys(
                obj,
                &[
                    "project",
                    "vault",
                    "max_tokens",
                    "session_limit",
                    "focus",
                    "include_superseded",
                ],
            )?;
            let proj = obj
                .get("project")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("project is required string", "project"))?;
            if !is_valid_slug(proj) {
                return Err(invalid_arg("invalid project slug", "project"));
            }
            check_opt_vault(obj)?;
            check_opt_int_range(obj, "max_tokens", 256, 64000)?;
            check_opt_int_range(obj, "session_limit", 0, 20)?;
            if let Some(f) = obj.get("focus") {
                let s = f
                    .as_str()
                    .ok_or_else(|| invalid_arg("focus must be a string", "focus"))?;
                if s.is_empty() || s.chars().count() > 200 {
                    return Err(invalid_arg("focus length must be 1..=200", "focus"));
                }
            }
            check_opt_bool(obj, "include_superseded")?;
        }
        "mind_search" => {
            check_allowed_keys(
                obj,
                &[
                    "query", "vault", "types", "project", "status", "limit", "cursor", "mode",
                    "depth", "snippet",
                ],
            )?;
            let q = obj
                .get("query")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("query is required string", "query"))?;
            if q.is_empty() || q.chars().count() > 512 {
                return Err(invalid_arg("query length must be 1..=512", "query"));
            }
            check_opt_vault(obj)?;
            if let Some(t) = obj.get("types") {
                let arr = t
                    .as_array()
                    .ok_or_else(|| invalid_arg("types must be an array", "types"))?;
                if arr.is_empty() {
                    return Err(invalid_arg("types must have minItems 1", "types"));
                }
                let mut seen = HashSet::new();
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| invalid_arg("types element must be string", "types"))?;
                    if !matches!(s, "goal" | "decision" | "handoff" | "session" | "knowledge")
                        || !seen.insert(s)
                    {
                        return Err(invalid_arg("invalid or duplicate type", "types"));
                    }
                }
            }
            if let Some(p) = obj.get("project") {
                let s = p
                    .as_str()
                    .ok_or_else(|| invalid_arg("project must be string", "project"))?;
                if !is_valid_slug(s) {
                    return Err(invalid_arg("invalid project slug", "project"));
                }
            }
            if let Some(st) = obj.get("status") {
                let arr = st
                    .as_array()
                    .ok_or_else(|| invalid_arg("status must be an array", "status"))?;
                if arr.is_empty() {
                    return Err(invalid_arg("status must have minItems 1", "status"));
                }
                let mut seen = HashSet::new();
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| invalid_arg("status element must be string", "status"))?;
                    if !matches!(s, "active" | "draft" | "superseded" | "archived")
                        || !seen.insert(s)
                    {
                        return Err(invalid_arg("invalid or duplicate status", "status"));
                    }
                }
            }
            check_opt_int_range(obj, "limit", 1, 100)?;
            if let Some(c) = obj.get("cursor") {
                let s = c
                    .as_str()
                    .ok_or_else(|| invalid_arg("cursor must be string", "cursor"))?;
                if s.is_empty() || s.len() > 512 {
                    return Err(invalid_arg("cursor length must be 1..=512", "cursor"));
                }
            }
            if let Some(m) = obj.get("mode") {
                let s = m
                    .as_str()
                    .ok_or_else(|| invalid_arg("mode must be string", "mode"))?;
                if !matches!(s, "fts" | "graph" | "vector" | "hybrid") {
                    return Err(invalid_arg("invalid search mode", "mode"));
                }
            }
            check_opt_int_range(obj, "depth", 1, 2)?;
            check_opt_bool(obj, "snippet")?;
        }
        "mind_read" => {
            check_allowed_keys(obj, &["id", "path", "vault", "max_bytes", "include_raw"])?;
            if !obj.contains_key("id") && !obj.contains_key("path") {
                return Err(invalid_arg("either id or path is required", "id"));
            }
            if let Some(v) = obj.get("id") {
                let s = v
                    .as_str()
                    .ok_or_else(|| invalid_arg("id must be string", "id"))?;
                if s.is_empty() || s.len() > 128 {
                    return Err(invalid_arg("id length must be 1..=128", "id"));
                }
            }
            if let Some(v) = obj.get("path") {
                let s = v
                    .as_str()
                    .ok_or_else(|| invalid_arg("path must be string", "path"))?;
                if s.is_empty() || s.len() > 512 {
                    return Err(invalid_arg("path length must be 1..=512", "path"));
                }
            }
            check_opt_vault(obj)?;
            check_opt_int_range(obj, "max_bytes", 256, 1_048_576)?;
            check_opt_bool(obj, "include_raw")?;
        }
        "mind_checkpoint" => {
            check_allowed_keys(
                obj,
                &[
                    "project",
                    "vault",
                    "expected_etag",
                    "current_state",
                    "next_actions",
                    "blockers",
                    "artifacts",
                    "verified",
                    "open_questions",
                    "branch",
                    "session_refs",
                    "model",
                    "dry_run",
                    "idempotency_key",
                ],
            )?;
            let proj = obj
                .get("project")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("project is required string", "project"))?;
            if !is_valid_slug(proj) {
                return Err(invalid_arg("invalid project slug", "project"));
            }
            check_opt_vault(obj)?;
            let etag_val = obj.get("expected_etag").ok_or_else(|| {
                invalid_arg(
                    "expected_etag is required (pass null for first creation)",
                    "expected_etag",
                )
            })?;
            match etag_val {
                Value::Null => {}
                Value::String(s) if is_valid_etag(s) => {}
                _ => {
                    return Err(invalid_arg(
                        "expected_etag must be null or sha256:<64hex>",
                        "expected_etag",
                    ));
                }
            }
            let cs = obj
                .get("current_state")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("current_state is required string", "current_state"))?;
            if cs.is_empty() || cs.chars().count() > 4000 {
                return Err(invalid_arg(
                    "current_state length must be 1..=4000",
                    "current_state",
                ));
            }
            let na = obj
                .get("next_actions")
                .and_then(|v| v.as_array())
                .ok_or_else(|| invalid_arg("next_actions is required array", "next_actions"))?;
            if na.len() > 20 {
                return Err(invalid_arg(
                    "next_actions exceeds maxItems 20",
                    "next_actions",
                ));
            }
            let mut na_ids = HashSet::new();
            for item in na {
                let m = item.as_object().ok_or_else(|| {
                    invalid_arg("next_actions item must be object", "next_actions")
                })?;
                check_allowed_keys(m, &["id", "action", "priority", "owner"])?;
                let id = m
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| invalid_arg("next_actions.id required", "next_actions.id"))?;
                if !is_valid_action_or_blocker_id(id) || !na_ids.insert(id) {
                    return Err(invalid_arg(
                        format!("invalid or duplicate next_action id '{id}'"),
                        "next_actions.id",
                    ));
                }
                let act = m.get("action").and_then(|v| v.as_str()).ok_or_else(|| {
                    invalid_arg("next_actions.action required", "next_actions.action")
                })?;
                if act.is_empty() || act.chars().count() > 500 {
                    return Err(invalid_arg(
                        "next_actions.action length 1..=500",
                        "next_actions.action",
                    ));
                }
                let prio = m.get("priority").and_then(|v| v.as_str()).ok_or_else(|| {
                    invalid_arg("next_actions.priority required", "next_actions.priority")
                })?;
                if !matches!(prio, "P0" | "P1" | "P2") {
                    return Err(invalid_arg(
                        "next_actions.priority must be P0|P1|P2",
                        "next_actions.priority",
                    ));
                }
                if let Some(o) = m.get("owner") {
                    let s = o.as_str().ok_or_else(|| {
                        invalid_arg("next_actions.owner must be string", "next_actions.owner")
                    })?;
                    if !is_valid_user_slug(s) {
                        return Err(invalid_arg("invalid owner slug", "next_actions.owner"));
                    }
                }
            }
            if let Some(bl) = obj.get("blockers") {
                let arr = bl
                    .as_array()
                    .ok_or_else(|| invalid_arg("blockers must be array", "blockers"))?;
                if arr.len() > 20 {
                    return Err(invalid_arg("blockers exceeds maxItems 20", "blockers"));
                }
                let mut b_ids = HashSet::new();
                for item in arr {
                    let m = item
                        .as_object()
                        .ok_or_else(|| invalid_arg("blocker must be object", "blockers"))?;
                    check_allowed_keys(m, &["id", "description", "owner"])?;
                    let id = m
                        .get("id")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| invalid_arg("blockers.id required", "blockers.id"))?;
                    if !is_valid_action_or_blocker_id(id) || !b_ids.insert(id) {
                        return Err(invalid_arg(
                            format!("invalid or duplicate blocker id '{id}'"),
                            "blockers.id",
                        ));
                    }
                    let desc = m
                        .get("description")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            invalid_arg("blockers.description required", "blockers.description")
                        })?;
                    if desc.is_empty() || desc.chars().count() > 500 {
                        return Err(invalid_arg(
                            "blockers.description length 1..=500",
                            "blockers.description",
                        ));
                    }
                    if let Some(o) = m.get("owner") {
                        let s = o.as_str().ok_or_else(|| {
                            invalid_arg("blockers.owner must be string", "blockers.owner")
                        })?;
                        if !is_valid_user_slug(s) {
                            return Err(invalid_arg("invalid owner slug", "blockers.owner"));
                        }
                    }
                }
            }
            if let Some(a) = obj.get("artifacts") {
                check_artifacts(a)?;
            }
            if let Some(v) = obj.get("verified") {
                check_string_array(v, "verified", 50, 500)?;
            }
            if let Some(oq) = obj.get("open_questions") {
                check_string_array(oq, "open_questions", 50, 500)?;
            }
            if let Some(br) = obj.get("branch") {
                match br {
                    Value::Null => {}
                    Value::String(s) if !s.is_empty() && s.chars().count() <= 200 => {}
                    _ => return Err(invalid_arg("invalid branch", "branch")),
                }
            }
            if let Some(sr) = obj.get("session_refs") {
                let arr = sr
                    .as_array()
                    .ok_or_else(|| invalid_arg("session_refs must be array", "session_refs"))?;
                if arr.len() > 20 {
                    return Err(invalid_arg(
                        "session_refs exceeds maxItems 20",
                        "session_refs",
                    ));
                }
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        invalid_arg("session_refs item must be string", "session_refs")
                    })?;
                    if !s.starts_with("sess-") {
                        return Err(invalid_arg("invalid session_ref id", "session_refs"));
                    }
                }
            }
            check_opt_model(obj)?;
            check_opt_bool(obj, "dry_run")?;
            check_opt_idempotency_key(obj)?;
        }
        "mind_log_session" => {
            check_allowed_keys(
                obj,
                &[
                    "project",
                    "vault",
                    "user",
                    "model",
                    "client",
                    "summary",
                    "key_decisions",
                    "artifacts",
                    "open_questions",
                    "next_actions",
                    "transcript_ref",
                    "tags",
                    "ts",
                    "idempotency_key",
                ],
            )?;
            let proj = obj
                .get("project")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("project is required string", "project"))?;
            if !is_valid_slug(proj) {
                return Err(invalid_arg("invalid project slug", "project"));
            }
            check_opt_vault(obj)?;
            let user = obj
                .get("user")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("user is required string", "user"))?;
            if !is_valid_user_slug(user) {
                return Err(invalid_arg("invalid user slug", "user"));
            }
            let model = obj
                .get("model")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("model is required string", "model"))?;
            if !is_valid_model_slug(model) {
                return Err(invalid_arg("invalid model slug", "model"));
            }
            let client = obj
                .get("client")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("client is required string", "client"))?;
            if !is_valid_client(client) {
                return Err(invalid_arg("invalid client slug", "client"));
            }
            let summary = obj
                .get("summary")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("summary is required string", "summary"))?;
            if summary.is_empty() || summary.chars().count() > 500 {
                return Err(invalid_arg("summary length must be 1..=500", "summary"));
            }
            if let Some(v) = obj.get("key_decisions") {
                check_string_array(v, "key_decisions", 50, 500)?;
            }
            if let Some(a) = obj.get("artifacts") {
                check_artifacts(a)?;
            }
            if let Some(v) = obj.get("open_questions") {
                check_string_array(v, "open_questions", 50, 500)?;
            }
            if let Some(v) = obj.get("next_actions") {
                check_string_array(v, "next_actions", 20, 300)?;
            }
            if let Some(tr) = obj.get("transcript_ref")
                && !tr.is_null()
            {
                let m = tr.as_object().ok_or_else(|| {
                    invalid_arg("transcript_ref must be object or null", "transcript_ref")
                })?;
                check_allowed_keys(m, &["store", "uri", "sha256", "bytes"])?;
                let store = m.get("store").and_then(|v| v.as_str()).ok_or_else(|| {
                    invalid_arg("transcript_ref.store required", "transcript_ref.store")
                })?;
                if !matches!(store, "local" | "s3" | "r2") {
                    return Err(invalid_arg(
                        "invalid transcript_ref.store",
                        "transcript_ref.store",
                    ));
                }
                let uri = m.get("uri").and_then(|v| v.as_str()).ok_or_else(|| {
                    invalid_arg("transcript_ref.uri required", "transcript_ref.uri")
                })?;
                if uri.is_empty() || uri.len() > 1024 {
                    return Err(invalid_arg(
                        "invalid transcript_ref.uri",
                        "transcript_ref.uri",
                    ));
                }
                let sha = m.get("sha256").and_then(|v| v.as_str()).ok_or_else(|| {
                    invalid_arg("transcript_ref.sha256 required", "transcript_ref.sha256")
                })?;
                if !is_valid_sha256_hex(sha) {
                    return Err(invalid_arg(
                        "invalid transcript_ref.sha256",
                        "transcript_ref.sha256",
                    ));
                }
                if m.get("bytes").and_then(|v| v.as_u64()).is_none() {
                    return Err(invalid_arg(
                        "transcript_ref.bytes must be non-negative integer",
                        "transcript_ref.bytes",
                    ));
                }
            }
            if let Some(tags) = obj.get("tags") {
                let arr = tags
                    .as_array()
                    .ok_or_else(|| invalid_arg("tags must be array", "tags"))?;
                if arr.len() > 20 {
                    return Err(invalid_arg("tags exceeds maxItems 20", "tags"));
                }
                for t in arr {
                    let s = t
                        .as_str()
                        .ok_or_else(|| invalid_arg("tag must be string", "tags"))?;
                    if !is_valid_tag(s) {
                        return Err(invalid_arg(format!("invalid tag '{s}'"), "tags"));
                    }
                }
            }
            if let Some(ts) = obj.get("ts") {
                let s = ts
                    .as_str()
                    .ok_or_else(|| invalid_arg("ts must be string", "ts"))?;
                if parse_rfc3339_utc(s).is_none() {
                    return Err(invalid_arg(
                        "ts must be RFC 3339 UTC second precision",
                        "ts",
                    ));
                }
            }
            check_opt_idempotency_key(obj)?;
        }
        "mind_propose_decision" => {
            check_allowed_keys(
                obj,
                &[
                    "project",
                    "vault",
                    "title",
                    "decision",
                    "context",
                    "consequences",
                    "alternatives",
                    "supersedes",
                    "supersedes_expected_etags",
                    "deciders",
                    "tags",
                    "decided_at",
                    "model",
                    "idempotency_key",
                ],
            )?;
            let proj = obj
                .get("project")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("project is required string", "project"))?;
            if proj != "*" && !is_valid_slug(proj) {
                return Err(invalid_arg("project must be '*' or valid slug", "project"));
            }
            check_opt_vault(obj)?;
            let title = obj
                .get("title")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("title is required string", "title"))?;
            let tlen = title.chars().count();
            if !(3..=200).contains(&tlen) {
                return Err(invalid_arg("title length must be 3..=200", "title"));
            }
            let decision = obj
                .get("decision")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("decision is required string", "decision"))?;
            if decision.is_empty() || decision.chars().count() > 1000 {
                return Err(invalid_arg("decision length must be 1..=1000", "decision"));
            }
            let context = obj
                .get("context")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("context is required string", "context"))?;
            if context.is_empty() || context.chars().count() > 8000 {
                return Err(invalid_arg("context length must be 1..=8000", "context"));
            }
            let consequences = obj
                .get("consequences")
                .and_then(|v| v.as_str())
                .ok_or_else(|| invalid_arg("consequences is required string", "consequences"))?;
            if consequences.is_empty() || consequences.chars().count() > 8000 {
                return Err(invalid_arg(
                    "consequences length must be 1..=8000",
                    "consequences",
                ));
            }
            if let Some(alts) = obj.get("alternatives") {
                let arr = alts
                    .as_array()
                    .ok_or_else(|| invalid_arg("alternatives must be array", "alternatives"))?;
                if arr.len() > 20 {
                    return Err(invalid_arg("alternatives maxItems 20", "alternatives"));
                }
                for a in arr {
                    let m = a
                        .as_object()
                        .ok_or_else(|| invalid_arg("alternative must be object", "alternatives"))?;
                    check_allowed_keys(m, &["option", "why_rejected"])?;
                    let opt = m.get("option").and_then(|v| v.as_str()).ok_or_else(|| {
                        invalid_arg("alternative.option required", "alternatives")
                    })?;
                    let why = m
                        .get("why_rejected")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            invalid_arg("alternative.why_rejected required", "alternatives")
                        })?;
                    if opt.is_empty()
                        || opt.chars().count() > 500
                        || why.is_empty()
                        || why.chars().count() > 1000
                    {
                        return Err(invalid_arg(
                            "alternative text length out of range",
                            "alternatives",
                        ));
                    }
                }
            }
            if let Some(sups) = obj.get("supersedes") {
                let arr = sups
                    .as_array()
                    .ok_or_else(|| invalid_arg("supersedes must be array", "supersedes"))?;
                if arr.len() > 20 {
                    return Err(invalid_arg("supersedes maxItems 20", "supersedes"));
                }
                let mut seen = HashSet::new();
                for s in arr {
                    let id = s.as_str().ok_or_else(|| {
                        invalid_arg("supersedes item must be string", "supersedes")
                    })?;
                    if parse_adr_number(id).is_none() || !seen.insert(id) {
                        return Err(invalid_arg(
                            format!("invalid or duplicate ADR id '{id}'"),
                            "supersedes",
                        ));
                    }
                }
            }
            if let Some(etags) = obj.get("supersedes_expected_etags") {
                let m = etags.as_object().ok_or_else(|| {
                    invalid_arg(
                        "supersedes_expected_etags must be object",
                        "supersedes_expected_etags",
                    )
                })?;
                for (k, v) in m {
                    if parse_adr_number(k).is_none() {
                        return Err(invalid_arg(
                            format!("invalid ADR key '{k}'"),
                            "supersedes_expected_etags",
                        ));
                    }
                    let es = v.as_str().ok_or_else(|| {
                        invalid_arg(
                            "expected etag value must be string",
                            "supersedes_expected_etags",
                        )
                    })?;
                    if !is_valid_etag(es) {
                        return Err(invalid_arg(
                            "invalid etag format",
                            "supersedes_expected_etags",
                        ));
                    }
                }
            }
            if let Some(decs) = obj.get("deciders") {
                let arr = decs
                    .as_array()
                    .ok_or_else(|| invalid_arg("deciders must be array", "deciders"))?;
                if arr.len() > 20 {
                    return Err(invalid_arg("deciders maxItems 20", "deciders"));
                }
                for d in arr {
                    let s = d
                        .as_str()
                        .ok_or_else(|| invalid_arg("decider must be string", "deciders"))?;
                    if !is_valid_user_slug(s) {
                        return Err(invalid_arg("invalid decider slug", "deciders"));
                    }
                }
            }
            if let Some(tags) = obj.get("tags") {
                let arr = tags
                    .as_array()
                    .ok_or_else(|| invalid_arg("tags must be array", "tags"))?;
                if arr.len() > 20 {
                    return Err(invalid_arg("tags maxItems 20", "tags"));
                }
                for t in arr {
                    let s = t
                        .as_str()
                        .ok_or_else(|| invalid_arg("tag must be string", "tags"))?;
                    if !is_valid_tag(s) {
                        return Err(invalid_arg("invalid tag slug", "tags"));
                    }
                }
            }
            if let Some(da) = obj.get("decided_at") {
                let s = da
                    .as_str()
                    .ok_or_else(|| invalid_arg("decided_at must be string", "decided_at"))?;
                if parse_rfc3339_utc(s).is_none() {
                    return Err(invalid_arg(
                        "decided_at must be RFC 3339 UTC second precision",
                        "decided_at",
                    ));
                }
            }
            check_opt_model(obj)?;
            check_opt_idempotency_key(obj)?;
        }
        "mind_secret_list" => {
            // Strictly reject reveal / decrypt / handle / value or any unknown field!
            check_allowed_keys(obj, &["vault", "scope", "project", "include_unavailable"])?;
            check_opt_vault(obj)?;
            if let Some(sc) = obj.get("scope") {
                let s = sc
                    .as_str()
                    .ok_or_else(|| invalid_arg("scope must be string", "scope"))?;
                if !matches!(s, "personal" | "team" | "project") {
                    return Err(invalid_arg("scope must be personal|team|project", "scope"));
                }
            }
            if let Some(p) = obj.get("project") {
                let s = p
                    .as_str()
                    .ok_or_else(|| invalid_arg("project must be string", "project"))?;
                if !is_valid_slug(s) {
                    return Err(invalid_arg("invalid project slug", "project"));
                }
            }
            check_opt_bool(obj, "include_unavailable")?;
        }
        _ => {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("unknown tool '{tool}'"),
            ));
        }
    }

    Ok(())
}
