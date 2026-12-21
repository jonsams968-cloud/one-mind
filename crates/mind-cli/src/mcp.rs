use crate::engine::OneMindEngine;
use crate::mcp_schema::mcp_tool_definitions;
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};

pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

/// Run the synchronous line-delimited JSON-RPC 2.0 MCP stdio server loop.
/// Fast cold startup (< 5ms) with zero async runtime overhead.
pub fn run_stdio_server(engine: &mut OneMindEngine) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(resp) = handle_jsonrpc_line(engine, trimmed) {
            writeln!(out, "{resp}")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// Process a single JSON-RPC 2.0 request line and return the serialized response line
/// (or `None` for notifications without an `id`).
pub fn handle_jsonrpc_line(engine: &mut OneMindEngine, line: &str) -> Option<String> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            let err = jsonrpc_error(Value::Null, -32700, format!("Parse error: {e}"));
            return Some(err.to_string());
        }
    };

    let Some(obj) = req.as_object() else {
        let err = jsonrpc_error(Value::Null, -32600, "Invalid Request: expected JSON object");
        return Some(err.to_string());
    };

    let id = obj.get("id").cloned();
    let method = match obj.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => {
            if let Some(req_id) = id {
                return Some(
                    jsonrpc_error(req_id, -32600, "Invalid Request: missing method").to_string(),
                );
            }
            return None;
        }
    };

    // Notifications (no `id`) produce no response
    let req_id = id?;
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => {
            let requested_version = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(MCP_PROTOCOL_VERSION);
            let negotiated = match requested_version {
                "2025-06-18" | "2025-03-26" | "2024-11-05" => requested_version,
                _ => MCP_PROTOCOL_VERSION,
            };
            jsonrpc_ok(
                req_id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "onemind",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
        }
        "ping" => jsonrpc_ok(req_id, json!({})),
        "tools/list" => jsonrpc_ok(
            req_id,
            json!({
                "tools": mcp_tool_definitions()
            }),
        ),
        "tools/call" => {
            let Some(pobj) = params.as_object() else {
                return Some(
                    jsonrpc_error(req_id, -32602, "Invalid params: expected object").to_string(),
                );
            };
            let Some(tool_name) = pobj.get("name").and_then(|v| v.as_str()) else {
                return Some(
                    jsonrpc_error(req_id, -32602, "Invalid params: missing tool name").to_string(),
                );
            };
            let arguments = pobj.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if !arguments.is_object() {
                return Some(
                    jsonrpc_error(
                        req_id,
                        -32602,
                        "Invalid params: arguments must be an object",
                    )
                    .to_string(),
                );
            }

            // Business result (success OR failure) ALWAYS returns JSON-RPC result with envelope
            // per MCP_CONTRACT §1 (business errors set isError: true, never JSON-RPC error).
            let envelope = engine.call_tool(tool_name, &arguments);
            let is_err = !envelope
                .get("ok")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let text = serde_json::to_string(&envelope).unwrap_or_default();

            let mut result = json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": envelope,
            });
            if is_err {
                result
                    .as_object_mut()
                    .unwrap()
                    .insert("isError".to_string(), Value::Bool(true));
            }
            jsonrpc_ok(req_id, result)
        }
        _ => jsonrpc_error(req_id, -32601, format!("Method not found: {method}")),
    };

    Some(resp.to_string())
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i32, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}
