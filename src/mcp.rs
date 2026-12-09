//! Strictly non-secret JSON-RPC 2.0 MCP stdio server, DK-34.
//!
//! Only non-secret inspection (`nightlatch_doctor`, `nightlatch_status`,
//! `nightlatch_list_grants`, `nightlatch_explain`) and emergency run
//! revocation (`nightlatch_cutoff`) are exposed. Credential values and
//! capability-token redemption never enter MCP responses or schemas.

use std::io::{BufRead, Write};
use std::path::Path;

use serde_json::{json, Value};

use crate::custody::KeyCustody;
use crate::inspect::{doctor, explain};
use crate::{cutoff, status, Error, GrantStatus, PassphraseSource, Scope, Unlock};

const PROTOCOL_VERSION: &str = "2024-11-05";

fn tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "nightlatch_doctor",
                "description": "Inspect keychain backend availability and optional sealed store Unix 0600 permissions and envelope header metadata without decrypting secrets.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "state_path": {
                            "type": "string",
                            "description": "Optional path to a nightlatch store file."
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "nightlatch_status",
                "description": "Read non-secret custody route, credential scopes, grant statuses, and audit count from a sealed nightlatch store.",
                "inputSchema": {
                    "type": "object",
                    "required": ["state_path"],
                    "properties": {
                        "state_path": {
                            "type": "string",
                            "description": "Path to a standing sealed nightlatch store file."
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "nightlatch_list_grants",
                "description": "List non-secret grant metadata (ids, scopes, run ids, and status) with optional run_id and status filtering.",
                "inputSchema": {
                    "type": "object",
                    "required": ["state_path"],
                    "properties": {
                        "state_path": {
                            "type": "string",
                            "description": "Path to a standing sealed nightlatch store file."
                        },
                        "run_id": {
                            "type": "string",
                            "description": "Optional run identifier filter."
                        },
                        "status": {
                            "type": "string",
                            "enum": ["live", "expired", "revoked"],
                            "description": "Optional grant status filter."
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "nightlatch_explain",
                "description": "Explain sealed store status and optional grant_id, token, or scope eligibility without printing secrets, raw tokens, or token hashes.",
                "inputSchema": {
                    "type": "object",
                    "required": ["state_path"],
                    "properties": {
                        "state_path": {
                            "type": "string",
                            "description": "Path to a standing sealed nightlatch store file."
                        },
                        "grant_id": {
                            "type": "string",
                            "description": "Optional grant identifier to explain."
                        },
                        "token": {
                            "type": "string",
                            "description": "Optional token to classify against the store without echoing it."
                        },
                        "scope": {
                            "type": "string",
                            "description": "Optional scope formatted as resource and action joined by a colon."
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "nightlatch_cutoff",
                "description": "Immediately cut off all live grants tagged with a given run_id across a standing nightlatch store.",
                "inputSchema": {
                    "type": "object",
                    "required": ["state_path", "run_id"],
                    "properties": {
                        "state_path": {
                            "type": "string",
                            "description": "Path to a standing sealed nightlatch store file."
                        },
                        "run_id": {
                            "type": "string",
                            "description": "Run identifier whose live grants must end immediately."
                        }
                    },
                    "additionalProperties": false
                }
            }
        ]
    })
}

fn rpc_result(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
    .to_string()
}

fn rpc_error(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
    .to_string()
}

fn tool_ok(payload: Value) -> Result<Value, String> {
    let text = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
    Ok(json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    }))
}

fn tool_err(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true
    })
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("field {key} must be a string")),
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    opt_str(args, key)?.ok_or_else(|| format!("required field {key} is missing"))
}

fn invoke_tool(
    name: &str,
    args: &Value,
    custody: &dyn KeyCustody,
    passphrase: &dyn PassphraseSource,
    passphrase_env_set: bool,
    now: i64,
) -> Result<Value, (i64, String)> {
    if !args.is_object() {
        return Err((-32602, "tool arguments must be a JSON object".to_string()));
    }
    let unlock = Unlock {
        route: None,
        custody,
        passphrase,
    };

    match name {
        "nightlatch_doctor" => {
            let state_opt = opt_str(args, "state_path").map_err(|e| (-32602, e))?;
            match doctor(state_opt.map(Path::new), custody, passphrase_env_set) {
                Ok(report) => tool_ok(serde_json::to_value(report).unwrap_or(Value::Null))
                    .map_err(|e| (-32603, e)),
                Err(err) => Ok(tool_err(format!("{err}"))),
            }
        }
        "nightlatch_status" => {
            let state_path = req_str(args, "state_path").map_err(|e| (-32602, e))?;
            match status(Path::new(state_path), &unlock, now) {
                Ok(summary) => tool_ok(serde_json::to_value(summary).unwrap_or(Value::Null))
                    .map_err(|e| (-32603, e)),
                Err(err) => Ok(tool_err(format!("{err}"))),
            }
        }
        "nightlatch_list_grants" => {
            let state_path = req_str(args, "state_path").map_err(|e| (-32602, e))?;
            let run_filter = opt_str(args, "run_id").map_err(|e| (-32602, e))?;
            let status_filter = match opt_str(args, "status").map_err(|e| (-32602, e))? {
                None => None,
                Some("live") => Some(GrantStatus::Live),
                Some("expired") => Some(GrantStatus::Expired),
                Some("revoked") => Some(GrantStatus::Revoked),
                Some(other) => {
                    return Err((
                        -32602,
                        format!("invalid grant status filter {other}, expected live, expired, or revoked"),
                    ))
                }
            };
            match status(Path::new(state_path), &unlock, now) {
                Ok(summary) => {
                    let filtered: Vec<_> = summary
                        .grants
                        .into_iter()
                        .filter(|g| run_filter.is_none_or(|r| g.run_id.as_deref() == Some(r)))
                        .filter(|g| status_filter.is_none_or(|s| g.status == s))
                        .collect();
                    tool_ok(json!({
                        "format": "nightlatch-grants/1",
                        "route": summary.route,
                        "store": summary.store,
                        "count": filtered.len(),
                        "grants": filtered,
                    }))
                    .map_err(|e| (-32603, e))
                }
                Err(err) => Ok(tool_err(format!("{err}"))),
            }
        }
        "nightlatch_explain" => {
            let state_path = req_str(args, "state_path").map_err(|e| (-32602, e))?;
            let grant_id = opt_str(args, "grant_id").map_err(|e| (-32602, e))?;
            let token = opt_str(args, "token").map_err(|e| (-32602, e))?;
            let scope = match opt_str(args, "scope").map_err(|e| (-32602, e))? {
                None => None,
                Some(text) => Some(Scope::parse(text).map_err(|e| (-32602, format!("{e}")))?),
            };
            match explain(
                Path::new(state_path),
                &unlock,
                token,
                grant_id,
                scope.as_ref(),
                now,
            ) {
                Ok(report) => tool_ok(serde_json::to_value(report).unwrap_or(Value::Null))
                    .map_err(|e| (-32603, e)),
                Err(err) => Ok(tool_err(format!("{err}"))),
            }
        }
        "nightlatch_cutoff" => {
            let state_path = req_str(args, "state_path").map_err(|e| (-32602, e))?;
            let run_id = req_str(args, "run_id").map_err(|e| (-32602, e))?;
            match cutoff(Path::new(state_path), &unlock, run_id, now) {
                Ok(ended) => tool_ok(json!({
                    "run_id": run_id,
                    "grants_ended": ended,
                }))
                .map_err(|e| (-32603, e)),
                Err(err) => Ok(tool_err(format!("{err}"))),
            }
        }
        _ => Err((
            -32601,
            format!(
                "unknown tool {name}; raw credential enrollment and redemption are prohibited over MCP"
            ),
        )),
    }
}

/// Process a single JSON-RPC 2.0 request line, returning `None` for notifications.
pub fn handle_json_rpc_line(
    line: &str,
    custody: &dyn KeyCustody,
    passphrase: &dyn PassphraseSource,
    passphrase_env_set: bool,
    now: i64,
) -> Option<String> {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return Some(rpc_error(Value::Null, -32700, "parse error")),
    };
    let Some(obj) = parsed.as_object() else {
        return Some(rpc_error(Value::Null, -32600, "invalid request"));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return id.map(|req_id| rpc_error(req_id, -32600, "missing method"));
    };

    if method == "notifications/initialized" || id.is_none() {
        return None;
    }
    let req_id = id.expect("checked Some above");

    match method {
        "initialize" => Some(rpc_result(
            req_id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "nightlatch",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        )),
        "ping" => Some(rpc_result(req_id, json!({}))),
        "tools/list" => Some(rpc_result(req_id, tool_definitions())),
        "tools/call" => {
            let params = obj.get("params").cloned().unwrap_or(Value::Null);
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_error(req_id, -32602, "missing tool name"));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match invoke_tool(name, &args, custody, passphrase, passphrase_env_set, now) {
                Ok(res) => Some(rpc_result(req_id, res)),
                Err((code, msg)) => Some(rpc_error(req_id, code, &msg)),
            }
        }
        _ => Some(rpc_error(req_id, -32601, "method not found")),
    }
}

/// Serve line-delimited JSON-RPC 2.0 MCP requests from `reader` onto `writer`, DK-34.
pub fn serve_stdio<R: BufRead, W: Write, F: Fn() -> Result<i64, Error>>(
    reader: R,
    mut writer: W,
    custody: &dyn KeyCustody,
    passphrase: &dyn PassphraseSource,
    passphrase_env_set: bool,
    clock: F,
) -> Result<(), Error> {
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let now = clock()?;
        if let Some(reply) =
            handle_json_rpc_line(trimmed, custody, passphrase, passphrase_env_set, now)
        {
            writeln!(writer, "{reply}")?;
            writer.flush()?;
        }
    }
    Ok(())
}
