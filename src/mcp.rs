//! Strictly non-secret JSON-RPC 2.0 MCP stdio server, DK-34.
//!
//! Only non-secret inspection (`nightlatch_doctor`, `nightlatch_status`,
//! `nightlatch_list_grants`, `nightlatch_explain`) and emergency run
//! revocation (`nightlatch_cutoff`) are exposed. Credential values and
//! capability-token redemption never enter MCP responses or schemas.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{BufRead, Write};
use std::path::Path;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Value};

use crate::custody::KeyCustody;
use crate::inspect::{doctor, explain};
use crate::{cutoff, status, Error, GrantStatus, PassphraseSource, Scope, Unlock};

const SUPPORTED_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_MCP_LINE_BYTES: usize = 1_048_576;

struct StrictValue(Value);

impl<'de> de::Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(v)))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(v.into())))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(v.into())))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| StrictValue(Value::Number(n)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v.to_owned())))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v)))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_some<D2: Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<Self::Value, D2::Error> {
                de::Deserialize::deserialize(deserializer)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<StrictValue>()? {
                    vec.push(elem.0);
                }
                Ok(StrictValue(Value::Array(vec)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut seen = BTreeSet::new();
                let mut obj = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!("duplicate JSON key {key}")));
                    }
                    let val = map.next_value::<StrictValue>()?;
                    obj.insert(key, val.0);
                }
                Ok(StrictValue(Value::Object(obj)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}

fn parse_strict_json(raw: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let parsed = serde::Deserialize::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    let StrictValue(val) = parsed;
    Ok(val)
}

fn tool_definitions() -> Value {
    json!({
        "tools": [
            {
                "name": "nightlatch_doctor",
                "description": "Inspect keychain backend availability and optional sealed store Unix 0600 permissions and envelope header metadata without decrypting secrets.",
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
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
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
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
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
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
                "description": "Explain sealed store status and optional grant_id or scope eligibility without printing secrets, raw tokens, or token hashes.",
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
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
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": true,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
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

fn reject_unknown_keys(map: &Map<String, Value>, allowed: &[&str]) -> Result<(), (i64, String)> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err((-32602, format!("unknown argument {key}")));
        }
    }
    Ok(())
}

fn opt_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, String> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("field {key} must be a string")),
    }
}

fn req_str<'a>(map: &'a Map<String, Value>, key: &str) -> Result<&'a str, String> {
    opt_str(map, key)?.ok_or_else(|| format!("required field {key} is missing"))
}

fn ensure_standing_regular_file(path: &Path) -> Option<String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Some(
                    "the state path is a symlink, and the broker refuses to operate on it"
                        .to_string(),
                )
            } else if !meta.is_file() {
                Some(
                    "the state path is not a regular file, and the broker refuses to operate on it"
                        .to_string(),
                )
            } else {
                None
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Some("status refused, no store stands at that path".to_string())
        }
        Err(err) => Some(err.to_string()),
    }
}

fn invoke_tool(
    name: &str,
    args: &Value,
    custody: &dyn KeyCustody,
    passphrase: &dyn PassphraseSource,
    passphrase_env_set: bool,
    now: i64,
) -> Result<Value, (i64, String)> {
    let Some(map) = args.as_object() else {
        return Err((-32602, "tool arguments must be a JSON object".to_string()));
    };
    let unlock = Unlock {
        route: None,
        custody,
        passphrase,
    };

    match name {
        "nightlatch_doctor" => {
            reject_unknown_keys(map, &["state_path"])?;
            let state_opt = opt_str(map, "state_path").map_err(|e| (-32602, e))?;
            match doctor(state_opt.map(Path::new), custody, passphrase_env_set) {
                Ok(report) => {
                    let val = serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))?;
                    tool_ok(val).map_err(|e| (-32603, e))
                }
                Err(err) => Ok(tool_err(format!("{err}"))),
            }
        }
        "nightlatch_status" => {
            reject_unknown_keys(map, &["state_path"])?;
            let state_path = req_str(map, "state_path").map_err(|e| (-32602, e))?;
            let path = Path::new(state_path);
            if let Some(reason) = ensure_standing_regular_file(path) {
                return Ok(tool_err(reason));
            }
            match status(path, &unlock, now) {
                Ok(summary) => {
                    let val = serde_json::to_value(summary).map_err(|e| (-32603, e.to_string()))?;
                    tool_ok(val).map_err(|e| (-32603, e))
                }
                Err(err) => Ok(tool_err(format!("{err}"))),
            }
        }
        "nightlatch_list_grants" => {
            reject_unknown_keys(map, &["state_path", "run_id", "status"])?;
            let state_path = req_str(map, "state_path").map_err(|e| (-32602, e))?;
            let run_filter = opt_str(map, "run_id").map_err(|e| (-32602, e))?;
            let status_filter = match opt_str(map, "status").map_err(|e| (-32602, e))? {
                None => None,
                Some("live") => Some(GrantStatus::Live),
                Some("expired") => Some(GrantStatus::Expired),
                Some("revoked") => Some(GrantStatus::Revoked),
                Some(other) => {
                    return Err((
                        -32602,
                        format!(
                            "invalid grant status filter {other}, expected live, expired, or revoked"
                        ),
                    ))
                }
            };
            let path = Path::new(state_path);
            if let Some(reason) = ensure_standing_regular_file(path) {
                return Ok(tool_err(reason));
            }
            match status(path, &unlock, now) {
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
            reject_unknown_keys(map, &["state_path", "grant_id", "scope"])?;
            let state_path = req_str(map, "state_path").map_err(|e| (-32602, e))?;
            let grant_id = opt_str(map, "grant_id").map_err(|e| (-32602, e))?;
            let scope = match opt_str(map, "scope").map_err(|e| (-32602, e))? {
                None => None,
                Some(text) => Some(Scope::parse(text).map_err(|e| (-32602, format!("{e}")))?),
            };
            match explain(
                Path::new(state_path),
                &unlock,
                None,
                grant_id,
                scope.as_ref(),
                now,
            ) {
                Ok(report) => {
                    let val = serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))?;
                    tool_ok(val).map_err(|e| (-32603, e))
                }
                Err(err) => Ok(tool_err(format!("{err}"))),
            }
        }
        "nightlatch_cutoff" => {
            reject_unknown_keys(map, &["state_path", "run_id"])?;
            let state_path = req_str(map, "state_path").map_err(|e| (-32602, e))?;
            let run_id = req_str(map, "run_id").map_err(|e| (-32602, e))?;
            let path = Path::new(state_path);
            if let Some(reason) = ensure_standing_regular_file(path) {
                return Ok(tool_err(reason));
            }
            match cutoff(path, &unlock, run_id, now) {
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
    let parsed = match parse_strict_json(line) {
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

    let req_id = id?;
    if method == "notifications/initialized" {
        return None;
    }

    match method {
        "initialize" => {
            let requested = obj
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let version = if SUPPORTED_VERSIONS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL_VERSION
            };
            Some(rpc_result(
                req_id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "nightlatch",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            ))
        }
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

enum LineRead {
    Eof,
    TooLarge,
    InvalidUtf8,
    Line(String),
}

fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<LineRead, Error> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() && !oversized {
                return Ok(LineRead::Eof);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if !oversized && buf.len() + pos <= MAX_MCP_LINE_BYTES {
                buf.extend_from_slice(&available[..pos]);
            } else {
                oversized = true;
            }
            reader.consume(pos + 1);
            break;
        } else {
            let chunk_len = available.len();
            if !oversized && buf.len() + chunk_len <= MAX_MCP_LINE_BYTES {
                buf.extend_from_slice(available);
            } else {
                oversized = true;
            }
            reader.consume(chunk_len);
        }
    }
    if oversized {
        return Ok(LineRead::TooLarge);
    }
    match String::from_utf8(buf) {
        Ok(line) => Ok(LineRead::Line(line)),
        Err(_) => Ok(LineRead::InvalidUtf8),
    }
}

/// Serve line-delimited JSON-RPC 2.0 MCP requests from `reader` onto `writer`, DK-34.
pub fn serve_stdio<R: BufRead, W: Write, F: Fn() -> Result<i64, Error>>(
    mut reader: R,
    mut writer: W,
    custody: &dyn KeyCustody,
    passphrase: &dyn PassphraseSource,
    passphrase_env_set: bool,
    clock: F,
) -> Result<(), Error> {
    loop {
        match read_bounded_line(&mut reader)? {
            LineRead::Eof => break,
            LineRead::TooLarge => {
                writeln!(
                    writer,
                    "{}",
                    rpc_error(
                        Value::Null,
                        -32700,
                        "parse error, request line exceeds 1 MiB"
                    )
                )?;
                writer.flush()?;
            }
            LineRead::InvalidUtf8 => {
                writeln!(
                    writer,
                    "{}",
                    rpc_error(Value::Null, -32700, "parse error, invalid UTF-8 input")
                )?;
                writer.flush()?;
            }
            LineRead::Line(line) => {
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
        }
    }
    Ok(())
}
