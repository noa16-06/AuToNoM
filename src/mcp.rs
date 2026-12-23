//! Minimal MCP server over stdio (newline-delimited JSON-RPC).

use std::io::{BufRead, Write};

use serde_json::{json, Map, Value};

use crate::recon::{Recon, SEVERITIES};

const PROTOCOL: &str = "2025-06-18";

fn tool(name: &str, description: &str, key: &str, schema: Value) -> Value {
    let mut properties = json!({
        "target": {"type": "string", "description": "engagement folder under engagements/"},
    });
    properties[key] = schema;
    let mut required = vec!["target", key];
    required.dedup();
    if name == "scan" {
        properties["severity"] = json!({"type": "array", "items": {"enum": SEVERITIES}});
    }
    json!({
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties,
                        "required": required, "additionalProperties": false},
    })
}

pub fn tools() -> Value {
    let string = || json!({"type": "string"});
    json!([
        tool(
            "scope_check",
            "Is a host or URL authorized? Sends no traffic.",
            "asset",
            string()
        ),
        tool(
            "subdomains",
            "Passive subdomain enumeration (subfinder).",
            "domain",
            string()
        ),
        tool(
            "probe",
            "Find live HTTP hosts and fingerprint them (httpx).",
            "hosts",
            json!({"type": "array", "items": {"type": "string"}})
        ),
        tool(
            "scan",
            "Rate-limited, non-intrusive template scan of one URL (nuclei).",
            "url",
            string()
        ),
        tool(
            "fuzz",
            "Rate-limited GET discovery of common paths on one host (ffuf).",
            "url",
            string()
        ),
    ])
}

/// The response for one message, or None for notifications.
pub fn handle(recon: &Recon, message: &Value) -> Option<Value> {
    if !message.is_object() {
        return Some(json!({"jsonrpc": "2.0", "id": null,
                           "error": {"code": -32600, "message": "invalid request"}}));
    }
    let id = message.get("id").filter(|id| !id.is_null())?;
    let method = message["method"].as_str().unwrap_or("");
    let params = &message["params"];
    let mut reply = json!({"jsonrpc": "2.0", "id": id});
    match method {
        "initialize" => {
            reply["result"] = json!({
                "protocolVersion": params["protocolVersion"].as_str().unwrap_or(PROTOCOL),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "autonom-recon", "version": env!("CARGO_PKG_VERSION")},
            })
        }
        "ping" => reply["result"] = json!({}),
        "tools/list" => reply["result"] = json!({"tools": tools()}),
        "tools/call" => {
            let empty = Map::new();
            let arguments = match &params["arguments"] {
                Value::Null => Ok(&empty),
                Value::Object(map) => Ok(map),
                _ => Err("arguments must be an object".to_string()),
            };
            let outcome =
                arguments.and_then(|a| recon.call(params["name"].as_str().unwrap_or(""), a));
            let (text, failed) = match outcome {
                Ok(result) => (format!("{result:#}"), false),
                Err(reason) => (reason, true),
            };
            reply["result"] =
                json!({"content": [{"type": "text", "text": text}], "isError": failed});
        }
        _ => {
            reply["error"] = json!({"code": -32601, "message": format!("unknown method: {method}")})
        }
    }
    Some(reply)
}

pub fn serve() {
    let recon = Recon::from_env();
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().split(b'\n') {
        let Ok(line) = line else { break };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let reply = match serde_json::from_slice(&line) {
            Ok(message) => handle(&recon, &message),
            Err(_) => Some(json!({"jsonrpc": "2.0", "id": null,
                                  "error": {"code": -32700, "message": "parse error"}})),
        };
        if let Some(reply) = reply {
            if writeln!(out, "{reply}").and_then(|_| out.flush()).is_err() {
                break;
            }
        }
    }
}
