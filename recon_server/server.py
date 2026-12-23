"""Minimal MCP server over stdio (newline-delimited JSON-RPC), stdlib only."""

import json
import sys

from .scope import ScopeError
from .tools import SEVERITIES, Recon

PROTOCOL = "2025-06-18"


def _tool(name, description, **properties):
    properties = {"target": {"type": "string",
                             "description": "engagement folder under engagements/"},
                  **properties}
    required = [key for key in properties if key != "severity"]
    return {"name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties,
                            "required": required, "additionalProperties": False}}


_STRING = {"type": "string"}

TOOLS = [
    _tool("scope_check", "Is a host or URL authorized? Sends no traffic.",
          asset=_STRING),
    _tool("subdomains", "Passive subdomain enumeration (subfinder).", domain=_STRING),
    _tool("probe", "Find live HTTP hosts and fingerprint them (httpx).",
          hosts={"type": "array", "items": _STRING}),
    _tool("scan", "Rate-limited, non-intrusive template scan of one URL (nuclei).",
          url=_STRING,
          severity={"type": "array", "items": {"enum": list(SEVERITIES)}}),
    _tool("fuzz", "Rate-limited GET discovery of common paths on one host (ffuf).",
          url=_STRING),
]


def call_tool(recon, name, arguments):
    if name not in {tool["name"] for tool in TOOLS}:
        raise ScopeError(f"unknown tool: {name}")
    return getattr(recon, name)(**arguments)


def handle(recon, message):
    """Return the response for one message, or None for notifications."""
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600, "message": "invalid request"}}
    method, ident = message.get("method"), message.get("id")
    if ident is None:
        return None
    params = message.get("params") or {}
    reply = {"jsonrpc": "2.0", "id": ident}
    if method == "initialize":
        reply["result"] = {
            "protocolVersion": params.get("protocolVersion", PROTOCOL),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "autonom-recon", "version": "0.1.0"}}
    elif method == "ping":
        reply["result"] = {}
    elif method == "tools/list":
        reply["result"] = {"tools": TOOLS}
    elif method == "tools/call":
        try:
            result = call_tool(recon, params.get("name"), params.get("arguments") or {})
            text, failed = json.dumps(result, indent=1), False
        except (ScopeError, TypeError, ValueError, AttributeError, OSError) as exc:
            text, failed = str(exc), True
        reply["result"] = {"content": [{"type": "text", "text": text}],
                           "isError": failed}
    else:
        reply["error"] = {"code": -32601, "message": f"unknown method: {method}"}
    return reply


def main():
    recon = Recon()
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            reply = handle(recon, json.loads(line))
        except json.JSONDecodeError:
            reply = {"jsonrpc": "2.0", "id": None,
                     "error": {"code": -32700, "message": "parse error"}}
        if reply is not None:
            print(json.dumps(reply), flush=True)
