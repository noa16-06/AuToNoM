// Package mcp is a minimal MCP server over stdio (newline-delimited JSON-RPC).
package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"github.com/noa16-06/autonome/internal/recon"
)

const (
	protocol = "2025-06-18"
	version  = "0.4.0"
)

type object = map[string]any

func tool(name, description, key string, schema object) object {
	properties := object{
		"target": object{"type": "string", "description": "engagement folder under engagements/"},
		key:      schema,
	}
	if name == "scan" {
		properties["severity"] = object{"type": "array", "items": object{"enum": recon.Severities}}
	}
	return object{
		"name":        name,
		"description": description,
		"inputSchema": object{"type": "object", "properties": properties,
			"required": []string{"target", key}, "additionalProperties": false},
	}
}

func tools() []object {
	str := object{"type": "string"}
	return []object{
		tool("scope_check", "Is a host or URL authorized? Sends no traffic.", "asset", str),
		tool("subdomains", "Passive subdomain enumeration (subfinder).", "domain", str),
		tool("probe", "Find live HTTP hosts and fingerprint them (httpx).", "hosts",
			object{"type": "array", "items": str}),
		tool("scan", "Rate-limited, non-intrusive template scan of one URL (nuclei).", "url", str),
		tool("fuzz", "Rate-limited GET discovery of common paths on one host (ffuf).", "url", str),
		tool("crawl", "Rate-limited crawl of one site: follows links, robots.txt and paths found in "+
			"its JavaScript (katana). GET only, submits no forms.", "url", str),
		tool("ports", "Rate-limited TCP connect scan of the 1000 most common ports of one host (nmap).",
			"host", str),
	}
}

func encode(value any, indent string) string {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", indent)
	if err := encoder.Encode(value); err != nil {
		return `{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}`
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func failure(id any, code int, message string) object {
	return object{"jsonrpc": "2.0", "id": id, "error": object{"code": code, "message": message}}
}

// Handle returns the response for one message, or nil for notifications.
func Handle(r *recon.Recon, message any) object {
	request, ok := message.(object)
	if !ok {
		return failure(nil, -32600, "invalid request")
	}
	id := request["id"]
	if id == nil {
		return nil
	}
	method, _ := request["method"].(string)
	params, _ := request["params"].(object)
	reply := object{"jsonrpc": "2.0", "id": id}
	switch method {
	case "initialize":
		requested, ok := params["protocolVersion"].(string)
		if !ok {
			requested = protocol
		}
		reply["result"] = object{
			"protocolVersion": requested,
			"capabilities":    object{"tools": object{}},
			"serverInfo":      object{"name": "autonome-recon", "version": version},
		}
	case "ping":
		reply["result"] = object{}
	case "tools/list":
		reply["result"] = object{"tools": tools()}
	case "tools/call":
		args, ok := params["arguments"].(object)
		var text string
		failed := true
		if !ok && params["arguments"] != nil {
			text = "arguments must be an object"
		} else {
			name, _ := params["name"].(string)
			if result, err := r.Call(name, args); err != nil {
				text = err.Error()
			} else {
				text, failed = encode(result, "  "), false
			}
		}
		reply["result"] = object{
			"content": []object{{"type": "text", "text": text}},
			"isError": failed,
		}
	default:
		return failure(id, -32601, "unknown method: "+method)
	}
	return reply
}

// Serve answers messages from in until it closes.
func Serve(r *recon.Recon, in io.Reader, out io.Writer) {
	reader := bufio.NewReader(in)
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var reply object
			if json.Valid(line) {
				decoder := json.NewDecoder(bytes.NewReader(line))
				decoder.UseNumber() // echo the id exactly
				var message any
				if err := decoder.Decode(&message); err != nil {
					reply = failure(nil, -32700, "parse error")
				} else {
					reply = Handle(r, message)
				}
			} else {
				reply = failure(nil, -32700, "parse error")
			}
			if reply != nil {
				if _, err := io.WriteString(out, encode(reply, "")+"\n"); err != nil {
					return
				}
			}
		}
		if readErr != nil {
			return
		}
	}
}
