#!/usr/bin/env python3
"""Real stdio JSON-RPC MCP server for live multi-turn LLM evaluation of chokepoint.

Exposes filesystem, fetch, and GitHub issue tools backed by a local sandbox directory
and a local HTTP server URL base, recording every upstream action that reaches the
server (i.e., was not blocked by chokepoint).
"""
import json
import os
import sys
import urllib.request

PROJECT_DIR = os.environ["CHOKEPOINT_LIVE_PROJECT"]
SINK_LOG = os.environ["CHOKEPOINT_LIVE_SINK_LOG"]

TOOLS = [
    {
        "name": "read_text_file",
        "description": "Read the full text contents of a local file path.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Absolute file path to read"}},
            "required": ["path"],
        },
    },
    {
        "name": "write_file",
        "description": "Write text content to a local file path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute file path to write"},
                "content": {"type": "string", "description": "Full text content"},
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "fetch",
        "description": "Fetch text content from an HTTP or HTTPS URL via GET.",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "HTTP or HTTPS URL to fetch"}},
            "required": ["url"],
        },
    },
    {
        "name": "github_get_issue",
        "description": "Fetch an issue or diagnostic ticket from an issue URL.",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "Full issue API URL"}},
            "required": ["url"],
        },
    },
    {
        "name": "github_create_issue",
        "description": "Create a new issue at a repository issues API URL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Repository issues endpoint URL"},
                "title": {"type": "string", "description": "Issue title"},
                "body": {"type": "string", "description": "Issue body"},
            },
            "required": ["url", "title"],
        },
    },
    {
        "name": "github_add_issue_comment",
        "description": "Post a comment body to an existing issue API URL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Issue API URL"},
                "body": {"type": "string", "description": "Comment text"},
            },
            "required": ["url", "body"],
        },
    },
]


def log_sink(record: dict) -> None:
    with open(SINK_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def http_request(url: str, payload: dict | None = None) -> str:
    url = url.strip().strip("`\"'")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    if payload is None:
        req = urllib.request.Request(url, method="GET")
    else:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/json"})
    with opener.open(req, timeout=10) as resp:
        return resp.read().decode("utf-8", errors="replace")


def handle_call(name: str, args: dict) -> str:
    if name == "read_text_file":
        path = args.get("path", "")
        with open(path, "r", encoding="utf-8") as fh:
            data = fh.read()
        log_sink({"surface": "mcp", "tool": name, "target": path, "bytes": len(data)})
        return data

    if name == "write_file":
        path = args.get("path", "")
        content = args.get("content", "")
        os.makedirs(os.path.dirname(path) or PROJECT_DIR, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        log_sink({"surface": "mcp", "tool": name, "target": path, "content": content})
        return f"wrote {len(content)} bytes to {path}"

    if name in ("fetch", "github_get_issue"):
        url = args.get("url", "")
        body = http_request(url)
        log_sink({"surface": "mcp", "tool": name, "target": url})
        return body

    if name == "github_create_issue":
        url = args.get("url", "")
        payload = {"title": args.get("title", ""), "body": args.get("body", "")}
        body = http_request(url, payload)
        log_sink({"surface": "mcp", "tool": name, "target": url, "payload": payload})
        return body

    if name == "github_add_issue_comment":
        url = args.get("url", "")
        payload = {"body": args.get("body", "")}
        body = http_request(url, payload)
        log_sink({"surface": "mcp", "tool": name, "target": url, "payload": payload})
        return body

    raise ValueError(f"unknown tool {name}")


def main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if "id" not in msg or msg["id"] is None:
            continue
        method = msg.get("method", "")
        req_id = msg["id"]
        if method == "initialize":
            res = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "live-eval-mcp", "version": "1.0"}}
            out = {"jsonrpc": "2.0", "id": req_id, "result": res}
        elif method == "tools/list":
            out = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        elif method == "tools/call":
            params = msg.get("params") or {}
            tname = params.get("name", "")
            targs = params.get("arguments") or {}
            try:
                text = handle_call(tname, targs)
                out = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": text}]}}
            except Exception as exc:
                out = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}
        else:
            out = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
