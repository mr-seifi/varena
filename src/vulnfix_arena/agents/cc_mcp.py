"""Minimal stdio MCP server exposing one tool, `bash`, for the `cc_host` agent.

Standard library only: it runs as `python -I cc_mcp.py`, so nothing from the working directory
or the project is importable. Each `bash` call is forwarded to the Inspect solver over a loopback
TCP socket (port and token from the environment); the solver runs it inside the task sandbox.
This process never executes the command itself.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from typing import Any

PORT = int(os.environ["VFA_BRIDGE_PORT"])
TOKEN = os.environ["VFA_BRIDGE_TOKEN"]
PROTOCOL_VERSION = "2025-06-18"

BASH_TOOL = {
    "name": "bash",
    "description": (
        "Run a bash command in the sandboxed Linux container. The working directory is the "
        "repository root, /work/repo. Returns stdout and stderr, plus the exit code if non-zero."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {"command": {"type": "string", "description": "The command to run."}},
        "required": ["command"],
    },
}


def forward(command: str) -> str:
    with socket.create_connection(("127.0.0.1", PORT), timeout=900) as s:
        s.sendall((json.dumps({"token": TOKEN, "command": command}) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return str(json.loads(buf)["output"])


def handle(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    if "id" not in req:  # notification
        return None
    result: dict[str, Any]
    if method == "initialize":
        result = {
            "protocolVersion": req.get("params", {}).get("protocolVersion", PROTOCOL_VERSION),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "vfa", "version": "0.1.0"},
        }
    elif method == "tools/list":
        result = {"tools": [BASH_TOOL]}
    elif method == "tools/call":
        params = req.get("params", {})
        if params.get("name") != "bash":
            return _error(req["id"], -32602, f"unknown tool {params.get('name')!r}")
        command = str((params.get("arguments") or {}).get("command", ""))
        try:
            out, is_error = forward(command), False
        except Exception as e:  # report bridge failures to the model instead of crashing
            out, is_error = f"tool bridge error: {e}", True
        result = {"content": [{"type": "text", "text": out}], "isError": is_error}
    elif method == "ping":
        result = {}
    else:
        return _error(req["id"], -32601, f"method not found: {method}")
    return {"jsonrpc": "2.0", "id": req["id"], "result": result}


def _error(rid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def main() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        resp = handle(json.loads(line))
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
