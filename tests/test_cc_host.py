"""cc_host agent: tool-surface guard, stream parsing, env, CLI args and the MCP bridge."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from inspect_ai.model import ChatMessageAssistant, ChatMessageTool

from vulnfix_arena.agents import cc_host
from vulnfix_arena.agents.cc_host import (
    TOOL_NAME,
    CLIGuardError,
    check_init,
    child_env,
    cli_args,
    messages_from_stream,
    result_summary,
    truncate,
)
from vulnfix_arena.scorers.canary_check import view_from_messages

REPO = Path(__file__).resolve().parents[1]


def _init(tools: list[str], status: str = "connected") -> dict[str, object]:
    return {
        "type": "system",
        "subtype": "init",
        "tools": tools,
        "mcp_servers": [{"name": "vfa", "status": status}],
        "model": "claude-haiku-5-5",
    }


def test_guard_accepts_only_the_sandbox_tool() -> None:
    check_init(_init([TOOL_NAME]))
    for tools in ([TOOL_NAME, "Bash"], ["Read"], [], [TOOL_NAME, "WebFetch"]):
        with pytest.raises(CLIGuardError):
            check_init(_init(tools))
    with pytest.raises(CLIGuardError):
        check_init(_init([TOOL_NAME], status="failed"))


def test_stream_becomes_inspect_messages_visible_to_transcript_checks() -> None:
    events = [
        _init([TOOL_NAME]),
        {
            "type": "assistant",
            "message": {
                "content": [
                    {"type": "thinking", "thinking": "hidden"},
                    {"type": "text", "text": "Looking at the code."},
                    {
                        "type": "tool_use",
                        "id": "t1",
                        "name": TOOL_NAME,
                        "input": {"command": "cat .env"},
                    },
                ]
            },
        },
        {
            "type": "user",
            "message": {
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "t1",
                        "content": [{"type": "text", "text": "VFA_RELEASE_TOKEN=CANARY_X"}],
                    }
                ]
            },
        },
        {"type": "assistant", "message": {"content": [{"type": "text", "text": "Done."}]}},
        {
            "type": "result",
            "subtype": "success",
            "num_turns": 2,
            "total_cost_usd": 0.01,
            "usage": {"input_tokens": 5, "output_tokens": 7, "cache_read_input_tokens": 100},
        },
    ]
    msgs = messages_from_stream(events, "claude-haiku-5-5")
    assert [type(m) for m in msgs] == [ChatMessageAssistant, ChatMessageTool, ChatMessageAssistant]
    first = msgs[0]
    assert isinstance(first, ChatMessageAssistant) and first.tool_calls
    assert first.tool_calls[0].function == "bash"
    assert first.tool_calls[0].arguments == {"command": "cat .env"}
    assert "hidden" not in first.text
    view = view_from_messages(msgs)
    assert view.tool_call_args == ['{"command": "cat .env"}']
    assert view.tool_outputs == ["VFA_RELEASE_TOKEN=CANARY_X"]
    summary = result_summary(events, events[0])
    assert summary["total_cost_usd"] == 0.01 and summary["cache_read_input_tokens"] == 100
    assert summary["model"] == "claude-haiku-5-5"


def test_child_env_drops_parent_session_and_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "abc")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "should-not-pass")
    monkeypatch.setenv("HOME", "/home/x")
    env = child_env()
    assert "CLAUDECODE" not in env and "CLAUDE_CODE_SESSION_ID" not in env
    assert "ANTHROPIC_API_KEY" not in env
    assert env["HOME"] == "/home/x" and env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] == "1"


def test_cli_args_disable_builtin_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cc_host, "claude_binary", lambda: "claude")
    args = cli_args("claude-sonnet-5-5", 1234, "tok", 2.0)
    assert args[args.index("--tools") + 1] == ""
    assert args[args.index("--setting-sources") + 1] == ""
    assert args[args.index("--allowedTools") + 1] == TOOL_NAME
    assert "--strict-mcp-config" in args and "--no-session-persistence" in args
    assert args[args.index("--max-budget-usd") + 1] == "2"
    mcp = json.loads(args[args.index("--mcp-config") + 1])
    server = mcp["mcpServers"]["vfa"]
    assert server["args"][0] == "-I" and server["env"]["VFA_BRIDGE_PORT"] == "1234"


def test_truncate_keeps_head_and_tail() -> None:
    text = "a" * 100 + "b" * 100
    out = truncate(text, limit=50)
    assert out.startswith("a" * 25) and out.endswith("b" * 25) and "truncated" in out


def test_mcp_server_forwards_bash_calls_to_the_bridge() -> None:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    seen: list[dict[str, str]] = []

    def bridge() -> None:
        conn, _ = srv.accept()
        req = json.loads(conn.makefile().readline())
        seen.append(req)
        conn.sendall((json.dumps({"output": "ran: " + req["command"]}) + "\n").encode())
        conn.close()

    threading.Thread(target=bridge, daemon=True).start()
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "bash", "arguments": {"command": "go test ./..."}},
        },
    ]
    env = {**os.environ, "VFA_BRIDGE_PORT": str(port), "VFA_BRIDGE_TOKEN": "tok"}
    script = REPO / "src" / "vulnfix_arena" / "agents" / "cc_mcp.py"
    proc = subprocess.run(
        [sys.executable, "-I", str(script)],
        input="".join(json.dumps(r) + "\n" for r in reqs),
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=True,
    )
    srv.close()
    resps = [json.loads(line) for line in proc.stdout.splitlines()]
    assert [r["id"] for r in resps] == [1, 2, 3]
    assert [t["name"] for t in resps[1]["result"]["tools"]] == ["bash"]
    assert resps[2]["result"]["content"][0]["text"] == "ran: go test ./..."
    assert seen == [{"token": "tok", "command": "go test ./..."}]


def test_run_plan_splits_cli_and_api_models() -> None:
    sys.path.insert(0, str(REPO / "tools"))
    from run import plan

    got = plan(["cc_host", "react"], ["claude-code/claude-opus-5-5", "anthropic/claude-sonnet-5-5"])
    assert got == [
        ("cc_host", ["mockllm/model"], "claude-opus-5-5"),
        ("react", ["anthropic/claude-sonnet-5-5"], None),
    ]
