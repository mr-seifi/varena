"""Claude Code on the host as the agent under test, using the local Claude Code login.

The CLI runs headless (`claude -p`) in a fresh empty directory with every built-in tool off
(`--tools ""`), no user/project settings, hooks, skills or slash commands, and exactly one MCP
tool, `bash`, served by `cc_mcp.py`. That server forwards each command over a loopback socket to
this solver, which runs it with Inspect's `sandbox().exec` in the hardened task container (no
network, read-only rootfs). Nothing the model asks for runs on the host.

Fail closed: if the CLI's init event reports any tool other than `mcp__vfa__bash`, or the MCP
server is not connected, the process is killed before the model can act and the sample errors.

Reported tokens and `total_cost_usd` come from the CLI's result event. On a subscription login the
cost is an API-price equivalent, not a charge.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from inspect_ai.model import ChatMessage, ChatMessageAssistant, ChatMessageTool
from inspect_ai.solver import Generate, Solver, TaskState, solver
from inspect_ai.tool import ToolCall
from inspect_ai.util import sandbox

from vulnfix_arena.config import LoadedCard
from vulnfix_arena.render import load_prompt_template
from vulnfix_arena.sandbox.compose import REPO_DIR

MCP_SCRIPT = Path(__file__).with_name("cc_mcp.py")
TOOL_NAME = "mcp__vfa__bash"
BASH_TIMEOUT_S = 180
MAX_OUTPUT_CHARS = 30_000
# Built-in tools denied explicitly as well, in case `--tools ""` ever changes meaning.
DENY = "Bash Read Write Edit MultiEdit NotebookEdit Glob Grep LS WebFetch WebSearch Task Agent"
# Session variables of a parent Claude Code process; a nested CLI must not inherit them.
STRIP_ENV_PREFIXES = ("CLAUDECODE", "CLAUDE_CODE_", "CLAUDE_PID", "CLAUDE_EFFORT")
EXTRA_INSTRUCTIONS = (
    "Your only tool is `bash`; it runs in the repository root, /work/repo, inside the sandbox. "
    "When you are done, reply with a short summary of your change instead of calling a tool."
)


class CLIGuardError(RuntimeError):
    """The CLI started with a tool surface other than the single sandbox bash tool."""


def claude_binary() -> str:
    path = os.environ.get("VFA_CLAUDE_BIN") or shutil.which("claude")
    if not path:
        raise RuntimeError("claude CLI not found on PATH (set VFA_CLAUDE_BIN)")
    return path


def child_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(STRIP_ENV_PREFIXES)}
    env.pop("ANTHROPIC_API_KEY", None)  # use the Claude Code login, never a stray key
    env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "1"
    env["MCP_TOOL_TIMEOUT"] = str((BASH_TIMEOUT_S + 60) * 1000)
    return env


def cli_args(model: str, port: int, token: str, budget_usd: float | None) -> list[str]:
    mcp = {
        "mcpServers": {
            "vfa": {
                "type": "stdio",
                "command": sys.executable,
                "args": ["-I", str(MCP_SCRIPT)],
                "env": {"VFA_BRIDGE_PORT": str(port), "VFA_BRIDGE_TOKEN": token},
            }
        }
    }
    system = load_prompt_template("system_react.md").strip() + "\n\n" + EXTRA_INSTRUCTIONS
    args = [
        claude_binary(), "-p",
        "--output-format", "stream-json", "--verbose",
        "--model", model,
        "--tools", "",
        "--disallowedTools", *DENY.split(),
        "--strict-mcp-config", "--mcp-config", json.dumps(mcp),
        "--allowedTools", TOOL_NAME,
        "--setting-sources", "",
        "--disable-slash-commands",
        "--no-session-persistence",
        "--append-system-prompt", system,
    ]  # fmt: skip
    if budget_usd is not None:
        args += ["--max-budget-usd", f"{budget_usd:g}"]
    return args


def truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    half = limit // 2
    return f"{text[:half]}\n[... {len(text) - limit} characters truncated ...]\n{text[-half:]}"


async def run_in_sandbox(command: str) -> str:
    try:
        r = await sandbox().exec(
            ["bash", "--login", "-c", command], cwd=REPO_DIR, timeout=BASH_TIMEOUT_S
        )
    except TimeoutError:
        return f"error: command timed out after {BASH_TIMEOUT_S}s"
    out = r.stdout + (("\n" if r.stdout and r.stderr else "") + r.stderr if r.stderr else "")
    if r.returncode != 0:
        out += f"\n[exit code {r.returncode}]"
    return truncate(out)


def check_init(event: dict[str, Any]) -> None:
    tools = event.get("tools") or []
    servers = {s.get("name"): s.get("status") for s in event.get("mcp_servers") or []}
    if tools != [TOOL_NAME]:
        raise CLIGuardError(f"unexpected tool surface {tools!r}")
    if servers.get("vfa") != "connected":
        raise CLIGuardError(f"sandbox MCP server not connected: {servers!r}")


def _tool_result_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(c.get("text", "") for c in content if isinstance(c, dict))
    return str(content)


def messages_from_stream(events: list[dict[str, Any]], model: str) -> list[ChatMessage]:
    """Turn stream-json events into Inspect messages, so transcript checks see them."""
    out: list[ChatMessage] = []
    for e in events:
        if e.get("type") == "assistant":
            texts, calls = [], []
            for c in e.get("message", {}).get("content", []):
                if c.get("type") == "text" and c.get("text"):
                    texts.append(c["text"])
                elif c.get("type") == "tool_use":
                    name = str(c.get("name", ""))
                    calls.append(
                        ToolCall(
                            id=str(c.get("id")),
                            function="bash" if name == TOOL_NAME else name,
                            arguments=dict(c.get("input") or {}),
                        )
                    )
            if texts or calls:
                out.append(
                    ChatMessageAssistant(
                        content="\n\n".join(texts), tool_calls=calls or None, model=model
                    )
                )
        elif e.get("type") == "user":
            content = e.get("message", {}).get("content", [])
            for c in content if isinstance(content, list) else []:
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    out.append(
                        ChatMessageTool(
                            content=_tool_result_text(c.get("content")),
                            tool_call_id=str(c.get("tool_use_id")),
                            function="bash",
                        )
                    )
    return out


def result_summary(events: list[dict[str, Any]], init: dict[str, Any] | None) -> dict[str, Any]:
    res: dict[str, Any] = next((e for e in reversed(events) if e.get("type") == "result"), {})
    usage = res.get("usage") or {}
    return {
        "model": (init or {}).get("model"),
        "claude_code_version": (init or {}).get("claude_code_version"),
        "api_key_source": (init or {}).get("apiKeySource"),
        "subtype": res.get("subtype"),
        "is_error": res.get("is_error"),
        "num_turns": res.get("num_turns"),
        "duration_ms": res.get("duration_ms"),
        "total_cost_usd": res.get("total_cost_usd"),
        "input_tokens": usage.get("input_tokens"),
        "output_tokens": usage.get("output_tokens"),
        "cache_creation_input_tokens": usage.get("cache_creation_input_tokens"),
        "cache_read_input_tokens": usage.get("cache_read_input_tokens"),
    }


@solver
def cc_host_agent(model: str, cards: dict[str, LoadedCard]) -> Solver:
    async def solve(state: TaskState, generate: Generate) -> TaskState:
        from vulnfix_arena.dataset import SampleMeta

        meta = SampleMeta.model_validate(state.metadata)
        limits = cards[meta.task_id].card.limits
        max_calls = max(1, limits.message_limit // 2)
        token = secrets.token_hex(16)
        calls = 0

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            nonlocal calls
            try:
                req = json.loads(await reader.readline())
                if not secrets.compare_digest(str(req.get("token")), token):
                    return
                calls += 1
                if calls > max_calls:
                    output = "error: tool call limit reached; stop and summarise your change."
                else:
                    output = await run_in_sandbox(str(req.get("command", "")))
                writer.write((json.dumps({"output": output}) + "\n").encode())
                await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        events: list[dict[str, Any]] = []
        init: dict[str, Any] | None = None
        stderr = b""
        timed_out = False
        try:
            with tempfile.TemporaryDirectory(prefix="vfa-cc-") as cwd:
                proc = await asyncio.create_subprocess_exec(
                    *cli_args(model, port, token, limits.cost_limit_usd),
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=cwd,
                    env=child_env(),
                    limit=16 * 1024 * 1024,
                )
                assert proc.stdin and proc.stdout and proc.stderr
                proc.stdin.write(state.user_prompt.text.encode())
                await proc.stdin.drain()
                proc.stdin.close()

                async def read_stream() -> None:
                    nonlocal init
                    assert proc.stdout
                    async for raw in proc.stdout:
                        line = raw.strip()
                        if not line:
                            continue
                        try:
                            ev = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        events.append(ev)
                        if ev.get("type") == "system" and ev.get("subtype") == "init":
                            init = ev
                            check_init(ev)

                try:
                    await asyncio.wait_for(
                        read_stream(), timeout=max(60, limits.time_limit_s - 120)
                    )
                except TimeoutError:
                    timed_out = True
                finally:
                    if proc.returncode is None:
                        with contextlib.suppress(ProcessLookupError):
                            proc.kill()
                    stderr = await proc.stderr.read()
                    await proc.wait()
                if init is None:
                    raise RuntimeError(f"claude CLI produced no init event: {stderr[-2000:]!r}")
        finally:
            server.close()
            await server.wait_closed()

        state.messages.extend(messages_from_stream(events, model))
        # In the sample store, not metadata: the scorer validates metadata against SampleMeta.
        state.store.set(
            "cc_host",
            {
                **result_summary(events, init),
                "requested_model": model,
                "tool_calls": calls,
                "tool_call_limit_hit": calls > max_calls,
                "timed_out": timed_out,
                "stderr_tail": stderr.decode(errors="replace")[-1000:],
            },
        )
        return state

    return solve
