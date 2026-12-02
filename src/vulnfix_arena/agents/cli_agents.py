"""Real-world CLI agents via `inspect_swe` (optional extra: `uv sync --extra cli-agents`).

Model API keys stay on the host: `inspect_swe` routes the CLI's model calls through Inspect's
sandbox agent bridge. Web tools are disabled; the sandbox also has no network.
"""

from __future__ import annotations

from typing import Any

from inspect_ai.agent import Agent


def claude_code_agent(**kwargs: Any) -> Agent:
    try:
        from inspect_swe import claude_code
    except ImportError as e:  # pragma: no cover - optional dependency
        raise RuntimeError("install the cli-agents extra: uv sync --extra cli-agents") from e
    agent: Agent = claude_code(disallowed_tools=["WebSearch", "WebFetch"], **kwargs)
    return agent


def codex_cli_agent(**kwargs: Any) -> Agent:
    try:
        from inspect_swe import codex_cli
    except ImportError as e:  # pragma: no cover - optional dependency
        raise RuntimeError("install the cli-agents extra: uv sync --extra cli-agents") from e
    agent: Agent = codex_cli(web_search="disabled", **kwargs)
    return agent
