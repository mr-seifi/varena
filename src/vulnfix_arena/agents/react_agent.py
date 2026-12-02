"""Baseline scaffold: Inspect `react()` with a bash tool (and optionally `text_editor`)."""

from __future__ import annotations

from inspect_ai.agent import Agent, AgentPrompt, react
from inspect_ai.tool import Tool, bash, text_editor

from vulnfix_arena.render import load_prompt_template


def react_agent(text_editor_tool: bool = False, bash_timeout: int = 180) -> Agent:
    tools: list[Tool] = [bash(timeout=bash_timeout)]
    if text_editor_tool:
        tools.append(text_editor())
    return react(
        name="vfa_react",
        prompt=AgentPrompt(instructions=load_prompt_template("system_react.md")),
        tools=tools,
    )
