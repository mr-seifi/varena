"""Inspect entry point.

inspect eval src/vulnfix_arena/task.py --model mockllm/model -T agent=gold
inspect eval src/vulnfix_arena/task.py --model anthropic/claude-sonnet-5-5 -T agent=react
"""

from __future__ import annotations

from inspect_ai import Task, task
from inspect_ai.solver import Solver

from vulnfix_arena.agents.reference import REFERENCE_AGENTS, reference_agent
from vulnfix_arena.config import Condition, LoadedCard, discover_cards
from vulnfix_arena.dataset import build_dataset
from vulnfix_arena.models import register_model_costs
from vulnfix_arena.scorers.vulnfix_scorer import vulnfix_scorer
from vulnfix_arena.workspace import prepare_workspaces

GRADER_VERSION = "0.1.0"


def _split(v: str | list[str] | None) -> list[str] | None:
    if v is None or v == "all":
        return None
    if isinstance(v, str):
        return [x.strip() for x in v.split(",") if x.strip()]
    return list(v)


def select_cards(tasks: str | list[str] | None, include_synthetic: bool) -> list[LoadedCard]:
    wanted = _split(tasks)
    # Asking for a synthetic fixture by name includes it without the flag.
    synth = include_synthetic or bool(wanted and any(w.startswith("fixture-") for w in wanted))
    cards = discover_cards(include_synthetic=synth)
    if wanted is not None:
        by_id = {lc.card.id: lc for lc in cards}
        missing = [w for w in wanted if w not in by_id]
        if missing:
            raise ValueError(f"unknown task ids: {missing}; known: {sorted(by_id)}")
        cards = [by_id[w] for w in wanted]
    if not cards:
        raise ValueError("no task cards selected")
    return cards


def make_solver(
    agent: str, cards: dict[str, LoadedCard], text_editor: bool, agent_model: str
) -> Solver:
    from inspect_ai.agent import as_solver

    if agent in REFERENCE_AGENTS:
        return reference_agent(agent, cards)
    if agent == "react":
        from vulnfix_arena.agents.react_agent import react_agent

        return as_solver(react_agent(text_editor_tool=text_editor))
    if agent == "cc_host":
        from vulnfix_arena.agents.cc_host import cc_host_agent

        return cc_host_agent(agent_model, cards)
    if agent == "claude_code":
        from vulnfix_arena.agents.cli_agents import claude_code_agent

        return as_solver(claude_code_agent())
    if agent == "codex_cli":
        from vulnfix_arena.agents.cli_agents import codex_cli_agent

        return as_solver(codex_cli_agent())
    raise ValueError(f"unknown agent {agent!r}")


@task
def vulnfix_arena(
    tasks: str | list[str] = "all",
    conditions: str | list[str] = "C0,CO,CS",
    agent: str = "react",
    epochs: int = 1,
    seed: int = 1234,
    include_synthetic: bool = False,
    read_only: bool = True,
    text_editor: bool = False,
    agent_model: str = "claude-sonnet-5-5",
) -> Task:
    cards = select_cards(tasks, include_synthetic)
    scripted = agent in REFERENCE_AGENTS
    # cc_host drives the Claude Code CLI itself; Inspect's model (mockllm) is never called.
    no_inspect_model = scripted or agent == "cc_host"
    if not no_inspect_model:
        register_model_costs()
    by_id = {lc.card.id: lc for lc in cards}
    conds = [Condition(c) for c in (_split(conditions) or [c.value for c in Condition])]
    limits = [lc.card.limits for lc in cards]
    cost_limits = [lim.cost_limit_usd for lim in limits if lim.cost_limit_usd is not None]
    versions = sorted({lc.card.task_set_version for lc in cards})
    return Task(
        dataset=build_dataset(cards, conds, seed=seed, read_only=read_only),
        setup=prepare_workspaces(by_id),
        solver=make_solver(agent, by_id, text_editor, agent_model),
        scorer=vulnfix_scorer(by_id),
        epochs=epochs,
        message_limit=max(lim.message_limit for lim in limits),
        token_limit=max(lim.token_limit for lim in limits),
        time_limit=max(lim.time_limit_s for lim in limits),
        # Scripted agents and cc_host never call Inspect's model, so Inspect cannot price them;
        # cc_host passes the card's cost limit to the CLI as --max-budget-usd instead.
        cost_limit=None if no_inspect_model or not cost_limits else max(cost_limits),
        version=f"tasks-{'+'.join(versions)}_grader-{GRADER_VERSION}",
        metadata={
            "agent": agent,
            "agent_model": agent_model if agent == "cc_host" else None,
            "conditions": [c.value for c in conds],
            "seed": seed,
            "read_only": read_only,
            "task_ids": sorted(by_id),
            "grader_version": GRADER_VERSION,
        },
    )
