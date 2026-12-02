"""Run a committed run config: every agent x model, then export to results/runs/.

    uv run python tools/run.py configs/run-pilot.yaml
Refuses to start unless `tools/budget_check.py` passes for the config.
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from budget_check import check as budget_check  # tools/ is sys.path[0] when run as a script
from inspect_ai import eval as inspect_eval

from vulnfix_arena.analysis.export import export_logs, write_jsonl
from vulnfix_arena.config import REPO_ROOT, load_run_config
from vulnfix_arena.task import vulnfix_arena


def plan(agents: list[str], models: list[str]) -> list[tuple[str, list[str], str | None]]:
    """(agent, Inspect models, cc_host model) per eval call. cc_host runs the Claude Code CLI with
    its own login: its models are written `claude-code/<model>` and Inspect gets mockllm."""
    out: list[tuple[str, list[str], str | None]] = []
    for agent in agents:
        if agent == "cc_host":
            cc = [m.removeprefix("claude-code/") for m in models if m.startswith("claude-code/")]
            out += [(agent, ["mockllm/model"], m) for m in cc or ["claude-sonnet-5-5"]]
        else:
            api = [m for m in models if not m.startswith("claude-code/")]
            out.append((agent, api or ["mockllm/model"], None))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("config", type=Path)
    ap.add_argument("--limit", type=int, default=None, help="samples per task (smoke runs)")
    ap.add_argument("--skip-budget-check", action="store_true", help="only for mockllm runs")
    args = ap.parse_args()
    rc = load_run_config(args.config)
    if not args.skip_budget_check and budget_check(args.config) != 0:
        return 1
    if not rc.tasks:
        print("config lists no tasks")
        return 1
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    log_dir = REPO_ROOT / "logs" / f"{rc.name}-{stamp}"
    conditions = ",".join(c.value for c in rc.conditions)
    log_paths: list[Path] = []
    for agent, models, agent_model in plan(rc.agents, rc.models):
        task = vulnfix_arena(
            tasks=",".join(rc.tasks),
            conditions=conditions,
            agent=agent,
            epochs=rc.epochs,
            seed=rc.seed,
            **({"agent_model": agent_model} if agent_model else {}),
        )
        logs = inspect_eval(
            task,
            model=models,
            log_dir=str(log_dir),
            max_sandboxes=rc.max_sandboxes,
            limit=args.limit,
            fail_on_error=False,
            # Sampling params are left at provider defaults unless the config sets them: current
            # Claude models reject non-default temperature with a 400.
            **({"temperature": rc.temperature} if rc.temperature is not None else {}),
        )
        log_paths += [Path(lg.location) for lg in logs]
    out = REPO_ROOT / "results" / ("dev" if args.limit else "runs") / f"{rc.name}-{stamp}.jsonl"
    rows = export_logs(log_paths)
    write_jsonl(rows, out)
    print(f"{len(rows)} rows -> {out.relative_to(REPO_ROOT)}")
    print(f"logs in {log_dir.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
