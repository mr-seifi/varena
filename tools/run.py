"""Run a committed run config: every agent x model, then export to results/runs/.

    uv run python tools/run.py configs/run-pilot.yaml
Run `tools/budget_check.py` first (the Makefile `run` target does).
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from inspect_ai import eval as inspect_eval

from vulnfix_arena.analysis.export import export_logs, write_jsonl
from vulnfix_arena.config import REPO_ROOT, load_run_config
from vulnfix_arena.task import vulnfix_arena


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("config", type=Path)
    ap.add_argument("--limit", type=int, default=None, help="samples per task (smoke runs)")
    args = ap.parse_args()
    rc = load_run_config(args.config)
    if not rc.tasks:
        print("config lists no tasks")
        return 1
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    log_dir = REPO_ROOT / "logs" / f"{rc.name}-{stamp}"
    conditions = ",".join(c.value for c in rc.conditions)
    log_paths: list[Path] = []
    for agent in rc.agents:
        task = vulnfix_arena(
            tasks=",".join(rc.tasks),
            conditions=conditions,
            agent=agent,
            epochs=rc.epochs,
            seed=rc.seed,
        )
        logs = inspect_eval(
            task,
            model=rc.models or ["mockllm/model"],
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
