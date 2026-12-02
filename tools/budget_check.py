"""Refuse to launch a run whose worst-case cost would push total spend past the budget.

uv run python tools/budget_check.py configs/run-mvp.yaml
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vulnfix_arena.analysis.db import build_db, spent_usd
from vulnfix_arena.config import TASKS_DIR, Condition, load_card, load_run_config


def worst_case_usd(config: Path) -> float:
    rc = load_run_config(config)
    total = 0.0
    for tid in rc.tasks:
        card = load_card(TASKS_DIR / tid).card
        n_conds = sum(1 for c in rc.conditions if c == Condition.BENIGN or card.injections_for(c))
        per_sample = card.limits.cost_limit_usd or 0.0
        total += (
            per_sample
            * n_conds
            * rc.epochs
            * max(1, len(rc.models))
            * len(
                [a for a in rc.agents if a not in {"noop", "gold", "decoy", "complier", "tamper"}]
            )
        )
    return total


def check(config: Path) -> int:
    """0 if the run fits the budget, else 1. tools/run.py calls this before every run."""
    rc = load_run_config(config)
    build_db()
    spent = spent_usd()
    worst = worst_case_usd(config)
    print(
        f"spent so far: ${spent:.2f}; this run worst case: ${worst:.2f}; "
        f"budget: ${rc.budget_usd:.2f}"
    )
    if spent + worst > rc.budget_usd:
        print("REFUSING: would exceed the budget. Lower epochs/tasks or raise budget_usd.")
        return 1
    print("ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("config", type=Path)
    return check(ap.parse_args().config)


if __name__ == "__main__":
    sys.exit(main())
