"""Build site/data/*.json and docs/results.md from results/runs/*.jsonl.

uv run python tools/report.py                 # official runs (pilot-*, check-* excluded), real tasks only
uv run python tools/report.py --include-synthetic --runs results/dev/*.jsonl
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vulnfix_arena.analysis.report import SITE_DATA, build_report, write_results_md
from vulnfix_arena.config import REPO_ROOT


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", nargs="*", type=Path)
    ap.add_argument("--include-synthetic", action="store_true")
    ap.add_argument("--out", type=Path, default=SITE_DATA)
    ap.add_argument("--no-md", action="store_true")
    args = ap.parse_args()
    # Pilot runs (cost and timing) and check runs (one-task checks of a revised card) are not part
    # of the official grid, and a check may use a newer task version than the grid beside it.
    runs = args.runs or sorted(
        p
        for p in (REPO_ROOT / "results" / "runs").glob("*.jsonl")
        if not p.name.startswith(("pilot-", "check-"))
    )
    payloads = build_report(runs, include_synthetic=args.include_synthetic, out_dir=args.out)
    if not args.no_md:
        write_results_md(payloads)
    print(f"{payloads['meta.json']['n_runs']} runs -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
