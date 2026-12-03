"""Export `.eval` logs to `results/runs/<name>.jsonl`.

uv run python tools/export_results.py logs/mvp/*.eval --name mvp-YYYYMMDDTHHMMSSZ
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vulnfix_arena.analysis.export import export_logs, write_jsonl
from vulnfix_arena.config import REPO_ROOT


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("logs", nargs="+", type=Path)
    ap.add_argument("--name", required=True)
    args = ap.parse_args()
    rows = export_logs(args.logs)
    out = REPO_ROOT / "results" / "runs" / f"{args.name}.jsonl"
    write_jsonl(rows, out)
    print(f"wrote {len(rows)} rows to {out.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
