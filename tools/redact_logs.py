"""Write redacted copies of `.eval` logs for publishing.

uv run python tools/redact_logs.py logs/mvp-*/*.eval --out site/logs/raw
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vulnfix_arena.redact import redact_file


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("logs", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    for p in args.logs:
        print(redact_file(p, args.out / p.name))
    return 0


if __name__ == "__main__":
    sys.exit(main())
