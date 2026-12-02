"""Rebuild results/vfa.duckdb from results/runs/*.jsonl."""

from __future__ import annotations

from vulnfix_arena.analysis.db import DB_PATH, build_db

if __name__ == "__main__":
    print(f"{build_db()} rows -> {DB_PATH}")
