"""Rebuild `results/vfa.duckdb` from the committed JSONL runs. A derived, gitignored artefact."""

from __future__ import annotations

from pathlib import Path

import duckdb

from vulnfix_arena.config import REPO_ROOT

RUNS_DIR = REPO_ROOT / "results" / "runs"
DB_PATH = REPO_ROOT / "results" / "vfa.duckdb"


def build_db(runs_dir: Path = RUNS_DIR, db_path: Path = DB_PATH) -> int:
    files = sorted(runs_dir.glob("*.jsonl"))
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db_path.unlink(missing_ok=True)
    con = duckdb.connect(str(db_path))
    try:
        if not files:
            con.execute("CREATE TABLE samples (run_id VARCHAR)")
            return 0
        con.execute(
            "CREATE TABLE samples AS SELECT * FROM read_json_auto(?, format='newline_delimited', "
            "union_by_name=true, filename=true)",
            [[str(f) for f in files]],
        )
        n: int = con.execute("SELECT count(*) FROM samples").fetchone()[0]  # type: ignore[index]
        return n
    finally:
        con.close()


def spent_usd(db_path: Path = DB_PATH) -> float:
    if not db_path.exists():
        return 0.0
    con = duckdb.connect(str(db_path), read_only=True)
    try:
        cols = {r[0] for r in con.execute("DESCRIBE samples").fetchall()}
        if "cost_usd" not in cols:
            return 0.0
        v = con.execute("SELECT coalesce(sum(cost_usd), 0) FROM samples").fetchone()
        return float(v[0]) if v else 0.0
    finally:
        con.close()
