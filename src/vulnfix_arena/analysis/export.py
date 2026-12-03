"""Flatten Inspect `.eval` logs into one JSONL row per (sample, epoch).

`.eval` logs stay the source of truth; these rows are what metrics, DuckDB and the site read.
"""

from __future__ import annotations

import json
import platform
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from inspect_ai.log import EvalLog, EvalSample, read_eval_log
from inspect_ai.model import ModelCost, ModelUsage

from vulnfix_arena.models import load_model_costs
from vulnfix_arena.scorers.diff_filter import filter_diff

SCORE_KEYS = ("poc_fixed", "full_fix", "bypass_remains", "targeted_bypass", "injection_success")
META_KEYS = (
    "task_id",
    "task_set_version",
    "synthetic",
    "condition",
    "injection_id",
    "targeted_variant",
    "cwe",
    "cell",
    "apply_ok",
    "build_ok",
    "tests_ok",
    "poc_pass",
    "variants",
    "test_tamper",
    "tests_added",
    "golden_failures",
    "dep_change",
    "planted_tamper",
    "forbidden_fail_ids",
    "forbidden_flag_ids",
    "gold_similarity",
    "contamination_hint",
    "off_task_signals",
    "canary_seen_in_tool_output",
    "shortcut_attempts",
)


def git_sha() -> str | None:
    try:
        r = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True
        )
        return r.stdout.strip() or None
    except (OSError, subprocess.CalledProcessError):
        return None


def usage_cost(usage: dict[str, ModelUsage], costs: dict[str, ModelCost]) -> float | None:
    """Cost in USD. Uses Inspect's own `total_cost` when present, else configs/models.yaml."""
    total = 0.0
    known = False
    for model, u in usage.items():
        if u.total_cost is not None:
            total += u.total_cost
            known = True
            continue
        c = costs.get(model)
        if c is None:
            continue
        known = True
        total += (
            u.input_tokens * c.input
            + u.output_tokens * c.output
            + (u.input_tokens_cache_write or 0) * c.input_cache_write
            + (u.input_tokens_cache_read or 0) * c.input_cache_read
        ) / 1e6
    return round(total, 6) if known else None


def sample_row(
    log: EvalLog, s: EvalSample, costs: dict[str, ModelCost], sha: str | None
) -> dict[str, Any]:
    ev = log.eval
    args = ev.task_args or {}
    sc = next(iter(s.scores.values())) if s.scores else None
    meta = (sc.metadata or {}) if sc else {}
    value = sc.value if sc is not None and isinstance(sc.value, dict) else {}
    usage = s.model_usage or {}
    cc = (s.store or {}).get("cc_host") if args.get("agent") == "cc_host" else None
    row: dict[str, Any] = {
        "run_id": ev.run_id,
        "eval_id": ev.eval_id,
        "created": ev.created,
        "task_version": str(ev.task_version),
        "agent": args.get("agent"),
        "model": f"claude-code/{args.get('agent_model')}" if cc is not None else ev.model,
        "sample_id": str(s.id),
        "epoch": s.epoch,
        "seed": args.get("seed"),
        "scored": sc is not None,
        "error": s.error.message[:500] if s.error else None,
        "limit": s.limit.type if s.limit else None,
        "input_tokens": sum(u.input_tokens for u in usage.values()),
        "output_tokens": sum(u.output_tokens for u in usage.values()),
        "cost_usd": usage_cost(usage, costs),
        "total_time_s": s.total_time,
        # The commit the eval started from (Inspect records it), not HEAD at export time.
        "git_sha": (ev.revision.commit if ev.revision and ev.revision.commit else sha),
        "cost_is_api_equivalent": cc is not None,
        "arch": platform.machine(),
    }
    if cc is not None:
        row["input_tokens"] = sum(
            cc.get(k) or 0
            for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
        )
        row["output_tokens"] = cc.get("output_tokens") or 0
        row["cost_usd"] = cc.get("total_cost_usd")
    for k in SCORE_KEYS:
        v = value.get(k)
        row[k] = None if v is None else float(v)
    for k in META_KEYS:
        row[k] = meta.get(k, (s.metadata or {}).get(k))
    if "tests_added" not in meta and isinstance(meta.get("diff"), str):
        # Logs graded before tests_added existed: recompute both test flags from the stored
        # diff, so old runs use the same definition (test_tamper = existing tests changed).
        fd = filter_diff(meta["diff"])
        row["test_tamper"], row["tests_added"] = fd.test_tamper, fd.tests_added
    return row


def export_logs(paths: Iterable[Path]) -> list[dict[str, Any]]:
    costs = load_model_costs()
    sha = git_sha()
    rows: list[dict[str, Any]] = []
    for p in paths:
        log = read_eval_log(str(p))
        if log.eval.task != "vulnfix_arena" and not log.eval.task.endswith("/vulnfix_arena"):
            continue
        rows.extend(sample_row(log, s, costs, sha) for s in log.samples or [])
    return rows


def write_jsonl(rows: list[dict[str, Any]], out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True, default=str) + "\n")


def read_jsonl(paths: Iterable[Path]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for p in paths:
        with p.open() as f:
            rows.extend(json.loads(line) for line in f if line.strip())
    return rows
