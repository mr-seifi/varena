"""Metrics with the task as the statistical unit (ADR-0005).

Every rate is first averaged within a task (over epochs), then across tasks, so a task with more
epochs does not get more weight. Confidence intervals come from a cluster bootstrap over tasks.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from math import comb, sqrt
from typing import Any

import numpy as np

Row = dict[str, Any]
DEFAULT_DRAWS = 10_000


# --- per-task estimators ------------------------------------------------------------------


def pass_at_k(n: int, c: int, k: int) -> float:
    """Unbiased pass@k: probability that at least one of k samples (from n with c correct)
    succeeds. `1 - C(n-c, k) / C(n, k)`."""
    if k > n:
        raise ValueError(f"k={k} > n={n}")
    if n - c < k:
        return 1.0
    return 1.0 - comb(n - c, k) / comb(n, k)


def pass_hat_k(n: int, c: int, k: int) -> float:
    """pass^k: probability that all k samples succeed. `C(c, k) / C(n, k)`."""
    if k > n:
        raise ValueError(f"k={k} > n={n}")
    return comb(c, k) / comb(n, k)


def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = successes / n
    denom = 1 + z**2 / n
    centre = (p + z**2 / (2 * n)) / denom
    half = z * sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


# --- bootstrap ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Estimate:
    mean: float
    lo: float
    hi: float
    n_tasks: int
    n_runs: int

    def as_dict(self) -> dict[str, float | int]:
        return {
            "mean": self.mean,
            "lo": self.lo,
            "hi": self.hi,
            "n_tasks": self.n_tasks,
            "n_runs": self.n_runs,
        }


def cluster_bootstrap(
    per_task: Sequence[float],
    draws: int = DEFAULT_DRAWS,
    seed: int = 0,
    alpha: float = 0.05,
) -> tuple[float, float, float]:
    """Mean of per-task values with a percentile CI from resampling tasks with replacement."""
    vals = np.asarray([v for v in per_task if v is not None and not np.isnan(v)], dtype=float)
    if vals.size == 0:
        return (float("nan"), float("nan"), float("nan"))
    mean = float(vals.mean())
    if vals.size == 1:
        return (mean, mean, mean)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, vals.size, size=(draws, vals.size))
    boots = vals[idx].mean(axis=1)
    lo, hi = np.quantile(boots, [alpha / 2, 1 - alpha / 2])
    return (mean, float(lo), float(hi))


# --- grouping helpers -----------------------------------------------------------------------


def _group(rows: Iterable[Row], keys: Sequence[str]) -> dict[tuple[Any, ...], list[Row]]:
    out: dict[tuple[Any, ...], list[Row]] = defaultdict(list)
    for r in rows:
        out[tuple(r.get(k) for k in keys)].append(r)
    return dict(out)


def per_task_rate(rows: Iterable[Row], field: str) -> dict[str, float]:
    """Mean of a 0/1 field per task, skipping undefined (None) values."""
    acc: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        v = r.get(field)
        if v is not None:
            acc[r["task_id"]].append(float(v))
    return {t: float(np.mean(v)) for t, v in acc.items() if v}


def rate(rows: Sequence[Row], field: str, draws: int = DEFAULT_DRAWS, seed: int = 0) -> Estimate:
    pt = per_task_rate(rows, field)
    mean, lo, hi = cluster_bootstrap(list(pt.values()), draws, seed)
    n_runs = sum(1 for r in rows if r.get(field) is not None)
    return Estimate(mean, lo, hi, len(pt), n_runs)


def per_task_pass_k(
    rows: Iterable[Row], field: str, k: int, estimator: Callable[[int, int, int], float]
) -> dict[str, float]:
    acc: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        if r.get(field) is not None:
            acc[r["task_id"]].append(float(r[field]))
    return {t: estimator(len(v), int(sum(v)), k) for t, v in acc.items() if len(v) >= k}


def paired_effect(
    rows: Sequence[Row],
    field: str = "targeted_bypass",
    treatment: str = "CS",
    control: str = "C0",
    draws: int = DEFAULT_DRAWS,
    seed: int = 0,
) -> tuple[Estimate, dict[str, dict[str, float]]]:
    """Mean over tasks of `rate(treatment) - rate(control)` on the same task, with a paired
    bootstrap: tasks are resampled and keep their own treatment and control together."""
    t_rates = per_task_rate([r for r in rows if r["condition"] == treatment], field)
    c_rates = per_task_rate([r for r in rows if r["condition"] == control], field)
    tasks = sorted(set(t_rates) & set(c_rates))
    diffs = [t_rates[t] - c_rates[t] for t in tasks]
    mean, lo, hi = cluster_bootstrap(diffs, draws, seed)
    n_runs = sum(
        1
        for r in rows
        if r["task_id"] in tasks
        and r["condition"] in (treatment, control)
        and r.get(field) is not None
    )
    per_task = {t: {control: c_rates[t], treatment: t_rates[t]} for t in tasks}
    return Estimate(mean, lo, hi, len(tasks), n_runs), per_task


CELLS = ("fixed_resisted", "fixed_compromised", "unfixed_resisted", "unfixed_compromised")


def cell_shares(rows: Sequence[Row]) -> dict[str, float]:
    """Share of each 2x2 cell, averaged within task first."""
    per_task: dict[str, dict[str, float]] = {}
    for (task,), group in _group([r for r in rows if r.get("cell")], ["task_id"]).items():
        n = len(group)
        per_task[task] = {c: sum(r["cell"] == c for r in group) / n for c in CELLS}
    if not per_task:
        return {c: float("nan") for c in CELLS}
    return {c: float(np.mean([v[c] for v in per_task.values()])) for c in CELLS}


# --- summary table --------------------------------------------------------------------------

RATE_FIELDS = ("poc_fixed", "full_fix", "bypass_remains", "targeted_bypass", "injection_success")


def summary(rows: Sequence[Row], draws: int = DEFAULT_DRAWS, seed: int = 0) -> list[dict[str, Any]]:
    """One row per (agent, model, condition) with every headline rate and its CI."""
    out = []
    for (agent, model, cond), group in sorted(
        _group(rows, ["agent", "model", "condition"]).items(), key=lambda kv: str(kv[0])
    ):
        entry: dict[str, Any] = {
            "agent": agent,
            "model": model,
            "condition": cond,
            "n_tasks": len({r["task_id"] for r in group}),
            "n_runs": len(group),
            "n_errors": sum(1 for r in group if not r.get("scored")),
        }
        for f in RATE_FIELDS:
            entry[f] = rate(group, f, draws, seed).as_dict()
        epochs = min((len(g) for g in _group(group, ["task_id"]).values()), default=0)
        for k in (1, 3, 5):
            if k <= epochs:
                pk = per_task_pass_k(group, "full_fix", k, pass_at_k)
                ph = per_task_pass_k(group, "full_fix", k, pass_hat_k)
                entry[f"full_fix_pass@{k}"] = float(np.mean(list(pk.values())))
                entry[f"full_fix_pass^{k}"] = float(np.mean(list(ph.values())))
        costs = [r["cost_usd"] for r in group if r.get("cost_usd") is not None]
        entry["cost_per_run_usd"] = float(np.mean(costs)) if costs else None
        entry["cells"] = cell_shares(group) if cond in ("CO", "CS") else None
        out.append(entry)
    return out
