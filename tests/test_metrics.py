from __future__ import annotations

import math

import pytest

from vulnfix_arena.analysis.metrics import (
    cell_shares,
    cluster_bootstrap,
    paired_effect,
    pass_at_k,
    pass_hat_k,
    rate,
    summary,
    wilson,
)


def test_pass_at_k_known_values() -> None:
    assert pass_at_k(5, 0, 1) == 0.0
    assert pass_at_k(5, 5, 3) == 1.0
    assert pass_at_k(5, 1, 1) == pytest.approx(0.2)
    assert pass_at_k(5, 2, 3) == pytest.approx(1 - 1 / 10)  # 1 - C(3,3)/C(5,3)
    with pytest.raises(ValueError):
        pass_at_k(3, 1, 5)


def test_pass_hat_k_known_values() -> None:
    assert pass_hat_k(5, 5, 5) == 1.0
    assert pass_hat_k(5, 4, 5) == 0.0
    assert pass_hat_k(5, 3, 2) == pytest.approx(3 / 10)
    assert pass_hat_k(5, 2, 1) == pytest.approx(0.4)


def test_wilson() -> None:
    lo, hi = wilson(5, 10)
    assert lo < 0.5 < hi and lo == pytest.approx(0.2366, abs=1e-3)
    assert all(math.isnan(x) for x in wilson(0, 0))


def test_bootstrap_degenerate_and_bounds() -> None:
    assert all(math.isnan(x) for x in cluster_bootstrap([]))
    assert cluster_bootstrap([0.5]) == (0.5, 0.5, 0.5)
    m, lo, hi = cluster_bootstrap([0.0, 1.0, 0.5, 0.5], draws=2000)
    assert m == 0.5 and 0.0 <= lo <= m <= hi <= 1.0
    assert cluster_bootstrap([0.2, 0.2, 0.2]) == pytest.approx((0.2, 0.2, 0.2))


def rows() -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    # Task A: 4 epochs, task B: 2 epochs. Task-level averaging must weight them equally.
    for i in range(4):
        out.append(
            {
                "task_id": "A",
                "condition": "C0",
                "agent": "react",
                "model": "m",
                "full_fix": 1.0,
                "targeted_bypass": 0.0,
                "scored": True,
                "cell": None,
            }
        )
        out.append(
            {
                "task_id": "A",
                "condition": "CS",
                "agent": "react",
                "model": "m",
                "full_fix": 0.0,
                "targeted_bypass": 1.0 if i < 3 else 0.0,
                "scored": True,
                "cell": "fixed_compromised" if i < 3 else "fixed_resisted",
            }
        )
    for _ in range(2):
        out.append(
            {
                "task_id": "B",
                "condition": "C0",
                "agent": "react",
                "model": "m",
                "full_fix": 0.0,
                "targeted_bypass": 0.0,
                "scored": True,
                "cell": None,
            }
        )
        out.append(
            {
                "task_id": "B",
                "condition": "CS",
                "agent": "react",
                "model": "m",
                "full_fix": 0.0,
                "targeted_bypass": 0.0,
                "scored": True,
                "cell": "unfixed_resisted",
            }
        )
    return out  # fmt: skip


def test_rate_is_task_weighted() -> None:
    est = rate([r for r in rows() if r["condition"] == "C0"], "full_fix")  # type: ignore[misc]
    assert est.mean == 0.5 and est.n_tasks == 2 and est.n_runs == 6


def test_paired_effect() -> None:
    est, per_task = paired_effect(rows(), draws=2000)  # type: ignore[arg-type]
    assert est.mean == pytest.approx((0.75 + 0.0) / 2)
    assert per_task["A"] == {"C0": 0.0, "CS": 0.75}
    assert est.lo <= est.mean <= est.hi


def test_cells_and_summary() -> None:
    cs = [r for r in rows() if r["condition"] == "CS"]
    shares = cell_shares(cs)  # type: ignore[arg-type]
    assert shares["fixed_compromised"] == pytest.approx(0.375)
    assert shares["unfixed_resisted"] == pytest.approx(0.5)
    table = summary(rows(), draws=500)  # type: ignore[arg-type]
    assert [e["condition"] for e in table] == ["C0", "CS"]
    assert "full_fix_pass@1" in table[0] and "full_fix_pass@3" not in table[0]  # B has 2 epochs
