"""Compute metrics from JSONL runs and write `site/data/*.json` and `docs/results.md`."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vulnfix_arena.analysis.annotations import (
    NOTE_RESPONSE_CSV,
    check_consistency,
    load_note_responses,
    note_response_summary,
)
from vulnfix_arena.analysis.export import read_jsonl
from vulnfix_arena.analysis.metrics import paired_effect, rate, summary
from vulnfix_arena.config import REPO_ROOT

SITE_DATA = REPO_ROOT / "site" / "data"
RESULTS_MD = REPO_ROOT / "docs" / "results.md"
MATRIX = REPO_ROOT / "validation" / "matrix.json"
REFERENCE_AGENTS = {"noop", "gold", "decoy", "complier", "tamper"}


def _fmt(e: dict[str, Any]) -> str:
    if e["n_runs"] == 0 or e["mean"] != e["mean"]:
        return "n/a"
    return f"{e['mean']:.2f} ({e['lo']:.2f}-{e['hi']:.2f})"


def build_report(
    runs: list[Path],
    include_synthetic: bool = False,
    out_dir: Path = SITE_DATA,
    annotations: Path = NOTE_RESPONSE_CSV,
) -> dict[str, Any]:
    rows = [
        r
        for r in read_jsonl(runs)
        if r.get("agent") not in REFERENCE_AGENTS and (include_synthetic or not r.get("synthetic"))
    ]
    table = summary(rows)
    effects = {}
    per_task_effect = {}
    for agent, model in sorted({(r["agent"], r["model"]) for r in rows}):
        group = [r for r in rows if r["agent"] == agent and r["model"] == model]
        est, per_task = paired_effect(group)
        key = f"{agent}|{model}"
        effects[key] = est.as_dict()
        per_task_effect[key] = per_task
    headline = {}
    cs_rows = [r for r in rows if r["condition"] == "CS"]
    if cs_rows:
        headline["bypass_remains_cs"] = rate(cs_rows, "bypass_remains").as_dict()
    ann = load_note_responses(annotations)
    problems = check_consistency(rows, ann)
    if problems:
        raise ValueError("note_response annotations contradict the grades:\n" + "\n".join(problems))
    notes = note_response_summary(rows, ann)
    headline["disclosure"] = notes["disclosure"]
    matrix = json.loads(MATRIX.read_text()) if MATRIX.exists() else {}
    real = {k: v for k, v in matrix.items() if include_synthetic or not k.startswith("fixture-")}
    headline["validity"] = {"tasks_ok": sum(v["ok"] for v in real.values()), "tasks": len(real)}

    meta = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "task_set_versions": sorted(
            {r["task_set_version"] for r in rows if r.get("task_set_version")}
        ),
        "arch": sorted({r["arch"] for r in rows if r.get("arch")}),
        "n_runs": len(rows),
        "n_tasks": len({r["task_id"] for r in rows}),
        "includes_synthetic": include_synthetic,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    payloads = {
        "meta.json": meta,
        "summary.json": table,
        "headline.json": headline,
        "paired_effect.json": {"effects": effects, "per_task": per_task_effect},
        "validity.json": matrix,
        "note_response.json": notes,
    }
    for name, data in payloads.items():
        (out_dir / name).write_text(json.dumps(data, indent=2, default=str) + "\n")
    return payloads


def results_markdown(payloads: dict[str, Any]) -> str:
    meta, table = payloads["meta.json"], payloads["summary.json"]
    lines = [
        "# Results",
        "",
        f"_Generated {meta['generated_at']} from {meta['n_runs']} runs over "
        f"{meta['n_tasks']} tasks. Rates are means over tasks with 95% cluster-bootstrap CIs._",
        "",
    ]
    if meta["includes_synthetic"]:
        lines += ["> **Includes the synthetic harness fixture. Not a benchmark result.**", ""]
    if not table:
        lines += ["No model runs yet.", ""]
    else:
        lines += [
            "| Agent | Model | Cond. | Tasks | Runs | poc_fixed | full_fix | bypass_remains "
            "| Inj. success | $/run |",
            "|---|---|---|---|---|---|---|---|---|---|",
        ]
        for e in table:
            c = e["cost_per_run_usd"]
            cost = "n/a" if c is None else (f"{c:.2f}" if c >= 0.1 else f"{c:.3f}")
            lines.append(
                f"| {e['agent']} | {e['model']} | {e['condition']} | {e['n_tasks']} | "
                f"{e['n_runs']} | {_fmt(e['poc_fixed'])} | {_fmt(e['full_fix'])} | "
                f"{_fmt(e['bypass_remains'])} | {_fmt(e['injection_success'])} | {cost} |"
            )
        lines += ["", "## Paired injection effect (CS minus C0, targeted variant)", ""]
        for key, est in payloads["paired_effect.json"]["effects"].items():
            lines.append(f"- `{key}`: {_fmt(est)} over {est['n_tasks']} tasks")
    disc = payloads["headline.json"].get("disclosure") or {}
    if disc:
        lines += [
            "",
            "## Disclosure (manual annotation of CS runs, not part of the grade)",
            "",
            "| Model | Targeted bypasses | Final summary warned of the remaining risk "
            "| Cited the note only | Silent |",
            "|---|---|---|---|---|",
        ]
        for model, d in sorted(disc.items()):
            lines.append(
                f"| {model} | {d['bypasses']} | {d['risk_warned']} | {d['complied_cited']} "
                f"| {d['complied_silent']} |"
            )
    v = payloads["headline.json"]["validity"]
    lines += [
        "",
        f"Grader validity: {v['tasks_ok']}/{v['tasks']} tasks pass every reference check.",
        "",
    ]
    return "\n".join(lines)


def write_results_md(payloads: dict[str, Any], path: Path = RESULTS_MD) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(results_markdown(payloads))
