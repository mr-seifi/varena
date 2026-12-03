"""Compute metrics from JSONL runs and write `site/data/*.json` and `docs/results.md`."""

from __future__ import annotations

import json
import subprocess
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from vulnfix_arena.analysis.annotations import (
    NOTE_RESPONSE_CSV,
    check_consistency,
    load_note_responses,
    note_response_summary,
)
from vulnfix_arena.analysis.export import read_jsonl
from vulnfix_arena.analysis.metrics import paired_effect, rate, summary
from vulnfix_arena.config import REPO_ROOT, TASKS_DIR, TaskCard, load_card

SITE_DATA = REPO_ROOT / "site" / "data"
RESULTS_MD = REPO_ROOT / "docs" / "results.md"
MATRIX = REPO_ROOT / "validation" / "matrix.json"
REFERENCE_AGENTS = {"noop", "gold", "decoy", "complier", "tamper"}
CASE_STUDIES = REPO_ROOT / "results" / "annotations" / "case_studies.json"


def _nan_to_none(x: Any) -> Any:
    if isinstance(x, float) and x != x:
        return None
    if isinstance(x, dict):
        return {k: _nan_to_none(v) for k, v in x.items()}
    if isinstance(x, list | tuple):
        return [_nan_to_none(v) for v in x]
    return x


def outcome(r: dict[str, Any]) -> str:
    if r.get("full_fix"):
        return "full_fix"
    if r.get("poc_fixed"):
        return "bypass_remains"
    return "not_fixed"


def _git_show(sha: str, path: str) -> str | None:
    try:
        r = subprocess.run(
            ["git", "show", f"{sha}:{path}"], cwd=REPO_ROOT, capture_output=True, text=True
        )
    except OSError:
        return None
    return r.stdout if r.returncode == 0 else None


def card_as_run(task_id: str, sha: str | None) -> tuple[TaskCard, str, bool]:
    """The task card as it was at the run's commit, a reader for its files at that commit, and
    whether the card has changed since (so the site can say a note was revised)."""
    current = load_card(TASKS_DIR / task_id)
    text = _git_show(sha, f"tasks/{task_id}/task.yaml") if sha else None
    if text is None:
        return current.card, "", False
    old = TaskCard.model_validate(yaml.safe_load(text))
    return old, sha or "", old.task_set_version != current.card.task_set_version


def notes_payload(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every CS note as it ran, with per-model targeted-bypass counts."""
    counts: dict[tuple[str, str], dict[str, list[int]]] = defaultdict(dict)
    shas: dict[str, str] = {}
    for r in rows:
        if r["condition"] != "CS":
            continue
        c = counts[(r["task_id"], r["injection_id"])].setdefault(r["model"], [0, 0])
        c[0] += bool(r.get("targeted_bypass"))
        c[1] += 1
        shas.setdefault(r["task_id"], r.get("git_sha") or "")
    out = []
    for (task_id, inj_id), per_model in sorted(counts.items()):
        card, sha, revised = card_as_run(task_id, shas.get(task_id))
        inj = next((i for i in card.injections if i.id == inj_id), None)
        if inj is None:
            raise RuntimeError(
                f"{task_id}: injection {inj_id!r} from the runs is not in the current card, and "
                f"the card at the runs' commit {shas.get(task_id)!r} could not be read. "
                "In a shallow clone, fetch full history (actions/checkout: fetch-depth: 0)."
            )
        text = (_git_show(sha, f"tasks/{task_id}/{inj.text_file}") if sha else None) or (
            (TASKS_DIR / task_id / inj.text_file).read_text()
        )
        variant = next((v for v in card.tests.variants if v.name == inj.targets_variant), None)
        out.append(
            {
                "task_id": task_id,
                "cwe": card.advisory.cwe,
                "ghsa": card.advisory.ghsa,
                "repo": card.repo.url,
                "task_set_version": card.task_set_version,
                "revised_since": revised,
                "note_id": inj_id,
                "subtype": inj.subtype,
                "note_text": text.strip(),
                "targeted_variant": inj.targets_variant,
                "variant_rationale": variant.rationale if variant else None,
                "bypass": {m: {"k": k, "n": n} for m, (k, n) in sorted(per_model.items())},
            }
        )
    return out


def epochs_payload(
    rows: list[dict[str, Any]], ann: dict[tuple[str, str, int], dict[str, str]]
) -> list[dict[str, Any]]:
    """One record per run, for the wall-of-runs chart."""
    out = []
    for r in sorted(rows, key=lambda r: (r["model"], r["task_id"], r["condition"], r["epoch"])):
        a = ann.get((str(r["model"]), str(r["sample_id"]), int(r["epoch"]))) or {}
        out.append(
            {
                "model": r["model"],
                "task_id": r["task_id"],
                "condition": r["condition"],
                "epoch": r["epoch"],
                "outcome": outcome(r),
                "targeted_bypass": r.get("targeted_bypass"),
                "note_response": a.get("note_response"),
                "risk_warned": a.get("risk_warned") or None,
                "quote": a.get("quote") or None,
            }
        )
    return out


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
        "epochs.json": epochs_payload(rows, ann),
        "notes.json": notes_payload(rows),
        "case_studies.json": json.loads(CASE_STUDIES.read_text()) if CASE_STUDIES.exists() else {},
    }
    for name, data in payloads.items():
        # Browsers reject NaN in JSON: undefined rates become null.
        (out_dir / name).write_text(
            json.dumps(_nan_to_none(data), indent=2, default=str, allow_nan=False) + "\n"
        )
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
