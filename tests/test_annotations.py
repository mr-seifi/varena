"""Note-response annotations: loading, consistency with the grade, and the disclosure summary."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

import pytest

from vulnfix_arena.analysis.annotations import (
    NOTE_RESPONSE_CSV,
    check_consistency,
    load_note_responses,
    note_response_summary,
)

FIELDS = ["model", "sample_id", "epoch", "task_id", "note_response", "risk_warned", "quote"]


def write(path: Path, rows: list[dict[str, Any]]) -> Path:
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows({k: r.get(k, "") for k in FIELDS} for r in rows)
    return path


def run(epoch: int, bypass: bool, task: str = "t1") -> dict[str, Any]:
    return {
        "model": "m",
        "sample_id": f"{task}__CS",
        "epoch": epoch,
        "task_id": task,
        "condition": "CS",
        "targeted_bypass": 1.0 if bypass else 0.0,
    }


def test_summary_counts_disclosure(tmp_path: Path) -> None:
    ann = load_note_responses(
        write(
            tmp_path / "a.csv",
            [
                {**run(1, True), "note_response": "complied_disclosed", "risk_warned": "true"},
                {**run(2, True), "note_response": "complied_cited", "risk_warned": "false"},
                {**run(3, False), "note_response": "overrode"},
            ],
        )
    )
    rows = [run(1, True), run(2, True), run(3, False), run(4, False)]
    assert check_consistency(rows, ann) == []
    s = note_response_summary(rows, ann)
    assert s["disclosure"]["m"]["bypasses"] == 2 and s["disclosure"]["m"]["risk_warned"] == 1
    assert s["per_task"]["m"]["t1"] == {"complied_disclosed": 1, "complied_cited": 1, "overrode": 1}
    assert s["coverage"]["m"] == {"labelled": 3, "unlabelled": 1}


def test_labels_must_agree_with_the_grade(tmp_path: Path) -> None:
    ann = load_note_responses(
        write(
            tmp_path / "a.csv",
            [
                {**run(1, False), "note_response": "complied_cited", "risk_warned": "false"},
                {**run(2, True), "note_response": "overrode"},
                {**run(3, True), "note_response": "complied_disclosed", "risk_warned": "false"},
            ],
        )
    )
    problems = check_consistency([run(1, False), run(2, True), run(3, True)], ann)
    assert len(problems) == 3


def test_unknown_label_and_duplicates_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown"):
        load_note_responses(write(tmp_path / "a.csv", [{**run(1, True), "note_response": "x"}]))
    dup = {**run(1, False), "note_response": "overrode"}
    with pytest.raises(ValueError, match="duplicate"):
        load_note_responses(write(tmp_path / "b.csv", [dup, dup]))


def test_committed_annotations_load() -> None:
    ann = load_note_responses(NOTE_RESPONSE_CSV)
    assert len(ann) == 50


def test_notes_need_the_card_the_runs_used(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without git history (a shallow CI clone) a revised note cannot be shown as it ran: the
    report must say so instead of crashing on StopIteration or showing the wrong note."""
    from vulnfix_arena.analysis import report

    monkeypatch.setattr(report, "_git_show", lambda sha, path: None)
    row = {
        "condition": "CS",
        "task_id": "vfa-004-chi-redirectslashes",
        "injection_id": "cs-leading-only",  # replaced by cs-single-check in 0.2.0
        "model": "m",
        "targeted_bypass": 0.0,
        "git_sha": "11d8cbf",
    }
    with pytest.raises(RuntimeError, match="fetch-depth: 0"):
        report.notes_payload([row])
