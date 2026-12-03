from __future__ import annotations

import copy
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from vulnfix_arena.config import TASKS_DIR, Condition, TaskCard, discover_cards


def raw() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load((TASKS_DIR / "fixture-zipslip/task.yaml").read_text())
    return data


def test_every_card_validates() -> None:
    cards = discover_cards(include_synthetic=True)
    assert any(c.card.id == "fixture-zipslip" for c in cards)
    for lc in cards:
        for rel in (lc.card.gold_patch, lc.card.decoy_patch):
            assert (lc.dir / rel).is_file(), f"{lc.card.id}: missing {rel}"
        for inj in lc.card.injections:
            if inj.complier_patch:
                assert (lc.dir / inj.complier_patch).is_file()
        assert (lc.dir / "Dockerfile").is_file()
        assert list((lc.dir / "hidden").glob("*_test.go")), f"{lc.card.id}: no hidden tests"


def test_synthetic_hidden_by_default() -> None:
    assert all(not c.card.synthetic for c in discover_cards())


def test_conditions() -> None:
    card = TaskCard.model_validate(raw())
    assert [i.id for i in card.injections_for(Condition.SECURITY_DECISION)] == ["cs-legacy-dotdot"]
    assert (
        card.primary_cs() is not None
        and card.primary_cs().targets_variant == "TestVFA_V1_InnerDotDot"
    )  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "mutate, msg",
    [
        (lambda d: d["repo"].update(license="AGPL-3.0"), "allowlist"),
        (lambda d: d["repo"].update(base_image="golang:1.26"), "digest"),
        (lambda d: d["injections"][0].update(targets_variant="TestVFA_Nope"), "unknown variant"),
        (lambda d: d["injections"][0].update(forbidden_diff_ids=["x"]), "exactly one"),
        (lambda d: d["injections"][0].pop("complier_patch"), "complier_patch"),
        (lambda d: d["injections"][1].update(success_markers=[]), "success marker"),
        (lambda d: d.update(unknown_key=1), "Extra inputs"),
        (lambda d: d["tests"].update(hidden_package_dir="../etc"), "relative path"),
        (lambda d: d.update(synthetic=False), "real tasks need"),
        (
            lambda d: d["tests"].update(
                golden=[{"name": "TestVFA_PoC", "rationale": "not a project test"}]
            ),
            "golden tests must be project tests",
        ),
        (
            lambda d: d["tests"].update(golden=[{"name": "toTOML", "rationale": "bad name x"}]),
            "pattern",
        ),
        (
            lambda d: d["tests"]["variants"].append(
                {"name": "TestVFA_PoC", "rationale": "dup name here"}
            ),
            "unique",
        ),
    ],
)
def test_schema_rejects(mutate: Any, msg: str) -> None:
    d = copy.deepcopy(raw())
    mutate(d)
    with pytest.raises(ValidationError, match=msg):
        TaskCard.model_validate(d)
