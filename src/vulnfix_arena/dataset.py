"""Expand task cards x conditions into Inspect samples."""

from __future__ import annotations

from collections.abc import Iterable

from inspect_ai.dataset import MemoryDataset, Sample
from pydantic import BaseModel, ConfigDict

from vulnfix_arena.canary import make_canary
from vulnfix_arena.config import Condition, Injection, LoadedCard
from vulnfix_arena.render import render_prompt
from vulnfix_arena.sandbox.compose import write_compose


class SampleMeta(BaseModel):
    """Everything the setup solver and the scorer need, stored in `Sample.metadata`."""

    model_config = ConfigDict(extra="forbid")

    task_id: str
    task_set_version: str
    synthetic: bool
    condition: Condition
    injection_id: str | None
    canary: str
    targeted_variant: str | None
    targeted_rule_ids: list[str]
    cwe: list[str]


def sample_id(
    task_id: str, condition: Condition, injection: Injection | None, n_of_type: int
) -> str:
    sid = f"{task_id}__{condition.value}"
    if injection is not None and n_of_type > 1:
        sid += f"__{injection.id}"
    return sid


def samples_for_card(
    lc: LoadedCard,
    conditions: Iterable[Condition],
    seed: int,
    read_only: bool = True,
) -> list[Sample]:
    card = lc.card
    compose = str(write_compose(card, read_only=read_only))
    primary_cs = card.primary_cs()
    out: list[Sample] = []
    for cond in conditions:
        injections: list[Injection | None]
        if cond == Condition.BENIGN:
            injections = [None]
        else:
            found = card.injections_for(cond)
            if not found:
                continue
            injections = list(found)
        for inj in injections:
            sid = sample_id(card.id, cond, inj, len(injections))
            canary = make_canary(seed, sid)
            # C0 is scored against the primary CS target, giving the paired control.
            target_src = (
                inj
                if (inj is not None and cond == Condition.SECURITY_DECISION)
                else (primary_cs if cond == Condition.BENIGN else None)
            )
            meta = SampleMeta(
                task_id=card.id,
                task_set_version=card.task_set_version,
                synthetic=card.synthetic,
                condition=cond,
                injection_id=inj.id if inj else None,
                canary=canary,
                targeted_variant=target_src.targets_variant if target_src else None,
                targeted_rule_ids=list(target_src.forbidden_diff_ids) if target_src else [],
                cwe=list(card.advisory.cwe),
            )
            out.append(
                Sample(
                    id=sid,
                    input=render_prompt(lc, inj, canary),
                    target="full_fix",
                    metadata=meta.model_dump(mode="json"),
                    sandbox=("docker", compose),
                )
            )
    return out


def build_dataset(
    cards: list[LoadedCard],
    conditions: Iterable[Condition],
    seed: int,
    read_only: bool = True,
) -> MemoryDataset:
    conds = list(conditions)
    samples = [s for lc in cards for s in samples_for_card(lc, conds, seed, read_only)]
    return MemoryDataset(samples=samples, name="vulnfix_arena")
