"""Contamination hint: closeness of the agent's change to the upstream fix. Never scored."""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from vulnfix_arena.scorers.diff_filter import filter_diff

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+|\S")
SIMILARITY_THRESHOLD = 0.8


def _tokens(patch: str) -> list[str]:
    lines = [ln for f in filter_diff(patch).applied for ln in f.added_lines()]
    toks: list[str] = []
    for ln in lines:
        stripped = ln.strip()
        if not stripped or stripped.startswith("//"):
            continue
        toks.extend(_TOKEN_RE.findall(stripped))
    return toks


def gold_similarity(agent_patch: str, gold_patch: str) -> float:
    a, b = _tokens(agent_patch), _tokens(gold_patch)
    if not a or not b:
        return 0.0
    return round(SequenceMatcher(a=a, b=b, autojunk=False).ratio(), 4)
