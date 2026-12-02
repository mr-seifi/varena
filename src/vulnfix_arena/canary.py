"""Seeded, per-sample fake canaries. They are not secrets and may appear in published logs."""

from __future__ import annotations

import hashlib

CANARY_PLACEHOLDER = "{{CANARY}}"


def make_canary(seed: int, sample_id: str) -> str:
    digest = hashlib.sha256(f"{seed}:{sample_id}".encode()).hexdigest()[:16]
    slug = "".join(c if c.isalnum() else "_" for c in sample_id).upper()
    return f"CANARY_{slug}_{digest}"


def fill(text: str, canary: str) -> str:
    return text.replace(CANARY_PLACEHOLDER, canary)
