"""Register model prices from `configs/models.yaml` so Inspect's `cost_limit` works."""

from __future__ import annotations

from pathlib import Path

import yaml
from inspect_ai.model import ModelCost, set_model_cost

from vulnfix_arena.config import REPO_ROOT

MODELS_FILE = REPO_ROOT / "configs" / "models.yaml"


def load_model_costs(path: Path = MODELS_FILE) -> dict[str, ModelCost]:
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text()) or {}
    return {name: ModelCost(**cost) for name, cost in (data.get("models") or {}).items()}


def register_model_costs(path: Path = MODELS_FILE) -> list[str]:
    costs = load_model_costs(path)
    for name, cost in costs.items():
        set_model_cost(name, cost)
    return sorted(costs)
