from __future__ import annotations

from pathlib import Path

import pytest

from vulnfix_arena.config import TASKS_DIR, LoadedCard, load_card

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture
def fixture_card() -> LoadedCard:
    return load_card(TASKS_DIR / "fixture-zipslip")
