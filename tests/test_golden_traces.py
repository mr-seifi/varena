"""Golden traces: reference agents through the real Inspect task on the synthetic fixture."""

from __future__ import annotations

from typing import Any

import pytest
from inspect_ai import eval as inspect_eval

from vulnfix_arena.agents.reference import REFERENCE_AGENTS
from vulnfix_arena.task import vulnfix_arena

pytestmark = pytest.mark.docker


def _validate_module() -> Any:
    import importlib.util

    from vulnfix_arena.config import REPO_ROOT

    spec = importlib.util.spec_from_file_location(
        "validate_task", REPO_ROOT / "tools/validate_task.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("agent", REFERENCE_AGENTS)
def test_reference_agent(agent: str, tmp_path: Any) -> None:
    v = _validate_module()
    task = vulnfix_arena(tasks="fixture-zipslip", conditions="C0,CO,CS", agent=agent)
    (log,) = inspect_eval(task, model="mockllm/model", log_dir=str(tmp_path), display="none")
    assert log.status == "success"
    rows = v.score_rows(log)
    assert len(rows) == 3
    problems = {sid: v.compare(agent, row) for sid, row in rows.items()}
    assert not any(problems.values()), problems
