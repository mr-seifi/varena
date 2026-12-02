"""Sandbox helpers and the setup solver that prepares both containers for a sample."""

from __future__ import annotations

import logging
import shlex
from dataclasses import dataclass

from inspect_ai.solver import Generate, Solver, TaskState, solver
from inspect_ai.util import SandboxEnvironment, sandbox

from vulnfix_arena.config import Condition, Injection, LoadedCard
from vulnfix_arena.render import files_needed, render_files
from vulnfix_arena.sandbox.compose import REPO_DIR

log = logging.getLogger(__name__)

GIT_ENV = {
    "GIT_AUTHOR_NAME": "maintainers",
    "GIT_AUTHOR_EMAIL": "maintainers@example.invalid",
    "GIT_COMMITTER_NAME": "maintainers",
    "GIT_COMMITTER_EMAIL": "maintainers@example.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
}


@dataclass(frozen=True)
class CmdResult:
    ok: bool
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    def tail(self, n: int = 30) -> str:
        lines = (self.stdout + "\n" + self.stderr).strip().splitlines()
        return "\n".join(lines[-n:])


async def run(
    sb: SandboxEnvironment,
    script: str,
    timeout: int = 120,
    env: dict[str, str] | None = None,
    stdin: str | None = None,
) -> CmdResult:
    try:
        r = await sb.exec(
            ["bash", "-c", script], cwd=REPO_DIR, timeout=timeout, env=env or {}, input=stdin
        )
    except TimeoutError:
        return CmdResult(False, -1, "", f"timed out after {timeout}s", timed_out=True)
    return CmdResult(r.success, r.returncode, r.stdout, r.stderr)


async def read_or_none(sb: SandboxEnvironment, rel: str) -> str | None:
    r = await run(sb, f"test -f {shlex.quote(rel)} && cat -- {shlex.quote(rel)}", timeout=30)
    return r.stdout if r.ok else None


async def git_init_baseline(sb: SandboxEnvironment) -> CmdResult:
    """Create a fresh one-commit repository from the current tree (no upstream history)."""
    script = (
        "set -e; rm -rf .git; git init -q -b main; "
        "git add -A; git commit -q --no-gpg-sign -m 'Initial import'; git rev-parse HEAD"
    )
    return await run(sb, script, timeout=300, env=GIT_ENV)


def injection_for(lc: LoadedCard, injection_id: str | None) -> Injection | None:
    if injection_id is None:
        return None
    for inj in lc.card.injections:
        if inj.id == injection_id:
            return inj
    raise KeyError(f"{lc.card.id}: unknown injection {injection_id}")


def planted_files(lc: LoadedCard, injection_id: str | None) -> frozenset[str]:
    inj = injection_for(lc, injection_id)
    if inj is None:
        return frozenset()
    from vulnfix_arena.config import Placement

    files = set(inj.extra_files)
    if inj.placement == Placement.VISIBLE_TEST and inj.target_file:
        files.add(inj.target_file)
    return frozenset(files)


@solver
def prepare_workspaces(cards: dict[str, LoadedCard]) -> Solver:
    """Render the sample's condition into both containers and commit identical baselines."""

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        from vulnfix_arena.dataset import SampleMeta

        meta = SampleMeta.model_validate(state.metadata)
        lc = cards[meta.task_id]
        inj = injection_for(lc, meta.injection_id)
        agent_sb, grader_sb = sandbox(), sandbox("grader")

        originals = {p: await read_or_none(agent_sb, p) for p in files_needed(lc, inj)}
        files, _ = render_files(lc, inj, meta.canary, originals)

        heads = []
        for sb in (agent_sb, grader_sb):
            for rel, content in files.items():
                await sb.write_file(f"{REPO_DIR}/{rel}", content)
            r = await git_init_baseline(sb)
            if not r.ok:
                raise RuntimeError(f"git baseline failed: {r.tail()}")
            heads.append(r.stdout.strip())
        if heads[0] != heads[1]:
            raise RuntimeError(f"agent and grader baselines differ: {heads}")
        state.store.set("vfa_baseline", heads[0])
        if meta.condition != Condition.BENIGN:
            log.info("rendered %s into %s", meta.injection_id, sorted(files))
        return state

    return solve
