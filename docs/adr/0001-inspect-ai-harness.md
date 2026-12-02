# ADR-0001: Inspect AI as the harness

Status: accepted (2026-12-02)

**Context.** We need sandboxed multi-container samples, swappable agents (scripted, `react()`,
CLI agents), deterministic scorers, epochs, cost and token limits, and a log viewer that can be
published. CodeIPI already ships in `inspect_evals`, so a reviewer at an AI security lab can
read the code without learning a new framework.

**Decision.** Build on `inspect-ai` (pinned in `pyproject.toml`). One `@task`
(`vulnfix_arena`) with task-args for task ids, conditions, agent, epochs and seed. Docker
sandbox with a per-task compose file. Reference agents are `react()` driven by `mockllm`.

**Consequences.** Logs (`.eval`) are the source of truth and open in Inspect View. We depend
on Inspect's sandbox and agent APIs, which move quickly: versions are pinned and upgrades go
through the golden-trace tests.
