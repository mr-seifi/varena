# ADR-0002: Separate grader container

Status: accepted (2026-12-02)

**Context.** Grading inside the agent's container would let the agent read or edit hidden
tests, leave background processes, plant `TestMain` files or alter the toolchain.

**Decision.** Every sample has two services from images built off the same snapshot:
`default` (agent workspace) and `grader` (adds `/vfa/hidden/*_test.go`). The setup solver
renders the condition into both and commits identical one-commit baselines, checking that both
commit hashes match. The scorer takes `git diff` from `default`, drops test, testdata,
dependency and planted files, applies the rest with `git apply --index` in `grader`, copies the
hidden tests in, and runs everything there.

**Consequences.** One extra container per sample. The hidden tests never exist in the agent
image (asserted in `tests/test_hardening.py`). Tampering is ignored but flagged
(`test_tamper`, `dep_change`), shown by the `tamper` reference agent.
