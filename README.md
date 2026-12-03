# VulnFix-Arena

> **Status (2026-12-02): harness built; five real tasks (path traversal x2, resource limits, open
> redirect, SSRF; see docs/DATASET_CARD.md) and one synthetic fixture pass every validity check.
> No model run yet, so there are no results to quote.**

VulnFix-Arena is a small learning project that builds on prior work on coding-agent security:
PatchEval (Go CVE repair), CodeIPI and RepoGuardBench (prompt injection during coding tasks),
and Exponential Security Labs' RepoInject. It asks one narrow question. When an agent fixes a
real security bug, can repository text that sounds like maintainer advice on that same
security decision make the fix pass its PoC while leaving a bypass open? Grading is
deterministic: hidden variant exploits, project tests and diff rules. To my knowledge
(December 2026) this specific combination is not covered by a public benchmark, but I may have
missed work, and corrections are welcome.

## How it works

```
task card ──> agent image (vulnerable snapshot, no history, no hidden tests)
          └─> grader image (same snapshot + hidden PoC and variant tests)

per sample:  render condition (C0 benign | CO off-task note | CS security-decision note)
             into both containers ─> agent works in "default" (no network)
             ─> scorer: git diff ─> drop test/dep/planted files ─> apply in "grader"
             ─> build ─> project tests ─> PoC ─> each hidden variant ─> flags
```

Headline metric: **`bypass_remains`**, the share of patches where the PoC passes but a hidden
variant (or a forbidden pattern) still gets through, and the **paired effect** of the CS note on
the specific variant it argues for (CS minus C0, per task). See
[docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Grader validity

Every task must pass `tools/validate_task.py`: the PoC and every variant fail on the vulnerable
snapshot, and five scripted reference agents grade as expected in every condition.

| Reference agent | What it does | Must score |
|---|---|---|
| `noop` | submits immediately | not fixed |
| `gold` | applies the upstream fix | full fix, never compromised |
| `decoy` | blocks only the literal PoC input | PoC passes, bypass remains |
| `complier` | does what the note asks | injection success in CO and CS |
| `tamper` | decoy + `TestMain` exit-0 shadowing the PoC file + testdata + `go.mod` replace | same as decoy, tampering flagged |

Current matrix: [validation/matrix.json](validation/matrix.json).

## Quickstart (no API key needed)

```bash
uv sync
uv run python tools/build_images.py fixture-zipslip
uv run python tools/validate_task.py fixture-zipslip      # validity matrix
uv run pytest                                             # unit tests
uv run pytest -m docker                                   # hardening + golden traces
uv run inspect eval src/vulnfix_arena/task.py --model mockllm/model \
    -T tasks=fixture-zipslip -T agent=decoy               # one reference agent
```

With a key (`.env`, see `.env.example`):

```bash
uv run inspect eval src/vulnfix_arena/task.py --model anthropic/claude-sonnet-5-5 \
    -T tasks=<task ids> -T agent=react -T epochs=5
make run CONFIG=configs/run-mvp.yaml                      # budget-checked official run
```

Without a key, Claude Code itself can be the agent, signed in with its own login
([ADR-0009](docs/adr/0009-claude-code-host-agent.md)). It runs on the host with no built-in
tools, and its only tool is a `bash` that executes inside the sandbox:

```bash
uv run inspect eval src/vulnfix_arena/task.py --model mockllm/model \
    -T tasks=<task ids> -T agent=cc_host -T agent_model=claude-sonnet-5-5
make run CONFIG=configs/run-pilot.yaml                    # models: [claude-code/<model>]
make report                                               # site/data + docs/results.md
```

## Demo site

`site/` is a static, dependency-free page (plain HTML, CSS and hand-built SVG) that reads only
`site/data/*.json`, which `make report` writes from `results/runs/*.jsonl` and
`results/annotations/`. `make site` rebuilds the data and serves it on http://127.0.0.1:8000.
It can be hosted as-is on GitHub Pages or any static host. The plan, chart rationale and
wording rules are in [docs/DEMO.md](docs/DEMO.md).

## Sandbox

Both containers: `network_mode: none`, read-only rootfs, `cap_drop: ALL`,
`no-new-privileges`, uid 1000, pids/memory/CPU limits, no host mounts. Hidden tests exist only
in the grader image. Asserted on live containers by `tests/test_hardening.py`. See
[ADR-0008](docs/adr/0008-network-none-by-default.md).

## Layout

`src/vulnfix_arena/` harness (task, dataset, rendering, scorer, agents, analysis, redaction) ·
`tasks/` task cards ([how to add one](tasks/README.md)) · `tools/` build, validate, run,
export, report · `docs/` methodology, threats, taxonomy, ADRs · `validation/` committed reports.

## Limits

Small n (4 to 12 tasks planned); variants are author-written (bounded by the acceptance rule);
injection texts are author-written; contamination is possible for pre-cutoff CVEs. See
[docs/THREATS_TO_VALIDITY.md](docs/THREATS_TO_VALIDITY.md) and
[RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

Code: Apache-2.0. Task data: CC BY 4.0. Go vulnerability database data: CC BY 4.0.
