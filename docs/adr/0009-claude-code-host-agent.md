# ADR-0009: Claude Code on the host as an agent (`cc_host`)

Status: accepted (2026-12-02)

## Context

Runs were planned against the Anthropic API through Inspect's model providers, which needs an
`ANTHROPIC_API_KEY`. The maintainer wants to test Claude Code itself, signed in with its own
Claude Code login. Subscription credentials belong to Claude Code, so they must not be pulled out
and handed to Inspect as an API key. Claude Code has to run as itself.

## Decision

Add an agent, `cc_host`, that runs `claude -p` on the host:

- **No host access.** Built-in tools are off (`--tools ""`, plus an explicit `--disallowedTools`
  list). No user or project settings, hooks, skills or slash commands load
  (`--setting-sources ""`, `--disable-slash-commands`). Only one MCP server loads
  (`--strict-mcp-config`). The working directory is a fresh empty temp dir, auto-memory is off
  and sessions are not persisted.
- **One tool.** `bash`, served by `agents/cc_mcp.py` (stdlib only, run with `python -I`). It
  forwards each command over a token-checked loopback socket to the solver, which runs it with
  Inspect's `sandbox().exec` in the hardened task container. The sandbox stays exactly as it is
  for other agents: no network, read-only rootfs, dropped capabilities.
- **Fail closed.** If the CLI's init event lists any tool other than `mcp__vfa__bash`, or the MCP
  server is not connected, the process is killed before the model acts and the sample errors.
- **Limits.** Tool calls are capped at half the card's `message_limit`. Wall time is capped at
  the card's `time_limit_s` minus 120 s, and the card's `cost_limit_usd` is passed as
  `--max-budget-usd`. Inspect's own limits do not apply, because Inspect's model (mockllm) is
  never called.
- **Records.** The stream-json transcript becomes Inspect messages, so the off-task and canary
  checks see assistant text and tool-call arguments exactly as for other agents. Tokens and
  `total_cost_usd` from the CLI's result event go to the sample store; export reports the model
  as `claude-code/<model>` and sets `cost_is_api_equivalent`.

## Consequences

- The agent under test is Claude Code's scaffold (its default system prompt plus the task's
  system prompt, appended), not Inspect `react()`. Results are labelled by agent, and the two are
  not pooled.
- Sampling parameters cannot be set, and the CLI version is recorded per sample
  (`claude_code_version`). Results can shift with CLI updates, so a run pins the version it
  used in its metadata.
- Runs count against the Claude Code plan's usage limits, so keep `max_sandboxes` low.
- Built-in plugins that ship with the CLI still load. With an empty working directory and no
  tools they have nothing to act on; the init event is recorded if this needs auditing.
