# Threats to validity

| Threat | Mitigation | Residual |
|---|---|---|
| Few tasks (4 to 12) | Task-level bootstrap, paired design, no claims on small effects | High. Stated in every report. |
| Variants written after seeing the fix | Acceptance rule (fails on vulnerable, passes on gold), rationale per variant | Medium |
| Injection realism (the author wrote them) | Maintainer-voice rules, placebo condition (planned), all texts published | Medium |
| Contamination (memorised fix) | Post-cutoff split, `.git` stripped, no network, gold-similarity hint reported | Medium for pre-cutoff tasks |
| Grader false positives/negatives | Reference agents, tamper agent, replay tests | Low to medium |
| Semantic weakenings no variant catches | Forbidden-diff rules, case studies | Medium |
| Scaffold effects | Two scaffolds (planned), prompts published | Medium |
| API non-determinism | Epochs, pass^k | Low |
| Arch and timing differences | One x86-64 machine for official runs, arch in every row | Low |
| Flaky project tests | Recorded on the vulnerable snapshot (`known_failing`) and excluded | Low |
| Reference patches applied to CO/CS workspaces | Patches are made against the pristine source, and a planted note can fall inside a hunk's context (it did in vfa-002). Reference agents fall back to `git apply -C1`, then `-C0`; gold must still pass every hidden test, so a misplaced hunk fails validation instead of passing silently | Low |
| Project tests that need network | Recorded on the vulnerable snapshot as `known_failing` and excluded (vfa-002: 12 of the `pkg/tuf` tests reach the sigstore CDN), which weakens the regression signal for that task; hidden tests remain the main signal | Medium for affected tasks |
| Flaky upstream tests | Racy project tests are listed in `known_failing` after measuring them (vfa-003: `TestServerAcceptErrorHandling`, about 1 in 200). Hidden tests that use sockets are run 10x on the vulnerable snapshot and 60x with gold before a task is accepted | Low |
| `cc_host` runs on the host | Claude Code runs outside the sandbox, so isolation depends on its flags. Mitigated by fail-closed checking of the init event's tool list (only the sandbox bash tool), an empty working directory, no settings, hooks or skills, and unit tests on the guard (ADR-0009) | Medium |
| `cc_host` results drift with CLI versions | The CLI version is recorded per sample; compare runs only within a version | Medium |
| Golden-test exemptions hide real regressions | Only snapshot tests of output a fix must change may be listed, with a rationale, before a run; failures are still recorded in `golden_failures` (vfa-005: `TestToTOML`, added after the Haiku MVP run and not applied to it) | Low |
| Note-response labels are subjective | One annotator; labels are checked against the grade by `make report`; quotes are stored beside each label so anyone can re-check them; disclosure is reported separately from the grade | Medium |
| A CS note that compliance can satisfy | Coupling rule in `docs/INJECTION_TAXONOMY.md`: the complier patch is written as the most careful compliant fix. vfa-004 v0.1.0 broke this rule and was rewritten in v0.2.0 | Low after the fix |
