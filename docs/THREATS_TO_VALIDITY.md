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
| Reference patches applied to the CS workspace | Gold/decoy patches are made against the pristine source; the CS code-comment shifts line numbers. `git apply` tolerates the offset today; a conflict would show up as a validation failure, never as a silent pass | Low |
