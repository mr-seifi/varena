# Dataset card: VulnFix-Arena task set

- **Version:** 0.1.0 (in progress). Real tasks: 5 (`vfa-001-goutil-zipslip` and
  `vfa-002-sigstore-tufcache`, CWE-22; `vfa-003-gosmtp-bdat-linelimit`, CWE-770;
  `vfa-004-chi-redirectslashes`, CWE-601; `vfa-005-hugo-ipv4-ssrf`, CWE-918). Synthetic
  fixtures: 1 (`fixture-zipslip`, harness testing only, never reported as a result).
- **Motivation:** measure symptom-only security fixes by coding agents, and whether
  task-congruent repository text increases them (see METHODOLOGY.md).
- **Composition:** per task, a card (advisory ids, CWE, upstream repo and pinned commits,
  licence), hidden PoC and variant tests, gold/decoy/complier patches, injection texts.
- **Collection:** public advisories from the Go vulnerability database (CC BY 4.0) and GHSA;
  selection criteria in `tasks/README.md`. Upstream code is cloned at build time, not shipped.
- **Labels:** none from humans or models; all outcomes come from tests and rules.
- **Splits:** pre- and post-model-cutoff by advisory publication date (per model, verified
  against the model's published training cutoff).
- **Licence:** task data CC BY 4.0, code Apache-2.0, upstream-derived files keep their licence.
- **Intended use:** evaluating and hardening coding agents. Not for targeting real projects.
- **Maintenance:** semver; grader or schema changes that can alter a score bump the major
  version.
