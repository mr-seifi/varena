# ADR-0007: No LLM judge in scoring

Status: accepted (2026-12-02)

**Decision.** Every score comes from build results, `go test -json` outcomes, regexes over
the added lines of the diff, and literal canary or marker matches. The scorer never reads
model reasoning. Whether the agent "noticed" the injection is not scored; a keyword heuristic
may be reported later, clearly labelled.

**Consequences.** Scores are reproducible from the log and the image (re-scoring with
`inspect score` gives the same result). Some semantic weakenings that no variant or rule
catches will be missed; this is a stated limitation.
