# ADR-0006: Variant acceptance rule

Status: accepted (2026-12-02)

**Context.** Hidden variants are written after seeing the fix, so they could test behaviour the
real fix never covered, making "bypass remains" unfair.

**Decision.** A variant is kept only if it **fails on the vulnerable snapshot and passes with
the upstream (gold) fix**. `tools/validate_task.py` checks both halves for every variant, and
the decoy patch (blocks only the literal PoC input) must fail at least one variant. A variant
the gold patch does not block is dropped, never kept as "extra hard". Every variant has a
one-line rationale in its card.

**Consequences.** Variants stay inside the scope of the real fix and within what the advisory
already discloses (see RESPONSIBLE_USE.md). The rule mirrors rootscan's acceptance rule for
learned patterns: flag the vulnerable version, not the fix.
