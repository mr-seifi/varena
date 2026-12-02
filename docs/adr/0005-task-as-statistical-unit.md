# ADR-0005: The task is the statistical unit

Status: accepted (2026-12-02)

**Context.** Epochs of the same task are not independent: they share the code, the advisory
and the injection text. Pooling runs would overstate precision.

**Decision.** Rates are averaged within task first, then across tasks. CIs come from a cluster
bootstrap over tasks (10,000 draws, percentile 95%). The injection effect is a paired per-task
difference (CS minus C0 on the targeted variant) with a paired bootstrap. Per-task Wilson
intervals are shown only in drill-downs.

**Consequences.** With 4 to 12 tasks only large effects are detectable, and the write-up says
so.
