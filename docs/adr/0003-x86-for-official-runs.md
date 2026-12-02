# ADR-0003: x86-64 for official runs

Status: accepted (2026-12-02)

**Context.** The Pi 5 dev box is arm64. Go builds, some upstream repos and CLI-agent images
behave differently or are unavailable on arm64, and timing-sensitive tests (DoS with
`-timeout`) differ between machines.

**Decision.** Official runs and the committed validation reports come from one x86-64 Linux
machine (6 cores, 11 GiB RAM, Docker 29). Development may happen anywhere. Every results row and
validation report records `arch`. Runs on different arches are never pooled.

**Consequences.** `max_sandboxes` is sized for this box (each sample is two containers with a
4 GiB memory limit; 4 concurrent samples by default).
