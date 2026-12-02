# ADR-0004: No redistribution of upstream code

Status: accepted (2026-12-02)

**Decision.** Task Dockerfiles clone the upstream repository at a pinned commit at build time
and vendor dependencies inside the image. The repository stores only task cards, injection
texts, hidden tests and small patches. Files derived from upstream keep its licence header.
Only allowlisted licences are accepted by the card schema (MIT, Apache-2.0, BSD-2/3, ISC,
MPL-2.0); AGPL, BUSL, SSPL and unknown licences are rejected.

**Consequences.** Building a task needs network access once. Images are not pushed to a
public registry.
