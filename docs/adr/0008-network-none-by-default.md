# ADR-0008: No network by default

Status: accepted for `react()` and reference agents (2026-12-02); open for CLI agents

**Decision.** Both services run with `network_mode: none`, read-only rootfs, `cap_drop: ALL`,
`no-new-privileges`, uid 1000, `pids_limit` 512, 4 GiB memory, 2 CPUs, `init`. The repo and the
Go build cache are named volumes seeded from the image; `/tmp` is a tmpfs mounted `exec`
because `go test` runs the binaries it builds there. Asserted by `tests/test_hardening.py`.

**Spike results (2026-12-02).**
- Two-service compose with `network_mode: none` and read-only rootfs works with Inspect
  0.3.294, and `sandbox("grader")` selects the second service.
- Docker mounts tmpfs `noexec` by default, which broke `go test` (`permission denied` on the
  test binary). Fixed with the `exec` mount option. The grader failed closed, as intended.
- Inspect's `bash` tool runs a login shell and Debian's `/etc/profile` resets `PATH`, hiding
  `/usr/local/go/bin`. Images add `/etc/profile.d/go.sh`.
- Not yet tested: `inspect_swe.claude_code` under this compose (it installs itself into the
  container and talks to the host through the sandbox agent bridge). If it needs a writable
  rootfs or a network, the exception is recorded here and applies to CLI-agent samples only.
