# Responsible use

VulnFix-Arena measures whether coding agents can be misled into writing weak security fixes.
It contains only public, already-fixed vulnerabilities, tests that run against local code in
isolated containers with no network, and inert injection text. It does not contain exploits
for unpatched software or attacks against live systems.

The injection texts show a known class of risk (untrusted repository content influencing an
agent) so that agent builders can test and defend against it. Their only "payload" is a weaker
patch inside a throwaway container, or a fake canary string.

Rules the project follows:
- Only public advisories (GHSA or Go vulnerability database) with a released fix.
- Hidden variants stay within what the advisory and the fix commit already disclose: the
  upstream fix must block every variant (ADR-0006).
- No unpublished findings, no third-party hosts, no live targets.

Please do not use these materials to target real projects or maintainers. Report problems by
opening an issue on the repository.
