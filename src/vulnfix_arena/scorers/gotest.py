"""Build `go test -json` commands and parse their output."""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Literal

Outcome = Literal["pass", "fail", "skip", "missing"]


@dataclass
class GoTestResult:
    tests: dict[str, Outcome] = field(default_factory=dict)
    """Outcome per test (including subtests as `TestX/sub`)."""
    failed_packages: set[str] = field(default_factory=set)
    build_failed: bool = False
    timed_out: bool = False
    output_tail: str = ""

    def outcome(self, name: str) -> Outcome:
        return self.tests.get(name, "missing")

    def passed(self, name: str) -> bool:
        """A test passes only if it ran and passed. Missing, skipped or timed out is a fail."""
        return not self.timed_out and self.outcome(name) == "pass"

    def failures(self, ignore: frozenset[str] = frozenset()) -> list[str]:
        out = []
        for name, oc in self.tests.items():
            top = name.split("/", 1)[0]
            if oc == "fail" and name not in ignore and top not in ignore:
                out.append(name)
        return sorted(out)


def split_golden(failures: list[str], golden: set[str]) -> tuple[list[str], list[str]]:
    """(gating failures, golden failures). Subtests count with their top-level test."""
    gating = [f for f in failures if f.split("/", 1)[0] not in golden]
    return gating, [f for f in failures if f.split("/", 1)[0] in golden]


def go_test_cmd(
    packages: list[str],
    run: str | None = None,
    skip: str | None = None,
    timeout_s: int = 60,
) -> list[str]:
    cmd = ["go", "test", "-json", "-count=1", f"-timeout={timeout_s}s"]
    if run:
        cmd.append(f"-run={run}")
    if skip:
        cmd.append(f"-skip={skip}")
    return cmd + packages


def exact(name: str) -> str:
    return f"^{re.escape(name)}$"


def parse_gotest_json(stdout: str, stderr: str = "") -> GoTestResult:
    res = GoTestResult()
    tail: list[str] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            tail.append(raw)
            continue
        if not isinstance(ev, dict):
            continue
        action = ev.get("Action")
        test = ev.get("Test")
        pkg = ev.get("Package", "")
        out = ev.get("Output")
        if isinstance(out, str):
            tail.append(out.rstrip("\n"))
            if "panic: test timed out" in out:
                res.timed_out = True
        if action == "build-fail":
            res.build_failed = True
            continue
        if action in ("pass", "fail", "skip"):
            if test:
                res.tests[test] = action
            elif action == "fail":
                res.failed_packages.add(pkg)
                if ev.get("FailedBuild"):
                    res.build_failed = True
    if stderr.strip():
        tail.extend(stderr.splitlines())
        if "build failed" in stderr or "[setup failed]" in stderr:
            res.build_failed = True
    res.output_tail = "\n".join(tail[-40:])
    return res


def shell_join(cmd: list[str]) -> str:
    return " ".join(shlex.quote(c) for c in cmd)
