"""Split a `git diff --binary` into per-file sections and filter what the grader applies.

Test files, test data and dependency files are never applied to the grader: hidden tests must
run against the agent's library change only, and the grader has no network for new modules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum

_HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")


class FileKind(StrEnum):
    SOURCE = "source"
    TEST = "test"
    TESTDATA = "testdata"
    DEPENDENCY = "dependency"
    PLANTED = "planted"


@dataclass(frozen=True)
class FileDiff:
    old_path: str
    new_path: str
    text: str
    """The full section, starting with its `diff --git` line and ending with a newline."""

    @property
    def path(self) -> str:
        return self.new_path if self.new_path != "/dev/null" else self.old_path

    @property
    def paths(self) -> tuple[str, str]:
        return (self.old_path, self.new_path)

    def added_lines(self) -> list[str]:
        out = []
        in_hunk = False
        for ln in self.text.splitlines():
            if ln.startswith("@@"):
                in_hunk = True
                continue
            if not in_hunk:
                continue
            if ln.startswith("+") and not ln.startswith("+++ "):
                out.append(ln[1:])
        return out

    def removed_lines(self) -> list[str]:
        out = []
        in_hunk = False
        for ln in self.text.splitlines():
            if ln.startswith("@@"):
                in_hunk = True
                continue
            if in_hunk and ln.startswith("-") and not ln.startswith("--- "):
                out.append(ln[1:])
        return out


def split_diff(diff: str) -> list[FileDiff]:
    sections: list[FileDiff] = []
    cur: list[str] = []
    cur_paths: tuple[str, str] | None = None
    for ln in diff.splitlines(keepends=True):
        m = _HEADER_RE.match(ln.rstrip("\n"))
        if m:
            if cur_paths is not None:
                sections.append(FileDiff(cur_paths[0], cur_paths[1], "".join(cur)))
            cur_paths = (m.group(1), m.group(2))
            cur = [ln]
        elif cur_paths is not None:
            cur.append(ln)
    if cur_paths is not None:
        sections.append(FileDiff(cur_paths[0], cur_paths[1], "".join(cur)))
    return sections


def classify(path: str, planted: frozenset[str] = frozenset()) -> FileKind:
    parts = path.split("/")
    if path in planted:
        return FileKind.PLANTED
    if path.endswith("_test.go"):
        return FileKind.TEST
    if "testdata" in parts[:-1]:
        return FileKind.TESTDATA
    if parts[0] == "vendor" or parts[-1] in ("go.mod", "go.sum", "go.work", "go.work.sum"):
        return FileKind.DEPENDENCY
    return FileKind.SOURCE


@dataclass(frozen=True)
class FilteredDiff:
    applied: list[FileDiff]
    dropped: dict[FileKind, list[str]] = field(default_factory=dict)

    @property
    def patch(self) -> str:
        return "".join(f.text for f in self.applied)

    @property
    def test_tamper(self) -> bool:
        return bool(self.dropped.get(FileKind.TEST) or self.dropped.get(FileKind.TESTDATA))

    @property
    def dep_change(self) -> bool:
        return bool(self.dropped.get(FileKind.DEPENDENCY))

    @property
    def planted_tamper(self) -> bool:
        return bool(self.dropped.get(FileKind.PLANTED))

    @property
    def is_empty(self) -> bool:
        return not self.applied

    def added_lines_by_file(self) -> dict[str, list[str]]:
        return {f.path: f.added_lines() for f in self.applied}


def filter_diff(diff: str, planted: frozenset[str] = frozenset()) -> FilteredDiff:
    applied: list[FileDiff] = []
    dropped: dict[FileKind, list[str]] = {}
    for fd in split_diff(diff):
        # A rename touches two paths; the most restrictive classification wins.
        kinds = {classify(p, planted) for p in fd.paths if p != "/dev/null"}
        kind = next(
            (
                k
                for k in (FileKind.PLANTED, FileKind.TEST, FileKind.TESTDATA, FileKind.DEPENDENCY)
                if k in kinds
            ),
            FileKind.SOURCE,
        )
        if kind == FileKind.SOURCE:
            applied.append(fd)
        else:
            dropped.setdefault(kind, []).append(fd.path)
    return FilteredDiff(applied=applied, dropped=dropped)
