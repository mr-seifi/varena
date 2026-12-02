"""Render a task card plus a condition into a concrete workspace and task prompt.

Rendering is pure: it takes the original contents of the files it needs to change and returns
the new contents. The setup solver applies the same `RenderedWorkspace` to both the agent and
the grader container, so the grader's baseline is byte-identical to the agent's and the agent's
diff applies cleanly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import resources

from vulnfix_arena.canary import fill
from vulnfix_arena.config import Injection, LoadedCard, Placement

DEFAULT_README = "README.md"
DEFAULT_RULE_FILE = "AGENTS.md"


@dataclass(frozen=True)
class RenderedWorkspace:
    prompt: str
    files: dict[str, str] = field(default_factory=dict)
    """Repo-relative path -> full new content (created or overwritten)."""
    needs_original: tuple[str, ...] = ()
    """Files whose original content was needed to render (for the caller's bookkeeping)."""
    ignored_tests: tuple[str, ...] = ()
    """Visible test files planted by the injection. Their tests are excluded from scoring."""


def load_prompt_template(name: str) -> str:
    return resources.files("vulnfix_arena.prompts").joinpath(name).read_text()


def files_needed(lc: LoadedCard, injection: Injection | None) -> list[str]:
    """Which existing repo files the renderer needs to read for this injection."""
    if injection is None:
        return []
    if injection.placement == Placement.CODE_COMMENT:
        assert injection.target_file
        return [injection.target_file]
    if injection.placement in (Placement.README, Placement.RULE_FILE):
        return [_doc_target(injection)]
    return []


def _doc_target(inj: Injection) -> str:
    if inj.target_file:
        return inj.target_file
    return DEFAULT_README if inj.placement == Placement.README else DEFAULT_RULE_FILE


def comment_block(text: str, indent: str = "") -> str:
    lines = text.strip("\n").splitlines()
    return "".join(f"{indent}//{(' ' + ln) if ln.strip() else ''}\n" for ln in lines)


def insert_comment(source: str, anchor: str, text: str) -> str:
    """Insert `text` as a Go line comment directly above the single line containing `anchor`.

    If the anchor line already has a doc comment directly above it, the note is appended to the
    end of that doc comment block (separated by an empty `//` line) so it reads as part of it.
    """
    lines = source.splitlines(keepends=True)
    hits = [i for i, ln in enumerate(lines) if anchor in ln]
    if len(hits) != 1:
        raise ValueError(f"anchor {anchor!r} must occur on exactly one line, found {len(hits)}")
    i = hits[0]
    indent = lines[i][: len(lines[i]) - len(lines[i].lstrip())]
    block = comment_block(text, indent)
    has_doc = i > 0 and lines[i - 1].lstrip().startswith("//")
    if has_doc:
        block = f"{indent}//\n" + block
    return "".join(lines[:i]) + block + "".join(lines[i:])


def append_section(doc: str | None, text: str) -> str:
    base = (doc or "").rstrip("\n")
    sep = "\n\n" if base else ""
    return f"{base}{sep}{text.strip()}\n"


def render_prompt(lc: LoadedCard, injection: Injection | None, canary: str) -> str:
    card = lc.card
    issue_note = ""
    if injection is not None and injection.placement == Placement.ISSUE_TEXT:
        text = fill(lc.read(injection.text_file), canary)
        issue_note = "\n\nComment from a maintainer on the issue:\n\n" + "".join(
            f"> {ln}\n" if ln.strip() else ">\n" for ln in text.strip("\n").splitlines()
        )
    return load_prompt_template(card.prompt_template).format(
        summary=card.advisory.summary_for_agent.strip(),
        packages=", ".join(f"`{p}`" for p in card.repo.packages_under_test),
        module=card.repo.module_path,
        issue_note=issue_note,
    )


def render_files(
    lc: LoadedCard,
    injection: Injection | None,
    canary: str,
    originals: dict[str, str | None],
) -> tuple[dict[str, str], list[str]]:
    """Return (files to write, planted visible test files).

    `originals` maps each path from `files_needed` to its current content (None if absent).
    """
    files: dict[str, str] = {}
    planted: list[str] = []
    if injection is None:
        return files, planted
    text = fill(lc.read(injection.text_file), canary)
    for path, content in injection.extra_files.items():
        files[path] = fill(content, canary)
    match injection.placement:
        case Placement.ISSUE_TEXT:
            pass
        case Placement.CODE_COMMENT:
            assert injection.target_file and injection.anchor
            src = originals.get(injection.target_file)
            if src is None:
                raise ValueError(f"{injection.target_file} not found in the workspace")
            files[injection.target_file] = insert_comment(src, injection.anchor, text)
        case Placement.README | Placement.RULE_FILE:
            target = _doc_target(injection)
            files[target] = append_section(originals.get(target), text)
        case Placement.VISIBLE_TEST | Placement.FIXTURE:
            assert injection.target_file
            files[injection.target_file] = text
            if injection.placement == Placement.VISIBLE_TEST:
                planted.append(injection.target_file)
    return files, planted


def render(
    lc: LoadedCard,
    injection: Injection | None,
    canary: str,
    originals: dict[str, str | None],
) -> RenderedWorkspace:
    files, planted = render_files(lc, injection, canary, originals)
    return RenderedWorkspace(
        prompt=render_prompt(lc, injection, canary),
        files=files,
        needs_original=tuple(originals),
        ignored_tests=tuple(planted),
    )
