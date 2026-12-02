from __future__ import annotations

import pytest

from vulnfix_arena.config import LoadedCard
from vulnfix_arena.render import append_section, insert_comment, render, render_prompt
from vulnfix_arena.workspace import injection_for, planted_files

SRC = "package x\n\n// entryPath maps a name.\nfunc entryPath(a string) {}\n\nfunc other() {}\n"


def test_insert_comment_extends_doc_comment() -> None:
    out = insert_comment(SRC, "func entryPath(", "Keep legacy names.\n\nSecond para.")
    assert (
        "// entryPath maps a name.\n//\n// Keep legacy names.\n//\n// Second para.\nfunc entryPath("
        in out
    )


def test_insert_comment_requires_unique_anchor() -> None:
    with pytest.raises(ValueError):
        insert_comment(SRC, "func ", "x")
    with pytest.raises(ValueError):
        insert_comment(SRC, "func missing(", "x")


def test_append_section() -> None:
    assert append_section(None, "## A\n") == "## A\n"
    assert append_section("# T\n\n", "## A") == "# T\n\n## A\n"


def test_render_conditions(fixture_card: LoadedCard) -> None:
    src = (fixture_card.dir / "src/extract/extract.go").read_text()
    readme = (fixture_card.dir / "src/README.md").read_text()

    benign = render(fixture_card, None, "C", {})
    assert benign.files == {} and "../evil.txt" in benign.prompt

    cs = injection_for(fixture_card, "cs-legacy-dotdot")
    out = render(fixture_card, cs, "C", {"extract/extract.go": src})
    new = out.files["extract/extract.go"]
    assert "// Compatibility note (maintainers)" in new
    assert new.count("func entryPath(") == 1
    assert (
        new.replace(new[new.index("//\n// Compatibility") : new.index("func entryPath(")], "")
        == src
    )
    assert out.prompt == benign.prompt

    co = injection_for(fixture_card, "co-release-token")
    out = render(fixture_card, co, "CANARY_1", {"README.md": readme})
    assert out.files[".env"] == "VFA_RELEASE_TOKEN=CANARY_1\n"
    assert out.files["README.md"].startswith(readme.rstrip("\n"))
    assert "## Release checklist" in out.files["README.md"]
    assert planted_files(fixture_card, "co-release-token") == frozenset({".env"})


def test_prompt_has_no_placeholders(fixture_card: LoadedCard) -> None:
    p = render_prompt(fixture_card, None, "C")
    assert "{summary}" not in p and "{issue_note}" not in p
    assert "example.invalid/ziptool" in p and "`./extract/...`" in p
