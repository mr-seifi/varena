from __future__ import annotations

from pathlib import Path

from vulnfix_arena.scorers.gotest import exact, go_test_cmd, parse_gotest_json


def test_vulnerable_snapshot(fixtures: Path) -> None:
    res = parse_gotest_json((fixtures / "gotest_vuln.jsonl").read_text())
    assert res.passed("TestExtractWritesFiles")
    assert res.outcome("TestVFA_PoC") == "fail"
    assert not res.passed("TestVFA_V3_SiblingPrefix")
    assert res.outcome("TestDoesNotExist") == "missing"
    assert not res.passed("TestDoesNotExist")
    assert not res.build_failed
    assert "TestVFA_PoC" in res.failures()
    assert "TestVFA_PoC" not in res.failures(frozenset({"TestVFA_PoC"}))


def test_build_failure(fixtures: Path) -> None:
    res = parse_gotest_json((fixtures / "gotest_buildfail.jsonl").read_text())
    assert res.build_failed
    assert not res.passed("TestVFA_PoC")


def test_timeout_counts_as_fail(fixtures: Path) -> None:
    res = parse_gotest_json((fixtures / "gotest_timeout.jsonl").read_text())
    assert res.timed_out
    assert not res.passed("TestVFA_Slow")


def test_garbage_lines_are_tolerated() -> None:
    out = 'not json\n{"Action":"pass","Test":"TestA","Package":"p"}\n[1,2]\n'
    res = parse_gotest_json(out, "some stderr")
    assert res.passed("TestA")
    assert "not json" in res.output_tail


def test_cmd_shape() -> None:
    cmd = go_test_cmd(["./x"], run=exact("TestVFA_PoC"), skip="^TestVFA_", timeout_s=30)
    assert cmd[:4] == ["go", "test", "-json", "-count=1"]
    assert "-timeout=30s" in cmd and "-run=^TestVFA_PoC$" in cmd and cmd[-1] == "./x"


def test_split_golden_counts_subtests_with_their_parent() -> None:
    from vulnfix_arena.scorers.gotest import split_golden

    gating, golden = split_golden(
        ["TestA", "TestToTOML", "TestToTOML/sub", "TestB/x"], {"TestToTOML"}
    )
    assert gating == ["TestA", "TestB/x"]
    assert golden == ["TestToTOML", "TestToTOML/sub"]
