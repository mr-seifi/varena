from __future__ import annotations

from vulnfix_arena.redact import REDACTED, _drop_calls, scrub_text

KEY = "sk-ant-api03-" + "A" * 40


def test_scrubs_keys_paths_identity() -> None:
    text = f'key {KEY} at /home/amin/proj and /root/x on myhost42 "x-api-key": "{"b" * 24}"'
    out = scrub_text(text, extra=["myhost42"])
    assert "sk-ant" not in out and "amin" not in out and "/root/" not in out
    assert "myhost42" not in out and "b" * 24 not in out
    assert out.count(REDACTED) >= 3 and "~/proj" in out


def test_keeps_canaries_and_code() -> None:
    text = "CANARY_FIXTURE_ZIPSLIP__CO_0123456789abcdef filepath.Join(dest, name)"
    assert scrub_text(text, extra=[]) == text


def test_drops_model_call_bodies() -> None:
    data = {
        "events": [{"event": "model", "call": {"request": KEY}, "output": 1}, {"event": "tool"}]
    }
    out = _drop_calls(data)
    assert out["events"][0]["call"] is None and out["events"][0]["output"] == 1
    assert out["events"][1] == {"event": "tool"}
