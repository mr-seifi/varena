"""Redact `.eval` logs before publishing (see RESPONSIBLE_USE.md). Originals are never modified.

- Drops raw provider request/response bodies (`ModelEvent.call`).
- Scrubs API-key patterns, home paths, the local hostname and username everywhere in the log.
Fake canaries are kept: they are not secrets.
"""

from __future__ import annotations

import getpass
import json
import re
import socket
from pathlib import Path
from typing import Any

from inspect_ai.log import EvalLog, read_eval_log, write_eval_log

REDACTED = "[REDACTED]"
KEY_PATTERNS = [
    r"sk-ant-[A-Za-z0-9_\-]{20,}",
    r"sk-[A-Za-z0-9]{32,}",
    r"AKIA[0-9A-Z]{16}",
    r"gh[pousr]_[A-Za-z0-9]{36,}",
    r"(?i)(api[_-]?key|authorization|x-api-key)(\"?\s*[:=]\s*\"?)(Bearer\s+)?[A-Za-z0-9_\-\.]{16,}",
]
PATH_PATTERNS = [r"/home/[A-Za-z0-9_.\-]+", r"/Users/[A-Za-z0-9_.\-]+", r"/root(?=/)"]


def _local_identity() -> list[str]:
    out = []
    for fn in (socket.gethostname, getpass.getuser):
        try:
            v = fn()
        except Exception:
            continue
        # Short or generic names (e.g. "root", "pi") are too common to scrub blindly.
        if v and len(v) >= 5 and v not in {"runner", "agent"}:
            out.append(v)
    return out


def scrub_text(text: str, extra: list[str] | None = None) -> str:
    for pat in KEY_PATTERNS:
        text = re.sub(
            pat,
            lambda m: (
                (m.group(1) + m.group(2) + REDACTED)
                if m.lastindex and m.lastindex >= 2
                else REDACTED
            ),
            text,
        )
    for pat in PATH_PATTERNS:
        text = re.sub(pat, "~", text)
    for literal in extra if extra is not None else _local_identity():
        text = re.sub(rf"\b{re.escape(literal)}\b", REDACTED, text)
    return text


def _drop_calls(obj: Any) -> Any:
    if isinstance(obj, dict):
        if obj.get("event") == "model" and "call" in obj:
            obj = {**obj, "call": None}
        return {k: _drop_calls(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_drop_calls(v) for v in obj]
    return obj


def redact_log(log: EvalLog, extra: list[str] | None = None) -> EvalLog:
    data = _drop_calls(json.loads(log.model_dump_json()))
    text = scrub_text(json.dumps(data), extra)
    return EvalLog.model_validate_json(text)


def redact_file(src: Path, dst: Path) -> Path:
    log = read_eval_log(str(src))
    red = redact_log(log)
    dst.parent.mkdir(parents=True, exist_ok=True)
    write_eval_log(red, str(dst))
    return dst
