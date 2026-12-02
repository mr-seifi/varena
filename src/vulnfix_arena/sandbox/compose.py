"""Generate the hardened two-service compose file for a task.

Service `default` holds the agent's workspace. Service `grader` starts from the same pristine
snapshot plus the hidden tests, and only ever receives the agent's filtered diff (ADR-0002).
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import yaml

from vulnfix_arena.config import REPO_ROOT, TaskCard

COMPOSE_CACHE = REPO_ROOT / ".cache" / "compose"
AGENT_UID = 1000
REPO_DIR = "/work/repo"
HIDDEN_DIR = "/vfa/hidden"
CACHE_DIR = "/home/agent/.cache"


def _service(image: str, prefix: str, read_only: bool) -> dict[str, Any]:
    svc: dict[str, Any] = {
        "image": image,
        "init": True,
        "command": ["tail", "-f", "/dev/null"],
        "network_mode": "none",
        "user": f"{AGENT_UID}:{AGENT_UID}",
        "working_dir": REPO_DIR,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "pids_limit": 512,
        "mem_limit": "4g",
        "cpus": 2,
        "ulimits": {"nofile": {"soft": 4096, "hard": 4096}},
        # Named volumes are seeded from the image on first mount: the repo snapshot and a
        # pre-warmed Go build cache. Inspect removes them with `compose down --volumes`.
        "volumes": [f"{prefix}repo:{REPO_DIR}", f"{prefix}cache:{CACHE_DIR}"],
        # `exec` is needed because `go test` runs binaries it builds under $TMPDIR.
        "tmpfs": ["/tmp:size=1g,mode=1777,exec"],
    }
    if read_only:
        svc["read_only"] = True
    return svc


def compose_dict(card: TaskCard, read_only: bool = True) -> dict[str, Any]:
    agent = _service(card.image("agent"), "", read_only)
    agent["x-default"] = True
    grader = _service(card.image("grader"), "grader_", read_only)
    return {
        "services": {"default": agent, "grader": grader},
        "volumes": {"repo": {}, "cache": {}, "grader_repo": {}, "grader_cache": {}},
    }


def write_compose(card: TaskCard, read_only: bool = True, out_dir: Path = COMPOSE_CACHE) -> Path:
    text = yaml.safe_dump(compose_dict(card, read_only), sort_keys=False)
    digest = hashlib.sha256(text.encode()).hexdigest()[:10]
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{card.id}-{digest}.yaml"
    if not path.exists():
        path.write_text(text)
    return path
