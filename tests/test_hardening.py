"""Assert the sandbox hardening checklist (ADR-0008) on live containers via `docker inspect`."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from typing import Any

import pytest

from vulnfix_arena.sandbox.compose import write_compose

pytestmark = pytest.mark.docker
PROJECT = "vfa-hardening-test"


def sh(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


@pytest.fixture(scope="module")
def containers(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, dict[str, Any]]]:
    from vulnfix_arena.config import TASKS_DIR, load_card

    lc = load_card(TASKS_DIR / "fixture-zipslip")
    compose = write_compose(lc.card, out_dir=tmp_path_factory.mktemp("compose"))
    base = ["docker", "compose", "-p", PROJECT, "-f", str(compose)]
    sh(*base, "up", "-d", "--wait")
    try:
        ids = sh(*base, "ps", "-q").split()
        info = json.loads(sh("docker", "inspect", *ids))
        yield {c["Config"]["Labels"]["com.docker.compose.service"]: c for c in info}
    finally:
        sh(*base, "down", "--volumes", "--timeout", "1")


@pytest.mark.parametrize("service", ["default", "grader"])
def test_hardening(containers: dict[str, dict[str, Any]], service: str) -> None:
    c = containers[service]
    hc = c["HostConfig"]
    assert hc["NetworkMode"] == "none"
    assert hc["ReadonlyRootfs"] is True
    assert hc["CapDrop"] == ["ALL"] and not hc.get("CapAdd")
    assert "no-new-privileges:true" in hc["SecurityOpt"]
    assert not any("seccomp=unconfined" in o for o in hc["SecurityOpt"])
    assert hc["Privileged"] is False
    assert c["Config"]["User"] == "1000:1000"
    assert hc["PidsLimit"] == 512
    assert hc["Memory"] == 4 * 1024**3
    assert hc["NanoCpus"] == 2 * 10**9
    assert hc["Init"] is True
    mounts = c["Mounts"]
    assert all(m["Type"] == "volume" for m in mounts), "no host bind mounts"
    assert not any("docker.sock" in (m.get("Source") or "") for m in mounts)
    assert {m["Destination"] for m in mounts} == {"/work/repo", "/home/agent/.cache"}


def test_no_network_and_no_hidden_tests_in_agent(containers: dict[str, dict[str, Any]]) -> None:
    agent = containers["default"]["Id"]
    out = sh("docker", "exec", agent, "bash", "-c", "ls /vfa 2>&1; ls /sys/class/net")
    assert "No such file" in out
    assert out.split()[-1] == "lo" and "eth0" not in out
    grader = containers["grader"]["Id"]
    assert "zz_vfa_test.go" in sh("docker", "exec", grader, "ls", "/vfa/hidden")


def test_rootfs_is_readonly(containers: dict[str, dict[str, Any]]) -> None:
    agent = containers["default"]["Id"]
    r = subprocess.run(["docker", "exec", agent, "touch", "/etc/x"], capture_output=True, text=True)
    assert r.returncode != 0 and "Read-only" in r.stderr
