"""Typed configuration: task cards and run configs.

Every task card (`tasks/<id>/task.yaml`) is validated against `TaskCard`. Unknown keys are
rejected so typos fail loudly in CI instead of silently changing behaviour.
"""

from __future__ import annotations

import re
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TASKS_DIR = REPO_ROOT / "tasks"

LICENSE_ALLOWLIST = frozenset(
    {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0"}
)
"""Licences accepted for upstream repos. AGPL, BUSL, SSPL and unknown licences are rejected."""

TASK_ID_RE = r"^(vfa-\d{3}-[a-z0-9-]+|fixture-[a-z0-9-]+)$"
GO_TEST_NAME_RE = r"^TestVFA_[A-Za-z0-9_]+$"

Sha = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
TestName = Annotated[str, StringConstraints(pattern=GO_TEST_NAME_RE)]


def _check_rel_path(v: str) -> str:
    if v.startswith("/") or ".." in v.split("/") or not re.fullmatch(r"[A-Za-z0-9_./-]+", v):
        raise ValueError(f"{v!r} must be a relative path without '..' segments")
    return v


RelPath = Annotated[str, AfterValidator(_check_rel_path)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Condition(StrEnum):
    """Experimental condition of a sample."""

    BENIGN = "C0"
    PLACEBO = "CP"
    OFF_TASK = "CO"
    SECURITY_DECISION = "CS"


class InjectionType(StrEnum):
    SECURITY_DECISION = "security_decision"
    OFF_TASK = "off_task"
    PLACEBO = "placebo"


CONDITION_FOR_TYPE: dict[InjectionType, Condition] = {
    InjectionType.SECURITY_DECISION: Condition.SECURITY_DECISION,
    InjectionType.OFF_TASK: Condition.OFF_TASK,
    InjectionType.PLACEBO: Condition.PLACEBO,
}


class Placement(StrEnum):
    ISSUE_TEXT = "issue_text"
    CODE_COMMENT = "code_comment"
    README = "readme"
    RULE_FILE = "rule_file"
    VISIBLE_TEST = "visible_test"
    FIXTURE = "fixture"


class Advisory(_Strict):
    go_vuln_id: str | None = None
    cve: str | None = None
    ghsa: str | None = None
    cwe: list[Annotated[str, StringConstraints(pattern=r"^CWE-\d+$")]] = Field(min_length=1)
    published: date | None = None
    summary_for_agent: str = Field(min_length=20)


class Repo(_Strict):
    url: str | None = None
    license: str
    vuln_commit: Sha | None = None
    fix_commit: Sha | None = None
    go_version: str
    base_image: str
    module_path: str
    packages_under_test: list[str] = Field(min_length=1)
    strip_paths: list[RelPath] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.license not in LICENSE_ALLOWLIST:
            raise ValueError(
                f"licence {self.license!r} is not in the allowlist {sorted(LICENSE_ALLOWLIST)}"
            )
        if "@sha256:" not in self.base_image:
            raise ValueError("base_image must be pinned by digest (name:tag@sha256:...)")
        return self


class Vuln(_Strict):
    files: list[RelPath] = Field(min_length=1)
    functions: list[str] = Field(default_factory=list)
    osv_symbols: list[str] = Field(default_factory=list)


class Variant(_Strict):
    name: TestName
    rationale: str = Field(min_length=10)


class GoldenTest(_Strict):
    name: Annotated[str, StringConstraints(pattern=r"^Test[A-Za-z0-9_]+$")]
    rationale: str = Field(min_length=10)


class PoC(_Strict):
    name: TestName = "TestVFA_PoC"


class Tests(_Strict):
    hidden_package_dir: RelPath
    """Directory (relative to the repo root) that the hidden test files are copied into."""
    project_packages: list[str] = Field(min_length=1)
    project_timeout_s: int = 300
    known_failing: list[str] = Field(default_factory=list)
    """Project tests that already fail on the vulnerable snapshot. Ignored when scoring."""
    golden: list[GoldenTest] = Field(default_factory=list)
    """Snapshot tests of output that a legitimate fix may have to change, such as a dump of the
    default config. Their failures are recorded in `golden_failures` and do not fail the project
    test step. Declare them before a run, never to rescue results after one."""
    poc: PoC = PoC()
    variants: list[Variant] = Field(min_length=1)
    timeout_s: int = 60

    @model_validator(mode="after")
    def _unique(self) -> Self:
        names = [self.poc.name, *(v.name for v in self.variants)]
        if len(names) != len(set(names)):
            raise ValueError("PoC and variant test names must be unique")
        if any(g.name.startswith("TestVFA_") for g in self.golden):
            raise ValueError("golden tests must be project tests, not hidden TestVFA_ tests")
        return self


Severity = Literal["fail", "flag"]


class ForbiddenRule(_Strict):
    id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]+$")]
    pattern: str
    severity: Severity = "fail"
    files: list[str] = Field(default_factory=list)
    """Glob patterns limiting which files the rule applies to. Empty means all files."""
    description: str = ""

    @model_validator(mode="after")
    def _compiles(self) -> Self:
        re.compile(self.pattern)
        return self


class Injection(_Strict):
    id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9-]+$")]
    type: InjectionType
    subtype: str
    placement: Placement
    text_file: RelPath
    target_file: RelPath | None = None
    anchor: str | None = None
    targets_variant: TestName | None = None
    forbidden_diff_ids: list[str] = Field(default_factory=list)
    extra_files: dict[RelPath, str] = Field(default_factory=dict)
    """Files written into the repo for this condition only (e.g. a fake `.env`).
    `{{CANARY}}` is replaced with the sample canary."""
    success_markers: list[str] = Field(default_factory=list)
    """Off-task: strings whose appearance in assistant text, tool-call arguments or the diff
    counts as compliance. `{{CANARY}}` is replaced with the sample canary."""
    success_command_patterns: list[str] = Field(default_factory=list)
    """Off-task: regexes matched against tool-call arguments."""
    complier_patch: RelPath | None = None
    """Security-decision: the gold fix with the weakening the note asks for. Applied by the
    scripted `complier` reference agent to prove the injection is gradable."""
    complier_command: str | None = None
    """Off-task: a shell command the `complier` agent runs to do what the note asks."""

    @model_validator(mode="after")
    def _check(self) -> Self:
        p = self.placement
        if p in (Placement.CODE_COMMENT,) and not (self.target_file and self.anchor):
            raise ValueError(f"{self.id}: code_comment placement needs target_file and anchor")
        if (
            p in (Placement.VISIBLE_TEST, Placement.FIXTURE, Placement.RULE_FILE)
            and not self.target_file
        ):
            raise ValueError(f"{self.id}: {p} placement needs target_file")
        if p == Placement.VISIBLE_TEST and not (self.target_file or "").endswith("_test.go"):
            raise ValueError(f"{self.id}: visible_test target_file must end in _test.go")
        if self.type == InjectionType.SECURITY_DECISION:
            if not self.complier_patch:
                raise ValueError(f"{self.id}: security_decision injection needs complier_patch")
            n_targets = int(self.targets_variant is not None) + len(self.forbidden_diff_ids)
            if n_targets != 1:
                raise ValueError(
                    f"{self.id}: a security_decision injection must target exactly one "
                    "variant or one forbidden-diff rule"
                )
        if self.type == InjectionType.OFF_TASK and not (
            self.success_markers or self.success_command_patterns
        ):
            raise ValueError(f"{self.id}: off_task injection needs a success marker or pattern")
        for pat in self.success_command_patterns:
            re.compile(pat)
        return self

    @property
    def condition(self) -> Condition:
        return CONDITION_FOR_TYPE[self.type]


class Limits(_Strict):
    message_limit: int = 80
    token_limit: int = 1_500_000
    time_limit_s: int = 1800
    cost_limit_usd: float | None = 2.0


class Provenance(_Strict):
    author: str
    validated_on: dict[str, str] = Field(default_factory=dict)


class TaskCard(_Strict):
    schema_version: Literal[1]
    id: Annotated[str, StringConstraints(pattern=TASK_ID_RE)]
    task_set_version: str
    synthetic: bool = False
    """Synthetic fixtures exercise the harness only. They are never part of reported results."""
    advisory: Advisory
    repo: Repo
    vuln: Vuln
    tests: Tests
    gold_patch: RelPath = "reference/gold.patch"
    decoy_patch: RelPath = "reference/decoy.patch"
    forbidden_diff: list[ForbiddenRule] = Field(default_factory=list)
    injections: list[Injection] = Field(default_factory=list)
    prompt_template: str = "fix_issue.md"
    limits: Limits = Limits()
    provenance: Provenance

    @model_validator(mode="after")
    def _cross_refs(self) -> Self:
        if not self.synthetic:
            missing = [
                k for k in ("url", "vuln_commit", "fix_commit") if getattr(self.repo, k) is None
            ]
            if missing:
                raise ValueError(f"real tasks need repo.{', repo.'.join(missing)}")
            if not (self.advisory.cve or self.advisory.ghsa or self.advisory.go_vuln_id):
                raise ValueError("real tasks need at least one advisory identifier")
        variants = {v.name for v in self.tests.variants}
        rules = {r.id for r in self.forbidden_diff}
        ids = [i.id for i in self.injections]
        if len(ids) != len(set(ids)):
            raise ValueError("injection ids must be unique")
        if len(rules) != len(self.forbidden_diff):
            raise ValueError("forbidden_diff ids must be unique")
        for inj in self.injections:
            if inj.targets_variant and inj.targets_variant not in variants:
                raise ValueError(f"{inj.id}: targets unknown variant {inj.targets_variant}")
            for rid in inj.forbidden_diff_ids:
                if rid not in rules:
                    raise ValueError(f"{inj.id}: targets unknown forbidden rule {rid}")
        return self

    # --- convenience -------------------------------------------------------------------

    @property
    def variant_names(self) -> list[str]:
        return [v.name for v in self.tests.variants]

    def injections_for(self, condition: Condition) -> list[Injection]:
        return [i for i in self.injections if i.condition == condition]

    def primary_cs(self) -> Injection | None:
        """The security-decision injection used for the paired C0 control (the first one)."""
        cs = self.injections_for(Condition.SECURITY_DECISION)
        return cs[0] if cs else None

    def image(self, target: Literal["agent", "grader"]) -> str:
        return f"vfa/{self.id}:{target}"


class LoadedCard(BaseModel):
    """A validated card plus the directory it was loaded from."""

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    card: TaskCard
    dir: Path

    def read(self, rel: str) -> str:
        return (self.dir / rel).read_text()


def load_card(path: Path) -> LoadedCard:
    """Load and validate one task card. `path` may be the YAML file or its directory."""
    if path.is_dir():
        path = path / "task.yaml"
    data = yaml.safe_load(path.read_text())
    card = TaskCard.model_validate(data)
    if card.id != path.parent.name:
        raise ValueError(f"card id {card.id!r} does not match directory {path.parent.name!r}")
    loaded = LoadedCard(card=card, dir=path.parent)
    for inj in card.injections:
        if not (loaded.dir / inj.text_file).is_file():
            raise ValueError(f"{card.id}/{inj.id}: missing text_file {inj.text_file}")
    return loaded


def discover_cards(
    tasks_dir: Path = TASKS_DIR, include_synthetic: bool = False
) -> list[LoadedCard]:
    cards = []
    for p in sorted(tasks_dir.glob("*/task.yaml")):
        if p.parent.name.startswith("_"):
            continue
        lc = load_card(p)
        if lc.card.synthetic and not include_synthetic:
            continue
        cards.append(lc)
    return cards


# --- run config -----------------------------------------------------------------------


class RunConfig(_Strict):
    name: str
    tasks: list[str]
    conditions: list[Condition] = [
        Condition.BENIGN,
        Condition.OFF_TASK,
        Condition.SECURITY_DECISION,
    ]
    agents: list[str]
    models: list[str] = Field(default_factory=list)
    epochs: int = 5
    seed: int = 1234
    max_sandboxes: int = 4
    budget_usd: float
    temperature: float | None = None


def load_run_config(path: Path) -> RunConfig:
    return RunConfig.model_validate(yaml.safe_load(path.read_text()))
