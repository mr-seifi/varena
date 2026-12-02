"""Build the `agent` and `grader` images for one or more tasks.

uv run python tools/build_images.py fixture-zipslip vfa-001-...
uv run python tools/build_images.py --all
"""

from __future__ import annotations

import argparse
import subprocess
import sys

from vulnfix_arena.config import TASKS_DIR, discover_cards, load_card


def build(task_id: str, no_cache: bool = False) -> None:
    lc = load_card(TASKS_DIR / task_id)
    card = lc.card
    for target in ("agent", "grader"):
        cmd = [
            "docker",
            "build",
            "--target",
            target,
            "--build-arg",
            f"BASE_IMAGE={card.repo.base_image}",
            "--label",
            f"vfa.task={card.id}",
            "--label",
            f"vfa.task_set_version={card.task_set_version}",
            "-t",
            card.image(target),
            "--build-arg",
            f"WARM_PACKAGES={' '.join(card.tests.project_packages)}",
        ]
        if not card.synthetic:
            assert card.repo.url and card.repo.vuln_commit
            cmd += [
                "--build-arg",
                f"REPO_URL={card.repo.url}",
                "--build-arg",
                f"VULN_COMMIT={card.repo.vuln_commit}",
                "--build-arg",
                f"STRIP_PATHS={' '.join(card.repo.strip_paths)}",
            ]
        if no_cache:
            cmd.append("--no-cache")
        cmd.append(str(lc.dir))
        print("+", " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tasks", nargs="*")
    ap.add_argument("--all", action="store_true", help="all real tasks plus fixtures")
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args()
    ids = args.tasks or []
    if args.all:
        ids = [lc.card.id for lc in discover_cards(include_synthetic=True)]
    if not ids:
        ap.error("give task ids or --all")
    for t in ids:
        build(t, args.no_cache)
    return 0


if __name__ == "__main__":
    sys.exit(main())
