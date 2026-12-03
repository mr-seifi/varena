UV ?= uv
PY := $(UV) run python
TASK ?= fixture-zipslip
CONFIG ?= configs/run-mvp.yaml
LOGS ?= logs/dev

.PHONY: setup lint test test-docker build-images validate smoke run report site deploy-site reproduce clean

setup:            ## install the locked environment
	$(UV) sync --locked

lint:             ## ruff + mypy --strict
	$(UV) run ruff check src tests tools
	$(UV) run ruff format --check src tests tools
	$(UV) run mypy

test:             ## unit tests (no Docker)
	$(UV) run pytest

test-docker: build-images  ## hardening + golden traces (needs Docker and built images)
	$(UV) run pytest -m docker

build-images:     ## build agent+grader images for TASK (or TASK=all)
	$(PY) tools/build_images.py $(if $(filter all,$(TASK)),--all,$(TASK))

validate:         ## acceptance rule + reference-agent validity matrix for TASK (or TASK=all)
	$(PY) tools/validate_task.py $(if $(filter all,$(TASK)),--all,$(TASK))

smoke:            ## one real-model sample on the fixture (costs cents; needs a key)
	$(UV) run inspect eval src/vulnfix_arena/task.py --model anthropic/claude-sonnet-5-5 \
	  -T tasks=fixture-zipslip -T conditions=C0 -T agent=react --log-dir $(LOGS)

run:              ## an official run from CONFIG (budget-checked)
	$(PY) tools/budget_check.py $(CONFIG)
	$(PY) tools/run.py $(CONFIG)

report:           ## metrics -> site/data/*.json + docs/results.md
	$(PY) tools/build_db.py
	$(PY) tools/report.py

site: report      ## rebuild site/data and serve the demo site on http://127.0.0.1:8000
	$(PY) -m http.server 8000 -d site

deploy-site:      ## copy site/ to DEST (e.g. DEST=/var/www/example.com/vulnfix-arena)
	tools/deploy_site.sh $(DEST)

reproduce: build-images  ## keyless: build, validate every task, run the test suites
	$(MAKE) validate TASK=all
	$(MAKE) test
	$(MAKE) test-docker

clean:
	$(UV) run inspect sandbox cleanup docker || true
	rm -rf .cache logs/dev
