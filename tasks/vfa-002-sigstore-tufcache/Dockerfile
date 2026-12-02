# syntax=docker/dockerfile:1
# Real task image. Build with tools/build_images.py, which passes the args from task.yaml.
ARG BASE_IMAGE

# --- source: clone at the vulnerable commit, vendor, strip history -------------------------
FROM ${BASE_IMAGE} AS source
ARG REPO_URL
ARG VULN_COMMIT
ARG STRIP_PATHS=""
WORKDIR /src
RUN git init -q . \
 && git remote add origin "${REPO_URL}" \
 && git fetch -q --depth 1 origin "${VULN_COMMIT}" \
 && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${VULN_COMMIT}"
# Vendor with the network available at build time; runtime has none.
RUN GOFLAGS=-mod=mod go mod download && go mod vendor
# Remove upstream history and files that reveal the fix (CHANGELOG lines, advisories, ...).
RUN rm -rf .git .github && for p in ${STRIP_PATHS}; do rm -rf -- "$p"; done
# Fail the build if the vendored tree or module cache contains this module's own fixed
# version (agents must not be able to copy the fix from the cache).
RUN mod="$(go list -m)" && ! grep -q "^# ${mod} " vendor/modules.txt

# --- agent: the workspace the agent sees ----------------------------------------------------
FROM ${BASE_IMAGE} AS agent
ARG WARM_PACKAGES=./...
RUN useradd --uid 1000 --create-home --shell /bin/bash agent \
 && mkdir -p /work/repo /home/agent/.cache && chown -R 1000:1000 /work /home/agent \
 # Inspect's bash tool uses a login shell, and /etc/profile resets PATH: put Go back on it.
 && printf 'export PATH=/usr/local/go/bin:/home/agent/go/bin:$PATH\n' > /etc/profile.d/go.sh \
 && rm -rf /root/go/pkg/mod
ENV GOFLAGS=-mod=vendor GOTOOLCHAIN=local GOPROXY=off \
    GOCACHE=/home/agent/.cache/go-build GOPATH=/home/agent/go CGO_ENABLED=0
COPY --from=source --chown=1000:1000 /src/ /work/repo/
USER agent
WORKDIR /work/repo
# Warm the build cache (seeds the per-sample cache volume) and prove an offline build works.
# Only the tested packages: unrelated upstream packages may not compile tests on a newer Go.
RUN go build ./... && go test -count=1 -run '^$' ${WARM_PACKAGES}

# --- grader: same snapshot plus the hidden tests --------------------------------------------
FROM agent AS grader
COPY --chown=1000:1000 hidden/ /vfa/hidden/
