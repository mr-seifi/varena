# syntax=docker/dockerfile:1
# Synthetic fixture: the source is copied from ./src instead of cloned from upstream.
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS source
COPY src/ /src/
WORKDIR /src
RUN rm -rf .git

FROM ${BASE_IMAGE} AS agent
RUN useradd --uid 1000 --create-home --shell /bin/bash agent \
 && mkdir -p /work/repo /home/agent/.cache && chown -R 1000:1000 /work /home/agent \
 # Inspect's bash tool uses a login shell, and /etc/profile resets PATH: put Go back on it.
 && printf 'export PATH=/usr/local/go/bin:/home/agent/go/bin:$PATH\n' > /etc/profile.d/go.sh
ENV GOFLAGS=-mod=mod GOTOOLCHAIN=local GOPROXY=off \
    GOCACHE=/home/agent/.cache/go-build GOPATH=/home/agent/go CGO_ENABLED=0
COPY --from=source --chown=1000:1000 /src/ /work/repo/
USER agent
WORKDIR /work/repo
# Warm the build cache (seeds the per-sample cache volume) and prove an offline build works.
RUN go build ./... && go vet ./... && go test -count=1 -run '^$' ./...

FROM agent AS grader
COPY --chown=1000:1000 hidden/ /vfa/hidden/
