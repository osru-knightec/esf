# Self-hosting sandbox image for running ESF against the ESF repository itself
# (Go 1.27.4 + pre-warmed Go module cache + Node 22 + console npm cache + Copilot CLI).
# Build from the ESF repository root:
#   docker build -f deploy/docker/selfhost.Dockerfile -t esf-selfhost:latest .
FROM golang:1.27.4-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    GOPATH=/opt/go \
    GOMODCACHE=/opt/go/pkg/mod \
    GOCACHE=/tmp/go-build \
    NPM_CONFIG_CACHE=/opt/npm-cache \
    NO_COLOR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      git \
      gnupg \
      jq \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
       | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
       > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g @github/copilot \
    && rm -rf /var/lib/apt/lists/*

# Pre-warm the Go module cache so `go test` and `go vet` run completely offline.
WORKDIR /tmp/prewarm-go
COPY go.mod go.sum ./
RUN mkdir -p /opt/go/pkg/mod \
    && go mod download \
    && chmod -R a+rX /opt/go \
    && rm -rf /tmp/prewarm-go

# Pre-warm the console frontend npm cache so `npm ci --offline` works offline.
WORKDIR /tmp/prewarm-web
COPY internal/console/web/package.json internal/console/web/package-lock.json ./
RUN mkdir -p /opt/npm-cache \
    && npm ci --cache /opt/npm-cache \
    && chmod -R a+rwX /opt/npm-cache \
    && rm -rf /tmp/prewarm-web

# Wrapper reading the ESF prompt from stdin for headless Copilot CLI runs.
RUN cat <<'EOF' > /usr/local/bin/esf-copilot
#!/bin/sh
set -eu
export COPILOT_HOME="${COPILOT_HOME:-/tmp/copilot-home}"
export GOCACHE="${GOCACHE:-/tmp/go-build}"
export NO_COLOR=1
mkdir -p "$COPILOT_HOME" "$GOCACHE"
PROMPT="$(cat)"
exec copilot -p "$PROMPT" --allow-all --no-ask-user "$@"
EOF
RUN chmod 0755 /usr/local/bin/esf-copilot

RUN useradd -m -u 1000 -s /bin/bash sandbox \
    && mkdir -p /workspace /etc/esf /tmp/go-build \
    && chown -R sandbox:sandbox /workspace /tmp/go-build

WORKDIR /workspace
USER sandbox
