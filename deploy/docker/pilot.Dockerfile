# Pilot sandbox image for running ESF locally on Docker/Colima with
# GitHub Copilot CLI and Python/uv (offline-ready for Python repos).
FROM ghcr.io/astral-sh/uv:latest AS uv-bin
FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive \
    UV_CACHE_DIR=/opt/uv-cache \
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
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

COPY --from=uv-bin /uv /uvx /usr/local/bin/

# Pre-warm uv cache & install common Python test dependencies for offline runs.
RUN mkdir -p /opt/uv-cache \
    && uv pip install --system \
         "uv-build>=0.11.16,<0.12.0" \
         "tree-sitter==0.26.1" \
         "tree-sitter-c-sharp==0.23.5" \
         "pytest==9.2.0" \
         "iniconfig==2.3.1" \
         "packaging==26.3" \
         "pluggy==1.7.0" \
         "pygments==2.21.0" \
    && chmod -R a+rwX /opt/uv-cache

# Wrapper that reads the ESF task prompt from stdin and invokes GitHub Copilot
# CLI in non-interactive headless mode inside the sandbox.
RUN cat <<'EOF' > /usr/local/bin/esf-copilot
#!/bin/sh
set -eu
export COPILOT_HOME="${COPILOT_HOME:-/tmp/copilot-home}"
export NO_COLOR=1
mkdir -p "$COPILOT_HOME"
PROMPT="$(cat)"
exec copilot -p "$PROMPT" --allow-all --no-ask-user "$@"
EOF
RUN chmod 0755 /usr/local/bin/esf-copilot

# Non-root sandbox user for ESF hardening (require_non_root = true).
RUN useradd -m -u 1000 -s /bin/bash sandbox \
    && mkdir -p /workspace /etc/esf \
    && chown -R sandbox:sandbox /workspace

WORKDIR /workspace
USER sandbox
