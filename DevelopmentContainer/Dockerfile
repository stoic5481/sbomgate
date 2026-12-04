FROM python:3.12-slim AS agent
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY bootstrap_tls.py /opt/bootstrap_tls.py
RUN python /opt/bootstrap_tls.py

# Tools and Codex are installed at build time, before runtime egress is isolated.
# Debian's Node/npm packages provide the existing npm-based Codex installation.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git build-essential nodejs npm jq less procps \
    && rm -rf /var/lib/apt/lists/* \
    && npm install -g @openai/codex \
    && npm cache clean --force
ARG OPENCODE_VERSION=1.18.35
RUN npm install -g opencode-ai@${OPENCODE_VERSION} && npm cache clean --force
COPY --chmod=755 opencode-launch.sh /opt/opencode-launch.sh
COPY --chmod=755 opencode-local.py /usr/local/bin/opencode-local
RUN ln -s "$(readlink -f /usr/local/bin/opencode)" /opt/opencode-original \
    && ln -sf /opt/opencode-launch.sh /usr/local/bin/opencode

WORKDIR /opt/sbomgate-client
COPY client/pyproject.toml ./
COPY client/sbomgate_client ./sbomgate_client
RUN python -m pip install --no-cache-dir .
RUN python /opt/bootstrap_tls.py --check
# Only the agent's pip entry point is redirected; broker pip stays original.
COPY agent-pip-main.py /usr/local/lib/python3.12/site-packages/pip/__main__.py
RUN useradd --uid 1001 --create-home agent \
    && mkdir -p /workspace /home/agent/.codex /home/agent/.local/share/opencode /home/agent/.config/opencode \
    && chown -R agent:agent /workspace /home/agent/.codex /home/agent/.local /home/agent/.config \
    && ln -sf /usr/local/bin/sbomgate-pip /usr/local/bin/pip \
    && ln -sf /usr/local/bin/sbomgate-pip /usr/local/bin/pip3
COPY --chown=1001:1001 codex-config.toml /home/agent/.codex/config.toml
COPY --chown=1001:1001 workspace-AGENTS.md /workspace/AGENTS.md
COPY --chown=1001:1001 opencode.json /home/agent/.config/opencode/opencode.json
USER agent
WORKDIR /workspace
ENV SBOMGATE_URL=http://broker:8766 SBOMGATE_TOKEN_FILE=/run/secrets/agent_token
ENV OPENCODE_DISABLE_MODELS_FETCH=true OPENCODE_DISABLE_AUTOUPDATE=true
CMD ["sleep", "infinity"]
