# SBOMgate

SBOMgate controls Python package installation by coding agents. An agent submits
requirements to a separate broker; the broker resolves wheels, verifies their
hashes, runs sandboxed GuardDog scans, and presents evidence to a trusted reviewer.
Approved dependencies are installed offline into an environment the agent can
read but cannot modify. Each installation produces a CycloneDX SBOM and audit trail.

The core is independent of any coding-agent product. The supplied development
image includes OpenCode and Codex as example clients; neither receives approval
credentials or broker storage.

## What it does

- Resolves direct and transitive PyPI wheel dependencies for the container platform.
- Checks artifact hashes and archive limits before approval and installation.
- Records scanner findings and errors as advisory evidence for human review.
- Approves or denies requests in a trusted broker-side terminal.
- Reuses prior authorization for eligible exact artifacts and dependency sets.
- Keeps the agent off unrestricted internet networks, redirects supported pip
  commands to the broker, and exposes completed environments read-only.
- Saves request decisions, installation outcomes and per-environment SBOMs.
- Routes remote model traffic through an allowlisted gateway, with a separate
  restricted relay for host-local models.

## Quick start

Requirements: Docker Engine/Desktop with Compose v2 and a host compatible with
GuardDog's sandbox. Docker images use Python 3.12. Local token setup requires
Python 3.11+ (on this Mac, `/opt/homebrew/bin/python3`). The host-local relay defaults to port 11434; an inference server and
model are optional and supplied separately.

From this repository directory:

```bash
python3 tools/init_token.py
docker compose -p sbomgate config --quiet
docker compose -p sbomgate up --build -d
```

In a trusted host terminal, start the reviewer:

```bash
docker compose -p sbomgate exec broker sbomgate --config /etc/sbomgate.toml approvals watch --user YOUR_NAME
```

In another terminal, submit a request:

```bash
docker compose -p sbomgate exec agent sbomgate-install --link .venv-demo requests
```

Review the evidence in the reviewer terminal, then approve or deny. After approval:

```bash
docker compose -p sbomgate exec agent .venv-demo/bin/python -c 'import requests; print(requests.__version__)'
docker compose -p sbomgate exec agent cat .venv-demo/bom.json
```

Choose a new link name for another request; existing links are not overwritten.
Keep using the same Compose project name to retain access to its named volumes.

## Repository layout

| Path | Purpose |
|---|---|
| `SecurityContainer/` | Broker, policy, artifact validation, scanner adapter, SBOM/audit code and tests |
| `DevelopmentContainer/` | Request-only client, pip shim, example agent image and boundary checks |
| `ModelGateway/` | Allowlisted remote-model proxy and host-local relay |
| `security/` | Shared TLS bootstrap policy and regression checks |
| `compose.yaml` | Container, network, resource and volume configuration |
| `GUIDE.md` | Common commands, troubleshooting and FAQ |
| `tools/init_token.py` | Safe first-time request-token creation |

## Scope and limits

The container broker currently installs **PyPI wheels only**: no source builds,
VCS URLs, editable installs, npm or Cargo installation through this workflow.
GuardDog findings are not proof of malware, and a clean scan is not a safety
certificate. Technically valid sets can be approved despite findings or scanner
errors. The reviewer must remain outside the agent's control.

Docker/host isolation must be verified on the deployment host. Never mount the
Docker socket or broker state into the agent, attach it to unrestricted internet,
or disable GuardDog sandboxing to work around configuration problems.

This source repository excludes research papers, experiment harness/results,
reports, credentials, databases and legacy duplicate trees. Existing standalone
compatibility modules remain because the CLI and tests use them. See
[the command guide](GUIDE.md) for checks, tests and operational details.
