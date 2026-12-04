# Security container assets

`Dockerfile` builds the `broker` service; `broker.toml` configures its private
state, environments, and scanner. The Python package source and build metadata are colocated in this folder.
The root `compose.yaml` connects it to the isolated agent built from
`DevelopmentContainer/Dockerfile`. Each service has its own build context; only
the lightweight request client is installed in the development image. Run the commands below from the repository root.

# Human-approved Python dependencies

This is a single-project, PyPI wheels-only broker. The agent requests its complete
set of requirements, a trusted terminal reviewer approves or denies new resolved sets,
and the broker builds a fresh read-only Python environment. The agent receives
a `.venv` symlink only after successful installation. It works independently of
which agent drives the shell; it does not depend on agent-specific permission hooks.

## Start on a Docker host

Use a Linux Docker host with Compose v2 and a kernel that supports GuardDog's
required sandbox (Landlock on Linux). Development can stay in a devcontainer.
Run the following **from the host**, not from inside the agent container:

```bash
mkdir -p .secrets
python3 -c 'import secrets; from pathlib import Path; Path(".secrets/agent-token").write_text(secrets.token_hex(32) + "\n")'
# Compose file-backed secrets must be readable by the non-root container users.
# Grant only read access to this request-only token for the demo.
chmod 644 .secrets/agent-token

docker compose up --build -d
```

`.secrets/` is excluded from Git and the Docker build context. The agent token
permits request creation, status queries and installation of already-approved
requests. It cannot approve or deny. Do not reuse it for unrelated projects.
In managed deployments use your secret store rather than the demo file.

Open the human reviewer in a **trusted host terminal**:

```bash
docker compose exec broker sbomgate --config /etc/sbomgate.toml approvals watch --user alice
```

In another terminal, submit an installation from the agent:

```bash
docker compose exec agent sbomgate-install 'httpx==0.28.1' \
  --reason 'HTTP client for the project' --requested-by 'agent/session-123'
```

Inside the supplied agent image, `pip install 'httpx==0.28.1'` and
`pip install -r requirements.txt` also submit to this workflow. The convenience
shim accepts PyPI requirements only; unsupported pip flags fail explicitly.
`python -m pip install` and `python3 -m pip install` route through the same
shim in the supplied agent image. Arbitrary replacement pip implementations and
other virtualenvs are outside this experiment; network isolation blocks direct downloads.

The reviewer sees every resolved direct and transitive dependency, exact wheel,
source, SHA-256, scanner version, scan time and all normalized GuardDog findings.
Choose `a` to approve, `d` to deny, or `s` to leave pending. GuardDog findings
and scanner failures are advisory: an explicit human approval authorizes the exact
reviewed files regardless of scanner results. Sandboxing stays enabled. Stale evidence is refreshed
and must be reviewed again. Ctrl-C leaves undecided requests pending.

After approval, the requesting command installs through the broker and returns:

```bash
docker compose exec agent .venv/bin/python -c 'import httpx; print(httpx.__version__)'
docker compose exec agent cat .venv/bom.json
```

Use `.venv/bin/python` and `.venv/bin/<tool>` for builds, or activate `.venv` in
an interactive shell. The environment does not contain pip. Its contents are
mounted read-only in the agent. The agent's base interpreter remains available
for its own tools, but its direct internet downloads are blocked.

Each request creates a fresh environment; environment management is unchanged. Supply the **full desired requirements**
when adding or upgrading a dependency and use a new link, for example
`--link .venv-next`. No existing environment is silently replaced. Use
`--resume REQUEST_ID --link .venv-next` after an approval wait times out. Exit codes:
`0` installed, `1` operational error, `2` denied/blocked/failed, `3` timeout.
Timeout does not approve, deny or cancel the request.

A reviewer can inspect saved evidence without another prompt:

```bash
docker compose exec broker sbomgate-broker --config /etc/sbomgate.toml show REQUEST_ID --raw
```

Skipped requests are shown again when the reviewer command restarts. A broker
restart marks interrupted resolution/installation jobs failed; submit them again.
Pending and approved requests survive restart. The SQLite `events` table records
each job transition with its full evidence in the same transaction as job state.

## Verify enforcement

```bash
docker compose exec -T agent python - < DevelopmentContainer/check-isolation.py
```

This probes direct PyPI/CDN/internet access, direct `python -m pip download`,
absence of the Docker socket and approval database, and read-only environments.
Then manually deny a request and verify the waiting client exits with code 2 and
creates no environment link. Also run an approved request to exercise the real
GuardDog sandbox and offline installer. Scanner failures are advisory evidence for human review;
never add `--no-sandbox` to work around a host limitation.

## Trust boundaries and scope

- `broker` has an upstream network, its private state volume and write access to
  environments. `agent` has only internal `packages`/`models` networks, a workspace and read-only
  environments. No service publishes host ports or mounts the Docker socket.
- Human authentication is host/Docker access. `--user` is an audit label, not an
  authentication mechanism. Only trusted operators may access the broker
  container, state volume, Compose file or Docker daemon. The reviewer must run in the broker via trusted host Docker access; attempting
  the same command inside the agent grants no access to broker state or decisions.
- Requests cannot specify URLs, VCS/local sources, alternate indexes or pip
  options. pip resolves binary distributions from PyPI. Direct-URL dependencies
  discovered during resolution are rejected. The resolver processes untrusted
  metadata in the broker and may fetch metadata before rejecting it; it is not
  a hardened multi-tenant resolver sandbox. Run this stack on a dedicated host/VM
  without ambient cloud credentials or access to sensitive internal services.
- GuardDog scans the **downloaded wheel**, not a different source distribution.
  Local-file scanning covers code rules; registry metadata rules are not included
  in this scan. The displayed hash is computed locally and checked before scan,
  approval and installation. No vulnerability or license verdict is implied.
- Exact project-scoped artifact trust is stored in broker.db after a human-approved
  installation and SBOM succeed. All artifacts trusted with unchanged scan evidence
  and backed by their SBOM -> automatic ALLOW; any new artifact or changed scan
  evidence -> review the complete set. No standalone approval store is consulted.
  Automatic ALLOW, human decisions, presented evidence, and technical failures are audited.
- Broker and agent images share Python 3.12 and the same target architecture.
  Cross-platform resolution and source/build dependency compilation are unsupported.
  Project build backends and build tools must also be requested as wheels; run
  project builds offline, without automatic build-isolation downloads.
- The broker installs pinned hashes using `--no-index`, `--require-hashes`,
  `--only-binary` and `--no-deps` after resolving the entire dependency set.
  It checks pip's successful report before writing `bom.json`. It never runs the
  newly installed Python interpreter or project code. The SBOM describes this
  dependency environment, not arbitrary later agent edits or the base image.
  Declared requirements are preserved; dependency edges involving extras are
  conservative (they can include an optional edge to another installed package).
- Failed or incomplete environments remain inaccessible to the agent's different
  UID. Approved environments become readable after installation. Audit/storage
  retention and garbage collection are operator tasks; named volumes persist
  through `docker compose down`.

## Using a live coding agent

The supplied `agent` image includes Codex and development tools plus the standalone
request client. Claude Code and OpenCode are not installed because the repository
had no established installation method for them. Add supported agents at build
time, keep UID 1001, and retain the internal-only runtime network. Agent settings
can instruct it to use `sbomgate-install` and the returned environment; enforcement
comes from network and volume isolation, not those instructions.

The third service, `model-gateway`, permits HTTPS only to `api.openai.com`,
`auth.openai.com`, and `chatgpt.com`. It joins internal `models` and external
`model-upstream`; the agent never joins an external network. See
[the gateway guide](../ModelGateway/README.md) for Codex login and verification.
Do not attach the agent to `upstream`, expose a generic internet proxy, or mount
a Docker socket. Likewise,
fetch source repositories via a separately controlled path or stage them into
the workspace. Arbitrary internet/browser/repository access would also provide
routes to obtain unreviewed code and is outside this first deployment.

## Local tests without Docker

```bash
cd SecurityContainer
PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -m 'not integration'
```

The broker tests use generated real wheels and real offline pip installations,
with mocked registry/scanner evidence. Real GuardDog and container isolation
checks must also run on the deployment host before treating it as enforced.

## Human authority and technical errors

Resolution/download/hash/identity/installation failures are technical errors, not
human denials. A registry/network outage is reported as an operational failure;
it is never treated as proof of maliciousness. Optional PyPI release metadata
lookup failure is displayed as unavailable evidence and does not block review.
The terminal shows project/release links, available metadata, direct/transitive
roles, exact hashes, scanner findings, and broker trust/SBOM status. Previously
created jobs without enrichment show that metadata was not collected.

Trust schema is added without deleting or rewriting existing jobs/events. Existing
installation history is preserved but is not automatically backfilled as trust.
New human-approved successful installations establish reusable trust. A denied
request releases no environment. Explicit approval remains sufficient when
scan evidence is old at installation time; hashes are always verified again.
