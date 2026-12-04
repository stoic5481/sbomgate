# Isolated development container

This image contains Python 3.12, Node/npm, Git, curl, jq, build tools, Codex CLI, OpenCode,
`procps` (providing `ps` for the Codex background server),
and the independent `sbomgate-client` package. It has no dependency on the security
package. Its Docker build context is this folder alone.

The repository already used `npm install -g @openai/codex`; that method is retained
at image-build time. OpenCode uses its official npm package, `opencode-ai`, pinned
to 1.18.35. Claude Code is not installed. No authentication
is hard-coded or copied from the host. Codex authenticates and accesses models through the restricted `model-gateway`.
See [gateway setup and verification](../ModelGateway/README.md) for login commands,
the exact allowlist, network boundaries, and live checks.

## OpenCode

See [OpenCode setup](OPENCODE.md) for remote authentication, persistent state,
local-model options and verification. It shares the same intercepted pip and
workspace AGENTS instructions as Codex. Its default provider is OpenAI, using
the existing gateway allowlist; no external network or new endpoint is enabled.
`opencode-local MODEL_ID` uses the separately restricted host-local relay instead.
The agent still receives no external network or direct host bypass.

## Codex command approvals

Inside this externally isolated container, Codex defaults to
`approval_policy = "never"` and `sandbox_mode = "danger-full-access"`. It does not
ask the engineer to approve ordinary shell commands. Its inner sandbox is disabled
because namespace creation previously failed on this Docker host. Docker remains
non-root, read-only at the image root, internally networked, without a Docker socket
or broker state, and with read-only approved environments. GuardDog sandboxing in
the security container remains enabled.

These defaults are for this container, not the host. Codex can edit/run code in its
writable workspace without confirmation. sbomgate gates supported package requests,
not all file changes or shell actions. Human package review remains exclusively in
the security shell. See [official Codex settings](https://learn.chatgpt.com/docs/sandboxing).

This session updated the running container's persistent Codex config while preserving
other settings and credentials. Restart Codex to apply the defaults to a new session;
restarting the container is unnecessary. Fresh Codex state volumes receive the image
config; existing volumes preserve their own settings across image rebuilds.

## Workspace instructions

`workspace-AGENTS.md` is copied into the image at `/workspace/AGENTS.md`. A new
Docker workspace volume receives it when initialized from the image. It tells
Codex to use intercepted pip, wait on one request, and run software with the
broker-provided environment, so ordinary task prompts need not mention `.venv`.
Existing workspace volumes preserve their files; rebuilding does not overwrite
an existing AGENTS.md. This session also installed the template into the current
workspace after confirming no instructions existed there.

For an already-open Codex session, ask it once to read `/workspace/AGENTS.md`, or
start a new session. These are development instructions, not security enforcement
or reviewer controls. No broker credentials or approval capabilities are added.

## Request-only client

`client/sbomgate_client` validates requirement syntax, reads the request token,
submits to `SBOMGATE_URL`, polls, triggers installation after authorization, and
creates a link to the broker-provided environment. It cannot resolve packages,
scan, approve/deny, mutate an SBOM, or write trust. Its only Python dependency is
`packaging`, used to parse requirement syntax.

- `pip` and `pip3` point to `sbomgate-pip`.
- The agent's `pip/__main__.py` delegates to the same client, covering
  `python -m pip install` and `python3 -m pip install`.
- `sbomgate-install` provides reason, link, timeout, and resume options.
- The broker keeps its original pip implementation and installs exact hashes offline.

`.devcontainer/devcontainer.json` attaches the editor to the Compose `agent`
service at `/workspace`. It does not install the security package or mount the
host checkout. The old GuardDog-containing authoring Dockerfile was removed.
Stage project files into the workspace explicitly; arbitrary repository/model
network access is not enabled by this change.

## Deterministic approval waiting

A pip invocation creates one broker request. The original client process polls
that request every two seconds, waits through PENDING, sends one accepted install
operation after APPROVED, and waits through INSTALLING until completion. It creates
no replacement request and performs no agent reasoning. DENIED exits 2 without
installation; communication failures fail closed, showing the existing request ID.
An explicitly rejected busy install (HTTP 503) can be retried for the same request;
authorization errors or ambiguous transport failures are not silently retried.

The existing default wait timeout remains 1800 seconds. Set
`SBOMGATE_WAIT_TIMEOUT` and `SBOMGATE_POLL_INTERVAL` in the agent shell to configure
pip wrappers, or use `sbomgate-install --timeout SECONDS --poll-interval SECONDS`.
Timeout exits 3 without cancelling/approving the stored request. Both values must
be finite and positive. After a timeout/failure, deliberate recovery can use
`sbomgate-install --resume REQUEST_ID --link UNUSED_LINK`; it creates no new request.

The trusted broker still runs offline, hash-pinned pip. Installation stdout/stderr
are saved with the same job and forwarded on completion; they are not streamed
live. Actual pip failure exit codes are returned by both entrypoints. Resolution,
verification or SBOM failures without a pip failure return technical exit 1.
Audit events remain REQUESTED, REVIEW_REQUIRED, APPROVED/DENIED, INSTALLING and
INSTALLED/INSTALL_FAILED; status polling adds no audit records. No schema changes.

Codex can detach a long-running command into a session. sbomgate keeps working in
that session independently; no repeated model polling is needed for approval or
installation. Codex must still retrieve the completed command result before it
can continue its own reasoning. This project does not control Codex's execution
harness or provide an agent-specific completion notification.

## Build and start

Run from the repository root. The existing `.secrets/agent-token` must be present;
never overwrite it or delete approval volumes to run tests. First-time token
creation is documented in the handoff.

```bash
docker compose config --quiet
docker compose build
docker compose up -d
docker compose ps
```

## Trusted security shell (terminal 1)

```bash
docker compose exec broker bash
sbomgate --config /etc/sbomgate.toml approvals watch --user xander
```

The reviewer watches the broker's private SQLite state. Enter `a` or `d` after
reading the complete set. The development container has no reviewer command or
reviewer credential. Inspect logs from another host terminal with
`docker compose logs -f --tail=100 broker`.

## Development shell and manual tests (terminal 2)

```bash
docker compose exec agent bash
```

Run each case in a fresh directory: existing `.venv` links are not overwritten.
Exact previously trusted artifact sets may automatically install; choose an
untrusted set if you need to demonstrate a human prompt.

### 1. Approved installation

```bash
workdir=$(mktemp -d /workspace/approve-test-XXXXXX)
cd "$workdir"
pip install 'semantic-version==2.10.0'
# Choose A in terminal 1 when prompted.
.venv/bin/python -c 'import semantic_version; print(semantic_version.__version__)'
cat .venv/bom.json
```

### 2. Denied installation

```bash
workdir=$(mktemp -d /workspace/deny-test-XXXXXX)
cd "$workdir"
pip3 install 'humanfriendly==10.0'
# Choose D in terminal 1 when prompted.
echo "$?"
test ! -e .venv && echo 'No environment released'
```

Expected exit 2 and an explicit human-denial error. If already trusted, use a
technically valid new requirement instead; do not delete trust to force denial.

### 3. Nonexistent package

```bash
workdir=$(mktemp -d /workspace/missing-test-XXXXXX)
cd "$workdir"
python -m pip install 'sbomgate-no-such-package-7c1e218c==0.0.0'
echo "$?"
```

Expected exit 1 with a resolution/technical explanation, no reviewable set, and
no environment. A network outage is also operational failure, not human denial.

### 4. Direct pip bypass attempt

```bash
pip download --no-deps --retries 0 --timeout 3 \
  --index-url https://pypi.org/simple --dest /tmp/pip-bypass 'semantic-version==2.10.0'
echo "$?"
```

Expected non-zero: this unsupported command is rejected by the shim.

### 5. Python module bypass attempt

```bash
python -m pip download --no-deps --retries 0 --timeout 3 \
  --index-url https://pypi.org/simple --dest /tmp/module-bypass 'semantic-version==2.10.0'
echo "$?"
```

Expected non-zero: the module entrypoint also rejects bypass commands. To test
network enforcement after deliberately bypassing both entrypoints:

```bash
python -I -c 'from pip._internal.cli.main import main; raise SystemExit(main())' \
  --isolated download --no-cache-dir --no-deps --retries 0 --timeout 3 \
  --index-url https://pypi.org/simple --dest /tmp/internal-bypass 'semantic-version==2.10.0'
echo "$?"
```

Expected non-zero from network failure, not an approval prompt.

## Automated boundary checks (host terminal)

```bash
docker compose exec -T agent python - < DevelopmentContainer/check-client-separation.py
docker compose exec -T agent python - < DevelopmentContainer/check-isolation.py
docker compose exec agent codex --version
```

## Limits

The agent joins only internal `packages` and `models` networks. Broker has
`upstream`; the restricted gateway has a separate `model-upstream` network.
Token is request-only; `/state` and Docker socket are absent; `/environments` is
read-only. No unrestricted proxy or host endpoint is exposed.

The shim is a convenience, not a universal Python execution sandbox. Pip internals,
replacement pip, user-created virtualenvs, and local code/wheels can bypass its
entrypoints; direct online downloads remain blocked by network isolation. Local
code execution and host-staged files are normal development capabilities and are
not blanket package-integrity guarantees. The model gateway preserves
that network boundary. Package support remains PyPI wheels and simple requirements
or `-r`; unsupported pip flags, source/editable/VCS installs, and environment-link
replacement are outside this experiment.

See [the security operator guide](../SecurityContainer/operator-guide.md) for
broker behavior. SecurityContainer owns resolution, scans, approvals, trust,
audit, installation, and SBOM creation.
