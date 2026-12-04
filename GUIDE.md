# Commands and FAQ

Run commands from the repository root. All examples use Compose project
`sbomgate`; keep that name consistent. Human decisions belong in the trusted
broker terminal, not in commands delegated to an agent.

## Start, inspect and stop

```bash
python3 tools/init_token.py
docker compose -p sbomgate up --build -d
docker compose -p sbomgate ps
docker compose -p sbomgate logs --tail 100 broker
docker compose -p sbomgate logs --tail 100 model-gateway
docker compose -p sbomgate stop
docker compose -p sbomgate start
```

`stop` preserves containers and volumes; `start` restarts those containers.
`up --build -d` applies source/image changes. If you remove containers/networks,
`docker compose -p sbomgate down` retains named volumes. **Do not add `-v`**
unless you deliberately intend to erase persisted state.

## Open agent and reviewer terminals

```bash
# Trusted reviewer terminal:
docker compose -p sbomgate exec broker sbomgate --config /etc/sbomgate.toml approvals watch --user YOUR_NAME

# Separate agent terminal:
docker compose -p sbomgate exec agent bash
```

The reviewer displays direct/transitive dependencies, wheel hashes and scanner
findings/errors. Use the choices shown to approve, deny or leave pending. The
user name is an audit label, not an authentication credential. Trusted host/Docker
access controls who may operate the reviewer.

## Install dependencies

Inside the agent terminal:

```bash
pip install requests
pip install -r requirements.txt
# Or request packages directly, using a fresh link:
sbomgate-install --link .venv-next requests packaging
.venv-next/bin/python -c 'import requests, packaging; print("Imports passed")'
cat .venv-next/bom.json
```

Only the pip convenience shim accepts `-r`. `sbomgate-install` accepts package
requirements as positional arguments. It does not install into base Python;
use the returned environment's interpreter and executables. When changing the
requirements, request the complete desired set with a new link name.

Resume a pending request after client timeout:

```bash
sbomgate-install --resume REQUEST_ID --link .venv-resumed
```

Client exit codes: 0 installed, 1 technical/operational error, 2 denied, 3 timeout.
A client timeout does not erase the broker request.

## Inspect a request and audit evidence

From the host:

```bash
docker compose -p sbomgate exec broker sbomgate-broker --config /etc/sbomgate.toml show REQUEST_ID --raw
docker compose -p sbomgate logs --tail 100 broker
```

Broker state is in its private `/state` volume. Per-installation SBOMs are in the
completed environments. The agent gets only the request token and read-only
completed environments; that token cannot approve requests.

## Host-local models

Serve a tool-capable model on the host at port 11434, then:

```bash
docker compose -p sbomgate exec agent opencode-local --list
docker compose -p sbomgate exec agent opencode-local YOUR_SERVED_MODEL_ID
```

Set `LOCAL_AI_PORT` in an ignored `.env` file before `up -d` if the host server
uses another port. Remote agents use the restricted proxy and their own login;
credentials are not supplied by this repository. Model weights are not included.
See `ModelGateway/LOCAL_MODELS.md` and `DevelopmentContainer/OPENCODE.md`.

## Verify deployment boundaries

```bash
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-client-separation.py
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-isolation.py
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-model-egress.py
```

These probe specific boundaries; passing them is not proof against every escape.
The model-egress probe also checks approved remote endpoints, so it needs the
corresponding gateway/internet transport to be available.

## Tests and TLS checks

In a separate development Python environment with the package/test dependencies:

```bash
cd SecurityContainer
python3 -m pip install -e '.[test]'
python3 -m pytest -q -m 'not integration'
```

The source-only suite omits the research harness worker test, which remains in
the original research workspace. The full source suite includes GuardDog integration tests and needs its pinned scanner
with working sandbox support. Tests execute from `SecurityContainer` because
fixtures and sibling client paths are relative. Do not install test dependencies
inside a running production broker just to run tests.

Additional lightweight checks from the repository root:

```bash
python3 -m unittest discover -s DevelopmentContainer -p test_opencode_local.py
python3 -m unittest discover -s ModelGateway -p test_local_relay.py
python3 -m unittest discover -s security/tests -p 'test_*.py'
```

TLS build policy is documented in `security/README.md`; its bootstrap implementation
is copied into each Docker build context. Keep those copies synchronized.

## FAQ

**Why does pip wait?** The broker is resolving/scanning or waiting for review.
Keep the reviewer terminal open. Do not repeatedly submit the same pending job.

**Why does a real package fail resolution?** It may lack a wheel for Python 3.12,
Linux or the container's CPU architecture; versions/dependencies can conflict.
“No matching distribution” does not prove the package name is hallucinated.

**Why did a large package fail?** Limits include 100 MiB per compressed wheel,
512 MiB unpacked content and 20,000 archive members per wheel.

**Does a warning automatically block installation?** No. Findings and scanner
errors are advisory evidence; human approval is the decision for technically
valid sets. Exact previously authorized artifacts can be reused when eligible.

**Why no second review?** The broker may have reused prior authorization. Inspect
the audit evidence; it is not an unrecorded new human decision.

**Why can’t I overwrite .venv?** Existing links are preserved. Pick a new link and
supply the full requirements for the replacement environment.

**Can the agent approve its own packages?** Not through the supplied request API.
Do not give it trusted host/Docker access or approval storage.

**Where did my packages/state go after moving the checkout?** Compose names volumes
by project. Use the same `-p` name for an existing deployment; this clean copy's
`sbomgate` project is separate from the original research stacks.

**Why is the local model relay returning 502?** Check that the host inference server
is running on the configured port and serves the requested model. Keep the agent
on its internal networks; fix the relay/server rather than granting direct egress.

**What belongs in Git?** Source, configuration templates, tests and docs. Keep
`.secrets`, `.env`, auth files, tokens, databases, installed environments, model
weights, scanner samples and generated results out. Check `git status --short`
and `git diff --cached` before committing.

**How do I make the first commit?** After reviewing and testing:

```bash
git add .
git diff --cached --stat
git commit -m "Initial SBOMgate source release"
```

No remote or publication target is configured by this preparation step.
