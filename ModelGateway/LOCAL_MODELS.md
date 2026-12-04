# Restricted host-local model access

`local-model-gateway` is a fourth Compose service. It exposes
`http://local-model-gateway:8080/v1` on the internal `models` network and forwards
to one fixed host, `host.docker.internal`, on `LOCAL_AI_PORT` (default **11434**).
Only GET `/v1/models` and POST `/v1/chat/completions` are forwarded. Streaming
responses are preserved. Arbitrary URLs, CONNECT tunnels, query strings, model
pull/delete endpoints and upstream redirects are rejected. `/health` checks the
relay itself, not whether a model is running. An unavailable host returns HTTP 502.

The agent remains on internal-only networks. The relay alone joins `model-upstream`
as well as `models`, with a host-gateway mapping. It runs non-root, read-only,
without capabilities, published ports, volumes, package tokens or approval state.
The existing Squid gateway, exact public allowlist and broker path are unchanged.

## Start your model on the host

For this host's larger coding model, see the
[Qwen3-Coder 30B / 64k profile](profiles/README.md), including installation,
memory measurements and the dedicated OpenCode launcher.

Run your own Ollama, LM Studio or other OpenAI-compatible server on the Mac.
Provision/download its models on the host, outside the agent. For Ollama's usual
configuration the port is 11434; LM Studio commonly uses 1234. Choose a model
that supports tool calls for engineering tasks. No real model or account is
installed or authenticated by this change.

Verify on the host:

```bash
curl http://127.0.0.1:11434/v1/models
```

Docker Desktop loopback access through `host.docker.internal` was verified with a
temporary host mock server. On Linux, the server may need to bind the Docker bridge
host address rather than 127.0.0.1. Keep its listening address/firewall limited to
trusted callers; broad LAN binding is not needed for the verified Mac setup.

From the repository root, preserving the experiment's existing project name and volumes:

```bash
docker compose -p sbomgate up --build -d agent local-model-gateway
docker compose -p sbomgate exec agent opencode-local --list
docker compose -p sbomgate exec agent opencode-local YOUR_MODEL_ID
```

Use an exact ID printed by `--list`. This selects provider `host-local` using
OpenCode's bundled `@ai-sdk/openai-compatible` SDK. Remote OpenAI remains available.
Recreating agent closes existing shells, while files and logins persist.

For another port, configure it in ignored `.env`, for example:

```text
LOCAL_AI_PORT=1234
```

Then recreate only the relay:

```bash
docker compose -p sbomgate up -d --no-deps local-model-gateway
```

The model server must implement `/v1/models` and `/v1/chat/completions`. If it
requires authentication, set `LOCAL_AI_API_KEY` in the development shell before
launching `opencode-local`; no real key is hard-coded. The helper's no-auth marker
is only an SDK placeholder. The relay forwards Authorization to the fixed host
server and logs method/allowed route only, never headers or model bodies.

## Proxy handling and security scope

`opencode-local` adds **only** `local-model-gateway` to uppercase/lowercase NO_PROXY
for its child OpenCode process, and merges an inline provider config. It does not
overwrite persistent OpenCode configuration or credentials. Plain `opencode`
retains its remote-provider configuration. General proxy variables, global
NO_PROXY, `SBOMGATE_URL=http://broker:8766` and package interception are unchanged.
No direct host bypass or unrestricted outbound network is given to the agent.

The selected host model service is trusted infrastructure: it receives prompts
and returns model data/code. The relay limits destination and API routes, not the
semantic contents of model requests/responses. A compromised or intentionally
proxying model server is outside this boundary. The relay does not authorize
packages; human approvals remain exclusively in the security shell.

## Verification

```bash
docker compose -p sbomgate exec agent opencode-local --list
docker compose -p sbomgate exec agent opencode-local YOUR_MODEL_ID run 'Reply exactly: local model works'
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-local-model.py
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-isolation.py
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-model-egress.py
```

The local check rejects forbidden routes even when no host model exists. The
existing checks prove PyPI/direct-internet blocking and broker authentication.
Unit and Docker Desktop host-fixture checks, with no real model credentials:

```bash
python3 -m unittest discover -s ModelGateway -p test_local_relay.py
python3 ModelGateway/test_host_route.py
```

The fixture uses only temporary servers/containers, removes its own test relay,
and preserves all state volumes and live human requests.

References: [OpenCode local providers](https://opencode.ai/docs/providers/),
[Ollama OpenAI-compatible API](https://docs.ollama.com/api/openai-compatibility).
