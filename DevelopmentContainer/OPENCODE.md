# OpenCode in the isolated development container

OpenCode 1.18.35 is installed with the official `opencode-ai` npm package during
image construction. Runtime package downloads remain restricted. No broker,
scanner, reviewer or security database is installed in the development image.

## Launch in the existing experiment

From the repository root, using the same Compose project name as your existing containers:

```bash
docker compose -p sbomgate build agent
docker compose -p sbomgate up -d --no-deps agent
docker compose -p sbomgate exec agent bash
opencode
```

Recreating `agent` closes its running shells/processes. Workspace, Codex login,
broker decisions and approved environments remain in their existing volumes.
Use `build01` instead of `sbomgate` if that is your experiment's project name.
Do not remove volumes. A rebuilt image is tested separately before applying it
to the existing development shell.

Inside OpenCode, run `/connect`, select **OpenAI**, and choose **Manually enter
API Key**. Enter your own key interactively; it is not included in the repository.
Then use `/models` to select a model available to your account. API billing/access
can differ from a ChatGPT subscription. OpenCode also offers ChatGPT authentication;
use its headless/device flow where offered, completing it in the host browser.
Browser callback login is not forwarded into this container; no ports are published.
OpenCode authenticates separately from Codex; existing Codex login is not copied.

Ask: `Write a banner script using pyfiglet. Install dependencies if needed.`
The shared `/workspace/AGENTS.md` guides environment usage. Install requests use
the same sbomgate shim and one deterministic approval wait as Codex. Review only
in the security shell:

```bash
docker compose -p sbomgate exec broker sbomgate --config /etc/sbomgate.toml approvals watch --user xander
```

## Endpoints and state

An API endpoint is the server address to which OpenCode sends prompts and receives
model responses. Provider credentials authorize the model service, not sbomgate.

| Connection | Route |
| --- | --- |
| OpenAI API | `https://api.openai.com/v1` through `model-gateway:3128` |
| OpenAI authentication | `auth.openai.com:443` through the same gateway |
| ChatGPT backend | `chatgpt.com:443` through the same gateway |
| Python package requests | `http://broker:8766`, bypassing all proxies |

The exact gateway host allowlist and Docker networks are unchanged. Standard
uppercase/lowercase HTTP/HTTPS/ALL proxy variables are inherited; NO_PROXY remains
`localhost,127.0.0.1,::1,broker`. This also permits OpenCode's internal loopback TUI
server. Other remote providers need their exact API/auth endpoints reviewed and
explicitly allowlisted; selecting a provider does not grant networking access.

`opencode-state` stores `/home/agent/.local`, including OpenCode's
`share/opencode/auth.json`, conversations, database and `state/opencode` runtime
state. Mounting the parent avoids root-owned intermediate directories under the
home tmpfs. `opencode-config` stores
`/home/agent/.config/opencode`. These volumes survive recreation; credentials are
runtime state, never image contents. Do not export them to Git. Configuration and
cache elsewhere in the home tmpfs are temporary. Existing config volumes are not
overwritten on rebuild.

The launcher sets TMPDIR only for OpenCode to a private mode-0700 directory at
`/home/agent/.local/state/opencode/native-tmp` on its development state volume.
OpenTUI needs to load an extracted native library; both existing tmpfs mounts
remain noexec. This uses an already executable development volume and does not
grant new networking, capabilities or security-container access.

The default config enables OpenAI only, disables updates/sharing/LSP downloads,
and allows ordinary agent tools without an extra command approval prompt. The
bundled model catalog is used without network refresh. These are convenience
settings, not security boundaries: Docker networking, proxy enforcement and the
broker remain authoritative even if the coding agent edits its config. Plugin,
LSP and extra SDK downloads are not given unrestricted access.

## Host-local models

OpenCode supports OpenAI-compatible local APIs such as Ollama, LM Studio or vLLM.
Their configured `baseURL` generally ends in `/v1`; a model ID must match a model
actually served by that runtime and support tool calls for coding tasks.

In Docker, `localhost` refers to the development container, not your Mac. Use
`opencode-local --list`, then `opencode-local MODEL_ID` to select a host model.
The helper uses `http://local-model-gateway:8080/v1`; that separate relay can reach
only `host.docker.internal` on the configured `LOCAL_AI_PORT` (default 11434).
Only model listing and chat completions are forwarded. No generic host bypass
or public agent egress is added. The `broker:8766` package route is unchanged.
See [local model setup](../ModelGateway/LOCAL_MODELS.md) for host bindings, another
port, authentication, verification and the route's trust boundary.

## Verification

Run against the applied service, or use `run --rm --no-deps -T agent` instead of
`exec -T agent` to test the rebuilt image without replacing your running shell:

```bash
docker compose -p sbomgate exec agent opencode --version
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-opencode.py
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-client-separation.py
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-isolation.py
docker compose -p sbomgate exec -T agent python - < DevelopmentContainer/check-model-egress.py
```

The OpenCode probe uses a loopback mock model, with no credentials or live human
decisions. Network probes separately verify existing model TLS transport, blocked
PyPI/direct internet and authenticated broker access. These checks do not prove a
paid model response. After connecting your own account, ask OpenCode to reply
`gateway works`, then perform the package demo above to test the complete workflow.

Official references: [installation](https://opencode.ai/docs/),
[provider/authentication and local APIs](https://opencode.ai/docs/providers/),
[proxy support](https://opencode.ai/docs/network/),
[configuration](https://opencode.ai/docs/config/).
