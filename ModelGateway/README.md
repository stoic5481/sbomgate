# Restricted coding-agent egress

Host-local models now have a separate, narrow HTTP relay service. Its fixed host
destination/port and exact model API paths are documented in
[local model setup](LOCAL_MODELS.md). The Squid rules below remain unchanged;
their private-destination/HTTP denials apply to the remote-model proxy.

The third Compose service, `model-gateway`, is a Squid HTTPS CONNECT proxy on
port 3128. Development has no external Docker network. Package requests continue
directly to `http://broker:8766`; only broker resolves and downloads PyPI artifacts.

## Exact allowlist

Only these exact hostnames on TCP 443 are allowed, in
[allowed-hosts.txt](allowed-hosts.txt):

| Host | Purpose |
| --- | --- |
| `auth.openai.com` | Codex device authorization, OAuth token issuance/refresh |
| `chatgpt.com` | ChatGPT-authenticated Codex backend (`/backend-api/codex/...`) |
| `api.openai.com` | OpenAI API/model requests with user-provided API authentication |

There are no wildcard domains. PyPI, `files.pythonhosted.org`, arbitrary public
hosts, IP-literal targets, private destination addresses, non-443 ports and plain
HTTP are rejected. The proxy peeks at the TLS ClientHello and rejects
non-allowlisted server names before tunneling. It does not decrypt TLS, issue
certificates, or require a custom CA. Clients verify the real server certificate.

This is hostname/port enforcement, **not URL-path enforcement**. Encrypted paths
on allowed hosts cannot be restricted to particular API operations. Allowed
vendors can receive data or return code as part of normal AI use; this does not
establish provenance for arbitrary code returned by a model. OpenCode uses the
existing OpenAI endpoints by default. Other provider endpoints, browser/CDN hosts,
telemetry and update sites are not implicitly allowed.
Complete browser login on the engineer's host; the agent has no general browser
or repository-download access. Docker's embedded DNS still resolves names; this
setup restricts outbound application connections, not DNS query contents.

## Proxy environment

The agent receives all of these, with value `http://model-gateway:3128`:

```text
HTTP_PROXY HTTPS_PROXY ALL_PROXY
http_proxy https_proxy all_proxy
```

Both `NO_PROXY` and `no_proxy` are `localhost,127.0.0.1,::1,broker`.
`SBOMGATE_URL=http://broker:8766` and
`SBOMGATE_TOKEN_FILE=/run/secrets/agent_token` remain unchanged. The package
client additionally disables proxies explicitly, even if `NO_PROXY` is changed;
it never sends the request token through the model gateway. Port 8766 is a broker
API, not a proxy or pip index.

The agent image seeds `.codex/config.toml` with file-based credential storage,
`approval_policy = "never"` and `sandbox_mode = "danger-full-access"`. Commands
use the Docker interfaces so pip can contact broker; Docker and the gateway enforce
the outer network boundary. Codex performs no command approval prompts; package
approval remains in the security container. Built-in web search is disabled. Existing Codex configuration
in a persistent volume is preserved rather than overwritten on image rebuild.

## Docker networks and state

| Service | Internal networks | External network |
| --- | --- | --- |
| `agent` | `packages`, `models` | none |
| `broker` | `packages` | `upstream` |
| `model-gateway` | `models` | `model-upstream` |

`packages` and `models` have `internal: true`. The two external networks are
separate; gateway has no broker token, approval database, environment volume or
Docker socket. No service publishes host ports. Gateway runs non-root with a
read-only filesystem, dropped capabilities and a temporary `/tmp`. A local
healthcheck confirms it rejects plain HTTP before agent startup.

`codex-state` persists `/home/agent/.codex` so interactive login survives container
recreation. Credentials are obtained by the engineer, not baked into images or
copied from the host. The development agent necessarily uses its own AI credential;
this credential confers no sbomgate approval rights. Existing broker/workspace
volumes are preserved.

OpenCode uses the same proxy environment and allowlist. Its own login/configuration
persist in `opencode-state` and `opencode-config`; it does not reuse Codex credentials.
See [OpenCode setup](../DevelopmentContainer/OPENCODE.md), including the limits on
host-local model routing.

## Start and authenticate

From the repository root:

```bash
docker compose config --quiet
docker compose up --build -d
docker compose ps
docker compose exec agent codex login --device-auth
```

Open the displayed link in your host browser and enter the code from your own
terminal. Enable device-code authentication in ChatGPT security settings or
through your workspace administrator if needed. This is the documented
[Codex headless authentication flow](https://learn.chatgpt.com/docs/auth).
Do not use a code supplied by someone else. Then:

```bash
docker compose exec agent codex login status
docker compose exec agent codex exec --skip-git-repo-check 'Reply exactly: gateway works'
docker compose exec agent codex
```

The status check and a successful response demonstrate full authenticated model
use. Without credentials, the checks below prove transport/device-auth only.
Do not attach agent to an external network if authentication fails; inspect
gateway logs and add only a demonstrably necessary exact endpoint after review.

## Verify the boundaries

Run all live checks from the host:

```bash
docker compose exec -T agent python - < DevelopmentContainer/check-model-egress.py
docker compose exec -T agent python - < DevelopmentContainer/check-codex-connectivity.py
docker compose exec -T agent python - < DevelopmentContainer/check-isolation.py
docker compose exec -T agent python - < DevelopmentContainer/check-client-separation.py
```

The device-auth probe obtains a code and stops without displaying it or completing
login. It creates no credential file. The egress probe verifies TLS transport to
all three hosts, rejects a forbidden TLS server name inside an allowed CONNECT,
and tests public access without the proxy. HTTP 401 from a model endpoint without
credentials is expected; it proves TLS transport, not successful inference.

Explicit PyPI tests (both must return non-zero):

```bash
# Through gateway: CONNECT rejected with 403.
docker compose exec agent curl --max-time 10 https://pypi.org/simple/
# Bypass all proxies: no external route.
docker compose exec agent curl --noproxy '*' --connect-timeout 3 --max-time 5 https://pypi.org/simple/
```

The isolation probe also invokes unwrapped pip internals with `--isolated`, testing
the network boundary independently of pip entrypoint interception.

In one trusted host terminal:

```bash
docker compose exec broker sbomgate --config /etc/sbomgate.toml approvals watch --user xander
```

In another terminal, choose a fresh link name for each run:

```bash
docker compose exec agent sbomgate-install 'semantic-version==2.10.0' \
  --link .venv-gateway-UNUSED --reason 'Gateway acceptance test'
```

For new artifacts, review and approve/deny in the broker shell. Approval yields a
read-only environment; denial yields exit 2. Exact trusted sets may automatically
install. The timeout probe below submits a real request without making a human
decision; exit 3 and PENDING are expected for an untrusted set:

```bash
docker compose exec agent sbomgate-install 'semantic-version==2.10.0' \
  --link .venv-gateway-probe-UNUSED --timeout 15 --reason 'Gateway routing probe'
# Inspect the returned request ID through the trusted shell:
docker compose exec broker sbomgate-broker --config /etc/sbomgate.toml show REQUEST_ID
```

The broker database remains sole approval/trust authority. Package-resolution,
GuardDog, human-approval and SBOM behavior are unchanged.

Network and logs inspection:

```bash
docker compose config
docker inspect --format '{{json .NetworkSettings.Networks}}' "$(docker compose ps -q agent)"
docker compose logs --tail=100 model-gateway
docker compose logs --tail=100 broker
```

Gateway access logs record CONNECT destination/status, not decrypted requests,
OAuth tokens, device codes or model bodies. Never remove volumes to obtain a
clean experiment.

## Recorded host verification, 2026-10-03

- All three services build/start; gateway healthy.
- Codex 0.160.0 obtained a real device-auth code through this gateway; probe
  stopped before login. No account credentials were supplied.
- Certificate-verified API/Codex backend transport returned HTTP 401 without
  credentials; auth root returned HTTP 403 from the upstream service.
- Proxy-denial matrix, forbidden TLS SNI, direct public connections, unwrapped
  pip downloads, private approval state, read-only environments and independent
  client separation checks passed.
- Real package request `29160c54-2d9e-41db-a781-055491e5db37` resolved and reached
  PENDING with proxy settings enabled. Human decision was left pending.
- Full security regression suite: **91 passed in 26.68s**, including the new
  broker-client proxy-bypass regression.

Full account login and an authenticated model response require the engineer's
own authentication and remain manual acceptance checks. A live human denial is
also still outstanding; automated approval/denial coverage is not a human decision.
