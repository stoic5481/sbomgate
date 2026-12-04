# eMudhra/emSign TLS remediation — 2026-10-24

Scope: the project's active Python/pip container stack, future image builds and
new broker-created virtual environments. The audit found vulnerable trust in the
previous live images: pip 25.0.1 with vendored certifi 2024.08.30, broker certifi
2026.7.22, and old system roots. Updating standalone certifi alone cannot fix
pip's separately vendored bundle.

## Applied build policy

- Fresh Debian CA packages; explicitly disable emSign ECC Root CA - G3 and AAA
  Certificate Services in Debian's CA configuration, regenerating both flat
  bundles and hashed directories. The latter blocks the alternate cross-signing
  path described by Apple.
- Install **pip 26.2.2** and **certifi 2026.10.23** using exact official wheel URLs
  and independently recorded SHA-256 hashes. Downloads retain TLS verification;
  installation is offline after hash verification.
- Replace the bundled ensurepip seed with the same verified pip wheel, so a
  newly created environment cannot reintroduce pip 25.0.1. This is the documented
  temporary workaround until the base Python image includes the updated seed.
- Fail the build if pip, certifi, ensurepip, CA bundles or hashed trust paths do
  not satisfy the policy. Agent pip interception is installed after bootstrap.
- Keep GuardDog 3.2.0 sandboxing, exact-wheel hashing, broker/client separation,
  internal agent networks and trusted human review unchanged.

`bootstrap_tls.py` is the canonical implementation. Identical copies are included
in SecurityContainer, DevelopmentContainer and ModelGateway because they have
separate Docker build contexts; a regression test enforces that the copies match.
Future security baseline updates must update the canonical file and all copies.

## Operator checks

Run from the repository root with the project's **Homebrew Python**, currently
`/opt/homebrew/bin/python3`. Its pip and ensurepip were already 26.2.2 and its
active CA store excluded both incident roots at audit time:

```bash
python3 security/audit_tls.py --strict
docker compose -p sbomgate exec -T broker python /opt/bootstrap_tls.py --check
docker compose -p sbomgate exec -T agent python /opt/bootstrap_tls.py --check
```

Apple's `/usr/bin/python3` resolves to the older Command Line Tools Python 3.9
with pip 21.2.4 and an old trust bundle on this Mac. It is **not remediated by
updating Docker**, does not support incident-fixed pip, and must not be used for
project installs or network-fetching maintenance. We did not modify Apple's
managed Python or the global `/etc/ssl/cert.pem`; apply Apple's software updates
or follow Apple's administrator guidance separately. The strict audit fails for
that interpreter and distinguishes active trust from inactive store files.

To refresh build layers again:

```bash
docker compose -p sbomgate build --pull --no-cache
# Verify first, then apply; this restarts services but retains named volumes.
docker compose -p sbomgate up -d --no-build
docker tag sbomgate-agent:latest sbomgate-coder-agent:latest
```

Do not use `--trusted-host`, disable TLS verification, attach the agent to public
networks, or remove volumes as a workaround. Do not restore an archived image
without rebuilding it from the remediated source.

## Historical artifacts and limits

Existing approved environment volumes, their pip/certifi installations, SBOMs,
approval evidence and experiment exports were left byte-for-byte unchanged.
They are historical artifacts, **not patched runtime templates**. Some contain
old pip/certifi. Recreate required dependency environments through the updated
broker before reusing them; do not run their pip on unrestricted networks or
copy old environments onto the host as a supposedly remediated setup. The agent
continues to have no direct PyPI access. The broker's online resolver uses its
updated pip, while target-environment installation remains offline/hash-pinned.

Checked all **261 distinct wheel fingerprints** recorded in saved experiment
broker exports against current official PyPI release metadata: all matched.
This provides evidence against substituted artifacts in those records; it is
not proof of an uncompromised host, harmless publisher code, or all historical
network traffic. Hashes in pip reports alone are not independent protection
against forged registry metadata over a compromised TLS path.

Audit records: `tls-audit-before.json`, `host-tls-audit.json`,
`historical-artifact-verification.json`, and the live after-update inventory.
No secrets or request tokens are collected by the read-only audit script.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s security/tests -v
```

The `.pem` files under security/tests/fixtures are public incident-related root
certificates used only as negative test inputs, never installed as trust anchors.

Verified: 103 security regression tests; fresh venv pip 26.2.2; TLS certificate
rejection (not merely DNS/connectivity failure) for both researcher-operated
incident test hosts with Python stdlib and pip-vendored requests; valid HTTPS to
PyPI and files.pythonhosted.org. Live isolation checks are recorded after rollout.

References:

- [Python security announcement](https://discuss.python.org/t/information-for-python-users-regarding-emudhra-emsign-ca-certificate-security-incident/109576)
- [certifi advisory](https://github.com/certifi/python-certifi/security/advisories/GHSA-6q48-6c7w-9gw2)
- [Apple guidance and cross-signing path](https://support.apple.com/en-us/149555)
- [Incident test hosts](https://emudhra.we-have-a-problem.com/)
