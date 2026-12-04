# SBOMgate source instructions

Read README.md and GUIDE.md. Preserve exact-wheel/hash verification, offline
installation, sandboxed GuardDog scanning and broker-only approval authority.
Keep the core agent-agnostic. Never mount the Docker socket or broker approval
state into the agent or give it unrestricted internet. Keep human review outside
agent credentials. Run relevant tests; do not delete volumes or reset uncommitted
work to obtain a clean environment. Research data remains in the original workspace.
