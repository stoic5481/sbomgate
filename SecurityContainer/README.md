# SBOMgate security service

This Python package contains the agent-agnostic broker, exact-wheel resolution and
archive validation, sandboxed GuardDog adapter, approval/audit storage and
CycloneDX SBOM support. Docker builds the trusted broker from this directory.

Use the repository-root README.md and GUIDE.md for deployment and common commands.
The agent uses a separate lightweight client; never install the trusted reviewer,
scanner, or broker state into the agent image. Scanner findings/errors are
advisory; human review is outside agent credentials.

The package also retains standalone compatibility modules and tests. The active
container workflow supports PyPI wheels only. npm/Cargo provider scaffolding is
not an implemented broker installation path.
