from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from manager.core import SBOMManager
from manager.service import create_server
from manager.models import (ApprovalStatus, PackageRequest, PolicyDecision,
                            RequestContext, ValidationStatus)


def _positive_integer(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


def _duration(value: str) -> float:
    units = {"s": 1, "m": 60, "h": 3600}
    suffix = value[-1:].lower()
    try:
        seconds = float(value[:-1]) * units[suffix] if suffix in units else float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("use seconds or a suffix such as 30m or 1h") from error
    if seconds <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return seconds


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(prog="sbomgate", description="Manage approved SBOM dependencies")
    result.add_argument("--config", default="config.toml", help="configuration file (default: config.toml)")
    commands = result.add_subparsers(dest="command", required=True)
    approvals = commands.add_parser("approvals", help="trusted broker approval interface")
    approval_commands = approvals.add_subparsers(dest="approval_command", required=True)
    watch = approval_commands.add_parser("watch", help="watch broker requests interactively")
    watch.add_argument("--user", required=True, help="reviewer audit label")
    watch.add_argument("--once", action="store_true")
    commands.add_parser("init", help="create an empty CycloneDX SBOM")
    commands.add_parser("list", help="list SBOM components")
    for command in ("check", "request-add"):
        item = commands.add_parser(command)
        item.add_argument("ecosystem", choices=("pypi", "npm", "cargo"))
        item.add_argument("name")
        item.add_argument("--version")
        item.add_argument("--findings-limit", type=_positive_integer, default=5,
                          help="maximum violated rules to display (default: 5)")
        if command == "request-add":
            item.add_argument("--project")
            item.add_argument("--repository")
            item.add_argument("--requested-by")
            item.add_argument("--command", dest="package_command")
            item.add_argument("--reason", dest="justification")
            item.add_argument("--dependency-type", choices=("direct", "transitive"), default="direct")
            item.add_argument("--version-constraint")
            item.add_argument("--lockfile-diff")
            item.add_argument("--dependency-changes", type=json.loads, default={},
                              help="dependency change summary as a JSON object")
            item.add_argument("--wait", action="store_true",
                              help="wait for a reviewer decision")
            item.add_argument("--timeout", type=_duration, default=1800,
                              help="wait timeout in seconds or with s/m/h suffix (default: 30m)")
    pending = commands.add_parser("pending", help="list pending requests")
    pending.add_argument("--findings-limit", type=_positive_integer, default=5,
                         help="maximum violated rules per request to display (default: 5)")
    review_pending = commands.add_parser("review-pending", help="show the human review inbox")
    review_pending.add_argument("--findings-limit", type=_positive_integer, default=5)
    review = commands.add_parser("review", help="show complete evidence for one request")
    review.add_argument("request_id")
    review.add_argument("--findings-limit", type=_positive_integer, default=5)
    review.add_argument("--raw", action="store_true", help="include original scanner JSON")
    for command in ("approve", "deny"):
        item = commands.add_parser(command)
        item.add_argument("request_id")
        item.add_argument("--user", required=True)
        if command == "approve":
            item.add_argument("--acknowledge-findings", action="store_true")
    commands.add_parser("validate", help="validate every SBOM component")
    serve = commands.add_parser("serve", help="run the loopback package-request service")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    return result


def _print_findings(findings, limit: int, indent: str = "") -> None:
    print(f"{indent}FINDINGS:")
    for finding in findings[:limit]:
        severity = f" [{finding.severity}]" if finding.severity else ""
        message = f": {finding.message}" if finding.message else ""
        print(f"{indent}- {finding.rule}{severity}{message}")
    remaining = len(findings) - limit
    if remaining > 0:
        print(f"{indent}... {remaining} more rule(s) not displayed")


def _print_result(result, findings_limit: int = 5) -> None:
    registry = "VERIFIED" if result.validation.status == ValidationStatus.VALID else result.validation.status.value
    print(f"Package: {result.package.name}")
    print(f"Ecosystem: {result.package.ecosystem}")
    print(f"Registry: {registry}")
    print(f"SBOM: {'PRESENT' if result.in_sbom else 'ABSENT'}")
    print(f"Trusted artifact: {'YES' if result.trusted else 'NO'}")
    if result.scan:
        print(f"Scan: {result.scan.status.value}")
    print(f"Decision: {result.decision.value}")
    if result.scan and result.scan.findings:
        _print_findings(result.scan.findings, findings_limit)
    elif result.reason:
        print(f"Reason: {result.reason}")
    if result.request_id:
        print(f"Request ID: {result.request_id}")


def _value(value) -> str:
    return str(value) if value not in (None, "", {}, []) else "Not provided"


def _print_review(manager: SBOMManager, item, findings_limit: int = 5,
                  raw: bool = False) -> None:
    scan = manager.approvals.get_scan(item.scan_id)
    metadata = item.registry_metadata
    context = item.context
    trusted_record = manager.approvals.trusted(item.package)
    trusted = bool(
        trusted_record and trusted_record.artifact_hashes == item.artifact_hashes)
    similar = manager.approvals.similar_trusted_names(item.package)
    history = manager.approvals.history(item.package)

    print("DEPENDENCY APPROVAL REQUEST\n")
    print(f"Request:       {item.id}")
    print(f"Status:        {item.status.value}")
    print(f"Project:       {_value(context.project)}")
    print(f"Repository:    {_value(context.repository)}")
    print(f"Requested by:  {_value(context.requested_by)}")
    print(f"Requested at:  {item.created_at}")
    print(f"Command:       {_value(context.command)}")
    print(f"Reason:        {_value(context.justification)}")
    print("\nPACKAGE\n")
    print(f"Name:          {item.package.name}")
    print(f"Version:       {_value(item.package.version)}")
    print(f"Constraint:    {_value(context.version_constraint)}")
    print(f"Registry:      {item.package.ecosystem}")
    print(f"Published:     {_value(metadata.get('published_at'))}")
    print(f"Project URL:   {_value(metadata.get('project_url'))}")
    print(f"Repository:    {_value(metadata.get('repository'))}")
    print(f"Publisher:     {_value(metadata.get('publisher'))}")
    print(f"Artifact:      {_value(metadata.get('artifact'))}")
    sha256 = next((digest for key, digest in item.artifact_hashes.items()
                   if key.endswith(":sha256")), None)
    print(f"SHA256:        {_value(sha256)}")
    print("\nTRUST\n")
    print(f"Previously approved exact artifact: {'Yes' if trusted else 'No'}")
    print(f"Previous requests: {max(0, len(history) - 1)}")
    print("Similar approved names:")
    if similar:
        for name in similar:
            print(f"- {name}")
    else:
        print("- None")
    print("\nGUARDDOG\n")
    if scan:
        print(f"Status:        {scan.status.value}")
        print(f"Scanner:       {_value(scan.scanner_version)}")
        print(f"Ruleset:       {_value(scan.ruleset_version)}")
        print(f"Scanned at:    {scan.scanned_at}")
        if scan.findings:
            _print_findings(scan.findings, findings_limit)
        if scan.error:
            print(f"Error:         {scan.error}")
        if raw:
            print("\nRAW SCAN EVIDENCE\n")
            print(scan.raw_json or "No JSON evidence")
    else:
        print("Status:        No linked scan evidence")
    print("\nDEPENDENCY CHANGES\n")
    print(f"Type:          {context.dependency_type}")
    print(f"Lockfile diff: {_value(context.lockfile_diff)}")
    if context.dependency_changes:
        print(json.dumps(context.dependency_changes, indent=2, sort_keys=True))
    else:
        print("No dependency change summary provided.")
    print("\nDECISION COMMANDS\n")
    if scan and scan.findings:
        print(f"Approve: sbomgate approve {item.id} --user USER --acknowledge-findings")
    else:
        print(f"Approve: sbomgate approve {item.id} --user USER")
    print(f"Deny:    sbomgate deny {item.id} --user USER")
    print(f"Raw:     sbomgate review {item.id} --raw")


def run(arguments: list[str] | None = None) -> int:
    args = parser().parse_args(arguments)
    if args.command == "approvals":
        from broker.cli import run as broker_run
        return broker_run(['--config', args.config, 'review', '--user', args.user] +
                          (['--once'] if args.once else []))
    manager = SBOMManager(Path(args.config))
    if args.command == "init":
        manager.initialize()
        print(f"Initialized CycloneDX SBOM: {manager.sbom.path}")
    elif args.command == "list":
        for package in manager.load():
            suffix = f"@{package.version}" if package.version else ""
            print(f"{package.ecosystem}: {package.name}{suffix}")
    elif args.command in ("check", "request-add"):
        request = PackageRequest(args.ecosystem, args.name, args.version)
        if args.command == "check":
            result = manager.check_package(request)
        else:
            context = RequestContext(
                project=args.project, repository=args.repository,
                requested_by=args.requested_by, command=args.package_command,
                justification=args.justification,
                dependency_type=args.dependency_type,
                version_constraint=args.version_constraint or args.version,
                lockfile_diff=args.lockfile_diff,
                dependency_changes=args.dependency_changes,
            )
            result = manager.request_add(request, context)
        _print_result(result, args.findings_limit)
        if result.decision == PolicyDecision.BLOCK:
            return 2
        if args.command == "request-add" and args.wait and result.request_id:
            print(f"Waiting up to {args.timeout:g} seconds for a human decision...")
            decided = manager.wait_for_decision(result.request_id, args.timeout)
            if decided is None:
                print("Decision: TIMED_OUT")
                return 3
            print(f"Human decision: {decided.status.value}")
            return 0 if decided.status == ApprovalStatus.APPROVED else 2
        return 0
    elif args.command == "pending":
        pending = manager.approvals.list(ApprovalStatus.PENDING)
        for item in pending:
            suffix = f"@{item.package.version}" if item.package.version else ""
            print(f"{item.id}  {item.package.ecosystem}:{item.package.name}{suffix}")
            scan = manager.approvals.get_scan(item.scan_id)
            if scan and scan.findings:
                _print_findings(scan.findings, args.findings_limit, indent="  ")
    elif args.command == "review-pending":
        pending = manager.approvals.list(ApprovalStatus.PENDING)
        if not pending:
            print("No pending dependency requests.")
        for index, item in enumerate(pending):
            if index:
                print("\n" + "=" * 72 + "\n")
            _print_review(manager, item, args.findings_limit)
    elif args.command == "review":
        item = manager.approvals.get(args.request_id)
        if item is None:
            raise KeyError(f"Unknown request: {args.request_id}")
        _print_review(manager, item, args.findings_limit, args.raw)
    elif args.command == "approve":
        item = manager.approve(args.request_id, args.user, args.acknowledge_findings)
        print(f"Request: {item.id}\nDecision: APPROVED\nTrusted artifact catalog updated.")
    elif args.command == "deny":
        item = manager.deny(args.request_id, args.user)
        print(f"Request: {item.id}\nDecision: DENIED")
    elif args.command == "validate":
        results = manager.validate()
        for item in results:
            print(f"{item.package.ecosystem}:{item.package.name}@{item.package.version or '*'}: {item.decision.value}")
        return 2 if any(item.decision.value == "BLOCK" for item in results) else 0
    elif args.command == "serve":
        server = create_server(manager, args.host, args.port)
        print(f"sbomgate request service listening on http://{args.host}:{args.port}")
        print("Approval remains available only through the reviewer CLI.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
    return 0


def main() -> None:
    try:
        raise SystemExit(run())
    except (FileNotFoundError, FileExistsError, KeyError, ValueError, PermissionError) as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
