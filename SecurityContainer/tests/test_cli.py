from datetime import datetime, timezone

from cli.main import _print_result, parser
from manager.models import (
    CheckResult,
    PackageIdentity,
    PolicyDecision,
    ScanFinding,
    ScanResult,
    ScanStatus,
    ValidationResult,
    ValidationStatus,
)


def finding_result(count=7):
    package = PackageIdentity("pypi", "danger", "1.0", "pkg:pypi/danger@1.0")
    validation = ValidationResult(ValidationStatus.VALID, package)
    findings = tuple(
        ScanFinding(f"rule-{number}", f"message {number}", "high")
        for number in range(1, count + 1)
    )
    scan = ScanResult(
        "scan-id", ScanStatus.FINDINGS, package,
        datetime.now(timezone.utc).isoformat(), findings,
    )
    return CheckResult(
        package, validation, False, PolicyDecision.REQUIRE_APPROVAL,
        "SECURITY_FINDINGS", "request-id", scan,
    )


def test_findings_default_to_five_rules(capsys):
    _print_result(finding_result())
    output = capsys.readouterr().out
    assert "FINDINGS:\n" in output
    assert "- rule-5 [high]: message 5" in output
    assert "rule-6" not in output
    assert "... 2 more rule(s) not displayed" in output
    assert "Reason: SECURITY_FINDINGS" not in output


def test_findings_limit_can_be_changed(capsys):
    _print_result(finding_result(), findings_limit=7)
    output = capsys.readouterr().out
    assert "- rule-7 [high]: message 7" in output
    assert "more rule(s)" not in output


def test_findings_limit_cli_option_defaults_to_five():
    default = parser().parse_args(["check", "pypi", "danger"])
    custom = parser().parse_args(["pending", "--findings-limit", "12"])
    assert default.findings_limit == 5
    assert custom.findings_limit == 12


def test_request_context_and_wait_options_parse():
    args = parser().parse_args([
        "request-add", "pypi", "httpx", "--version", "1.0",
        "--project", "payments", "--requested-by", "agent/session",
        "--reason", "HTTP client", "--wait", "--timeout", "30m",
    ])
    assert args.project == "payments"
    assert args.requested_by == "agent/session"
    assert args.justification == "HTTP client"
    assert args.wait is True
    assert args.timeout == 1800


def test_review_commands_parse():
    review = parser().parse_args(["review", "request-id", "--raw"])
    inbox = parser().parse_args(["review-pending", "--findings-limit", "9"])
    approve = parser().parse_args([
        "approve", "request-id", "--user", "alice", "--acknowledge-findings",
    ])
    assert review.raw is True
    assert inbox.findings_limit == 9
    assert approve.acknowledge_findings is True
