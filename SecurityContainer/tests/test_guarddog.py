import json
import shutil
import subprocess

import pytest

from manager.models import PackageIdentity, ScanStatus
from scanning.guarddog import GuardDogScanner


def completed(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def test_clean_scan_uses_pinned_version_json_and_timeout():
    calls = []

    def runner(arguments, **options):
        calls.append((arguments, options))
        if arguments[-1] == "--version":
            return completed("guarddog 2.0")
        return completed('{"findings": [], "ruleset_version": "2026.1"}')

    scanner = GuardDogScanner(timeout=17, runner=runner)
    result = scanner.scan(PackageIdentity("pypi", "requests", "2.32.5"), {"sha256": "abc"})
    assert result.status == ScanStatus.CLEAN
    assert calls[0][0] == [
        "guarddog", "pypi", "scan", "requests", "--version", "2.32.5",
        "--output-format", "json",
    ]
    assert calls[0][1]["timeout"] == 17
    assert json.loads(result.raw_json)["findings"] == []
    assert result.ruleset_version == "2026.1"


def test_suspicious_findings_are_normalized():
    def runner(arguments, **options):
        if arguments[-1] == "--version":
            return completed("guarddog 2.0")
        return completed('{"issues": [{"rule_id": "exec", "message": "exec call", "severity": "high"}]}')

    result = GuardDogScanner(runner=runner).scan(
        PackageIdentity("pypi", "danger", "1.0"), {})
    assert result.status == ScanStatus.FINDINGS
    assert result.findings[0].rule == "exec"


def test_guarddog_3_json_shape_and_ruleset_fingerprint():
    payload = {
        "issues": 1,
        "risks": [{"rule": "threat-process-spawn", "message": "spawn"}],
        "results": {"threat-process-spawn": {"message": "spawn"}, "clean-rule": {}},
    }

    def runner(arguments, **options):
        return completed("3.2.0") if arguments[-1] == "--version" else completed(json.dumps(payload))

    result = GuardDogScanner(runner=runner).scan(
        PackageIdentity("pypi", "danger", "1.0"), {})
    assert result.status == ScanStatus.FINDINGS
    assert result.ruleset_version.startswith("sha256:")


def test_nonzero_exit_is_scanner_failure():
    result = GuardDogScanner(runner=lambda *args, **kwargs: completed(stderr="boom", returncode=2)).scan(
        PackageIdentity("pypi", "requests", "2.32.5"), {})
    assert result.status == ScanStatus.FAILED


def test_timeout_is_distinct():
    def runner(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    result = GuardDogScanner(runner=runner).scan(
        PackageIdentity("pypi", "requests", "2.32.5"), {})
    assert result.status == ScanStatus.TIMEOUT


def test_invalid_json_is_distinct():
    def runner(arguments, **options):
        return completed("guarddog 2.0") if arguments[-1] == "--version" else completed("not-json")

    result = GuardDogScanner(runner=runner).scan(
        PackageIdentity("pypi", "requests", "2.32.5"), {})
    assert result.status == ScanStatus.INVALID_JSON


@pytest.mark.integration
def test_installed_guarddog_reports_version():
    executable = shutil.which("guarddog")
    if executable is None:
        pytest.skip("GuardDog is not installed in this container")
    completed_process = subprocess.run(
        [executable, "--version"], capture_output=True, text=True, timeout=10, check=False)
    assert completed_process.returncode == 0


@pytest.mark.integration
def test_real_guarddog_sandboxed_clean_scan():
    executable = shutil.which("guarddog")
    if executable is None:
        pytest.skip("GuardDog is not installed in this container")
    result = GuardDogScanner(executable, timeout=120).scan(
        PackageIdentity("pypi", "semantic-version", "2.10.0"), {})
    assert result.status == ScanStatus.CLEAN, result.error


def test_local_wheel_scan_uses_exact_path_without_registry_redownload(tmp_path):
    wheel = tmp_path / 'demo-1.0-py3-none-any.whl'
    wheel.write_bytes(b'fixture')
    calls = []
    def runner(arguments, **options):
        calls.append(arguments)
        return completed('3.2.0') if arguments[-1] == '--version' else completed('{"results": {}}')
    result = GuardDogScanner(runner=runner).scan_file(
        PackageIdentity('pypi', 'demo', '1.0'), wheel, {'wheel:sha256': 'abc'})
    assert result.status == ScanStatus.CLEAN
    assert calls[0] == ['guarddog', 'pypi', 'scan', str(wheel), '--output-format', 'json']
    assert result.artifact_hashes == {'wheel:sha256': 'abc'}


@pytest.mark.parametrize('payload', ['null', '[]', '{}', '{"issues": 2, "results": {}}'])
def test_unrecognized_or_incomplete_scanner_output_is_not_clean(payload):
    def runner(arguments, **options):
        return completed('3.2.0') if arguments[-1] == '--version' else completed(payload)
    result = GuardDogScanner(runner=runner).scan(PackageIdentity('pypi', 'demo', '1.0'), {})
    assert result.status in {ScanStatus.INVALID_JSON, ScanStatus.FAILED}
