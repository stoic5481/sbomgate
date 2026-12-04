from __future__ import annotations

import json
import shutil

import pytest
import uuid
import threading
import time
from datetime import datetime, timezone

from manager.core import SBOMManager
from manager.models import (ApprovalStatus, PackageIdentity, PackageRequest, PolicyDecision,
                            RequestContext, ScanFinding, ScanResult, ScanStatus,
                            ValidationStatus)
from packages.base import PackageProvider, RegistryUnavailableError
from validation.registry import RegistryValidator


class FakeProvider(PackageProvider):
    ecosystem = "pypi"

    def __init__(self, outage=False): self.outage = outage
    def normalize_name(self, name): return name.lower().replace("_", "-")
    def lookup(self, name):
        if self.outage: raise RegistryUnavailableError()
        if name.startswith("fake"): return None
        return {"info": {"name": name, "version": "2.32.5"}, "releases": {
            "2.32.5": [{"filename": f"{name}.whl", "digests": {"sha256": "abc123"}}]}}
    def validate(self, name, version=None): raise NotImplementedError
    def build_purl(self, name, version=None): return f"pkg:pypi/{name}" + (f"@{version}" if version else "")


class FakeScanner:
    def __init__(self, status=ScanStatus.CLEAN):
        self.status = status
        self.calls = []

    def scan(self, package, artifact_hashes):
        self.calls.append((package, artifact_hashes))
        findings = (ScanFinding("suspicious-code", "suspicious behavior", "high"),) \
            if self.status == ScanStatus.FINDINGS else ()
        error = f"SCANNER_{self.status.value}" if self.status not in {
            ScanStatus.CLEAN, ScanStatus.FINDINGS} else None
        return ScanResult(str(uuid.uuid4()), self.status, package,
                          datetime.now(timezone.utc).isoformat(), findings,
                          "guarddog 2.0", "rules-1", artifact_hashes,
                          '{"findings": []}', error)


@pytest.fixture
def manager(tmp_path):
    shutil.copy("tests/fixtures/example-bom.json", tmp_path / "bom.json")
    (tmp_path / "config.toml").write_text(f'''[sbom]
path = "{tmp_path / 'bom.json'}"
format = "cyclonedx"
[audit]
path = "{tmp_path / 'audit.jsonl'}"
[approvals]
database = "{tmp_path / 'approvals.db'}"
[scanner]
enabled = true
timeout_seconds = 5
findings_handling = "require_approval"
fail_closed = true
max_evidence_age_seconds = 86400
[policy]
new_dependencies_require_approval = true
''')
    validator = RegistryValidator({"pypi": FakeProvider()})
    return SBOMManager(tmp_path / "config.toml", validator, FakeScanner())


def audit(manager):
    return [json.loads(line) for line in manager.audit.path.read_text().splitlines()]


def test_sbom_entry_without_trust_still_requires_approval(manager):
    result = manager.check_package(PackageRequest("pypi", "requests", "2.32.5"))
    assert result.in_sbom is True
    assert result.trusted is False
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL
    assert audit(manager)[-1]["decision"] == "REQUIRE_APPROVAL"
    assert audit(manager)[-1]["scan_status"] == "CLEAN"
    assert audit(manager)[-1]["artifact_hashes"]["requests.whl:sha256"] == "abc123"


def test_existing_package_without_version_resolves_exact_artifact(manager):
    result = manager.check_package(PackageRequest("pypi", "requests"))
    assert result.in_sbom is True
    assert result.package.version == "2.32.5"
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL


def test_new_valid_package_requires_approval(manager):
    result = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL
    assert result.request_id
    request = manager.approvals.get(result.request_id)
    evidence = manager.approvals.get_scan(request.scan_id)
    assert evidence.raw_json == '{"findings": []}'


def test_fake_package_blocked_without_request(manager):
    result = manager.request_add(PackageRequest("pypi", "fake-project"))
    assert result.decision == PolicyDecision.BLOCK
    assert result.reason == "PACKAGE_NOT_FOUND"
    assert manager.approvals.list() == []


def test_invalid_version_blocked(manager):
    result = manager.request_add(PackageRequest("pypi", "httpx", "0.0.0"))
    assert result.validation.status == ValidationStatus.VERSION_NOT_FOUND
    assert result.decision == PolicyDecision.BLOCK


def test_outage_is_distinct_and_audited(manager):
    manager.validator = RegistryValidator({"pypi": FakeProvider(outage=True)})
    result = manager.check_package(PackageRequest("pypi", "httpx"))
    assert result.validation.status == ValidationStatus.REGISTRY_UNAVAILABLE
    assert audit(manager)[-1]["reason"] == "REGISTRY_UNAVAILABLE"


def test_approval_updates_trust_then_install_record_updates_sbom(manager):
    requested = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))
    manager.approve(requested.request_id, "bob")
    data = json.loads(manager.sbom.path.read_text())
    assert data["metadata"]["authors"][0]["name"] == "Test Author"
    assert data["version"] == 7
    assert sum(c["name"] == "httpx" for c in data["components"]) == 0
    assert manager.is_trusted(PackageIdentity("pypi", "httpx", "2.32.5"))
    manager.record_install(PackageIdentity("pypi", "httpx", "2.32.5"))
    data = json.loads(manager.sbom.path.read_text())
    assert sum(c["name"] == "httpx" for c in data["components"]) == 1
    with pytest.raises(ValueError):
        manager.approve(requested.request_id, "bob")
    assert audit(manager)[-1]["action"] == "INSTALL"


def test_denial_does_not_modify_sbom(manager):
    requested = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))
    before = manager.sbom.path.read_bytes()
    manager.deny(requested.request_id, "bob")
    assert manager.sbom.path.read_bytes() == before
    assert audit(manager)[-1]["action"] == "DENY"


def test_findings_require_approval_even_for_existing_package(manager):
    manager.scanner = FakeScanner(ScanStatus.FINDINGS)
    result = manager.request_add(PackageRequest("pypi", "requests", "2.32.5"))
    assert result.in_sbom is True
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL
    assert result.reason == "SECURITY_FINDINGS"
    assert result.request_id


def test_findings_require_explicit_acknowledgement(manager):
    manager.scanner = FakeScanner(ScanStatus.FINDINGS)
    result = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))
    with pytest.raises(PermissionError, match="acknowledge-findings"):
        manager.approve(result.request_id, "bob")
    approved = manager.approve(result.request_id, "bob", acknowledge_findings=True)
    assert approved.status == ApprovalStatus.APPROVED


def test_request_context_and_registry_evidence_are_persisted(manager):
    context = RequestContext(
        project="payments", repository="https://example.test/payments",
        requested_by="agent/session-1", command="pip install httpx==2.32.5",
        justification="HTTP client", dependency_type="direct",
        version_constraint="==2.32.5", lockfile_diff="+httpx",
        dependency_changes={"direct": 1, "transitive": 2},
    )
    result = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"), context)
    stored = manager.approvals.get(result.request_id)
    assert stored.context == context
    assert stored.registry_metadata["artifact"] == "httpx.whl"
    assert stored.artifact_hashes["httpx.whl:sha256"] == "abc123"


def test_wait_for_decision_resumes_on_denial(manager):
    result = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))

    def deny():
        time.sleep(0.02)
        manager.deny(result.request_id, "bob")

    worker = threading.Thread(target=deny)
    worker.start()
    decided = manager.wait_for_decision(result.request_id, timeout=1, poll_interval=0.01)
    worker.join()
    assert decided.status == ApprovalStatus.DENIED


def test_wait_for_decision_times_out(manager):
    result = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))
    assert manager.wait_for_decision(result.request_id, timeout=0.01,
                                     poll_interval=0.005) is None


@pytest.mark.parametrize("status", [
    ScanStatus.FAILED, ScanStatus.TIMEOUT, ScanStatus.INVALID_JSON,
])
def test_scanner_failures_block_without_approval(manager, status):
    manager.scanner = FakeScanner(status)
    result = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))
    assert result.decision == PolicyDecision.BLOCK
    assert result.request_id is None


def test_stale_evidence_is_refreshed_before_approval(manager):
    manager.scan_max_age = 0
    requested = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))
    replacement = FakeScanner(ScanStatus.FAILED)
    manager.scanner = replacement
    with pytest.raises(PermissionError, match="refreshed security scan"):
        manager.approve(requested.request_id, "bob")
    assert replacement.calls


def test_approval_blocks_if_registry_hashes_changed(manager):
    requested = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))
    manager.scan_max_age = 0

    original_lookup = manager.validator.providers["pypi"].lookup

    def changed_lookup(name):
        metadata = original_lookup(name)
        metadata["releases"]["2.32.5"][0]["digests"]["sha256"] = "changed"
        return metadata

    manager.validator.providers["pypi"].lookup = changed_lookup
    with pytest.raises(PermissionError, match="hashes changed"):
        manager.approve(requested.request_id, "bob")


def test_changed_registry_hash_is_not_trusted(manager):
    requested = manager.request_add(PackageRequest("pypi", "httpx", "2.32.5"))
    manager.approve(requested.request_id, "bob")
    original_lookup = manager.validator.providers["pypi"].lookup

    def changed_lookup(name):
        metadata = original_lookup(name)
        metadata["releases"]["2.32.5"][0]["digests"]["sha256"] = "changed"
        return metadata

    manager.validator.providers["pypi"].lookup = changed_lookup
    result = manager.check_package(PackageRequest("pypi", "httpx", "2.32.5"))
    assert result.trusted is False
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL
