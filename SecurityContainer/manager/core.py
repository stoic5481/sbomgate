from __future__ import annotations

import tomllib
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from audit.logger import AuditLogger
from sbom.cyclonedx import CycloneDXDocument
from validation.allowlist import is_trusted
from validation.registry import RegistryValidator
from scanning.base import PackageScanner
from scanning.guarddog import GuardDogScanner
from .approvals import ApprovalStore
from .models import (ApprovalRequest, ApprovalStatus, AuditEvent, CheckResult, PackageIdentity,
                     PackageRequest, PolicyDecision, RequestContext, ScanResult, ScanStatus,
                     ValidationResult, ValidationStatus)
from .policy import PolicyEngine


class SBOMManager:
    def __init__(self, config_path: str | Path = "config.toml",
                 validator: RegistryValidator | None = None,
                 scanner: PackageScanner | None = None) -> None:
        self.config_path = Path(config_path).resolve()
        with self.config_path.open("rb") as handle:
            self.config = tomllib.load(handle)
        base = self.config_path.parent
        resolve = lambda value: (base / value).resolve() if not Path(value).is_absolute() else Path(value)
        sbom_config = self.config["sbom"]
        if sbom_config.get("format", "cyclonedx").lower() != "cyclonedx":
            raise ValueError("Only CycloneDX is currently supported")
        self.sbom = CycloneDXDocument(resolve(sbom_config["path"]))
        self.approvals = ApprovalStore(resolve(self.config["approvals"]["database"]))
        self.audit = AuditLogger(resolve(self.config["audit"]["path"]))
        self.validator = validator or RegistryValidator()
        self.policy = PolicyEngine(self.config.get("policy", {}).get("new_dependencies_require_approval", True))
        scan_config = self.config.get("scanner", {})
        self.scanning_enabled = bool(scan_config.get("enabled", True))
        self.findings_handling = str(scan_config.get("findings_handling", "require_approval")).lower()
        if self.findings_handling not in {"allow", "require_approval", "block"}:
            raise ValueError("scanner.findings_handling must be allow, require_approval, or block")
        self.scan_fail_closed = bool(scan_config.get("fail_closed", True))
        self.scan_max_age = float(scan_config.get("max_evidence_age_seconds", 86400))
        if self.scan_max_age < 0:
            raise ValueError("scanner.max_evidence_age_seconds must not be negative")
        self.scanner = scanner or GuardDogScanner(
            str(scan_config.get("command", "guarddog")),
            float(scan_config.get("timeout_seconds", 120)),
        )

    def initialize(self) -> None:
        if self.sbom.path.exists():
            raise FileExistsError(f"SBOM already exists: {self.sbom.path}")
        self.sbom.initialize()

    def load(self) -> list[PackageIdentity]:
        self.sbom.load()
        return self.sbom.components()

    def contains(self, package: PackageIdentity) -> bool:
        return is_trusted(package, self.load())

    def is_trusted(self, package: PackageIdentity,
                   artifact_hashes: dict[str, str] | None = None) -> bool:
        trusted = self.approvals.trusted(package)
        if trusted is None:
            return False
        return artifact_hashes is None or trusted.artifact_hashes == artifact_hashes

    def _log(self, action: str, package: PackageIdentity, decision: str, reason: str | None = None,
             request_id: str | None = None, approver: str | None = None,
             scan: ScanResult | None = None, context: RequestContext | None = None) -> None:
        scan_values = {}
        if scan:
            scan_values = {
                "scan_id": scan.id,
                "scan_status": scan.status.value,
                "findings": [asdict(finding) for finding in scan.findings],
                "scanner_version": scan.scanner_version,
                "ruleset_version": scan.ruleset_version,
                "scanned_at": scan.scanned_at,
                "artifact_hashes": scan.artifact_hashes,
            }
        self.audit.log(AuditEvent.create(action=action, ecosystem=package.ecosystem, package=package.name,
                                         version=package.version, decision=decision, reason=reason,
                                         request_id=request_id, approver=approver,
                                         context=asdict(context) if context else {}, **scan_values))

    def _scan(self, validation: ValidationResult) -> ScanResult | None:
        if not validation.valid or not self.scanning_enabled:
            return None
        scan = self.scanner.scan(validation.package, validation.artifact_hashes)
        self.approvals.save_scan(scan)
        return scan

    def _decision(self, validation: ValidationResult, present: bool,
                  scan: ScanResult | None) -> PolicyDecision:
        status = scan.status if scan else ScanStatus.DISABLED
        return self.policy.decide(validation.status, present, status,
                                  self.findings_handling, self.scan_fail_closed)

    @staticmethod
    def _reason(validation: ValidationResult, scan: ScanResult | None,
                decision: PolicyDecision) -> str | None:
        if not validation.valid:
            return validation.reason
        if scan and scan.status == ScanStatus.FINDINGS:
            return "SECURITY_FINDINGS"
        if scan and scan.status not in {ScanStatus.CLEAN, ScanStatus.DISABLED}:
            return scan.error or f"SCANNER_{scan.status.value}"
        return None

    def check_package(self, request: PackageRequest) -> CheckResult:
        validation = self.validator.validate(request)
        present = False
        trusted = False
        if validation.valid:
            present = self.contains(validation.package)
            trusted = self.is_trusted(validation.package, validation.artifact_hashes)
        scan = self._scan(validation)
        decision = self._decision(validation, trusted, scan)
        reason = self._reason(validation, scan, decision)
        result = CheckResult(validation.package, validation, present, decision, reason,
                             scan=scan, trusted=trusted)
        self._log("CHECK", result.package, decision.value, result.reason, scan=scan)
        return result

    def request_add(self, request: PackageRequest,
                    context: RequestContext | None = None) -> CheckResult:
        context = context or RequestContext(version_constraint=request.version)
        validation = self.validator.validate(request)
        present = validation.valid and self.contains(validation.package)
        trusted = validation.valid and self.is_trusted(
            validation.package, validation.artifact_hashes)
        scan = self._scan(validation)
        decision = self._decision(validation, trusted, scan)
        request_id = None
        if decision == PolicyDecision.REQUIRE_APPROVAL:
            request_id = self.approvals.create(
                validation.package, scan.id if scan else None, context,
                validation.registry_metadata, validation.artifact_hashes,
            ).id
        reason = self._reason(validation, scan, decision)
        result = CheckResult(validation.package, validation, present, decision, reason,
                             request_id, scan, trusted)
        self._log("REQUEST_ADD", result.package, decision.value, result.reason,
                  request_id, scan=scan, context=context)
        return result

    def _scan_is_stale(self, scan: ScanResult | None) -> bool:
        if scan is None:
            return self.scanning_enabled
        scanned_at = datetime.fromisoformat(scan.scanned_at)
        return (datetime.now(timezone.utc) - scanned_at).total_seconds() > self.scan_max_age

    def approve(self, request_id: str, user: str,
                acknowledge_findings: bool = False) -> ApprovalRequest:
        pending = self.approvals.get(request_id)
        if pending is None:
            raise KeyError(f"Unknown request: {request_id}")
        if pending.status != ApprovalStatus.PENDING:
            raise ValueError(f"Request is already {pending.status.value.lower()}")
        scan = self.approvals.get_scan(pending.scan_id)
        if self.scanning_enabled and self._scan_is_stale(scan):
            validation = self.validator.validate(PackageRequest(
                pending.package.ecosystem, pending.package.name, pending.package.version))
            if not validation.valid:
                raise PermissionError(f"Approval revalidation failed: {validation.reason}")
            if validation.artifact_hashes != pending.artifact_hashes:
                raise PermissionError(
                    "Approval blocked because registry artifact hashes changed")
            scan = self._scan(validation)
            if scan:
                self.approvals.update_scan(request_id, scan.id)
            decision = self._decision(validation, False, scan)
            if decision == PolicyDecision.BLOCK:
                self._log("APPROVE", pending.package, "BLOCK", self._reason(validation, scan, decision),
                          request_id, user, scan)
                raise PermissionError("Approval blocked by refreshed security scan")
        if scan and scan.findings and not acknowledge_findings:
            raise PermissionError(
                "GuardDog findings require --acknowledge-findings before approval")
        if not any(key.endswith(":sha256") for key in pending.artifact_hashes):
            raise PermissionError("Approval requires a registry SHA-256 artifact hash")
        approved = self.approvals.approve(request_id, user)
        self.approvals.trust(approved)
        self._log("APPROVE", approved.package, "APPROVED",
                  "TRUST_CATALOG_UPDATED", request_id, user, scan, approved.context)
        return approved

    def deny(self, request_id: str, user: str) -> ApprovalRequest:
        pending = self.approvals.get(request_id)
        scan = self.approvals.get_scan(pending.scan_id) if pending else None
        denied = self.approvals.deny(request_id, user)
        self._log("DENY", denied.package, "DENIED", request_id=request_id,
                  approver=user, scan=scan, context=denied.context)
        return denied

    def wait_for_decision(self, request_id: str, timeout: float,
                          poll_interval: float = 0.5) -> ApprovalRequest | None:
        deadline = time.monotonic() + timeout
        while True:
            request = self.approvals.get(request_id)
            if request is None:
                raise KeyError(f"Unknown request: {request_id}")
            if request.status != ApprovalStatus.PENDING:
                return request
            if time.monotonic() >= deadline:
                return None
            time.sleep(min(poll_interval, max(0, deadline - time.monotonic())))

    def record_install(self, package: PackageIdentity) -> None:
        validation = self.validator.validate(
            PackageRequest(package.ecosystem, package.name, package.version))
        trusted_artifact = self.approvals.trusted(validation.package) if validation.valid else None
        trusted = trusted_artifact is not None
        if trusted_artifact and trusted_artifact.artifact_hashes != validation.artifact_hashes:
            trusted = False
        scan = self._scan(validation)
        decision = self._decision(validation, trusted, scan)
        reason = self._reason(validation, scan, decision)
        self._log("INSTALL", validation.package, decision.value, reason, scan=scan)
        if decision != PolicyDecision.ALLOW:
            raise PermissionError(reason or "Package is not approved by SBOM policy")
        self.sbom.load()
        if self.sbom.add_component(validation.package):
            self.sbom.save()

    def validate(self) -> list[CheckResult]:
        results = []
        for package in self.load():
            validation = self.validator.validate(PackageRequest(package.ecosystem, package.name, package.version))
            scan = self._scan(validation)
            trusted = self.is_trusted(validation.package, validation.artifact_hashes)
            decision = self._decision(validation, trusted, scan)
            reason = self._reason(validation, scan, decision)
            result = CheckResult(validation.package, validation, True, decision, reason,
                                 scan=scan, trusted=trusted)
            results.append(result)
            self._log("VALIDATE", result.package, decision.value, reason, scan=scan)
        return results
