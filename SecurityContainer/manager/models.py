from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


class PolicyDecision(StrEnum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ValidationStatus(StrEnum):
    VALID = "VALID"
    PACKAGE_NOT_FOUND = "PACKAGE_NOT_FOUND"
    VERSION_NOT_FOUND = "VERSION_NOT_FOUND"
    REGISTRY_UNAVAILABLE = "REGISTRY_UNAVAILABLE"
    UNSUPPORTED_ECOSYSTEM = "UNSUPPORTED_ECOSYSTEM"


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"


class ScanStatus(StrEnum):
    CLEAN = "CLEAN"
    FINDINGS = "FINDINGS"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    INVALID_JSON = "INVALID_JSON"
    DISABLED = "DISABLED"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass(frozen=True)
class PackageIdentity:
    ecosystem: str
    name: str
    version: str | None = None
    purl: str | None = None


@dataclass(frozen=True)
class PackageRequest:
    ecosystem: str
    name: str
    version: str | None = None


@dataclass(frozen=True)
class RequestContext:
    project: str | None = None
    repository: str | None = None
    requested_by: str | None = None
    command: str | None = None
    justification: str | None = None
    dependency_type: str = "direct"
    version_constraint: str | None = None
    lockfile_diff: str | None = None
    dependency_changes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ValidationResult:
    status: ValidationStatus
    package: PackageIdentity
    reason: str | None = None
    artifact_hashes: dict[str, str] = field(default_factory=dict)
    registry_metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def valid(self) -> bool:
        return self.status == ValidationStatus.VALID


@dataclass(frozen=True)
class CheckResult:
    package: PackageIdentity
    validation: ValidationResult
    in_sbom: bool
    decision: PolicyDecision
    reason: str | None = None
    request_id: str | None = None
    scan: "ScanResult | None" = None
    trusted: bool = False


@dataclass(frozen=True)
class ScanFinding:
    rule: str
    message: str
    severity: str | None = None


@dataclass(frozen=True)
class ScanResult:
    id: str
    status: ScanStatus
    package: PackageIdentity
    scanned_at: str
    findings: tuple[ScanFinding, ...] = ()
    scanner_version: str | None = None
    ruleset_version: str | None = None
    artifact_hashes: dict[str, str] = field(default_factory=dict)
    raw_json: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class ApprovalRequest:
    id: str
    package: PackageIdentity
    status: ApprovalStatus
    created_at: str
    decided_at: str | None = None
    approver: str | None = None
    scan_id: str | None = None
    context: RequestContext = field(default_factory=RequestContext)
    registry_metadata: dict[str, Any] = field(default_factory=dict)
    artifact_hashes: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class TrustedArtifact:
    package: PackageIdentity
    artifact_hashes: dict[str, str]
    approved_at: str
    approved_by: str
    request_id: str
    scan_id: str | None = None


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    action: str
    ecosystem: str
    package: str
    version: str | None
    decision: str
    reason: str | None = None
    request_id: str | None = None
    approver: str | None = None
    scan_id: str | None = None
    scan_status: str | None = None
    findings: list[dict[str, Any]] = field(default_factory=list)
    scanner_version: str | None = None
    ruleset_version: str | None = None
    scanned_at: str | None = None
    artifact_hashes: dict[str, str] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(cls, **values: Any) -> "AuditEvent":
        return cls(timestamp=datetime.now(timezone.utc).isoformat(), **values)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
