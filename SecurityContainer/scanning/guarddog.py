from __future__ import annotations

import json
import hashlib
import subprocess
import uuid
from datetime import datetime, timezone
from typing import Any, Callable
from pathlib import Path

from manager.models import PackageIdentity, ScanFinding, ScanResult, ScanStatus
from .base import PackageScanner


Runner = Callable[..., subprocess.CompletedProcess[str]]


class GuardDogScanner(PackageScanner):
    """Subprocess adapter for GuardDog; it never installs the scanned package."""

    def __init__(self, command: str = "guarddog", timeout: float = 120,
                 runner: Runner = subprocess.run) -> None:
        self.command = command
        self.timeout = timeout
        self._runner = runner
        self._version: str | None = None

    def _scanner_version(self) -> str | None:
        if self._version is not None:
            return self._version
        try:
            completed = self._runner(
                [self.command, "--version"], capture_output=True, text=True,
                timeout=min(self.timeout, 10), check=False,
            )
            if completed.returncode == 0:
                self._version = completed.stdout.strip() or completed.stderr.strip() or None
        except (OSError, subprocess.TimeoutExpired):
            pass
        return self._version

    @staticmethod
    def _findings(data: Any) -> tuple[ScanFinding, ...]:
        candidates: list[Any] = []
        if isinstance(data, list):
            candidates = data
        elif isinstance(data, dict):
            for key in ("findings", "issues", "risks"):
                value = data.get(key)
                if isinstance(value, list):
                    candidates = value
                    break
            if not candidates and isinstance(data.get("results"), dict):
                for rule, value in data["results"].items():
                    if value not in (None, {}, [], False):
                        if isinstance(value, list):
                            candidates.extend(
                                dict(item, rule=item.get("rule", rule))
                                if isinstance(item, dict) else {"rule": rule, "message": str(item)}
                                for item in value
                            )
                        elif isinstance(value, dict):
                            candidates.append(dict(value, rule=value.get("rule", rule)))
        findings = []
        for item in candidates:
            if not isinstance(item, dict):
                findings.append(ScanFinding("unknown", str(item)))
                continue
            rule = item.get("rule") or item.get("rule_id") or item.get("id") or item.get("name") or "unknown"
            message = item.get("message") or item.get("description") or item.get("title") or str(item)
            severity = item.get("severity")
            findings.append(ScanFinding(str(rule), str(message), str(severity) if severity else None))
        return tuple(findings)

    @staticmethod
    def _ruleset_version(data: Any) -> str | None:
        if not isinstance(data, dict):
            return None
        metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        value = data.get("ruleset_version") or metadata.get("ruleset_version")
        if value is not None:
            return str(value)
        if isinstance(data.get("results"), dict):
            rules = "\n".join(sorted(str(rule) for rule in data["results"]))
            return f"sha256:{hashlib.sha256(rules.encode()).hexdigest()}"
        return None

    def scan(self, package: PackageIdentity, artifact_hashes: dict[str, str]) -> ScanResult:
        command = [
            self.command, package.ecosystem, "scan", package.name,
            "--version", package.version or "", "--output-format", "json",
        ]
        return self._execute(package, artifact_hashes, command)

    def scan_file(self, package: PackageIdentity, artifact: Path,
                  artifact_hashes: dict[str, str]) -> ScanResult:
        """Scan the quarantined wheel itself, never a separately fetched release."""
        return self._execute(package, artifact_hashes, [
            self.command, "pypi", "scan", str(artifact.resolve()),
            "--output-format", "json",
        ])

    def _execute(self, package: PackageIdentity, artifact_hashes: dict[str, str],
                 command: list[str]) -> ScanResult:
        scan_id = str(uuid.uuid4())
        scanned_at = datetime.now(timezone.utc).isoformat()
        if not package.version:
            return ScanResult(scan_id, ScanStatus.FAILED, package, scanned_at,
                              artifact_hashes=artifact_hashes, error="EXACT_VERSION_REQUIRED")
        try:
            completed = self._runner(
                command, capture_output=True, text=True, timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return ScanResult(scan_id, ScanStatus.TIMEOUT, package, scanned_at,
                              scanner_version=self._scanner_version(),
                              artifact_hashes=artifact_hashes, error="SCANNER_TIMEOUT")
        except OSError as error:
            return ScanResult(scan_id, ScanStatus.FAILED, package, scanned_at,
                              scanner_version=self._scanner_version(),
                              artifact_hashes=artifact_hashes, error=f"SCANNER_EXECUTION_FAILED: {error}")
        raw = completed.stdout.strip()
        if completed.returncode != 0:
            return ScanResult(scan_id, ScanStatus.FAILED, package, scanned_at,
                              scanner_version=self._scanner_version(), artifact_hashes=artifact_hashes,
                              raw_json=raw or None,
                              error=f"SCANNER_EXIT_{completed.returncode}: {completed.stderr.strip()}")
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return ScanResult(scan_id, ScanStatus.INVALID_JSON, package, scanned_at,
                              scanner_version=self._scanner_version(), artifact_hashes=artifact_hashes,
                              raw_json=raw or None, error="SCANNER_INVALID_JSON")
        if not isinstance(data, dict) or not any(
            isinstance(data.get(key), expected)
            for key, expected in (("findings", list), ("risks", list),
                                  ("issues", list), ("results", dict))
        ):
            return ScanResult(scan_id, ScanStatus.INVALID_JSON, package, scanned_at,
                              artifact_hashes=artifact_hashes, raw_json=raw,
                              error="SCANNER_UNRECOGNIZED_SCHEMA")
        findings = self._findings(data)
        if isinstance(data.get("issues"), int) and data["issues"] > 0 and not findings:
            return ScanResult(scan_id, ScanStatus.FAILED, package, scanned_at,
                              artifact_hashes=artifact_hashes, raw_json=raw,
                              error="SCANNER_FINDINGS_MISSING")
        status = ScanStatus.FINDINGS if findings else ScanStatus.CLEAN
        return ScanResult(scan_id, status, package, scanned_at, findings,
                          self._scanner_version(), self._ruleset_version(data),
                          artifact_hashes, raw)
