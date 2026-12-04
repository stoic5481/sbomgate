from __future__ import annotations

import sqlite3
import uuid
from dataclasses import asdict
from difflib import get_close_matches
from datetime import datetime, timezone
from pathlib import Path

import json

from .models import (ApprovalRequest, ApprovalStatus, PackageIdentity, RequestContext,
                     ScanFinding, ScanResult, ScanStatus, TrustedArtifact)


class ApprovalStore:
    def __init__(self, database: str | Path) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS requests (
                id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL, name TEXT NOT NULL,
                version TEXT, purl TEXT, status TEXT NOT NULL, created_at TEXT NOT NULL,
                decided_at TEXT, approver TEXT)""")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(requests)")}
            additions = {
                "scan_id": "TEXT",
                "context_json": "TEXT NOT NULL DEFAULT '{}'",
                "registry_metadata_json": "TEXT NOT NULL DEFAULT '{}'",
                "artifact_hashes_json": "TEXT NOT NULL DEFAULT '{}'",
            }
            for name, data_type in additions.items():
                if name not in columns:
                    db.execute(f"ALTER TABLE requests ADD COLUMN {name} {data_type}")
            db.execute("""CREATE TABLE IF NOT EXISTS scan_evidence (
                id TEXT PRIMARY KEY, status TEXT NOT NULL, ecosystem TEXT NOT NULL,
                name TEXT NOT NULL, version TEXT, purl TEXT, scanned_at TEXT NOT NULL,
                findings_json TEXT NOT NULL, scanner_version TEXT, ruleset_version TEXT,
                artifact_hashes_json TEXT NOT NULL, raw_json TEXT, error TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS trusted_artifacts (
                ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
                purl TEXT, artifact_hashes_json TEXT NOT NULL, approved_at TEXT NOT NULL,
                approved_by TEXT NOT NULL, request_id TEXT NOT NULL, scan_id TEXT,
                PRIMARY KEY (ecosystem, name, version))""")

    @staticmethod
    def _from_row(row: sqlite3.Row) -> ApprovalRequest:
        package = PackageIdentity(row["ecosystem"], row["name"], row["version"], row["purl"])
        context_values = json.loads(row["context_json"] or "{}")
        return ApprovalRequest(
            row["id"], package, ApprovalStatus(row["status"]), row["created_at"],
            row["decided_at"], row["approver"], row["scan_id"],
            RequestContext(**context_values),
            json.loads(row["registry_metadata_json"] or "{}"),
            json.loads(row["artifact_hashes_json"] or "{}"),
        )

    def save_scan(self, scan: ScanResult) -> None:
        findings = [finding.__dict__ for finding in scan.findings]
        with self._connect() as db:
            db.execute("""INSERT OR REPLACE INTO scan_evidence VALUES
                (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", (
                scan.id, scan.status.value, scan.package.ecosystem, scan.package.name,
                scan.package.version, scan.package.purl, scan.scanned_at,
                json.dumps(findings), scan.scanner_version, scan.ruleset_version,
                json.dumps(scan.artifact_hashes, sort_keys=True), scan.raw_json, scan.error,
            ))

    def get_scan(self, scan_id: str | None) -> ScanResult | None:
        if not scan_id:
            return None
        with self._connect() as db:
            row = db.execute("SELECT * FROM scan_evidence WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        package = PackageIdentity(row["ecosystem"], row["name"], row["version"], row["purl"])
        findings = tuple(ScanFinding(**item) for item in json.loads(row["findings_json"]))
        return ScanResult(row["id"], ScanStatus(row["status"]), package, row["scanned_at"],
                          findings, row["scanner_version"], row["ruleset_version"],
                          json.loads(row["artifact_hashes_json"]), row["raw_json"], row["error"])

    def create(self, package: PackageIdentity, scan_id: str | None = None,
               context: RequestContext | None = None,
               registry_metadata: dict | None = None,
               artifact_hashes: dict[str, str] | None = None) -> ApprovalRequest:
        context = context or RequestContext()
        registry_metadata = registry_metadata or {}
        artifact_hashes = artifact_hashes or {}
        request = ApprovalRequest(str(uuid.uuid4()), package, ApprovalStatus.PENDING,
                                  datetime.now(timezone.utc).isoformat(), scan_id=scan_id,
                                  context=context, registry_metadata=registry_metadata,
                                  artifact_hashes=artifact_hashes)
        with self._connect() as db:
            db.execute("""INSERT INTO requests
                (id, ecosystem, name, version, purl, status, created_at, decided_at,
                 approver, scan_id, context_json, registry_metadata_json, artifact_hashes_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", (
                request.id, package.ecosystem, package.name, package.version, package.purl,
                request.status.value, request.created_at, None, None, scan_id,
                json.dumps(asdict(context)), json.dumps(registry_metadata),
                json.dumps(artifact_hashes, sort_keys=True)))
        return request

    def update_scan(self, request_id: str, scan_id: str) -> None:
        with self._connect() as db:
            db.execute("UPDATE requests SET scan_id = ? WHERE id = ?", (scan_id, request_id))

    def list(self, status: ApprovalStatus | None = None) -> list[ApprovalRequest]:
        query, values = "SELECT * FROM requests", ()
        if status:
            query, values = query + " WHERE status = ?", (status.value,)
        with self._connect() as db:
            return [self._from_row(row) for row in db.execute(query + " ORDER BY created_at", values)]

    def get(self, request_id: str) -> ApprovalRequest | None:
        with self._connect() as db:
            row = db.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
        return self._from_row(row) if row else None

    def _decide(self, request_id: str, status: ApprovalStatus, user: str) -> ApprovalRequest:
        if not user.strip():
            raise ValueError("Approver must not be empty")
        decided_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            cursor = db.execute(
                "UPDATE requests SET status = ?, decided_at = ?, approver = ? WHERE id = ? AND status = ?",
                (status.value, decided_at, user, request_id, ApprovalStatus.PENDING.value),
            )
        if cursor.rowcount != 1:
            existing = self.get(request_id)
            if existing is None:
                raise KeyError(f"Unknown request: {request_id}")
            raise ValueError(f"Request is already {existing.status.value.lower()}")
        return self.get(request_id)  # type: ignore[return-value]

    def approve(self, request_id: str, user: str) -> ApprovalRequest:
        return self._decide(request_id, ApprovalStatus.APPROVED, user)

    def deny(self, request_id: str, user: str) -> ApprovalRequest:
        return self._decide(request_id, ApprovalStatus.DENIED, user)

    def trust(self, request: ApprovalRequest) -> TrustedArtifact:
        if not request.package.version:
            raise ValueError("Trusted artifacts require an exact version")
        artifact = TrustedArtifact(
            request.package, request.artifact_hashes,
            request.decided_at or datetime.now(timezone.utc).isoformat(),
            request.approver or "unknown", request.id, request.scan_id,
        )
        with self._connect() as db:
            db.execute("""INSERT OR REPLACE INTO trusted_artifacts
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""", (
                request.package.ecosystem.lower(), request.package.name.lower(),
                request.package.version, request.package.purl,
                json.dumps(request.artifact_hashes, sort_keys=True),
                artifact.approved_at, artifact.approved_by, request.id, request.scan_id,
            ))
        return artifact

    def trusted(self, package: PackageIdentity) -> TrustedArtifact | None:
        if package.version is None:
            return None
        with self._connect() as db:
            row = db.execute("""SELECT * FROM trusted_artifacts
                WHERE ecosystem = ? AND name = ? AND version = ?""", (
                package.ecosystem.lower(), package.name.lower(), package.version,
            )).fetchone()
        if row is None:
            return None
        identity = PackageIdentity(row["ecosystem"], row["name"], row["version"], row["purl"])
        return TrustedArtifact(
            identity, json.loads(row["artifact_hashes_json"]), row["approved_at"],
            row["approved_by"], row["request_id"], row["scan_id"],
        )

    def similar_trusted_names(self, package: PackageIdentity, limit: int = 5) -> list[str]:
        with self._connect() as db:
            names = [row["name"] for row in db.execute(
                "SELECT DISTINCT name FROM trusted_artifacts WHERE ecosystem = ?",
                (package.ecosystem.lower(),),
            )]
        return get_close_matches(package.name.lower(), names, n=limit, cutoff=0.45)

    def history(self, package: PackageIdentity) -> list[ApprovalRequest]:
        with self._connect() as db:
            rows = db.execute("""SELECT * FROM requests
                WHERE lower(ecosystem) = ? AND lower(name) = ?
                ORDER BY created_at DESC""", (
                package.ecosystem.lower(), package.name.lower(),
            )).fetchall()
        return [self._from_row(row) for row in rows]
