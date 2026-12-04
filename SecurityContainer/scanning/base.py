from abc import ABC, abstractmethod

from manager.models import PackageIdentity, ScanResult


class PackageScanner(ABC):
    @abstractmethod
    def scan(self, package: PackageIdentity, artifact_hashes: dict[str, str]) -> ScanResult: ...
