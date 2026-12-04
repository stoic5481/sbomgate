from abc import ABC, abstractmethod

from manager.models import PackageIdentity


class SBOMReader(ABC):
    @abstractmethod
    def load(self) -> None: ...

    @abstractmethod
    def components(self) -> list[PackageIdentity]: ...


def reader_for(format_name: str, path: str) -> SBOMReader:
    if format_name.lower() == "cyclonedx":
        from .cyclonedx import CycloneDXDocument
        return CycloneDXDocument(path)
    raise ValueError(f"Unsupported SBOM format: {format_name}")

