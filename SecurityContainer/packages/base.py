from abc import ABC, abstractmethod

from manager.models import PackageIdentity


class RegistryUnavailableError(RuntimeError):
    pass


class PackageProvider(ABC):
    ecosystem: str

    @abstractmethod
    def normalize_name(self, name: str) -> str: ...

    @abstractmethod
    def lookup(self, name: str) -> dict | None: ...

    @abstractmethod
    def validate(self, name: str, version: str | None = None) -> PackageIdentity | None: ...

    @abstractmethod
    def build_purl(self, name: str, version: str | None = None) -> str: ...

