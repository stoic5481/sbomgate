from abc import ABC, abstractmethod

from manager.models import PackageIdentity
from .reader import SBOMReader


class SBOMWriter(SBOMReader, ABC):
    @abstractmethod
    def add_component(self, package: PackageIdentity) -> bool: ...

    @abstractmethod
    def save(self) -> None: ...

