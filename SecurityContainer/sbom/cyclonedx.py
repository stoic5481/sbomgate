from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

from manager.models import PackageIdentity
from .writer import SBOMWriter


class CycloneDXDocument(SBOMWriter):
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.data: dict = {}

    def initialize(self) -> None:
        self.data = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": []}
        self.save()

    def load(self) -> None:
        if not self.path.exists():
            raise FileNotFoundError(f"SBOM does not exist: {self.path}")
        with self.path.open(encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
            raise ValueError("Not a CycloneDX JSON document")
        if not isinstance(data.get("components", []), list):
            raise ValueError("CycloneDX components must be a list")
        self.data = data

    @staticmethod
    def _ecosystem(component: dict) -> str:
        purl = component.get("purl", "")
        if purl.startswith("pkg:"):
            return purl[4:].split("/", 1)[0].lower()
        return str(component.get("properties_ecosystem", "unknown")).lower()

    def components(self) -> list[PackageIdentity]:
        result = []
        for component in self.data.get("components", []):
            purl = component.get("purl")
            result.append(PackageIdentity(
                ecosystem=self._ecosystem(component),
                name=unquote(str(component.get("name", ""))),
                version=str(component["version"]) if component.get("version") is not None else None,
                purl=purl,
            ))
        return result

    def add_component(self, package: PackageIdentity) -> bool:
        key = (package.ecosystem.lower(), package.name.lower(), package.version)
        if any((p.ecosystem.lower(), p.name.lower(), p.version) == key for p in self.components()):
            return False
        component = {"type": "library", "name": package.name}
        if package.version:
            component["version"] = package.version
        if package.purl:
            component["purl"] = package.purl
        self.data.setdefault("components", []).append(component)
        return True

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(self.data, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        temporary.replace(self.path)

