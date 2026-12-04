from __future__ import annotations

import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from manager.models import PackageIdentity
from .base import PackageProvider, RegistryUnavailableError


class PyPIProvider(PackageProvider):
    ecosystem = "pypi"

    def normalize_name(self, name: str) -> str:
        return re.sub(r"[-_.]+", "-", name).lower()

    def lookup(self, name: str) -> dict | None:
        normalized = self.normalize_name(name)
        request = Request(
            f"https://pypi.org/pypi/{quote(normalized, safe='')}/json",
            headers={"Accept": "application/json", "User-Agent": "sbomgate/0.1"},
        )
        try:
            with urlopen(request, timeout=10) as response:
                return json.load(response)
        except HTTPError as error:
            if error.code == 404:
                return None
            raise RegistryUnavailableError(f"PyPI returned HTTP {error.code}") from error
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
            raise RegistryUnavailableError("PyPI could not be reached") from error

    def validate(self, name: str, version: str | None = None) -> PackageIdentity | None:
        metadata = self.lookup(name)
        if metadata is None:
            return None
        canonical = metadata.get("info", {}).get("name") or self.normalize_name(name)
        resolved_version = version or metadata.get("info", {}).get("version")
        if version is not None and version not in metadata.get("releases", {}):
            return PackageIdentity(self.ecosystem, canonical, version, self.build_purl(canonical, version))
        return PackageIdentity(self.ecosystem, canonical, resolved_version, self.build_purl(canonical, resolved_version))

    def version_exists(self, metadata: dict, version: str) -> bool:
        return version in metadata.get("releases", {})

    def build_purl(self, name: str, version: str | None = None) -> str:
        purl = f"pkg:pypi/{quote(self.normalize_name(name), safe='-.')}"
        return f"{purl}@{quote(version, safe='.+-')}" if version else purl

