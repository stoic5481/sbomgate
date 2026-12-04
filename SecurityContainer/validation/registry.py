from manager.models import PackageIdentity, PackageRequest, ValidationResult, ValidationStatus
from packages.base import PackageProvider, RegistryUnavailableError
from packages.pip import PyPIProvider


class RegistryValidator:
    def __init__(self, providers: dict[str, PackageProvider] | None = None) -> None:
        self.providers = providers or {"pypi": PyPIProvider()}

    def validate(self, request: PackageRequest) -> ValidationResult:
        provider = self.providers.get(request.ecosystem.lower())
        fallback = PackageIdentity(request.ecosystem.lower(), request.name, request.version)
        if provider is None:
            return ValidationResult(ValidationStatus.UNSUPPORTED_ECOSYSTEM, fallback, "UNSUPPORTED_ECOSYSTEM")
        try:
            metadata = provider.lookup(request.name)
        except RegistryUnavailableError:
            return ValidationResult(ValidationStatus.REGISTRY_UNAVAILABLE, fallback, "REGISTRY_UNAVAILABLE")
        if metadata is None:
            return ValidationResult(ValidationStatus.PACKAGE_NOT_FOUND, fallback, "PACKAGE_NOT_FOUND")
        canonical = metadata.get("info", {}).get("name") or provider.normalize_name(request.name)
        if request.version is not None and request.version not in metadata.get("releases", {}):
            package = PackageIdentity(provider.ecosystem, canonical, request.version, provider.build_purl(canonical, request.version))
            return ValidationResult(ValidationStatus.VERSION_NOT_FOUND, package, "VERSION_NOT_FOUND")
        version = request.version or metadata.get("info", {}).get("version")
        package = PackageIdentity(provider.ecosystem, canonical, version, provider.build_purl(canonical, version))
        hashes: dict[str, str] = {}
        artifacts = metadata.get("releases", {}).get(version, [])
        for artifact in artifacts:
            filename = artifact.get("filename", "artifact")
            for algorithm, digest in artifact.get("digests", {}).items():
                if digest:
                    hashes[f"{filename}:{algorithm}"] = str(digest)
        info = metadata.get("info", {})
        urls = info.get("project_urls") if isinstance(info.get("project_urls"), dict) else {}
        first_artifact = artifacts[0] if artifacts else {}
        registry_metadata = {
            "project_url": info.get("project_url") or urls.get("Homepage") or urls.get("Source"),
            "repository": urls.get("Source") or urls.get("Repository") or urls.get("Code"),
            "publisher": info.get("maintainer") or info.get("author"),
            "published_at": first_artifact.get("upload_time_iso_8601") or first_artifact.get("upload_time"),
            "artifact": first_artifact.get("filename"),
            "summary": info.get("summary"),
        }
        return ValidationResult(ValidationStatus.VALID, package, artifact_hashes=hashes,
                                registry_metadata=registry_metadata)


def validate_package(ecosystem: str, name: str, version: str | None = None) -> ValidationResult:
    return RegistryValidator().validate(PackageRequest(ecosystem, name, version))
