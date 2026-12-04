from manager.models import PackageIdentity


def is_trusted(candidate: PackageIdentity, components: list[PackageIdentity]) -> bool:
    def normalized(package: PackageIdentity) -> tuple[str, str]:
        name = package.name.lower().replace("_", "-").replace(".", "-")
        return package.ecosystem.lower(), name

    wanted = normalized(candidate)
    return any(normalized(component) == wanted and (candidate.version is None or component.version == candidate.version)
               for component in components)

