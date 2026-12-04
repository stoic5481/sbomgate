from .base import PackageProvider


class CargoProvider(PackageProvider):
    ecosystem = "cargo"

    def normalize_name(self, name: str) -> str:
        return name.strip().lower()

    def lookup(self, name: str) -> dict | None:
        raise NotImplementedError("Cargo registry validation is not implemented")

    def validate(self, name: str, version: str | None = None):
        raise NotImplementedError("Cargo registry validation is not implemented")

    def build_purl(self, name: str, version: str | None = None) -> str:
        result = f"pkg:cargo/{self.normalize_name(name)}"
        return f"{result}@{version}" if version else result

