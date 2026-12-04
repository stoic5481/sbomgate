import json
import shutil

from manager.models import PackageIdentity
from sbom.cyclonedx import CycloneDXDocument


def test_duplicate_additions_are_prevented(tmp_path):
    path = tmp_path / "bom.json"
    shutil.copy("tests/fixtures/example-bom.json", path)
    document = CycloneDXDocument(path)
    document.load()
    package = PackageIdentity("pypi", "requests", "2.32.5", "pkg:pypi/requests@2.32.5")
    assert document.add_component(package) is False
    document.save()
    assert len(json.loads(path.read_text())["components"]) == 1


def test_initialize_empty_document(tmp_path):
    document = CycloneDXDocument(tmp_path / "nested" / "bom.json")
    document.initialize()
    assert document.components() == []
