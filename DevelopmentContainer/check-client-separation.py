"""Read-only runtime check: the development image has only the request client."""
from importlib import metadata, util
from pathlib import Path
import shutil

assert metadata.version('sbomgate-client')
try:
    metadata.version('sbomgate')
except metadata.PackageNotFoundError:
    pass
else:
    raise AssertionError('Full sbomgate security distribution is installed')
for name in ('broker', 'scanning', 'manager', 'sbom', 'audit', 'validation', 'guarddog'):
    assert util.find_spec(name) is None, f'Security module present: {name}'
for command in ('sbomgate', 'sbomgate-broker', 'guarddog'):
    assert shutil.which(command) is None, f'Security executable present: {command}'
assert not Path('/state').exists()
assert not Path('/opt/sbomgate').exists()
assert Path('/usr/local/bin/pip').resolve() == Path('/usr/local/bin/sbomgate-pip')
assert Path('/usr/local/bin/pip3').resolve() == Path('/usr/local/bin/sbomgate-pip')
print('PASS: lightweight client present; full security package, reviewer, scanner, and state absent')
