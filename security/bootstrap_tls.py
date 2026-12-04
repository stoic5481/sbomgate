"""Build-time TLS remediation for Debian Python images; no application credentials.

Canonical source: security/bootstrap_tls.py. Identical copies live in the three
narrow Docker build contexts; test_tls_bootstrap.py prevents copy drift.
Pinned pip wheel/hash: Python security announcement 109576 (2026-10-20).
Pinned certifi wheel/hash: PyPI certifi 2026.10.23 release metadata.
"""
import argparse
import hashlib
import importlib
import importlib.metadata
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

PIP_VERSION = '26.2.2'
CERTIFI_VERSION = '2026.10.23'
WHEELS = (
    ('pip-26.2.2-py3-none-any.whl',
     'https://files.pythonhosted.org/packages/3f/06/3e4420302363fbb71be3c7f35ce042f54bfca330e3e66b3a2e3c4cca579f/pip-26.2.2-py3-none-any.whl',
     'fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70'),
    ('certifi-2026.10.23-py3-none-any.whl',
     'https://files.pythonhosted.org/packages/32/d1/a3652fe2c19134d0d15922177821d863cbd7e842d53a21bbe7e8e3a1b5ac/certifi-2026.10.23-py3-none-any.whl',
     'e9b54de76e530bb6cf0ccd036787103acb58fd42ba930ea8bf948ddbaa2f61d1'),
)
# G3 and the alternate AAA cross-signing trust path. See Apple support 149555.
BLOCKED = {
    '86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b',
    'd7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4',
}
DEBIAN_ROOTS = {'mozilla/emSign_ECC_Root_CA_-_G3.crt', 'mozilla/AAA_Certificate_Services.crt'}


def fingerprints(pem):
    blocks = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', pem, re.S)
    if not blocks:
        raise ValueError('Empty or malformed CA bundle')
    return {hashlib.sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest() for block in blocks}


def verify_bundle(pem, label):
    rejected = fingerprints(pem) & BLOCKED
    if rejected:
        raise ValueError(f'{label} still trusts incident CA paths: {sorted(rejected)}')


def check():
    import ensurepip
    import pip._vendor.certifi as vendored
    import certifi
    from pip._vendor.packaging.version import Version
    if Version(importlib.metadata.version('pip')) < Version(PIP_VERSION):
        raise ValueError('pip is older than the incident fix')
    if Version(certifi.__version__) < Version(CERTIFI_VERSION):
        raise ValueError('certifi is older than the pinned security baseline')
    if Version(ensurepip.version()) < Version(PIP_VERSION):
        raise ValueError('New virtual environments would receive vulnerable pip')
    for label, path in [('pip vendored certifi', vendored.where()), ('certifi', certifi.where())]:
        verify_bundle(Path(path).read_text(), label)
    context = ssl.create_default_context()
    if {hashlib.sha256(der).hexdigest() for der in context.get_ca_certs(binary_form=True)} & BLOCKED:
        raise ValueError('Default OpenSSL trust still includes an incident root')
    # Include the hashed directory too; removing a root from just the flat PEM
    # must not leave an alternate trusted copy in OpenSSL's lookup directory.
    directory = ssl.get_default_verify_paths().capath
    if directory:
        for path in Path(directory).iterdir():
            if path.is_file() and path.suffix in {'.pem', '.0', '.1'}:
                verify_bundle(path.read_text(), str(path))
    bundled = Path(ensurepip.__file__).parent / '_bundled'
    for wheel in bundled.glob('pip-*.whl'):
        with zipfile.ZipFile(wheel) as archive:
            verify_bundle(archive.read('pip/_vendor/certifi/cacert.pem').decode(), str(wheel))
    print(f'PASS: pip {importlib.metadata.version("pip")}, certifi {certifi.__version__}, '
          f'ensurepip {ensurepip.version()}; G3 and AAA trust paths absent')


def apply():
    if sys.platform != 'linux' or os.geteuid() != 0 or not Path('/etc/ca-certificates.conf').exists():
        raise ValueError('Apply only as root while building the supplied Debian images')
    config = Path('/etc/ca-certificates.conf')
    lines = config.read_text().splitlines()
    config.write_text('\n'.join('!' + line if line in DEBIAN_ROOTS else line for line in lines) + '\n')
    subprocess.run(['update-ca-certificates', '--fresh'], check=True)
    with tempfile.TemporaryDirectory() as temp:
        wheels = []
        for filename, url, expected in WHEELS:
            # Trust is already hardened above; SHA-256 also protects bootstrap
            # bytes independently of the previously installed pip's CA bundle.
            with urllib.request.urlopen(url, timeout=60) as response:
                raw = response.read(8 * 1024 * 1024)
            if hashlib.sha256(raw).hexdigest() != expected:
                raise ValueError('Bootstrap wheel hash mismatch: ' + filename)
            path = Path(temp) / filename
            path.write_bytes(raw)
            wheels.append(path)
        subprocess.run([sys.executable, '-I', '-m', 'pip', '--isolated', 'install',
                        '--no-index', '--no-deps', '--upgrade', *map(str, wheels)], check=True)
        import ensurepip
        source = Path(ensurepip.__file__)
        text, replacements = re.subn(r'^_PIP_VERSION\s*=\s*[\'"][^\'"]+[\'"]',
                                     f'_PIP_VERSION = "{PIP_VERSION}"', source.read_text(), flags=re.M)
        if replacements != 1:
            raise ValueError('Unknown ensurepip layout; refuse to leave an old seed wheel')
        source.write_text(text)
        Path(importlib.util.cache_from_source(str(source))).unlink(missing_ok=True)
        bundled = source.parent / '_bundled'
        bundled.mkdir(exist_ok=True)
        for old in bundled.glob('pip-*.whl'):
            if old.name != wheels[0].name:
                old.unlink()
        shutil.copyfile(wheels[0], bundled / wheels[0].name)
        importlib.invalidate_caches()
        importlib.reload(ensurepip)
    check()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Read-only verification')
    args = parser.parse_args()
    check() if args.check else apply()
