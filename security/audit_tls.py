"""Read-only pip/CA inventory. Run on the host or pipe into a container's Python."""
import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import ssl
import sys

BLOCKED = {'86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b',
           'd7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4'}
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--strict', action='store_true', help='Fail if the active interpreter/pip trust is unsafe')
args = parser.parse_args()


def ca_names(path):
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(path))
        return [dict(subject=dict(item for rdn in cert['subject'] for item in rdn),
                     sha256=hashlib.sha256(der).hexdigest())
                for cert, der in zip(context.get_ca_certs(), context.get_ca_certs(binary_form=True))
                if any('emSign' in value or 'AAA Certificate Services' in value
                       for rdn in cert['subject'] for key, value in rdn)]
    except Exception as error:
        return {'error': str(error)}


result = dict(python=sys.version, executable=sys.executable, ssl=ssl.OPENSSL_VERSION,
              default_paths=ssl.get_default_verify_paths()._asdict())
for name in ('pip', 'certifi', 'truststore'):
    try:
        result[name + '_version'] = importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        pass
for name in ('pip._vendor.certifi', 'certifi'):
    try:
        module = __import__(name, fromlist=['where'])
        path = module.where()
        result[name] = dict(path=path, version=getattr(module, '__version__', None), ca_candidates=ca_names(path))
    except ImportError:
        pass
for path in {ssl.get_default_verify_paths().cafile, '/etc/ssl/cert.pem', '/etc/ssl/certs/ca-certificates.crt'}:
    if path and Path(path).is_file():
        result[path] = ca_names(path)
try:
    import ensurepip
    result['ensurepip_version'] = ensurepip.version()
    result['ensurepip_wheels'] = [p.name for p in (Path(ensurepip.__file__).parent / '_bundled').glob('*.whl')]
except ImportError:
    pass
issues = []
if sys.version_info < (3, 10):
    issues.append('Use maintained Python 3.10+; incident-fixed pip does not support this interpreter')
try:
    from pip._vendor.packaging.version import Version
    if Version(result.get('pip_version', '0')) < Version('26.2.2'):
        issues.append('pip is older than 26.2.2')
    if Version(result.get('ensurepip_version', '0')) < Version('26.2.2'):
        issues.append('ensurepip would seed old pip in new virtual environments')
except ImportError:
    issues.append('Cannot verify pip version')
for label in ('pip._vendor.certifi', 'certifi'):
    if label in result:
        certs = result[label]['ca_candidates']
        if not isinstance(certs, list) or any(c['sha256'] in BLOCKED for c in certs):
            issues.append(label + ' has unsafe or unverifiable CA trust')
try:
    fingerprints = {hashlib.sha256(der).hexdigest() for der in ssl.create_default_context().get_ca_certs(binary_form=True)}
    result['default_context_incident_roots'] = sorted(fingerprints & BLOCKED)
    if fingerprints & BLOCKED:
        issues.append('Active default TLS context trusts incident CA paths')
except Exception as error:
    issues.append('Default TLS context could not be verified: ' + str(error))
result['active_issues'] = issues
print(json.dumps(result, indent=2))
if args.strict and issues:
    raise SystemExit(1)
