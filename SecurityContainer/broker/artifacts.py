"""Resolve wheels with pip, then fetch only the selected PyPI artifacts."""
from __future__ import annotations

import hashlib
from email.parser import BytesParser
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit, quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener
import zipfile

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

MAX_WHEEL_BYTES = 100 * 1024 * 1024


def digest(path):
    with Path(path).open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def requirements(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 100:
        raise ValueError('Supply 1–100 PyPI requirements')
    result = []
    for value in values:
        if not isinstance(value, str) or len(value) > 500 or any(ord(c) < 32 for c in value):
            raise ValueError('Invalid requirement')
        req = Requirement(value)
        if req.url:
            raise ValueError('URLs, VCS references and local paths are not supported')
        result.append(str(req))
    return result


class PipFailure(RuntimeError):
    def __init__(self, result):
        super().__init__('pip failed: ' + result.stderr[-4000:])
        self.result = result


def run_pip(arguments, timeout=300):
    # Do not inherit agent-controlled pip settings, proxies, or Python imports.
    env = {key: value for key, value in os.environ.items()
           if key in {'PATH', 'HOME', 'LANG', 'LC_ALL', 'TMPDIR', 'SYSTEMROOT'}}
    env.update(PIP_CONFIG_FILE=os.devnull, PYTHONNOUSERSITE='1')
    result = subprocess.run([sys.executable, '-I', '-m', 'pip', '--isolated',
                             '--disable-pip-version-check', '--no-cache-dir', *arguments],
                            capture_output=True, text=True, env=env, timeout=timeout)
    if result.returncode:
        raise PipFailure(result)
    return result


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('Artifact redirects are not allowed')


def download(url, destination):
    parsed = urlsplit(url)
    if (parsed.scheme != 'https' or parsed.hostname != 'files.pythonhosted.org'
            or parsed.port not in (None, 443) or parsed.username or parsed.password):
        raise ValueError('Artifact must come from files.pythonhosted.org over HTTPS')
    opener = build_opener(ProxyHandler({}), NoRedirect())
    with opener.open(url, timeout=30) as response, destination.open('xb') as output:
        total = 0
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_WHEEL_BYTES:
                raise ValueError('Wheel exceeds broker size limit')
            output.write(chunk)


def validate_wheel(path):
    # Never extract untrusted archives in the controller. Reject paths and sizes
    # that could make scanner/installer behavior ambiguous or exhaust disk.
    with zipfile.ZipFile(path) as wheel:
        members = wheel.infolist()
        if len(members) > 20000 or sum(item.file_size for item in members) > 512 * 1024 * 1024:
            raise ValueError('Wheel exceeds unpacked size/file-count limit')
        names = set()
        for member in members:
            name = member.filename
            if (name in names or '\\' in name or PurePosixPath(name).is_absolute()
                    or '..' in PurePosixPath(name).parts or ':' in name
                    or (member.external_attr >> 16) & 0o170000 == 0o120000):
                raise ValueError('Unsafe or duplicate wheel member')
            names.add(name)
        metadata_paths = [name for name in names if name.endswith('.dist-info/METADATA')
                          and len(PurePosixPath(name).parts) == 2]
        if len(metadata_paths) != 1:
            raise ValueError('Wheel must contain exactly one distribution metadata record')
        if wheel.getinfo(metadata_paths[0]).file_size > 2 * 1024 * 1024:
            raise ValueError('Wheel metadata exceeds size limit')
        metadata = BytesParser().parsebytes(wheel.read(metadata_paths[0]))
        filename_name, filename_version, _, _ = parse_wheel_filename(path.name)
        if (canonicalize_name(metadata['Name'], validate=True) != filename_name
                or Version(metadata['Version']) != filename_version):
            raise ValueError('Wheel metadata identity does not match filename')
        declared = metadata.get_all('Requires-Dist', [])
        for dependency in declared:
            if Requirement(dependency).url:
                raise ValueError('Wheel declares a direct URL dependency')
        return declared


def pypi_information(name, version):
    project = 'https://pypi.org/project/' + quote(name, safe='') + '/'
    release = project + quote(version, safe='') + '/'
    try:
        opener = build_opener(ProxyHandler({}), NoRedirect())
        with opener.open('https://pypi.org/pypi/' + quote(name, safe='') + '/' +
                         quote(version, safe='') + '/json', timeout=15) as response:
            raw = response.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError('PyPI metadata exceeds size limit')
        data = json.loads(raw)
        info = data['info']
        return dict(project_url=project, release_url=release,
                    metadata={key: info.get(key) for key in
                              ('summary', 'author', 'maintainer', 'license', 'requires_python',
                               'project_urls', 'classifiers', 'requires_dist', 'yanked', 'yanked_reason')},
                    files=[{key: item.get(key) for key in
                            ('filename', 'upload_time_iso_8601', 'size', 'yanked', 'yanked_reason')}
                           for item in data.get('urls', [])])
    except Exception as error:
        return dict(project_url=project, release_url=release, metadata_error=str(error))


class Resolver:
    def resolve(self, requested, directory):
        report = directory / 'resolution.json'
        run_pip(['install', '--dry-run', '--ignore-installed', '--only-binary=:all:',
                 '--index-url', 'https://pypi.org/simple', '--report', str(report),
                 *requirements(requested)])
        data = json.loads(report.read_text())
        entries = data.get('install', [])
        if not 1 <= len(entries) <= 200:
            raise ValueError('Resolution must contain 1–200 wheels')
        artifacts = []
        seen = set()
        for item in entries:
            if item.get('is_direct'):
                raise ValueError('Direct URL dependencies are not supported')
            metadata = item['metadata']
            name = canonicalize_name(metadata['name'], validate=True)
            version = str(Version(metadata['version']))
            if name in seen:
                raise ValueError('Duplicate package in resolution')
            seen.add(name)
            dependencies = metadata.get('requires_dist', [])
            for dependency in dependencies:
                if Requirement(dependency).url:
                    raise ValueError('Direct URL dependencies are not supported')
            info = item['download_info']
            url = info['url']
            filename = unquote(urlsplit(url).path.rsplit('/', 1)[-1])
            if '/' in filename or '\\' in filename:
                raise ValueError('Invalid artifact filename')
            wheel_name, wheel_version, _, _ = parse_wheel_filename(filename)
            if wheel_name != name or wheel_version != Version(version):
                raise ValueError('Wheel identity does not match resolution')
            sha256 = info.get('archive_info', {}).get('hashes', {}).get('sha256', '')
            if not re.fullmatch('[a-fA-F0-9]{64}', sha256):
                raise ValueError('Missing registry SHA-256')
            path = directory / filename
            download(url, path)
            if digest(path) != sha256.lower():
                raise ValueError('Downloaded artifact hash mismatch')
            actual_dependencies = validate_wheel(path)
            if sorted(str(Requirement(value)) for value in actual_dependencies) != sorted(
                    str(Requirement(value)) for value in dependencies):
                raise ValueError('Wheel dependencies differ from resolved metadata')
            artifacts.append(dict(name=name, version=version, filename=filename,
                                  sha256=sha256.lower(), source=url,
                                  direct=bool(item.get('requested')), requires_dist=dependencies,
                                  summary=metadata.get('summary', ''), registry='VERIFIED',
                                  pypi=pypi_information(name, version)))
        return artifacts
