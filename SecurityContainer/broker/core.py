from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import tomllib
import uuid
import venv

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from manager.models import PackageIdentity, ScanStatus, ScanResult
from scanning.guarddog import GuardDogScanner
from sbom.cyclonedx import CycloneDXDocument
from .artifacts import Resolver, digest, requirements, run_pip, PipFailure
from .store import Store, now


class Broker:
    def __init__(self, config='config.toml', resolver=None, scanner=None):
        config = Path(config).resolve()
        values = tomllib.loads(config.read_text())
        settings = values['broker']
        self.store = Store((config.parent / settings['state']).resolve())
        self.environments = (config.parent / settings['environments']).resolve()
        self.environments.mkdir(parents=True, exist_ok=True)
        self.project = settings['project']
        self.token_file = (config.parent / settings['agent_token_file']).resolve()
        scan = values.get('scanner', {})
        if not scan.get('enabled', True):
            raise ValueError('The broker requires enabled scanning')
        self.max_age = float(scan.get('max_evidence_age_seconds', 86400))
        if not math.isfinite(self.max_age) or self.max_age <= 0:
            raise ValueError('Scan evidence age must be positive and finite')
        self.scanner = scanner or GuardDogScanner(scan.get('command', 'guarddog'),
                                                scan.get('timeout_seconds', 120))
        self.resolver = resolver or Resolver()

    def create(self, requested, reason='', requested_by='agent'):
        requested = requirements(requested)
        if any(not isinstance(value, str) or len(value) > 2000
               for value in (reason, requested_by)):
            raise ValueError('Invalid request context')
        job_id = str(uuid.uuid4())
        job = dict(id=job_id, status='RESOLVING', project=self.project,
                   requirements=requested, reason=reason, requested_by=requested_by,
                   created_at=now(), artifacts=[])
        self.store.save(job, 'REQUESTED')
        return job

    def submit(self, requested, reason='', requested_by='agent'):
        job = self.create(requested, reason, requested_by)
        return self.prepare(job['id'])

    def prepare(self, job_id):
        with self.store.lock(job_id):
            job = self.store.get(job_id)
            if job['status'] != 'RESOLVING':
                raise ValueError('Request is not awaiting resolution')
            directory = self.store.root / job_id
            directory.mkdir(mode=0o700)
            try:
                job['artifacts'] = self.resolver.resolve(job['requirements'], directory)
                self._scan(job)
                reusable = True
                for artifact in job['artifacts']:
                    trust = self.store.trust(self.project, artifact)
                    artifact['trust'] = trust
                    artifact['sbom_present'] = self._sbom_contains(trust, artifact)
                    reusable = reusable and bool(trust) and artifact['sbom_present'] and self._evidence(trust['scan']) == self._evidence(artifact['scan'])
                job['status'] = 'APPROVED' if reusable else 'PENDING'
                job['decision'] = 'ALLOW' if reusable else 'REQUIRE_APPROVAL'
                if reusable:
                    prior = sorted({a['trust']['approved_by'] for a in job['artifacts']})
                    job.update(approver='prior authorization', prior_approvers=prior, decided_at=now())
                self.store.save(job, 'AUTO_ALLOWED' if reusable else 'REVIEW_REQUIRED')
            except Exception as error:
                job.update(status='FAILED', error=str(error), failure_kind='technical')
                self.store.save(job, 'TECHNICAL_FAILURE')
        return job

    @staticmethod
    def _evidence(scan):
        return json.dumps({key: scan.get(key) for key in
                           ('status', 'findings', 'scanner_version', 'ruleset_version', 'error')},
                          sort_keys=True)

    @staticmethod
    def _sbom_contains(trust, artifact):
        if not trust:
            return False
        try:
            data = json.loads(Path(trust['sbom']).read_text())
            return any(item['name'] == artifact['name'] and item['version'] == artifact['version']
                       and {'alg': 'SHA-256', 'content': artifact['sha256']} in item.get('hashes', [])
                       for item in data['components'])
        except (OSError, ValueError, KeyError, TypeError):
            return False

    def _verify(self, job):
        for artifact in job['artifacts']:
            path = self.store.root / job['id'] / artifact['filename']
            if digest(path) != artifact['sha256']:
                raise PermissionError('Quarantined artifact hash changed')

    def _scan(self, job):
        self._verify(job)
        for artifact in job['artifacts']:
            package = PackageIdentity('pypi', artifact['name'], artifact['version'])
            hashes = {artifact['filename'] + ':sha256': artifact['sha256']}
            try:
                result = self.scanner.scan_file(
                    package, self.store.root / job['id'] / artifact['filename'], hashes)
            except Exception as error:
                result = ScanResult(str(uuid.uuid4()), ScanStatus.FAILED, package, now(),
                                    artifact_hashes=hashes, error=str(error))
            artifact['scan'] = asdict(result)
        self._verify(job)

    def _stale(self, job):
        return any((datetime.now(timezone.utc) - datetime.fromisoformat(
            item['scan']['scanned_at'])).total_seconds() > self.max_age
                   for item in job['artifacts'])

    def decide(self, job_id, approve, user, acknowledge=False, reviewed_scan_ids=None):
        if not user.strip():
            raise ValueError('Reviewer identity is required')
        with self.store.lock(job_id):
            job = self.store.get(job_id)
            if job['status'] != 'PENDING':
                raise ValueError('Only pending requests can be decided')
            if reviewed_scan_ids is not None and reviewed_scan_ids != [a['scan']['id'] for a in job['artifacts']]:
                raise ValueError('Evidence changed; review the request again before deciding')
            if not approve:
                job.update(status='DENIED', decision='DENY', approver=user, decided_at=now())
                self.store.save(job, 'DENIED')
                return job
            try:
                self._verify(job)
                if self._stale(job):
                    self._scan(job)
                    self.store.save(job, 'EVIDENCE_REFRESHED')
                    raise ValueError('Evidence refreshed; review the request again before approving')
            except OSError as error:
                job.update(status='FAILED', error=str(error), failure_kind='technical')
                self.store.save(job, 'TECHNICAL_FAILURE')
                raise
            job.update(status='APPROVED', decision='APPROVE', approver=user, decided_at=now())
            self.store.save(job, 'APPROVED')
            return job

    def install(self, job_id):
        with self.store.lock(job_id):
            job = self.store.get(job_id)
            if job['status'] == 'INSTALLED':
                return job
            if job['status'] != 'APPROVED':
                raise PermissionError('Installation requires human approval')
            environment = self.environments / job_id
            try:
                self._verify(job)
                job['status'] = 'INSTALLING'
                self.store.save(job, 'INSTALLING')
                # Different broker/agent UIDs keep partial installations inaccessible.
                environment.mkdir(mode=0o700)
                venv.EnvBuilder(with_pip=False).create(environment)
                directory = self.store.root / job_id
                lock = directory / 'approved-requirements.txt'
                lock.write_text(''.join(
                    f"{item['name']}=={item['version']} --hash=sha256:{item['sha256']}\n"
                    for item in job['artifacts']))
                report = directory / 'installation.json'
                pip_result = run_pip(['--python', str(environment), 'install', '--no-index',
                         '--find-links', str(directory), '--only-binary=:all:',
                         '--require-hashes', '--no-deps', '--no-compile',
                         '--report', str(report), '-r', str(lock)])
                job['pip_result'] = dict(stdout=pip_result.stdout, stderr=pip_result.stderr,
                                         returncode=pip_result.returncode)
                installed = json.loads(report.read_text())['install']
                expected = {(item['name'], item['version'], item['sha256'])
                            for item in job['artifacts']}
                actual = {(canonicalize_name(item['metadata']['name']), item['metadata']['version'],
                           item['download_info']['archive_info']['hashes']['sha256'])
                          for item in installed}
                if actual != expected or len(installed) != len(expected):
                    raise PermissionError('Installation report does not match approved artifacts')
                self._verify(job)
                self._write_sbom(job, environment / 'bom.json')
                job.update(status='INSTALLED', environment=str(environment), installed_at=now(),
                           sbom=str(environment / 'bom.json'))
                # Persist successful installation before publishing the environment.
                self.store.save(job, 'INSTALLED')
                environment.chmod(0o755)
            except Exception as error:
                if isinstance(error, PipFailure):
                    job['pip_result'] = dict(stdout=error.result.stdout, stderr=error.result.stderr,
                                             returncode=error.result.returncode)
                job.update(status='FAILED', error=str(error))
                self.store.save(job, 'INSTALL_FAILED')
            return job

    def _write_sbom(self, job, path):
        document = CycloneDXDocument(path)
        root = 'urn:uuid:' + job['id']
        refs = {item['name']: f"pkg:pypi/{item['name']}@{item['version']}"
                for item in job['artifacts']}
        components = []
        dependencies = [{'ref': root, 'dependsOn': [refs[item['name']] for item in job['artifacts']
                                                   if item['direct']]}]
        for item in job['artifacts']:
            components.append(dict(type='library', name=item['name'], version=item['version'],
                                   purl=refs[item['name']], **{'bom-ref': refs[item['name']]},
                                   hashes=[{'alg': 'SHA-256', 'content': item['sha256']}]))
            # Preserve declared requirements; edges are conservative when extras apply.
            edges = set()
            for declared in item['requires_dist']:
                requirement = Requirement(declared)
                name = canonicalize_name(requirement.name)
                if name in refs and (requirement.marker is None or 'extra' in str(requirement.marker)
                                     or requirement.marker.evaluate()):
                    edges.add(refs[name])
            dependencies.append({'ref': refs[item['name']], 'dependsOn': sorted(edges)})
            components[-1]['properties'] = [
                {'name': 'sbomgate:requires-dist', 'value': value} for value in item['requires_dist']]
        document.data = dict(bomFormat='CycloneDX', specVersion='1.5', version=1,
                             serialNumber=root, components=components, dependencies=dependencies,
                             metadata={'timestamp': now(), 'component': {
                                 'type': 'application', 'name': self.project, 'bom-ref': root},
                                 'properties': [{'name': 'sbomgate:request-id', 'value': job['id']},
                                                {'name': 'sbomgate:approved-by', 'value': job['approver']}]})
        document.save()
