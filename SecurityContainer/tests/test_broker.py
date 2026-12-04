from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import threading
import os
import sys
import time
import uuid
from urllib.error import HTTPError
import zipfile

import pytest

from broker.artifacts import Resolver, digest, requirements, validate_wheel
from sbomgate_client.client import Client
from broker.core import Broker
from broker.server import create_server
from manager.models import ScanFinding, ScanResult, ScanStatus


def wheel(directory, name='demo', dependencies=(), startup=None):
    filename = f'{name}-1.0-py3-none-any.whl'
    info = f'{name}-1.0.dist-info'
    files = {f'{name}.py': 'VALUE = 42\n',
             f'{info}/METADATA': 'Metadata-Version: 2.1\nName: ' + name + '\nVersion: 1.0\n' +
             ''.join(f'Requires-Dist: {dep}\n' for dep in dependencies),
             f'{info}/WHEEL': 'Wheel-Version: 1.0\nGenerator: tests\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
    if startup:
        files['startup.pth'] = startup
    files[f'{info}/RECORD'] = ''.join(f'{path},,\n' for path in [*files, f'{info}/RECORD'])
    path = directory / filename
    with zipfile.ZipFile(path, 'w') as archive:
        for member, contents in files.items():
            archive.writestr(zipfile.ZipInfo(member, date_time=(2020, 1, 1, 0, 0, 0)), contents)
    return dict(name=name, version='1.0', filename=filename, sha256=digest(path),
                source='https://files.pythonhosted.org/' + filename,
                direct=name == 'demo', requires_dist=list(dependencies), summary='fixture')


class FakeResolver:
    def resolve(self, requested, directory):
        return [wheel(directory, dependencies=('child==1.0',)), wheel(directory, 'child')]


class Scanner:
    status = ScanStatus.CLEAN

    def scan_file(self, package, path, hashes):
        assert path.suffix == '.whl' and digest(path) in hashes.values()
        findings = (ScanFinding('exec', 'exec call', 'high'),) if self.status == ScanStatus.FINDINGS else ()
        return ScanResult(str(uuid.uuid4()), self.status, package,
                          datetime.now(timezone.utc).isoformat(), findings,
                          'guarddog-test', 'rules-test', hashes, '{"findings": []}')


@pytest.fixture
def broker(tmp_path):
    config = tmp_path / 'config.toml'
    config.write_text('''[broker]
state = "state"
environments = "environments"
project = "test-project"
agent_token_file = "token"
[scanner]
enabled = true
fail_closed = true
findings_handling = "require_approval"
''')
    (tmp_path / 'token').write_text('x' * 40)
    return Broker(config, resolver=FakeResolver(), scanner=Scanner())


def test_complete_approval_installs_full_graph_and_writes_hashed_sbom(broker):
    job = broker.submit(['demo==1.0'], 'test request')
    assert job['status'] == 'PENDING'
    assert len(job['artifacts']) == 2
    assert not list(broker.environments.iterdir())
    with pytest.raises(PermissionError):
        broker.install(job['id'])
    broker.decide(job['id'], True, 'human')
    assert not list(broker.environments.iterdir())
    installed = broker.install(job['id'])
    assert installed['status'] == 'INSTALLED', installed.get('error')
    environment = Path(installed['environment'])
    result = subprocess.run([str(environment / 'bin/python'), '-c', 'import demo, child; print(demo.VALUE + child.VALUE)'],
                            capture_output=True, text=True, check=True)
    assert result.stdout.strip() == '84'
    sbom = json.loads(Path(installed['sbom']).read_text())
    assert {item['name'] for item in sbom['components']} == {'demo', 'child'}
    assert all(item['hashes'][0]['alg'] == 'SHA-256' for item in sbom['components'])
    assert {'ref': 'pkg:pypi/demo@1.0', 'dependsOn': ['pkg:pypi/child@1.0']} in sbom['dependencies']
    assert broker.install(job['id']) == installed
    with broker.store.connect() as db:
        events = [row[0] for row in db.execute('SELECT action FROM events ORDER BY sequence')]
    assert events == ['REQUESTED', 'REVIEW_REQUIRED', 'APPROVED', 'INSTALLING', 'INSTALLED']


def test_denial_cannot_install_or_modify_sbom(broker):
    job = broker.submit(['demo'])
    broker.decide(job['id'], False, 'human')
    with pytest.raises(PermissionError):
        broker.install(job['id'])
    with pytest.raises(ValueError):
        broker.decide(job['id'], True, 'human')
    assert not list(broker.environments.iterdir())


@pytest.mark.parametrize('status', [ScanStatus.FAILED, ScanStatus.TIMEOUT, ScanStatus.INVALID_JSON,
                                  ScanStatus.FINDINGS])
def test_scanner_evidence_cannot_override_human_approval(broker, status):
    broker.scanner.status = status
    broker.findings_handling = 'block'  # Legacy configuration is advisory now.
    job = broker.submit(['demo'])
    assert job['status'] == 'PENDING'
    assert broker.decide(job['id'], True, 'human')['status'] == 'APPROVED'
    assert broker.install(job['id'])['status'] == 'INSTALLED'


def test_findings_human_denial(broker):
    broker.scanner.status = ScanStatus.FINDINGS
    job = broker.submit(['demo'])
    assert broker.decide(job['id'], False, 'human')['status'] == 'DENIED'
    with pytest.raises(PermissionError):
        broker.install(job['id'])


@pytest.mark.parametrize('when', ['before-approval', 'after-approval'])
def test_changed_artifact_never_installs(broker, when):
    job = broker.submit(['demo'])
    if when == 'after-approval':
        broker.decide(job['id'], True, 'human')
    (broker.store.root / job['id'] / job['artifacts'][0]['filename']).write_bytes(b'tampered')
    if when == 'before-approval':
        with pytest.raises(PermissionError, match='hash changed'):
            broker.decide(job['id'], True, 'human')
    else:
        assert broker.install(job['id'])['status'] == 'FAILED'
    assert not list(broker.environments.iterdir())


def test_stale_findings_are_shown_again_before_approval(broker):
    job = broker.submit(['demo'])
    old = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    for artifact in job['artifacts']:
        artifact['scan']['scanned_at'] = old
    broker.store.save(job, 'TEST_STALE')
    broker.scanner.status = ScanStatus.FINDINGS
    with pytest.raises(ValueError, match='review the request again'):
        broker.decide(job['id'], True, 'human', acknowledge=True)
    refreshed = broker.store.get(job['id'])
    assert refreshed['status'] == 'PENDING'
    assert refreshed['artifacts'][0]['scan']['findings']


def test_failed_install_never_produces_sbom(broker, monkeypatch):
    job = broker.submit(['demo'])
    broker.decide(job['id'], True, 'human')
    def fail(*args):
        raise RuntimeError('installer failed')
    monkeypatch.setattr('broker.core.run_pip', fail)
    result = broker.install(job['id'])
    assert result['status'] == 'FAILED'
    assert not (broker.environments / job['id'] / 'bom.json').exists()
    assert (broker.environments / job['id']).stat().st_mode & 0o777 == 0o700


def test_install_does_not_execute_package_startup_code(broker, tmp_path):
    marker = tmp_path / 'executed'
    class StartupResolver:
        def resolve(self, requested, directory):
            return [wheel(directory, startup=f'import pathlib; pathlib.Path({str(marker)!r}).touch()\n')]
    broker.resolver = StartupResolver()
    job = broker.submit(['demo'])
    broker.decide(job['id'], True, 'human')
    result = broker.install(job['id'])
    assert result['status'] == 'INSTALLED', result.get('error')
    assert not marker.exists()


@pytest.mark.parametrize('value', [['demo @ https://evil/x.whl'], ['--index-url=https://evil'],
                                 ['/tmp/package'], ['git+https://evil/repo'], [], ['demo\n--extra-index-url=x']])
def test_request_rejects_paths_urls_and_pip_options(value):
    with pytest.raises(ValueError):
        requirements(value)


def test_wheel_rejects_path_traversal(tmp_path):
    path = tmp_path / 'bad.whl'
    with zipfile.ZipFile(path, 'w') as archive:
        archive.writestr('../escape', 'oops')
    with pytest.raises(ValueError, match='Unsafe'):
        validate_wheel(path)


def test_resolver_verifies_downloaded_bytes(tmp_path, monkeypatch):
    artifact = wheel(tmp_path)
    report = {'install': [{'metadata': {'name': 'demo', 'version': '1.0'}, 'requested': True,
                          'download_info': {'url': artifact['source'], 'archive_info': {
                              'hashes': {'sha256': artifact['sha256']}}}}]}
    def pip(arguments):
        Path(arguments[arguments.index('--report') + 1]).write_text(json.dumps(report))
    monkeypatch.setattr('broker.artifacts.run_pip', pip)
    monkeypatch.setattr('broker.artifacts.download', lambda url, path: path.write_bytes(b'wrong bytes'))
    with pytest.raises(ValueError, match='hash mismatch'):
        Resolver().resolve(['demo'], tmp_path)


@pytest.fixture
def api(broker):
    server = create_server(broker, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f'http://127.0.0.1:{server.server_port}'
    yield Client(url, 'x' * 40), url
    server.shutdown()
    server.server_close()
    thread.join()


def test_agent_api_cannot_approve_or_fake_install_receipts(broker, api):
    client, url = api
    job = broker.submit(['demo'])
    with pytest.raises(HTTPError) as error:
        Client(url, 'wrong-token').request('/jobs/' + job['id'])
    assert error.value.code == 401
    for suffix in ('approve', 'deny', 'record-install'):
        with pytest.raises(HTTPError) as error:
            client.request('/jobs/' + job['id'] + '/' + suffix, {'user': 'human'})
        assert error.value.code == 404
    with pytest.raises(HTTPError) as error:
        client.request('/jobs/' + job['id'] + '/install', {})
    assert error.value.code == 403
    assert broker.store.get(job['id'])['status'] == 'PENDING'


def test_reviewer_invalid_input_reprompts_without_skipping(broker, monkeypatch, capsys):
    from broker.cli import prompt
    job = broker.submit(['demo'])
    answers = iter(['not-a-decision', 'a'])
    monkeypatch.setattr('builtins.input', lambda _: next(answers))
    prompt(broker, job, 'human')
    assert broker.store.get(job['id'])['status'] == 'APPROVED'
    output = capsys.readouterr().out
    assert 'Decision not applied: enter A, D, or S' in output
    assert f"APPROVED request {job['id']}" in output


@pytest.mark.parametrize('answer', ['', 's'])
def test_reviewer_skip_explicitly_reports_pending(broker, monkeypatch, capsys, answer):
    from broker.cli import prompt
    job = broker.submit(['demo'])
    monkeypatch.setattr('builtins.input', lambda _: answer)
    prompt(broker, job, 'human')
    assert broker.store.get(job['id'])['status'] == 'PENDING'
    assert f"SKIPPED request {job['id']}; it remains pending" in capsys.readouterr().out


def test_client_timeout_preserves_pending_request(broker, api):
    client, _ = api
    job = broker.submit(['demo'])
    with pytest.raises(TimeoutError):
        client.wait(job, 0.01)
    assert broker.store.get(job['id'])['status'] == 'PENDING'


def test_broker_client_bypasses_model_proxy(broker, api, monkeypatch):
    for variable in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        monkeypatch.setenv(variable, 'http://127.0.0.1:1')
    monkeypatch.setenv('NO_PROXY', '')
    monkeypatch.setenv('no_proxy', '')
    _, url = api
    job = broker.submit(['demo'])
    client = Client(url, 'x' * 40)
    assert client.request('/jobs/' + job['id'])['status'] == 'PENDING'


def test_client_denial_returns_failure(broker, api):
    client, _ = api
    job = broker.submit(['demo'])
    job = broker.decide(job['id'], False, 'human')
    with pytest.raises(PermissionError, match='denied'):
        client.wait(job, 1)


@pytest.mark.parametrize('approve', [True, False])
def test_original_pip_process_completes_after_delayed_human_decision(broker, api, tmp_path, approve):
    # Only the human fixture changes state; no model/session polling runs.
    _, url = api
    broker.scanner.status = ScanStatus.FINDINGS
    env = dict(os.environ, SBOMGATE_URL=url, SBOMGATE_TOKEN_FILE=str(broker.token_file),
               SBOMGATE_POLL_INTERVAL='0.05', SBOMGATE_WAIT_TIMEOUT='15')
    process = subprocess.Popen([sys.executable, '-c',
                                'from sbomgate_client.pip_shim import main; main()',
                                'install', 'demo'], cwd=tmp_path, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 5
        while not broker.store.pending() and time.monotonic() < deadline:
            time.sleep(0.02)
        job, = broker.store.pending()
        assert process.poll() is None
        time.sleep(0.15)
        assert process.poll() is None
        broker.decide(job['id'], approve, 'human')
        stdout, stderr = process.communicate(timeout=15)
        assert process.returncode == (0 if approve else 2), (stdout, stderr)
        with broker.store.connect() as db:
            assert db.execute('SELECT count(*) FROM jobs').fetchone()[0] == 1
            actions = [row[0] for row in db.execute('SELECT action FROM events WHERE job_id=? ORDER BY sequence', (job['id'],))]
        assert actions.count('REQUESTED') == 1
        assert actions.count('REVIEW_REQUIRED') == 1
        assert 'waiting for human approval' in stderr
        if approve:
            assert actions.count('APPROVED') == actions.count('INSTALLING') == actions.count('INSTALLED') == 1
            assert 'Successfully installed' in stdout
            assert (tmp_path / '.venv/bin/python').exists()
        else:
            assert actions.count('DENIED') == 1 and 'INSTALLING' not in actions
            assert 'sbomgate denied installation of demo' in stderr
            assert not (tmp_path / '.venv').exists()
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate()


def test_pending_broker_network_failure_does_not_resubmit_or_install(broker, monkeypatch):
    from urllib.error import URLError
    job = broker.submit(['demo'])
    client = Client('http://127.0.0.1:1', 'x' * 40)
    calls = []
    def fail(path, payload=None):
        calls.append((path, payload))
        raise URLError('broker disconnected')
    monkeypatch.setattr(client, 'request', fail)
    with pytest.raises(RuntimeError, match='communication failed while waiting for request ' + job['id']):
        client.wait(job, 2, poll_interval=0.01)
    assert calls == [('/jobs/' + job['id'], None)]
    assert broker.store.get(job['id'])['status'] == 'PENDING'


def test_real_pip_failure_output_and_exit_status_reach_original_client(broker, api, monkeypatch, capsys):
    from broker.artifacts import PipFailure
    from sbomgate_client.client import InstallationFailure
    job = broker.submit(['demo'])
    broker.decide(job['id'], True, 'human')
    def fail(*args):
        raise PipFailure(subprocess.CompletedProcess(['pip'], 7, 'installer stdout\n', 'installer stderr\n'))
    monkeypatch.setattr('broker.core.run_pip', fail)
    client, _ = api
    with pytest.raises(InstallationFailure) as error:
        client.wait(broker.store.get(job['id']), 5, poll_interval=0.01)
    assert error.value.returncode == 7
    captured = capsys.readouterr()
    assert 'installer stdout' in captured.out and 'installer stderr' in captured.err
    assert broker.store.get(job['id'])['status'] == 'FAILED'


def test_install_authorization_error_is_not_silently_retried(broker, monkeypatch):
    job = broker.submit(['demo'])
    job = broker.decide(job['id'], True, 'human')
    client = Client('http://127.0.0.1:1', 'x' * 40)
    calls = []
    def reject(path, payload=None):
        calls.append(path)
        raise HTTPError(client.url + path, 403, 'Forbidden', {}, None)
    monkeypatch.setattr(client, 'request', reject)
    with pytest.raises(RuntimeError, match='installation request ' + job['id'] + ' failed'):
        client.wait(job, 1, poll_interval=0.01)
    assert calls == ['/jobs/' + job['id'] + '/install']


@pytest.mark.parametrize('entrypoint', ['sbomgate_client.client', 'sbomgate_client.pip_shim'])
def test_entrypoint_preserves_real_pip_failure_exit_status(monkeypatch, entrypoint):
    from importlib import import_module
    from sbomgate_client.client import InstallationFailure
    module = import_module(entrypoint)
    def fail(*args):
        raise InstallationFailure('ERROR: sbomgate technical failure: pip failed', 7)
    monkeypatch.setattr(module, 'run', fail)
    monkeypatch.setattr(sys, 'argv', ['sbomgate-pip', 'install', 'demo'])
    with pytest.raises(SystemExit) as error:
        module.main()
    assert error.value.code == 7


def test_pip_shim_routes_requirements_and_rejects_bypass_flags(tmp_path):
    from sbomgate_client.pip_shim import translate
    req = tmp_path / 'requirements.txt'
    req.write_text('# comment\ndemo==1.0\nchild>=1\n')
    assert translate(['install', '-r', str(req)]) == ['demo==1.0', 'child>=1']
    for args in (['install', '--index-url', 'https://elsewhere'],
                 ['install', 'demo @ https://elsewhere/demo.whl'], ['download', 'demo']):
        with pytest.raises(ValueError):
            translate(args)


def test_agent_api_async_request_approval_and_install(broker, api):
    import time
    client, _ = api
    job = client.request('/jobs', {'requirements': ['demo'], 'reason': 'API test'})
    assert job['status'] == 'RESOLVING'
    deadline = time.monotonic() + 5
    while broker.store.get(job['id'])['status'] == 'RESOLVING':
        assert time.monotonic() < deadline
        time.sleep(0.01)
    job = broker.decide(job['id'], True, 'human')
    installed = client.wait(job, 15)
    assert installed['status'] == 'INSTALLED'
    assert Path(installed['sbom']).exists()


def test_review_prompt_denies_and_escapes_untrusted_terminal_content(broker, monkeypatch, capsys):
    from broker.cli import prompt
    job = broker.submit(['demo'], '\x1b[2J untrusted agent text')
    monkeypatch.setattr('builtins.input', lambda _: 'd')
    prompt(broker, job, 'human')
    output = capsys.readouterr().out
    assert '\x1b' not in output and '\\u001b' in output
    assert 'SHA256:' in output and 'GuardDog:' in output
    assert broker.store.get(job['id'])['status'] == 'DENIED'


def test_wheel_metadata_must_match_filename(tmp_path):
    artifact = wheel(tmp_path)
    path = tmp_path / artifact['filename']
    other = tmp_path / 'other-1.0-py3-none-any.whl'
    path.rename(other)
    with pytest.raises(ValueError, match='identity'):
        validate_wheel(other)


def test_wheel_cannot_hide_direct_url_dependencies(tmp_path):
    artifact = wheel(tmp_path, dependencies=('child @ https://elsewhere/child.whl',))
    with pytest.raises(ValueError, match='direct URL'):
        validate_wheel(tmp_path / artifact['filename'])


@pytest.mark.integration
def test_real_guarddog_scans_quarantined_wheel(tmp_path):
    import shutil
    from scanning.guarddog import GuardDogScanner
    from manager.models import PackageIdentity
    if shutil.which('guarddog') is None:
        pytest.skip('GuardDog is not installed')
    artifact = wheel(tmp_path)
    result = GuardDogScanner().scan_file(
        PackageIdentity('pypi', 'demo', '1.0'), tmp_path / artifact['filename'],
        {artifact['filename'] + ':sha256': artifact['sha256']})
    assert result.status == ScanStatus.CLEAN, result.error


def trust_fixture(broker):
    job = broker.submit(['demo'])
    broker.decide(job['id'], True, 'human')
    assert broker.install(job['id'])['status'] == 'INSTALLED'
    return job


def test_exact_artifact_trust_allows_without_review(broker):
    trust_fixture(broker)
    job = broker.submit(['demo'])
    assert job['status'] == 'APPROVED'
    assert job['decision'] == 'ALLOW'
    assert all(a['trust'] and a['sbom_present'] for a in job['artifacts'])
    assert broker.install(job['id'])['status'] == 'INSTALLED'
    with broker.store.connect() as db:
        assert db.execute("SELECT count(*) FROM events WHERE action='AUTO_ALLOWED'").fetchone()[0] == 1


def test_automatic_experiment_trust_is_not_labeled_human(broker):
    trust_fixture(broker)
    with broker.store.connect() as db:
        rows = db.execute('SELECT rowid, payload FROM trusted_artifacts').fetchall()
        for rowid, raw in rows:
            record = json.loads(raw)
            record['approved_by'] = 'experiment_auto/v1/sbg-exp-test'
            db.execute('UPDATE trusted_artifacts SET payload=? WHERE rowid=?', (json.dumps(record), rowid))
    job = broker.submit(['demo'])
    assert job['status'] == 'APPROVED'
    assert job['approver'] == 'prior authorization'
    assert job['prior_approvers'] == ['experiment_auto/v1/sbg-exp-test']


def test_same_version_changed_hash_requires_review(broker):
    trust_fixture(broker)
    class DifferentResolver:
        def resolve(self, requested, directory):
            return [wheel(directory, startup='import os\n')]
    broker.resolver = DifferentResolver()
    job = broker.submit(['demo'])
    assert job['status'] == 'PENDING'
    assert not job['artifacts'][0]['trust']


def test_new_transitive_dependency_requires_whole_set_review(broker):
    trust_fixture(broker)
    class ExtraResolver(FakeResolver):
        def resolve(self, requested, directory):
            return super().resolve(requested, directory) + [wheel(directory, 'extra')]
    broker.resolver = ExtraResolver()
    job = broker.submit(['demo'])
    assert job['status'] == 'PENDING'
    assert [bool(a['trust']) for a in job['artifacts']] == [True, True, False]


def test_changed_scan_evidence_returns_to_human(broker):
    trust_fixture(broker)
    broker.scanner.status = ScanStatus.FINDINGS
    job = broker.submit(['demo'])
    assert job['status'] == 'PENDING'
    assert broker.decide(job['id'], True, 'human')['status'] == 'APPROVED'


@pytest.mark.parametrize('message', ['No matching distribution found for nonexistent-package',
                                  'Registry unreachable: connection timed out'])
def test_resolution_and_network_failures_are_technical(broker, message):
    class BrokenResolver:
        def resolve(self, *args):
            raise RuntimeError(message)
    broker.resolver = BrokenResolver()
    job = broker.submit(['demo'])
    assert job['status'] == 'FAILED'
    assert job['failure_kind'] == 'technical'
    assert job['error'] == message
    with pytest.raises(ValueError):
        broker.decide(job['id'], True, 'human')


def test_approvals_watch_routes_to_broker_without_standalone_store(monkeypatch):
    from cli.main import run
    captured = []
    monkeypatch.setattr('broker.cli.run', lambda args: captured.append(args) or 0)
    monkeypatch.setattr('cli.main.SBOMManager', lambda *a: pytest.fail('standalone store used'))
    assert run(['--config', '/etc/sbomgate.toml', 'approvals', 'watch', '--user', 'human']) == 0
    assert captured == [['--config', '/etc/sbomgate.toml', 'review', '--user', 'human']]


def test_reviewer_displays_advisory_failure_and_trust(broker, capsys):
    from broker.cli import review
    broker.scanner.status = ScanStatus.FAILED
    job = broker.submit(['demo'])
    review(job)
    output = capsys.readouterr().out
    for label in ['direct', 'transitive', 'PyPI:', 'Registry:', 'Trust:', 'SBOM:', 'SHA256:', 'FAILED']:
        assert label in output


@pytest.mark.parametrize('invocation', ['pip', 'pip3', 'python -m pip', 'python3 -m pip'])
def test_container_pip_routing_configuration(invocation):
    dockerfile = Path('../DevelopmentContainer/Dockerfile').read_text()
    if invocation in {'pip', 'pip3'}:
        assert '/usr/local/bin/' + invocation in dockerfile
    else:
        import runpy
        from unittest.mock import patch
        with patch('sbomgate_client.pip_shim.main') as main:
            runpy.run_path('../DevelopmentContainer/agent-pip-main.py', run_name='__main__')
            main.assert_called_once_with()
        assert '/site-packages/pip/__main__.py' in dockerfile


def test_scanner_exception_is_reviewable(broker):
    class BrokenScanner:
        def scan_file(self, *args):
            raise RuntimeError('sandbox unavailable')
    broker.scanner = BrokenScanner()
    job = broker.submit(['demo'])
    assert job['status'] == 'PENDING'
    assert job['artifacts'][0]['scan']['error'] == 'sandbox unavailable'
    broker.decide(job['id'], True, 'human')
    assert broker.install(job['id'])['status'] == 'INSTALLED'


def test_client_technical_failure_is_not_denial(broker, api):
    client, _ = api
    job = broker.submit(['demo'])
    job.update(status='FAILED', error='Registry connection timed out')
    with pytest.raises(RuntimeError, match='technical failure: Registry connection timed out'):
        client.wait(job, 1)


def test_review_cannot_authorize_replaced_evidence(broker):
    job = broker.submit(['demo'])
    ids = [a['scan']['id'] for a in job['artifacts']]
    job['artifacts'][0]['scan']['id'] = str(uuid.uuid4())
    broker.store.save(job, 'TEST_REFRESH')
    with pytest.raises(ValueError, match='Evidence changed'):
        broker.decide(job['id'], True, 'human', reviewed_scan_ids=ids)
    assert broker.store.get(job['id'])['status'] == 'PENDING'


def test_explicit_approval_installs_even_when_scan_ages(broker):
    job = broker.submit(['demo'])
    job = broker.decide(job['id'], True, 'human')
    for artifact in job['artifacts']:
        artifact['scan']['scanned_at'] = (datetime.now(timezone.utc)-timedelta(days=2)).isoformat()
    broker.store.save(job, 'TEST_AGE')
    assert broker.install(job['id'])['status'] == 'INSTALLED'


def test_optional_pypi_metadata_outage_is_advisory(monkeypatch):
    from broker.artifacts import pypi_information
    class Offline:
        def open(self, *args, **kwargs):
            raise OSError('network unavailable')
    monkeypatch.setattr('broker.artifacts.build_opener', lambda *a: Offline())
    result = pypi_information('demo', '1.0')
    assert result['metadata_error'] == 'network unavailable'
    assert result['release_url'] == 'https://pypi.org/project/demo/1.0/'


def test_client_resume_has_no_security_import(broker, api, monkeypatch, tmp_path):
    from sbomgate_client.client import run
    client, url = api
    job = broker.submit(['demo'])
    job = broker.decide(job['id'], True, 'human')
    installed = broker.install(job['id'])
    assert installed['status'] == 'INSTALLED'
    link = tmp_path / 'client-env'
    assert run(['--resume', job['id'], '--broker', url,
                '--token-file', str(broker.token_file), '--link', str(link)]) == 0
    assert link.resolve() == Path(installed['environment'])


def test_client_rejects_invalid_resume_before_network(monkeypatch, tmp_path):
    from sbomgate_client.client import run
    token = tmp_path / 'token'
    token.write_text('x' * 40)
    monkeypatch.setattr('sbomgate_client.client.Client.request', lambda *a, **k: pytest.fail('network used'))
    with pytest.raises(ValueError):
        run(['--resume', 'not-a-request-id', '--token-file', str(token), '--link', str(tmp_path/'env')])


def test_development_image_build_has_no_security_inputs():
    import json
    dockerfile = Path('../DevelopmentContainer/Dockerfile').read_text()
    assert 'COPY SecurityContainer/' not in dockerfile
    assert 'COPY client/sbomgate_client' in dockerfile
    assert 'guarddog' not in dockerfile.lower()
    client_sources = list(Path('../DevelopmentContainer/client/sbomgate_client').glob('*.py'))
    import ast
    for source in client_sources:
        for node in ast.walk(ast.parse(source.read_text())):
            if isinstance(node, ast.ImportFrom):
                assert (node.module or '').split('.')[0] not in {'broker', 'scanning', 'manager', 'sbom', 'artifacts', 'store'}
    editor = json.loads(Path('../.devcontainer/devcontainer.json').read_text())
    assert editor['service'] == 'agent'
    assert 'postCreateCommand' not in editor
