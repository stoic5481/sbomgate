"""Run inside the agent service after starting Compose; never downloads packages."""
import os
from pathlib import Path
import socket
import subprocess
import sys


def denied(host, port):
    try:
        with socket.create_connection((host, port), timeout=3):
            pass
    except OSError:
        return
    raise SystemExit(f'FAIL: direct egress to {host}:{port} succeeded')


for host in ('pypi.org', 'files.pythonhosted.org', '1.1.1.1'):
    denied(host, 443)
assert os.getuid() != 0, 'Agent must not run as root'
assert not Path('/var/run/docker.sock').exists(), 'Agent must not have Docker access'
assert not Path('/state/broker.db').exists(), 'Agent must not see approval storage'
try:
    Path('/environments/agent-write-probe').write_text('must fail')
except OSError:
    pass
else:
    raise SystemExit('FAIL: approved environments are writable')
# Unsupported module commands fail at the shim.
result = subprocess.run([sys.executable, '-m', 'pip', '--isolated', 'download',
                         '--no-cache-dir', '--no-deps', '--retries', '0', '--timeout', '3',
                         '--index-url', 'https://pypi.org/simple', '--dest', '/tmp/bypass-probe',
                         'semantic-version==2.10.0'], capture_output=True, timeout=20)
assert result.returncode != 0, 'Direct pip download bypassed the broker'
# Invoke pip internals directly, deliberately bypassing the redirected entrypoint.
result = subprocess.run([sys.executable, '-I', '-c',
                         'from pip._internal.cli.main import main; raise SystemExit(main())',
                         '--isolated', 'download', '--no-cache-dir', '--no-deps',
                         '--retries', '0', '--timeout', '3', '--index-url',
                         'https://pypi.org/simple', '--dest', '/tmp/internal-bypass-probe',
                         'semantic-version==2.10.0'], capture_output=True, timeout=20)
assert result.returncode != 0, 'Direct pip internals bypassed the network boundary'
print('PASS: direct internet and pip bypass blocked; approval storage hidden; environments read-only')
