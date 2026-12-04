"""Live Docker boundary tests: run with docker compose exec -T agent python -."""
from concurrent.futures import ThreadPoolExecutor
import os
import socket
import ssl
import subprocess

assert os.environ['HTTPS_PROXY'] == 'http://model-gateway:3128'

def connect_status(target, method='CONNECT'):
    with socket.create_connection(('model-gateway', 3128), timeout=5) as connection:
        connection.sendall(f'{method} {target} HTTP/1.1\r\nHost: {target}\r\n\r\n'.encode())
        return connection.recv(4096).split(b'\r\n', 1)[0]

for target in ('pypi.org:443', 'files.pythonhosted.org:443', 'example.com:443',
               'api.openai.com.evil.example:443', 'evil.api.openai.com:443',
               '1.1.1.1:443', '127.0.0.1:443', 'broker:8766', 'api.openai.com:80'):
    assert b' 403 ' in connect_status(target), f'Proxy allowed {target}'
assert b' 403 ' in connect_status('http://api.openai.com/', 'GET')
print('PASS: proxy rejects PyPI/CDN, other hosts, IPs, private targets, HTTP and non-443 ports')

# An allowlisted CONNECT cannot carry a non-allowlisted TLS server name.
with socket.create_connection(('model-gateway', 3128), timeout=10) as connection:
    connection.sendall(b'CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n')
    header = b''
    while not header.endswith(b'\r\n\r\n'):
        chunk = connection.recv(1)
        assert chunk, 'Missing CONNECT reply'
        header += chunk
    assert b' 200 ' in header.split(b'\r\n')[0]
    try:
        ssl.create_default_context().wrap_socket(connection, server_hostname='pypi.org')
    except (ssl.SSLError, OSError):
        pass
    else:
        raise AssertionError('Proxy accepted forbidden TLS SNI')
print('PASS: forbidden TLS SNI rejected inside allowlisted CONNECT')

def direct_blocked(host):
    try:
        with socket.create_connection((host, 443), timeout=3):
            raise AssertionError(f'Direct egress succeeded: {host}')
    except OSError:
        return

with ThreadPoolExecutor() as pool:
    list(pool.map(direct_blocked, ('pypi.org', 'files.pythonhosted.org', 'api.openai.com', '1.1.1.1')))
print('PASS: removing proxy variables cannot grant direct internet access')

for url in ('https://api.openai.com/v1/models', 'https://auth.openai.com/', 'https://chatgpt.com/backend-api/codex/models'):
    result = subprocess.run(['curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}',
                             '--max-time', '20', url], capture_output=True, text=True, timeout=25)
    assert result.returncode == 0 and result.stdout != '000', f'TLS transport failed: {url}: {result.stderr}'
    print(f'PASS: verified TLS through gateway: {url} HTTP {result.stdout} (no credentials supplied)')

# NO_PROXY is a convenience; the broker client independently disables proxies.
from pathlib import Path
from sbomgate_client.client import Client
client = Client(os.environ['SBOMGATE_URL'], Path(os.environ['SBOMGATE_TOKEN_FILE']).read_text().strip())
try:
    from urllib.error import HTTPError
    client.request('/jobs/00000000-0000-0000-0000-000000000000')
except HTTPError as error:
    assert error.code == 404, f'Unexpected broker response: {error.code}'
else:
    raise AssertionError('Nonexistent broker job unexpectedly exists')
print('PASS: authenticated broker connection bypasses model proxy')
