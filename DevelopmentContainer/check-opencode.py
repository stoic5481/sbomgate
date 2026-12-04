"""Exercise the installed OpenCode against a loopback model without credentials."""
import json
import os
import pty
import select
import signal
import time
from pathlib import Path
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

requests = []


class Model(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        requests.append((self.path, body))
        assert self.path == '/v1/chat/completions', self.path
        assert body['model'] == 'sbomgate-probe', body['model']
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.end_headers()
        for delta, finish in [({'role': 'assistant', 'content': 'OPENCODE_PROBE_OK'}, None), ({}, 'stop')]:
            chunk = {
                'id': 'probe', 'object': 'chat.completion.chunk', 'created': 0,
                'model': 'sbomgate-probe',
                'choices': [{'index': 0, 'delta': delta, 'finish_reason': finish}],
            }
            self.wfile.write(('data: ' + json.dumps(chunk) + '\n\n').encode())
        self.wfile.write(b'data: [DONE]\n\n')


assert subprocess.check_output(['opencode', '--version'], text=True).strip() == '1.18.35'
assert os.environ['OPENCODE_DISABLE_MODELS_FETCH'] == 'true'
assert os.environ['OPENCODE_DISABLE_AUTOUPDATE'] == 'true'
assert Path('/usr/local/bin/opencode').resolve() == Path('/opt/opencode-launch.sh')
assert (Path.home() / '.local/state/opencode/native-tmp').stat().st_mode & 0o777 == 0o700
for directory in ('.local/share/opencode', '.config/opencode'):
    assert os.access(Path.home() / directory, os.W_OK), directory
config = json.loads((Path.home() / '.config/opencode/opencode.json').read_text())
assert config['enabled_providers'] == ['openai']
assert config['autoupdate'] is False
mounts = {line.split()[1]: line.split()[3].split(',') for line in Path('/proc/mounts').read_text().splitlines()}
assert 'noexec' in mounts['/tmp']
assert 'noexec' in mounts['/home/agent']

server = ThreadingHTTPServer(('127.0.0.1', 0), Model)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
probe_config = {
    'enabled_providers': ['probe'], 'share': 'disabled', 'autoupdate': False,
    'provider': {
        'probe': {
            'npm': '@ai-sdk/openai-compatible', 'name': 'Loopback verification',
            'options': {'baseURL': f'http://127.0.0.1:{server.server_port}/v1', 'apiKey': 'not-a-credential'},
            'models': {'sbomgate-probe': {'name': 'Probe', 'limit': {'context': 32000, 'output': 1000}}},
        },
    },
}
env = dict(os.environ, OPENCODE_CONFIG_CONTENT=json.dumps(probe_config))
try:
    result = subprocess.run(
        ['opencode', 'run', '--model', 'probe/sbomgate-probe', '--format', 'json', 'Reply with the probe marker.'],
        env=env, text=True, capture_output=True, timeout=90, cwd='/tmp',
    )
    assert result.returncode == 0, result.stderr[-2500:]
    assert requests, 'OpenCode never called the mock model'
    assert 'OPENCODE_PROBE_OK' in result.stdout, result.stdout[-2500:]
    print('PASS: OpenCode version/config, writable state, bundled compatible SDK and loopback inference')
finally:
    server.shutdown()
    server.server_close()

# A headless run does not exercise OpenTUI's extracted native library. Test a
# real pseudo-terminal too, and terminate only this test's process group.
master, slave = pty.openpty()
terminal = subprocess.Popen(
    ['opencode'], stdin=slave, stdout=slave, stderr=slave, cwd='/tmp',
    env=dict(os.environ, TERM='xterm-256color'), start_new_session=True,
)
os.close(slave)
screen = bytearray()
try:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and terminal.poll() is None:
        if select.select([master], [], [], 0.2)[0]:
            try:
                screen.extend(os.read(master, 65536))
            except OSError:
                break
    assert terminal.poll() is None, bytes(screen)[-1500:]
    assert b'\x1b[?1049h' in screen, 'Terminal did not initialize its alternate screen'
    assert b'Failed to initialize' not in screen, bytes(screen)[-1500:]
    print('PASS: interactive OpenCode TUI starts with /tmp and home tmpfs still noexec')
finally:
    if terminal.poll() is None:
        os.killpg(terminal.pid, signal.SIGTERM)
        try:
            terminal.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(terminal.pid, signal.SIGKILL)
            terminal.wait()
    os.close(master)
