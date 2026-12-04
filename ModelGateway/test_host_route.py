"""Docker Desktop host-route fixture; never calls a real model or broker job.

Run from the repository root: python3 ModelGateway/test_host_route.py
Requires permission to bind a loopback port and invoke Docker.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import threading

project = os.environ.get('COMPOSE_PROJECT_NAME', 'sbomgate-fresh')
container = f'sbomgate-local-route-probe-{os.getpid()}'
seen = []


class Model(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        seen.append(self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"data":[{"id":"fixture-model"}]}')

    def do_POST(self):
        seen.append(self.path)
        json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.end_headers()
        for delta, finish in [({'role': 'assistant', 'content': 'HOST_ROUTE_OK'}, None), ({}, 'stop')]:
            chunk = {'id': 'probe', 'object': 'chat.completion.chunk', 'created': 0,
                     'model': 'fixture-model', 'choices': [{'index': 0, 'delta': delta, 'finish_reason': finish}]}
            self.wfile.write(('data: ' + json.dumps(chunk) + '\n\n').encode())
        self.wfile.write(b'data: [DONE]\n\n')


host = ThreadingHTTPServer(('127.0.0.1', 0), Model)
threading.Thread(target=host.serve_forever, daemon=True).start()
compose = ['docker', 'compose', '-p', project]
try:
    subprocess.run([*compose, 'run', '-d', '--no-deps', '--name', container,
                    '-e', f'LOCAL_AI_PORT={host.server_port}', 'local-model-gateway'], check=True)
    # Only the fixed relay hostname is replaced for this isolated test instance.
    script = '''
import os, socket, subprocess, sys, time
from urllib.request import build_opener, ProxyHandler
base = "http://HOSTNAME:8080"
opener = build_opener(ProxyHandler({}))
try:
    with socket.create_connection(("host.docker.internal", HOSTPORT), timeout=3):
        raise AssertionError("Agent can reach the host fixture directly")
except OSError:
    pass
for attempt in range(20):
    try:
        opener.open(base + "/health", timeout=2).close()
        break
    except OSError:
        time.sleep(0.2)
else:
    raise RuntimeError("Fixture relay did not start")
source = open("/usr/local/bin/opencode-local").read().replace("local-model-gateway:8080", "HOSTNAME:8080")
env = dict(os.environ, NO_PROXY=os.environ.get("NO_PROXY", "") + ",HOSTNAME",
           no_proxy=os.environ.get("no_proxy", "") + ",HOSTNAME")
for args in [["--list"], ["fixture-model", "run", "--format", "json", "Reply with the marker"]]:
    code = "import sys; sys.argv=" + repr(["opencode-local", *args]) + ";" + source
    result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr[-2000:]
    assert ("fixture-model" if args[0] == "--list" else "HOST_ROUTE_OK") in result.stdout, result.stdout[-2000:]
print("PASS: OpenCode model listing and streaming inference through restricted Docker-to-host relay")
'''.replace('HOSTNAME', container).replace('HOSTPORT', str(host.server_port))
    subprocess.run([*compose, 'run', '--rm', '--no-deps', '-T', 'agent', 'python', '-'],
                   input=script, text=True, check=True, timeout=100)
    assert '/v1/models' in seen and '/v1/chat/completions' in seen
finally:
    subprocess.run(['docker', 'rm', '-f', container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    host.shutdown()
    host.server_close()
