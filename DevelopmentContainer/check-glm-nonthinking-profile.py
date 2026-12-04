"""Offline wire-level check. Run in an agent with relay hostname mapped to loopback."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import subprocess
import threading

requests = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        requests.append(body)
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.end_headers()
        for delta, reason in [({'role': 'assistant', 'content': 'PROFILE_OK'}, None), ({}, 'stop')]:
            chunk = dict(id='probe', object='chat.completion.chunk', created=0, model=body['model'],
                         choices=[dict(index=0, delta=delta, finish_reason=reason)])
            self.wfile.write(('data: ' + json.dumps(chunk) + '\n\n').encode())
        self.wfile.write(b'data: [DONE]\n\n')


server = ThreadingHTTPServer(('127.0.0.1', 8080), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
try:
    result = subprocess.run(['opencode-local', 'sbomgate-glm-4.7-flash:30b-64k-nothink', 'run',
                             '--format', 'json', 'Reply briefly.'], cwd='/tmp',
                            text=True, capture_output=True, timeout=45)
    assert result.returncode == 0, result.stderr
    assert 'PROFILE_OK' in result.stdout, result.stdout
    assert len(requests) == 1, 'Unexpected title or auxiliary inference'
    body, = requests
    assert body['max_tokens'] == 8192
    assert body['temperature'] == 0.7
    assert body['top_p'] == 0.8
    assert body.get('reasoning_effort') == 'none', body
    assert body['tools'], 'Agent tools missing'
    print('PASS: one coding request, 8192 output cap, explicit sampling, no title inference')
finally:
    server.shutdown()
    server.server_close()
