"""Fixed-destination, restricted OpenAI-compatible host model relay."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os

MAX_BODY = 32 * 1024 * 1024
UPSTREAM_HOST = 'host.docker.internal'
UPSTREAM_PORT = int(os.environ.get('LOCAL_AI_PORT', '11434'))
if not 1 <= UPSTREAM_PORT <= 65535:
    raise ValueError('LOCAL_AI_PORT must be between 1 and 65535')


class Relay(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, format, *args):
        # Never log prompt bodies, headers or credentials.
        route = self.path if self.path in {'/health', '/v1/models', '/v1/chat/completions'} else 'blocked-route'
        print(f'local-model-relay: {self.command} {route}', flush=True)

    def do_GET(self):
        if self.path == '/health':
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'OK')
            return
        self.forward()

    def do_POST(self):
        self.forward()

    def do_CONNECT(self):
        self.send_error(403, 'Local model relay is not a proxy')

    def forward(self):
        if (self.command, self.path) not in {
            ('GET', '/v1/models'), ('POST', '/v1/chat/completions'),
        }:
            self.send_error(403, 'Only local model listing and chat completions are permitted')
            return
        if self.headers.get('Transfer-Encoding'):
            self.send_error(400, 'Chunked requests are unsupported')
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            self.send_error(400, 'Invalid Content-Length')
            return
        if not 0 <= length <= MAX_BODY:
            self.send_error(413, 'Request too large')
            return
        if self.command == 'GET' and length:
            self.send_error(400, 'Model-list requests must have no body')
            return
        self.connection.settimeout(30)
        upstream = http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=600)
        started = False
        try:
            body = self.rfile.read(length)
            if len(body) != length:
                self.send_error(400, 'Incomplete request body')
                return
            headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
            if self.headers.get('Authorization'):
                headers['Authorization'] = self.headers['Authorization']
            upstream.request(self.command, self.path, body=body if length else None, headers=headers)
            response = upstream.getresponse()
            if 300 <= response.status < 400:
                self.send_error(502, 'Local model redirects are forbidden')
                return
            self.send_response(response.status)
            self.send_header('Content-Type', response.getheader('Content-Type', 'application/json'))
            self.send_header('Connection', 'close')
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            started = True
            self.close_connection = True
            while chunk := response.read1(65536):
                self.wfile.write(chunk)
                self.wfile.flush()
        except (OSError, http.client.HTTPException):
            if not started:
                self.send_error(502, 'Host local model unavailable; check server binding and LOCAL_AI_PORT')
            self.close_connection = True
        finally:
            upstream.close()


def main():
    server = ThreadingHTTPServer(('0.0.0.0', 8080), Relay)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == '__main__':
    main()
