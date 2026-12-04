"""No model credentials, Docker state or real host model needed."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('local_relay', Path(__file__).with_name('local_relay.py'))
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)


class Upstream(BaseHTTPRequestHandler):
    requests = []
    status = 200

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.answer()

    def do_POST(self):
        self.answer()

    def answer(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.requests.append((self.path, body, dict(self.headers)))
        self.send_response(self.status)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"data":[{"id":"fixture-model"}]}')


class RelayTests(unittest.TestCase):
    def setUp(self):
        Upstream.requests = []
        Upstream.status = 200
        self.upstream = ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), relay.Relay)
        self.destination = patch.multiple(relay, UPSTREAM_HOST='127.0.0.1', UPSTREAM_PORT=self.upstream.server_port)
        self.destination.start()
        for server in (self.upstream, self.server):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def tearDown(self):
        for server in (self.server, self.upstream):
            server.shutdown()
            server.server_close()
        self.destination.stop()

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        status, data = response.status, response.read()
        connection.close()
        return status, data

    def test_models_and_chat_use_fixed_destination(self):
        self.assertEqual(self.request('GET', '/v1/models')[0], 200)
        self.assertEqual(self.request('POST', '/v1/chat/completions', b'{"model":"fixture-model"}',
                                      {'Host': 'pypi.org', 'Authorization': 'Bearer fixture', 'Cookie': 'drop-me'})[0], 200)
        path, body, headers = Upstream.requests[-1]
        self.assertEqual(path, '/v1/chat/completions')
        self.assertIn(b'fixture-model', body)
        self.assertEqual(headers['Authorization'], 'Bearer fixture')
        self.assertNotIn('Cookie', headers)
        self.assertNotEqual(headers['Host'], 'pypi.org')

    def test_arbitrary_targets_management_paths_queries_and_connect_blocked(self):
        for method, path in [('GET', 'http://pypi.org/simple/'), ('CONNECT', 'pypi.org:443'),
                             ('POST', '/api/pull'), ('POST', '/api/delete'),
                             ('GET', '/v1/models?url=http://pypi.org'), ('GET', '/v1/../api/tags'),
                             ('GET', '/%76%31/models')]:
            with self.subTest(path=path):
                self.assertEqual(self.request(method, path)[0], 403)
        self.assertEqual(Upstream.requests, [])

    def test_upstream_redirect_not_followed_or_relayed(self):
        Upstream.status = 302
        self.assertEqual(self.request('GET', '/v1/models')[0], 502)

    def test_operational_failure_is_502(self):
        with patch.object(relay, 'UPSTREAM_PORT', 0):
            self.assertEqual(self.request('GET', '/v1/models')[0], 502)

    def test_health_independent_of_host_and_invalid_body_rejected(self):
        self.assertEqual(self.request('GET', '/health'), (200, b'OK'))
        self.assertEqual(self.request('POST', '/v1/chat/completions', headers={'Content-Length': str(relay.MAX_BODY + 1)})[0], 413)
        self.assertEqual(self.request('POST', '/v1/chat/completions', headers={'Content-Length': '-1'})[0], 413)
        self.assertEqual(Upstream.requests, [])


if __name__ == '__main__':
    unittest.main()
